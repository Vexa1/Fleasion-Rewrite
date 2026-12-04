//! The local HTTP/1.1 interception proxy.
//!
//! Behaviour mirrors `FleasionProxy` in `src/fleasion/proxy/server.py`:
//!
//! * only `CONNECT` is accepted (anything else is `403 Forbidden`);
//! * `CONNECT host:443` for one of the intercepted Roblox hosts is answered
//!   with `200 Connection Established`, then the client's TLS session is
//!   terminated locally with a leaf certificate from our CA and the decrypted
//!   HTTP/1.1 requests are forwarded upstream;
//! * every other `CONNECT` is a plain TCP tunnel: bytes are copied in both
//!   directions and never decrypted.
//!
//! Unlike Python's `asyncio` listener, this one is `tokio`-based and exposes an
//! explicit start/stop pair with a graceful shutdown that stops accepting,
//! closes the listener and waits for in-flight connections.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{header, HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::addons::custom_fflags::CustomFflagModifier;
use crate::body_codec::Encoding;
use crate::ca::CertificateAuthority;
use crate::client_settings_cache::{
    hold_unchanged, make_local_headers, may_cache, validator_matches, CacheKey, HoldOutcome,
    LocalCache, Snapshot, HOLD_POLL, MAX_HOLD,
};
use crate::diag;
use crate::error::ProxyError;
use crate::observe;
use crate::selftest::CONNECT_USER_AGENT;
use crate::tls::InterceptTlsVersion;
use crate::tls_policy::{InterceptTlsState, Rejection};
use crate::{tls, ENV_PROXY_PORT, INTERCEPTED_HOSTS};

/// Default loopback address for the env-proxy listener.
///
/// [`ENV_PROXY_PORT`] is unprivileged, so no helper or root rights are needed.
#[must_use]
pub fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], ENV_PROXY_PORT))
}

/// One observable proxy event, formatted for the dashboard log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyLogEvent {
    /// A parsed CONNECT request.
    Connect {
        /// Target host.
        host: String,
        /// Target port.
        port: u16,
        /// Whether Fleasion terminates this host's TLS.
        intercepted: bool,
    },
    /// A client-facing or upstream TLS handshake failed.
    TlsFailure {
        /// Host whose TLS session failed.
        host: String,
        /// Human-readable failure reason.
        reason: String,
    },
    /// An upstream connection or HTTP exchange failed.
    UpstreamError {
        /// Host the request was for.
        host: String,
        /// Human-readable failure reason.
        reason: String,
    },
    /// A batch response was parsed. `count` is `None` when parsing failed.
    AssetBatch {
        /// Intercepted host.
        host: String,
        /// Request path.
        path: String,
        /// Number of assets in the response.
        count: Option<usize>,
    },
    /// Asset traffic reached the proxy listener.
    AssetTraffic,
    /// A request was rejected before a target was available.
    Rejected {
        /// Human-readable reason.
        reason: String,
    },
}

impl ProxyLogEvent {
    /// One-line text for the dashboard log.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Connect {
                host,
                port,
                intercepted,
            } => format!(
                "CONNECT {host}:{port} ({})",
                if *intercepted {
                    "intercepted"
                } else {
                    "passthrough"
                }
            ),
            Self::TlsFailure { host, reason } => {
                format!("TLS handshake failed for {host}: {reason}")
            }
            Self::UpstreamError { host, reason } => {
                format!("Upstream error for {host}: {reason}")
            }
            Self::AssetBatch {
                host,
                path,
                count: Some(count),
            } => format!("Asset batch parsed from {host}{path}: {count} asset(s)"),
            Self::AssetBatch {
                host,
                path,
                count: None,
            } => format!("Asset batch parse failed for {host}{path}"),
            Self::AssetTraffic => "Asset traffic reached the proxy.".to_owned(),
            Self::Rejected { reason } => format!("Proxy request rejected: {reason}"),
        }
    }

    /// Whether the dashboard should show this as an error.
    #[must_use]
    pub fn is_error(&self) -> bool {
        matches!(
            self,
            Self::TlsFailure { .. }
                | Self::UpstreamError { .. }
                | Self::AssetBatch { count: None, .. }
                | Self::Rejected { .. }
        )
    }
}

/// Receives proxy traffic events without coupling the proxy to the dashboard.
pub trait ProxyObserver: Send + Sync {
    /// Record one event.
    fn event(&self, event: ProxyLogEvent);
}

/// Request metadata handed to a [`ResponseInterceptor`].
#[derive(Debug)]
pub struct ResponseContext<'a> {
    /// Host the client connected to (the `CONNECT` target).
    pub host: &'a str,
    /// Request method.
    pub method: &'a Method,
    /// Request path and query.
    pub path: &'a str,
    /// Response `Content-Type`, if the server sent one.
    pub content_type: Option<&'a str>,
}

/// Seam for rewriting intercepted response bodies.
///
/// The proxy decodes `gzip`/`deflate`/`br` bodies before calling this and
/// re-encodes whatever comes back with the same codec, so implementations only
/// ever see plaintext bytes. Returning `None` leaves the response untouched.
pub trait ResponseInterceptor: Send + Sync {
    /// Rewrite a decoded response body, or return `None` to keep the original.
    fn rewrite(&self, context: &ResponseContext<'_>, body: Vec<u8>) -> Option<Vec<u8>>;
}

impl<F> ResponseInterceptor for F
where
    F: Fn(&ResponseContext<'_>, Vec<u8>) -> Option<Vec<u8>> + Send + Sync,
{
    fn rewrite(&self, context: &ResponseContext<'_>, body: Vec<u8>) -> Option<Vec<u8>> {
        self(context, body)
    }
}

/// Redirect intercepted upstream traffic to a fixed socket.
///
/// This is the hook the tests use to run a loopback upstream instead of the
/// real Roblox hosts; the GUI never sets it.
#[derive(Clone, Debug)]
pub struct UpstreamOverride {
    /// Address every intercepted request is sent to.
    pub addr: SocketAddr,
    /// Skip TLS for the override (the loopback test upstream is plain HTTP).
    pub plaintext: bool,
}

/// Runtime configuration for the interception proxy.
#[derive(Clone)]
pub struct ProxyConfig {
    /// Address to listen on. Use port 0 to let the OS pick one.
    pub bind_addr: SocketAddr,
    /// Hosts whose `CONNECT host:443` is TLS-terminated.
    pub intercepted_hosts: BTreeSet<String>,
    /// Optional response body rewriter.
    pub interceptor: Option<Arc<dyn ResponseInterceptor>>,
    /// Optional traffic observer for logging and dashboard status.
    pub observer: Option<Arc<dyn ProxyObserver>>,
    /// Custom FastFlag modifier whose ClientSettings replies are served from
    /// the local snapshot cache and long-polled. `None` forwards every poll.
    pub custom_fflags: Option<Arc<CustomFflagModifier>>,
    /// Longest a cached, unchanged ClientSettings reply may be held.
    pub client_settings_hold: Duration,
    /// Test/tooling override for the upstream connection.
    pub upstream_override: Option<UpstreamOverride>,
    /// Maximum request or response body the proxy will buffer, in bytes.
    pub max_body_bytes: usize,
    /// TCP connect timeout for upstream and tunnel sockets.
    pub connect_timeout: Duration,
    /// Client-facing TLS handshake timeout.
    pub tls_handshake_timeout: Duration,
    /// Client-facing TLS version policy for intercepted connections.
    ///
    /// Python caps the local handshake at TLS 1.2 (`PROXY_TLS_MAX_VERSION`). A
    /// host that rejects the certificate twice is pinned to the other version
    /// for the rest of the run; see [`crate::tls_policy`].
    pub intercept_tls_version: InterceptTlsVersion,
    /// How long `shutdown` waits for in-flight connections before closing them.
    pub shutdown_grace: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            intercepted_hosts: INTERCEPTED_HOSTS
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
            interceptor: None,
            observer: None,
            custom_fflags: None,
            client_settings_hold: MAX_HOLD,
            upstream_override: None,
            max_body_bytes: 64 * 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            intercept_tls_version: InterceptTlsVersion::default(),
            tls_handshake_timeout: Duration::from_secs(15),
            shutdown_grace: Duration::from_secs(3),
        }
    }
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("bind_addr", &self.bind_addr)
            .field("intercepted_hosts", &self.intercepted_hosts)
            .field("interceptor", &self.interceptor.is_some())
            .field("observer", &self.observer.is_some())
            .field("custom_fflags", &self.custom_fflags.is_some())
            .field("client_settings_hold", &self.client_settings_hold)
            .field("upstream_override", &self.upstream_override)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("tls_handshake_timeout", &self.tls_handshake_timeout)
            .field("shutdown_grace", &self.shutdown_grace)
            .finish()
    }
}

/// A started proxy: holds the listener task and the shutdown channel.
pub struct RunningProxy {
    local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    accept: Option<JoinHandle<Result<(), ProxyError>>>,
    signer: Arc<std::sync::RwLock<Arc<CertificateAuthority>>>,
}

impl RunningProxy {
    /// Address the listener is bound to (with the real port when port 0 was
    /// requested).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Port the listener is bound to.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Swap the CA the listener signs leaves with.
    ///
    /// The listener loads its CA once at start; a CA regenerated afterwards
    /// (Reset certificates, or a CA replaced on disk) would otherwise keep
    /// signing with the old key while every bundle trusts the new certificate,
    /// which a client reports as `BadSignature`. The new CA brings its own empty
    /// leaf cache, so nothing signed by the old key can be served again.
    pub fn reload_ca(&self, ca: Arc<CertificateAuthority>) {
        let mut slot = self
            .signer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Arc::clone(&ca);
        drop(slot);
        ca.log_signer("Proxy signer reloaded");
    }

    /// Stop accepting, close the listener and wait for in-flight connections.
    pub async fn shutdown(mut self) -> Result<(), ProxyError> {
        fleasion_core::flog!(info, Proxy, "Listener on {} stopping", self.local_addr);
        let _ = self.shutdown.send(true);
        let Some(accept) = self.accept.take() else {
            return Ok(());
        };
        match accept.await {
            Ok(result) => result,
            Err(error) => Err(ProxyError::Config(format!(
                "proxy listener task failed: {error}"
            ))),
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        // Ask the listener to stop; the task then drains tracked connections
        // and exits on its own.
        let _ = self.shutdown.send(true);
    }
}

/// Start the interception proxy and return a handle that stops it.
pub async fn start(
    ca: Arc<CertificateAuthority>,
    config: ProxyConfig,
) -> Result<RunningProxy, ProxyError> {
    let client_config = tls::client_config()?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    fleasion_core::flog!(
        info,
        Proxy,
        "Listener started on {local_addr}; {} intercepted host(s) ({}); CONNECT only; ALPN http/1.1; TLS 1.2/1.3; upstream roots Mozilla; connect timeout {} ms; TLS handshake timeout {} ms",
        config.intercepted_hosts.len(),
        config
            .intercepted_hosts
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", "),
        config.connect_timeout.as_millis(),
        config.tls_handshake_timeout.as_millis()
    );
    // The signer can be replaced while the listener runs, so the CA lives
    // behind a lock shared with `RunningProxy::reload_ca`.
    ca.log_signer("Proxy start");
    let signer = Arc::new(std::sync::RwLock::new(ca));
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    let grace = config.shutdown_grace;
    let tasks: Arc<Mutex<JoinSet<()>>> = Arc::new(Mutex::new(JoinSet::new()));
    let context = Context {
        ca: Arc::clone(&signer),
        // The configured version is fixed for this run; per-host switches live
        // in the shared state and outlive individual connections.
        tls_state: Arc::new(InterceptTlsState::new(config.intercept_tls_version)),
        config: Arc::new(config),
        client_config,
        tasks: Arc::clone(&tasks),
        client_settings_cache: Arc::new(LocalCache::default()),
    };

    let accept = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let child = context.clone();
                            context
                                .spawn_task(async move { child.serve(stream).await })
                                .await;
                        }
                        Err(error) => {
                            fleasion_core::flog!(
                                error,
                                Proxy,
                                "Accept failed on {local_addr}: {error}"
                            );
                            return Err(ProxyError::Io(error));
                        }
                    }
                }
            }
        }
        // Closing the listener first means new connections fail immediately
        // rather than sitting in the accept backlog.
        drop(listener);
        let mut set = tasks.lock().await;
        let drained = timeout(grace, async { while set.join_next().await.is_some() {} }).await;
        if drained.is_err() {
            // Long-lived tunnels would otherwise pin the process open forever.
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
        Ok(())
    });

    Ok(RunningProxy {
        local_addr,
        shutdown,
        accept: Some(accept),
        signer,
    })
}

#[derive(Clone)]
struct Context {
    ca: Arc<std::sync::RwLock<Arc<CertificateAuthority>>>,
    config: Arc<ProxyConfig>,
    client_config: Arc<rustls::ClientConfig>,
    tls_state: Arc<InterceptTlsState>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    client_settings_cache: Arc<LocalCache>,
}

impl Context {
    fn notify(&self, event: ProxyLogEvent) {
        if let Some(observer) = &self.config.observer {
            observer.event(event);
        }
    }

    /// The ClientSettings modifier and cache key for a request, when the local
    /// snapshot should answer it.
    fn client_settings_target(
        &self,
        host: &str,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<(Arc<CustomFflagModifier>, CacheKey)> {
        let modifier = Arc::clone(self.config.custom_fflags.as_ref()?);
        if !crate::CLIENT_SETTINGS_HOSTS.contains(&host) || !CustomFflagModifier::handles_path(path)
        {
            return None;
        }
        let key = CacheKey::new(host, path, method, headers, body)?;
        Some((modifier, key))
    }

    /// Re-merge a cached document for a changed flag set.
    ///
    /// Returns `None` when the cached body cannot be decoded or the merge does
    /// not carry every active flag; the caller then fetches upstream instead.
    fn render_snapshot(
        modifier: &CustomFflagModifier,
        key: &CacheKey,
        snapshot: &Snapshot,
        desired: &[(String, String)],
    ) -> Option<Snapshot> {
        let encoding = snapshot
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .and_then(Encoding::from_content_encoding);
        let plain = match encoding {
            Some(encoding) => encoding.decode(&snapshot.upstream_body).ok()?,
            None => snapshot.upstream_body.clone(),
        };
        let merge = modifier.merge_response(key.path(), plain.clone());
        if merge.delivered_signature.as_deref() != Some(desired) {
            return None;
        }
        let body = if merge.body == plain {
            snapshot.delivered_body.clone()
        } else {
            match encoding {
                Some(encoding) => encoding.encode(&merge.body).ok()?,
                None => merge.body,
            }
        };
        let (etag, delivered_headers) = make_local_headers(
            &body,
            encoding.map(Encoding::content_encoding),
            &snapshot.headers,
        );
        Some(Snapshot {
            status: snapshot.status,
            headers: snapshot.headers.clone(),
            upstream_body: snapshot.upstream_body.clone(),
            delivered_headers,
            delivered_body: body,
            etag,
            signature: desired.to_vec(),
            generation: snapshot.generation,
            checked_at: snapshot.checked_at,
            upstream_304: snapshot.upstream_304.clone(),
        })
    }

    async fn spawn_task<F>(&self, task: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tasks.lock().await.spawn(task);
    }

    async fn serve(self, stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let peer = stream
            .peer_addr()
            .map_or_else(|_| "unknown peer".to_owned(), |addr| addr.to_string());
        let peer_for_log = peer.clone();
        fleasion_core::flog!(debug, Proxy, "Accepted TCP connection from {peer}");
        let service = service_fn(move |request| {
            let context = self.clone();
            let peer = peer.clone();
            async move { Ok::<_, Infallible>(context.handle(request, peer).await) }
        });
        // `with_upgrades` hands the raw socket to `hyper::upgrade::on` after
        // the CONNECT response has been written.
        let connection = http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        if let Err(error) = connection.await {
            fleasion_core::flog!(
                debug,
                Proxy,
                "Connection from {peer_for_log} ended: {error}"
            );
        }
    }

    async fn handle(&self, mut request: Request<Incoming>, peer: String) -> Response<Full<Bytes>> {
        if request.method() != Method::CONNECT {
            // Python's explicit proxy only ever serves CONNECT.
            fleasion_core::flog!(
                warn,
                Proxy,
                "Rejected {} from {peer}: not a CONNECT request, answering 403",
                request.method()
            );
            self.notify(ProxyLogEvent::Rejected {
                reason: format!("{} is not a CONNECT request", request.method()),
            });
            return plain(StatusCode::FORBIDDEN, Some("Connection: close"));
        }
        let Some(target) = parse_target(request.uri()) else {
            fleasion_core::flog!(
                warn,
                Proxy,
                "Rejected a malformed CONNECT target from {peer}: {}, answering 400",
                request.uri()
            );
            self.notify(ProxyLogEvent::Rejected {
                reason: format!("malformed CONNECT target {}", request.uri()),
            });
            return plain(StatusCode::BAD_REQUEST, Some("Connection: close"));
        };
        // The CA self-test checks the certificate and then leaves without a
        // request; that looks exactly like a client that rejected the leaf, so
        // the probe is flagged here and kept out of the TLS fallback counters.
        let self_test_probe = request
            .headers()
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == CONNECT_USER_AGENT);
        let on_upgrade = upgrade::on(&mut request);
        let intercepted = self.should_intercept(&target.host, target.port);
        fleasion_core::flog!(
            info,
            Proxy,
            "{peer} CONNECT {}:{} -> {}",
            target.host,
            target.port,
            if intercepted {
                "intercepted"
            } else {
                "passed through"
            }
        );
        self.notify(ProxyLogEvent::Connect {
            host: target.host.clone(),
            port: target.port,
            intercepted,
        });

        if intercepted {
            if is_asset_host(&target.host) {
                self.notify(ProxyLogEvent::AssetTraffic);
            }
            let context = self.clone();
            let peer_for_task = peer.clone();
            self.spawn_task(async move {
                context
                    .serve_intercepted(
                        on_upgrade,
                        target.host,
                        target.port,
                        peer_for_task,
                        self_test_probe,
                    )
                    .await;
            })
            .await;
            return established();
        }

        match timeout(
            self.config.connect_timeout,
            TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        {
            Ok(Ok(upstream)) => {
                let _ = upstream.set_nodelay(true);
                let context = self.clone();
                let host = target.host.clone();
                let port = target.port;
                let peer_for_task = peer.clone();
                self.spawn_task(async move {
                    let Ok(client) = on_upgrade.await else {
                        fleasion_core::flog!(
                            warn,
                            Proxy,
                            "Passthrough client for {host}:{port} went away before the tunnel opened"
                        );
                        return;
                    };
                    let mut client = TokioIo::new(client);
                    let mut upstream = upstream;
                    let started = Instant::now();
                    match copy_bidirectional(&mut client, &mut upstream).await {
                        Ok((to_upstream, to_client)) => fleasion_core::flog!(
                            info,
                            Proxy,
                            "Passthrough tunnel {host}:{port} for {peer_for_task} closed after {} ms; {to_upstream} bytes client->upstream, {to_client} bytes upstream->client",
                            diag::millis(started.elapsed())
                        ),
                        Err(error) => {
                            fleasion_core::flog!(
                                warn,
                                Proxy,
                                "Passthrough tunnel {host}:{port} for {peer_for_task} failed after {} ms: {error}",
                                diag::millis(started.elapsed())
                            );
                            context.notify(ProxyLogEvent::UpstreamError {
                                host,
                                reason: format!("tunnel copy failed: {error}"),
                            });
                        }
                    }
                })
                .await;
                established()
            }
            Ok(Err(error)) => {
                let reason = error.to_string();
                fleasion_core::flog!(
                    error,
                    Proxy,
                    "Passthrough connect to {}:{} for {peer} failed: {reason}",
                    target.host,
                    target.port
                );
                self.notify(ProxyLogEvent::UpstreamError {
                    host: target.host,
                    reason,
                });
                plain(StatusCode::BAD_GATEWAY, Some("Connection: close"))
            }
            Err(_) => {
                let seconds = self.config.connect_timeout.as_secs();
                fleasion_core::flog!(
                    error,
                    Proxy,
                    "Passthrough connect to {}:{} for {peer} timed out after {seconds} second(s)",
                    target.host,
                    target.port
                );
                self.notify(ProxyLogEvent::UpstreamError {
                    host: target.host,
                    reason: format!("timed out connecting after {seconds} second(s)"),
                });
                plain(StatusCode::BAD_GATEWAY, Some("Connection: close"))
            }
        }
    }

    fn should_intercept(&self, host: &str, port: u16) -> bool {
        port == 443 && self.config.intercepted_hosts.contains(host)
    }

    async fn serve_intercepted(
        &self,
        on_upgrade: upgrade::OnUpgrade,
        host: String,
        port: u16,
        peer: String,
        self_test_probe: bool,
    ) {
        let Ok(client) = on_upgrade.await else {
            fleasion_core::flog!(
                warn,
                Tls,
                "Client {peer} closed before the TLS handshake for {host}:{port}"
            );
            self.notify(ProxyLogEvent::TlsFailure {
                host,
                reason: "client closed the connection before the TLS handshake".to_owned(),
            });
            return;
        };
        // A host that rejected the certificate twice is pinned to the other
        // version, so this lookup decides what this connection offers.
        let policy = self.tls_state.version_for(&host);
        // Read the current signer: a reload between connections must apply to
        // the very next handshake.
        let ca = self
            .ca
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let server_config = match tls::server_config_with_version(&ca, &host, policy) {
            Ok(config) => config,
            Err(error) => {
                fleasion_core::flog!(
                    error,
                    Cert,
                    "Could not build an interception certificate for {host}: {error}"
                );
                self.notify(ProxyLogEvent::TlsFailure {
                    host,
                    reason: format!("could not create the interception certificate: {error}"),
                });
                return;
            }
        };
        let acceptor = TlsAcceptor::from(server_config);
        let started = Instant::now();
        let negotiated: Option<rustls::ProtocolVersion>;
        let session = match timeout(
            self.config.tls_handshake_timeout,
            acceptor.accept(TokioIo::new(client)),
        )
        .await
        {
            Ok(Ok(session)) => {
                let elapsed = diag::millis(started.elapsed());
                let (_, connection) = session.get_ref();
                let sni = connection.server_name().unwrap_or(&host).to_owned();
                let alpn = diag::alpn_name(connection.alpn_protocol());
                let version = diag::protocol_name(connection.protocol_version());
                let cipher = diag::cipher_name(connection.negotiated_cipher_suite());
                negotiated = connection.protocol_version();
                let policy_label = policy.label();
                let leaf_issuer = ca.cached_leaf_for_host(&host).map_or_else(
                    || ca.fingerprint_sha256(),
                    |leaf| leaf.ca_fingerprint().to_owned(),
                );
                fleasion_core::flog!(
                    info,
                    Tls,
                    "TLS handshake OK for {host}:{port} from {peer}; SNI {sni}; ALPN {alpn}; {version}; cipher {cipher}; intercept TLS {policy_label}; leaf issuer {leaf_issuer}; {elapsed} ms"
                );
                session
            }
            Ok(Err(error)) => {
                let reason = diag::describe_tls_failure(&error);
                fleasion_core::flog!(
                    error,
                    Tls,
                    "TLS handshake failed for {host}:{port} from {peer} after {} ms: {reason}",
                    diag::millis(started.elapsed())
                );
                self.notify(ProxyLogEvent::TlsFailure { host, reason });
                return;
            }
            Err(_) => {
                let seconds = self.config.tls_handshake_timeout.as_secs();
                fleasion_core::flog!(
                    error,
                    Tls,
                    "TLS handshake for {host}:{port} from {peer} timed out after {seconds} second(s)"
                );
                self.notify(ProxyLogEvent::TlsFailure {
                    host,
                    reason: format!("handshake timed out after {seconds} second(s)"),
                });
                return;
            }
        };

        // Everything from here on is measured: a client that rejects the
        // certificate finishes within milliseconds of the handshake, and the
        // counters say whether it spoke at all
        let handshake_done = Instant::now();
        let observed = observe::Session::new();
        let first_head: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let host_for_log = host.clone();
        let peer_for_log = peer.clone();
        let context = self.clone();
        let tls_state = Arc::clone(&self.tls_state);
        let head_slot = Arc::clone(&first_head);
        let service = service_fn(move |request| {
            let context = context.clone();
            let host = host.clone();
            let peer = peer.clone();
            let head_slot = Arc::clone(&head_slot);
            let tls_state = Arc::clone(&tls_state);
            async move {
                observe::note_first_request(&head_slot, &request);
                if let Some(pinned) = tls_state.note_request(&host) {
                    fleasion_core::flog!(
                        info,
                        Tls,
                        "TLS {} works for {host}: the first request arrived after the switch away from the configured version",
                        pinned.label()
                    );
                }
                Ok::<_, Infallible>(context.forward(&host, port, request, &peer).await)
            }
        });
        let observed_stream = observe::ObservedStream::new(session, observed.clone());
        let connection =
            http1::Builder::new().serve_connection(TokioIo::new(observed_stream), service);
        let outcome = connection.await;

        // A client that rejects the certificate finishes within milliseconds of
        // the handshake and never writes a byte of plaintext. Count that per
        // host and, on the second one, serve the host with the other version.
        if observed.bytes_in() == 0 {
            if self_test_probe {
                // Our own probe opens the tunnel, checks the certificate and
                // leaves without a request; counting that would move a healthy
                // host to the other TLS version on every run.
                fleasion_core::flog!(
                    debug,
                    Tls,
                    "CA self-test probe for {host_for_log}:{port} from {peer_for_log} closed after the handshake without a request; not counted as a client rejection"
                );
            } else {
                let switch_after = crate::tls_policy::SWITCH_AFTER_REJECTIONS;
                match self.tls_state.note_rejected(&host_for_log, policy, negotiated) {
                    Rejection::Counted(count) => fleasion_core::flog!(
                        warn,
                        Tls,
                        "client rejected after handshake for {host_for_log}:{port} from {peer_for_log}: no request arrived; {} ({count} of {switch_after} on this host)",
                        policy.label()
                    ),
                    Rejection::Switched(next) => fleasion_core::flog!(
                        warn,
                        Tls,
                        "client rejected after handshake for {host_for_log}:{port} from {peer_for_log}: no request arrived; {} ({switch_after} of {switch_after} on this host); switching {host_for_log} to {} for the next connection",
                        policy.label(),
                        next.label()
                    ),
                    Rejection::Exhausted => fleasion_core::flog!(
                        warn,
                        Tls,
                        "client rejected after handshake for {host_for_log}:{port} from {peer_for_log}: no request arrived; {} and the other version were both rejected by this client, keeping {}",
                        policy.label(),
                        policy.label()
                    ),
                }
            }
        }

        let ending = observed.ending();
        let first = first_head
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
            .unwrap_or_else(|| "no HTTP request arrived".to_owned());
        let client_side = ending.as_ref().map_or_else(
            || "the client's side never ended, so the proxy ended the connection".to_owned(),
            observe::Ending::describe,
        );
        let closed_by = if ending.is_some() {
            "the client"
        } else {
            "the proxy"
        };
        let hyper = outcome
            .err()
            .map(|error| format!("; hyper reported: {error}"))
            .unwrap_or_default();
        let summary = format!(
            "Intercepted connection {host_for_log}:{port} from {peer_for_log} closed {} ms after the handshake; client sent {} bytes, proxy sent {} bytes; {client_side}; closed first by {closed_by}; first request head: {first}{hyper}",
            diag::millis(handshake_done.elapsed()),
            observed.bytes_in(),
            observed.bytes_out(),
        );
        if ending.as_ref().is_some_and(observe::Ending::is_error) {
            fleasion_core::flog!(warn, Tls, "{summary}");
        } else {
            fleasion_core::flog!(info, Tls, "{summary}");
        }
    }

    async fn forward(
        &self,
        host: &str,
        port: u16,
        request: Request<Incoming>,
        peer: &str,
    ) -> Response<Full<Bytes>> {
        let method = request.method().clone();
        let path = diag::redacted_path(&request.uri().to_string());
        let started = Instant::now();
        match self.forward_inner(host, port, request, peer, started).await {
            Ok(response) => response,
            Err(error) => {
                fleasion_core::flog!(
                    error,
                    Proxy,
                    "{peer} {method} {host}{path} failed after {} ms: {error}",
                    diag::millis(started.elapsed())
                );
                self.notify(ProxyLogEvent::UpstreamError {
                    host: host.to_owned(),
                    reason: error.to_string(),
                });
                plain(StatusCode::BAD_GATEWAY, Some("Connection: close"))
            }
        }
    }

    async fn forward_inner(
        &self,
        host: &str,
        port: u16,
        request: Request<Incoming>,
        peer: &str,
        started: Instant,
    ) -> Result<Response<Full<Bytes>>, ProxyError> {
        let (parts, body) = request.into_parts();
        let method = parts.method;
        let body = collect(body, self.config.max_body_bytes).await?;
        let request_bytes = body.len();

        let mut headers = parts.headers.clone();
        strip_hop_by_hop(&mut headers);
        headers.remove(header::CONTENT_LENGTH);

        let path = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned();
        let uri: Uri = path
            .parse()
            .map_err(|error: http::uri::InvalidUri| ProxyError::Http(error.to_string()))?;

        // ClientSettings polls are answered from the local snapshot whenever
        // Roblox's request validates the cached representation or carries no
        // validator at all; only a stale validator, a first fetch, a changed
        // override or the end of a hold reaches the upstream.
        let settings_target = self.client_settings_target(host, &method, &path, &headers, &body);
        let mut force_refresh = false;
        if let Some((modifier, key)) = settings_target.clone() {
            let generation = modifier.delivery_generation();
            let need_signed_304 = headers.contains_key(header::IF_MODIFIED_SINCE)
                && !headers.contains_key(header::IF_NONE_MATCH);
            if self
                .client_settings_cache
                .should_fetch(&key, generation, need_signed_304)
            {
                self.client_settings_cache.note_fetch_attempt(&key);
            } else if let Some(mut snapshot) = self.client_settings_cache.snapshot(&key, generation)
            {
                let desired = fleasion_core::fflags::flag_signature(&modifier.runtime_flags());
                let mut changed = false;
                if desired != snapshot.signature {
                    let previous_etag = snapshot.etag.clone();
                    match Self::render_snapshot(&modifier, &key, &snapshot, &desired) {
                        Some(updated) => {
                            // Keep the rendered document so later polls settle on
                            // it instead of re-rendering on every request.
                            self.client_settings_cache.update_render(
                                &key,
                                &previous_etag,
                                updated.clone(),
                            );
                            snapshot = updated;
                            changed = true;
                        }
                        None => {
                            // The cached document could not be re-rendered for
                            // the new flags; fetch a fresh one instead.
                            force_refresh = true;
                        }
                    }
                }
                if !force_refresh {
                    let has_validator = headers.contains_key(header::IF_NONE_MATCH)
                        || headers.contains_key(header::IF_MODIFIED_SINCE);
                    let matches = validator_matches(&snapshot, &headers);
                    if hold_unchanged(changed, has_validator, matches) {
                        let outcome = hold_for_change(
                            &modifier,
                            &snapshot.signature,
                            generation,
                            self.config.client_settings_hold,
                        )
                        .await;
                        if outcome != HoldOutcome::Expired {
                            force_refresh = true;
                        }
                    }
                    if !force_refresh {
                        let (status, out_headers, out_body) =
                            snapshot.local_reply(&headers, changed);
                        fleasion_core::flog!(
                            info,
                            Proxy,
                            "{peer} {method} {host}{} -> {status} from the local ClientSettings snapshot in {} ms",
                            diag::redacted_path(&path),
                            diag::millis(started.elapsed())
                        );
                        return Ok(local_response(status, out_headers, out_body));
                    }
                }
            }
        }
        if force_refresh {
            // A fresh representation must not be answered with a 304.
            headers.remove(header::IF_NONE_MATCH);
            headers.remove(header::IF_MODIFIED_SINCE);
            if let Some((_, key)) = &settings_target {
                self.client_settings_cache.note_fetch_attempt(key);
            }
        }
        let mut upstream_request = Request::new(Full::new(Bytes::from(body)));
        *upstream_request.method_mut() = method.clone();
        *upstream_request.uri_mut() = uri;
        *upstream_request.version_mut() = Version::HTTP_11;
        *upstream_request.headers_mut() = headers;

        let response = match self.config.upstream_override.clone() {
            Some(overrides) => {
                let stream = timeout(
                    self.config.connect_timeout,
                    TcpStream::connect(overrides.addr),
                )
                .await
                .map_err(|_| timed_out("upstream override"))??;
                let _ = stream.set_nodelay(true);
                if overrides.plaintext {
                    send(stream, upstream_request).await?
                } else {
                    let session = self.upstream_tls(host, port, stream).await?;
                    send(session, upstream_request).await?
                }
            }
            None => {
                let stream = timeout(
                    self.config.connect_timeout,
                    TcpStream::connect((host, port)),
                )
                .await
                .map_err(|_| timed_out(host))??;
                let _ = stream.set_nodelay(true);
                let session = self.upstream_tls(host, port, stream).await?;
                send(session, upstream_request).await?
            }
        };

        let (parts, body) = response.into_parts();
        let body = collect(body, self.config.max_body_bytes).await?;
        let mut headers = parts.headers.clone();
        strip_hop_by_hop(&mut headers);
        if method == Method::HEAD {
            // A HEAD reply carries the length of the body it describes.
            headers.remove(header::TRANSFER_ENCODING);
        } else {
            headers.remove(header::CONTENT_LENGTH);
        }
        let upstream_body = body.clone();
        let body = self.rewrite_body(host, &method, &path, &headers, body);

        fleasion_core::flog!(
            info,
            Proxy,
            "{peer} {method} {host}{} -> {} in {} ms; request {request_bytes} bytes, response {} bytes",
            diag::redacted_path(&path),
            parts.status.as_u16(),
            diag::millis(started.elapsed()),
            body.len()
        );
        if let Some((modifier, key)) = settings_target {
            let generation = modifier.delivery_generation();
            if parts.status == StatusCode::NOT_MODIFIED {
                self.client_settings_cache.note_not_modified(
                    &key,
                    generation,
                    Some(headers.clone()),
                );
            } else if may_cache(parts.status, &headers, &body) {
                let encoding = headers
                    .get(header::CONTENT_ENCODING)
                    .and_then(|value| value.to_str().ok());
                let (etag, delivered_headers) = make_local_headers(&body, encoding, &headers);
                self.client_settings_cache.store(
                    key,
                    Snapshot {
                        status: parts.status,
                        headers: headers.clone(),
                        upstream_body,
                        delivered_headers,
                        delivered_body: body.clone(),
                        etag,
                        signature: fleasion_core::fflags::flag_signature(&modifier.runtime_flags()),
                        generation,
                        checked_at: Instant::now(),
                        upstream_304: None,
                    },
                );
            }
        }
        let mut response = Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = parts.status;
        *response.version_mut() = Version::HTTP_11;
        *response.headers_mut() = headers;
        Ok(response)
    }

    /// Wrap an upstream socket in TLS, logging the upgrade and its failures.
    async fn upstream_tls(
        &self,
        host: &str,
        port: u16,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ProxyError> {
        let name = server_name(host)?;
        let started = Instant::now();
        let session = TlsConnector::from(Arc::clone(&self.client_config))
            .connect(name, stream)
            .await
            .map_err(|error| {
                let reason = diag::describe_tls_failure(&error);
                fleasion_core::flog!(
                    error,
                    Tls,
                    "Upstream TLS to {host}:{port} failed after {} ms: {reason}",
                    diag::millis(started.elapsed())
                );
                self.notify(ProxyLogEvent::TlsFailure {
                    host: host.to_owned(),
                    reason: reason.clone(),
                });
                ProxyError::Tls(reason)
            })?;
        let (_, connection) = session.get_ref();
        fleasion_core::flog!(
            debug,
            Tls,
            "Upstream TLS to {host}:{port} ready in {} ms; {}; cipher {}",
            diag::millis(started.elapsed()),
            diag::protocol_name(connection.protocol_version()),
            diag::cipher_name(connection.negotiated_cipher_suite())
        );
        Ok(session)
    }

    fn rewrite_body(
        &self,
        host: &str,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: Vec<u8>,
    ) -> Vec<u8> {
        let inspect_batch = crate::addons::is_asset_batch_path(path);
        let interceptor = self.config.interceptor.as_ref();
        if !inspect_batch && interceptor.is_none() {
            return body;
        }
        let encoding = headers
            .get(header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .and_then(Encoding::from_content_encoding);
        let (plain, reencode) = match encoding {
            Some(encoding) => match encoding.decode(&body) {
                Ok(plain) => (plain, Some(encoding)),
                // An unfamiliar or corrupt stream passes through untouched
                // rather than being handed half-decoded to the interceptor.
                Err(error) => {
                    if inspect_batch {
                        fleasion_core::flog!(
                            error,
                            Scraper,
                            "Asset batch {host}{} could not be decoded: {error}",
                            diag::redacted_path(path)
                        );
                        self.notify(ProxyLogEvent::AssetBatch {
                            host: host.to_owned(),
                            path: path.to_owned(),
                            count: None,
                        });
                        self.notify(ProxyLogEvent::UpstreamError {
                            host: host.to_owned(),
                            reason: format!("could not decode an asset batch response: {error}"),
                        });
                    }
                    return body;
                }
            },
            None => (body.clone(), None),
        };
        if inspect_batch {
            let count = asset_count(&plain);
            match count {
                Some(found) => fleasion_core::flog!(
                    info,
                    Scraper,
                    "Asset batch {host}{}: {found} asset(s) found",
                    diag::redacted_path(path)
                ),
                None => fleasion_core::flog!(
                    warn,
                    Scraper,
                    "Asset batch {host}{} could not be parsed as JSON",
                    diag::redacted_path(path)
                ),
            }
            self.notify(ProxyLogEvent::AssetBatch {
                host: host.to_owned(),
                path: path.to_owned(),
                count,
            });
        }
        let Some(interceptor) = interceptor else {
            return body;
        };
        let context = ResponseContext {
            host,
            method,
            path,
            content_type: headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
        };
        let Some(rewritten) = interceptor.rewrite(&context, plain) else {
            return body;
        };
        match reencode {
            Some(encoding) => encoding.encode(&rewritten).unwrap_or(body),
            None => rewritten,
        }
    }
}

/// Number of assets in an asset batch JSON response.
///
/// Roblox returns a top-level array for every supported batch API. A few
/// deployments wrap it in `data` or `assets`; both shapes are accepted.
fn asset_count(body: &[u8]) -> Option<usize> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    match value {
        serde_json::Value::Array(items) => Some(items.len()),
        serde_json::Value::Object(mut object) => object
            .remove("data")
            .or_else(|| object.remove("assets"))
            .and_then(|value| value.as_array().map(Vec::len)),
        _ => None,
    }
}

fn is_asset_host(host: &str) -> bool {
    host == crate::PROXY_TARGET_HOST || crate::CDN_HOSTS.contains(&host)
}

struct Target {
    host: String,
    port: u16,
}

/// Parse a `CONNECT host:port` authority into a normalised host and port.
fn parse_target(uri: &Uri) -> Option<Target> {
    let authority = uri.authority()?;
    let port = authority.port_u16()?;
    if port == 0 {
        return None;
    }
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(Target { host, port })
}

fn server_name(host: &str) -> Result<ServerName<'static>, ProxyError> {
    ServerName::try_from(host.to_owned())
        .map_err(|error| ProxyError::Tls(format!("invalid upstream host {host}: {error}")))
}

fn timed_out(what: &str) -> ProxyError {
    ProxyError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("timed out connecting to {what}"),
    ))
}

/// Build a locally generated response.
fn local_response(status: StatusCode, headers: HeaderMap, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_11;
    *response.headers_mut() = headers;
    response
}

/// Wait for the flag set, the delivery generation or the hold window.
async fn hold_for_change(
    modifier: &CustomFflagModifier,
    signature: &[(String, String)],
    generation: u64,
    max_hold: Duration,
) -> HoldOutcome {
    let deadline = Instant::now() + max_hold.min(MAX_HOLD);
    loop {
        if modifier.delivery_generation() != generation {
            return HoldOutcome::Restarted;
        }
        if fleasion_core::fflags::flag_signature(&modifier.runtime_flags()) != signature {
            return HoldOutcome::Changed;
        }
        let now = Instant::now();
        if now >= deadline {
            return HoldOutcome::Expired;
        }
        tokio::time::sleep(HOLD_POLL.min(deadline - now)).await;
    }
}

async fn send<S>(stream: S, request: Request<Full<Bytes>>) -> Result<Response<Incoming>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| ProxyError::Http(error.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(|error| ProxyError::Http(error.to_string()))
}

async fn collect<B>(body: B, limit: usize) -> Result<Vec<u8>, ProxyError>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let collected = Limited::new(body, limit).collect().await.map_err(|error| {
        if error
            .downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
        {
            ProxyError::BodyTooLarge { limit }
        } else {
            ProxyError::Http(error.to_string())
        }
    })?;
    Ok(collected.to_bytes().to_vec())
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.remove("keep-alive");
}

fn established() -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("proxy-agent", http::HeaderValue::from_static("Fleasion"));
    response
}

fn plain(status: StatusCode, extra: Option<&str>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    if let Some(line) = extra {
        if let Some((name, value)) = line.split_once(':') {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::try_from(name.trim()),
                http::HeaderValue::try_from(value.trim()),
            ) {
                response.headers_mut().insert(name, value);
            }
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use hyper::body::Incoming as ClientIncoming;
    use rustls::pki_types::CertificateDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct Recording(Arc<std::sync::Mutex<Vec<ProxyLogEvent>>>);

    impl ProxyObserver for Recording {
        fn event(&self, event: ProxyLogEvent) {
            self.0.lock().expect("event lock").push(event);
        }
    }

    struct Uppercase;

    impl ResponseInterceptor for Uppercase {
        fn rewrite(&self, _context: &ResponseContext<'_>, body: Vec<u8>) -> Option<Vec<u8>> {
            Some(
                String::from_utf8_lossy(&body)
                    .to_ascii_uppercase()
                    .into_bytes(),
            )
        }
    }

    fn test_config() -> ProxyConfig {
        ProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            shutdown_grace: Duration::from_millis(200),
            ..ProxyConfig::default()
        }
    }

    fn test_ca() -> (tempfile::TempDir, Arc<CertificateAuthority>) {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path()).expect("ca");
        (dir, Arc::new(ca))
    }

    fn trusting_config(ca: &CertificateAuthority) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.certificate_der().to_vec()))
            .expect("add ca");
        let mut config = rustls::ClientConfig::builder_with_provider(tls::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    async fn spawn_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        addr
    }

    async fn spawn_http_upstream(
        status: StatusCode,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let log = Arc::clone(&log);
                let headers = headers.clone();
                let body = body.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<ClientIncoming>| {
                        let log = Arc::clone(&log);
                        let headers = headers.clone();
                        let body = body.clone();
                        async move {
                            log.lock().expect("lock").push(format!(
                                "{} {}",
                                request.method(),
                                request.uri()
                            ));
                            let mut response = Response::new(Full::new(Bytes::from(body)));
                            *response.status_mut() = status;
                            for (name, value) in headers {
                                if let (Ok(name), Ok(value)) = (
                                    http::HeaderName::try_from(name),
                                    http::HeaderValue::try_from(value),
                                ) {
                                    response.headers_mut().insert(name, value);
                                }
                            }
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, seen)
    }

    async fn connect_through(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, String) {
        connect_as(proxy, host, port, None).await
    }

    /// One `CONNECT`, optionally carrying a `User-Agent`.
    async fn connect_as(
        proxy: SocketAddr,
        host: &str,
        port: u16,
        user_agent: Option<&str>,
    ) -> (TcpStream, String) {
        let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
        let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(user_agent) = user_agent {
            request.push_str(&format!("User-Agent: {user_agent}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write connect");
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut byte).await.expect("read head");
            assert_eq!(read, 1, "proxy closed before finishing the CONNECT reply");
            head.push(byte[0]);
            assert!(head.len() < 8192, "CONNECT reply never terminated");
        }
        (stream, String::from_utf8(head).expect("utf8 head"))
    }

    async fn tls_request(
        stream: TcpStream,
        config: Arc<rustls::ClientConfig>,
        host: &str,
        path: &str,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from(host.to_owned()).expect("server name");
        let session = connector.connect(name, stream).await.expect("tls");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(session))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, host)
            .body(Full::new(Bytes::new()))
            .expect("request");
        let response = sender.send_request(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.expect("body").to_bytes().to_vec();
        (parts.status, parts.headers, body)
    }

    #[tokio::test]
    async fn default_configuration_uses_the_unprivileged_loopback_port() {
        let config = ProxyConfig::default();
        assert_eq!(config.bind_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.bind_addr.port(), ENV_PROXY_PORT);
        assert_eq!(config.intercepted_hosts.len(), INTERCEPTED_HOSTS.len());
        for host in INTERCEPTED_HOSTS {
            assert!(config.intercepted_hosts.contains(host));
        }
        assert!(config.interceptor.is_none());
        assert_eq!(
            config.intercept_tls_version,
            InterceptTlsVersion::Tls12Only,
            "the default matches the Python proxy's ceiling"
        );
    }

    #[tokio::test]
    async fn a_host_rejected_twice_is_served_with_the_other_tls_version() {
        let (_ca_dir, ca) = test_ca();
        let config = ProxyConfig {
            intercept_tls_version: InterceptTlsVersion::Tls12Only,
            ..test_config()
        };
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let addr = proxy.local_addr();
        let host = "clientsettingscdn.roblox.com";
        let client = trusting_config(&ca);

        // Two clients accept the certificate and then leave without a request,
        // which is exactly what a rejection looks like from the proxy's side.
        for attempt in 1..=2 {
            let (stream, head) = connect_through(addr, host, 443).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            let connector = TlsConnector::from(Arc::clone(&client));
            let name = ServerName::try_from(host.to_owned()).expect("server name");
            let session = connector.connect(name, stream).await.expect("tls");
            assert_eq!(
                session.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2),
                "attempt {attempt} uses the configured version"
            );
            drop(session);
            // Let the proxy see the end of the connection and count it.
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        // The host is now pinned to the other version.
        let (stream, head) = connect_through(addr, host, 443).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let connector = TlsConnector::from(client);
        let name = ServerName::try_from(host.to_owned()).expect("server name");
        let session = connector.connect(name, stream).await.expect("tls");
        assert_eq!(
            session.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "the third connection is offered TLS 1.3"
        );
        drop(session);
        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn ca_self_test_probes_are_not_counted_as_client_rejections() {
        let (_ca_dir, ca) = test_ca();
        let config = ProxyConfig {
            intercept_tls_version: InterceptTlsVersion::Tls12Only,
            ..test_config()
        };
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let addr = proxy.local_addr();
        let host = "clientsettings.roblox.com";
        let client = trusting_config(&ca);

        // The self-test opens a tunnel with its own user agent, checks the
        // certificate and leaves without a request. Three of those must say
        // nothing about whether the client trusts us, so the host keeps the
        // configured version instead of being switched after the second one.
        for attempt in 1..=3 {
            let (stream, head) = connect_as(addr, host, 443, Some(CONNECT_USER_AGENT)).await;
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "attempt {attempt}: {head}"
            );
            let connector = TlsConnector::from(Arc::clone(&client));
            let name = ServerName::try_from(host.to_owned()).expect("server name");
            let session = connector.connect(name, stream).await.expect("tls");
            assert_eq!(
                session.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2),
                "attempt {attempt} still gets the configured version"
            );
            drop(session);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        // A client that leaves silently without that header still counts, so
        // the fallback keeps working for the case it was written for.
        for attempt in 1..=2 {
            let (stream, head) = connect_through(addr, host, 443).await;
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "attempt {attempt}: {head}"
            );
            let connector = TlsConnector::from(Arc::clone(&client));
            let name = ServerName::try_from(host.to_owned()).expect("server name");
            let session = connector.connect(name, stream).await.expect("tls");
            assert_eq!(
                session.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2),
                "attempt {attempt} uses the configured version"
            );
            drop(session);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        let (stream, head) = connect_through(addr, host, 443).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let connector = TlsConnector::from(client);
        let name = ServerName::try_from(host.to_owned()).expect("server name");
        let session = connector.connect(name, stream).await.expect("tls");
        assert_eq!(
            session.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "two real silent clients still switch the host"
        );
        drop(session);
        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn unrecognised_hosts_are_tunnelled_without_decryption() {
        let (_ca_dir, ca) = test_ca();
        let echo = spawn_echo().await;
        let config = test_config();
        let proxy = start(ca, config).await.expect("start");
        let (mut stream, head) =
            connect_through(proxy.local_addr(), "127.0.0.1", echo.port()).await;
        assert!(head.starts_with("HTTP/1.1 200"), "unexpected reply: {head}");
        // hyper serialises header names lowercase; HTTP/1.1 names are
        // case-insensitive, but the value must be Python's.
        assert!(head.to_ascii_lowercase().contains("proxy-agent: fleasion"));

        stream
            .write_all(b"ping through the tunnel")
            .await
            .expect("write");
        let mut echoed = vec![0_u8; b"ping through the tunnel".len()];
        stream.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(&echoed, b"ping through the tunnel");

        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn intercepted_hosts_are_forwarded_over_a_local_tls_session() {
        let (_ca_dir, ca) = test_ca();
        let (upstream, seen) = spawn_http_upstream(
            StatusCode::OK,
            vec![("content-type", "application/octet-stream".to_owned())],
            b"asset-bytes".to_vec(),
        )
        .await;
        let config = ProxyConfig {
            upstream_override: Some(UpstreamOverride {
                addr: upstream,
                plaintext: true,
            }),
            ..test_config()
        };
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let (stream, head) =
            connect_through(proxy.local_addr(), "assetdelivery.roblox.com", 443).await;
        assert!(head.starts_with("HTTP/1.1 200"), "unexpected reply: {head}");

        let (status, _, body) = tls_request(
            stream,
            trusting_config(&ca),
            "assetdelivery.roblox.com",
            "/asset/?id=1818",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"asset-bytes");
        assert_eq!(
            seen.lock().expect("lock").as_slice(),
            ["GET /asset/?id=1818".to_owned()]
        );

        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn connect_and_asset_batches_are_reported() {
        let (_ca_dir, ca) = test_ca();
        let (upstream, _seen) = spawn_http_upstream(
            StatusCode::OK,
            vec![("content-type", "application/json".to_owned())],
            br#"[{"assetId":1},{"assetId":2}]"#.to_vec(),
        )
        .await;
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let config = ProxyConfig {
            observer: Some(Arc::new(Recording(Arc::clone(&events)))),
            upstream_override: Some(UpstreamOverride {
                addr: upstream,
                plaintext: true,
            }),
            ..test_config()
        };
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let (stream, _head) =
            connect_through(proxy.local_addr(), "assetdelivery.roblox.com", 443).await;
        let (status, _, _) = tls_request(
            stream,
            trusting_config(&ca),
            "assetdelivery.roblox.com",
            "/v1/assets/batch",
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        {
            let events = events.lock().expect("events");
            assert!(events.iter().any(|event| matches!(
                event,
                ProxyLogEvent::Connect {
                    host,
                    port: 443,
                    intercepted: true
                } if host == "assetdelivery.roblox.com"
            )));
            assert!(events
                .iter()
                .any(|event| matches!(event, ProxyLogEvent::AssetTraffic)));
            assert!(events.iter().any(|event| matches!(
                event,
                ProxyLogEvent::AssetBatch {
                    count: Some(2),
                    path,
                    ..
                } if path == "/v1/assets/batch"
            )));
        }

        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn passthrough_connects_and_tunnel_errors_are_reported() {
        let (_ca_dir, ca) = test_ca();
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            listener.local_addr().expect("addr")
        };
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let config = ProxyConfig {
            observer: Some(Arc::new(Recording(Arc::clone(&events)))),
            ..test_config()
        };
        let proxy = start(ca, config).await.expect("start");
        let (_stream, head) = connect_through(proxy.local_addr(), "127.0.0.1", closed.port()).await;
        assert!(head.starts_with("HTTP/1.1 502"), "unexpected reply: {head}");

        {
            let events = events.lock().expect("events");
            assert!(events.iter().any(|event| matches!(
                event,
                ProxyLogEvent::Connect {
                    host,
                    intercepted: false,
                    ..
                } if host == "127.0.0.1"
            )));
            assert!(events
            .iter()
            .any(|event| matches!(event, ProxyLogEvent::UpstreamError { host, .. } if host == "127.0.0.1")));
        }

        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn compressed_bodies_are_decoded_rewritten_and_reencoded() {
        let payload = br#"{"assetId":1818,"name":"texture"}"#;
        for encoding in [Encoding::Gzip, Encoding::Deflate, Encoding::Brotli] {
            let (_ca_dir, ca) = test_ca();
            let compressed = encoding.encode(payload).expect("encode");
            let (upstream, _seen) = spawn_http_upstream(
                StatusCode::OK,
                vec![
                    ("content-encoding", encoding.content_encoding().to_owned()),
                    ("content-type", "application/json".to_owned()),
                ],
                compressed,
            )
            .await;
            let config = ProxyConfig {
                interceptor: Some(Arc::new(Uppercase)),
                upstream_override: Some(UpstreamOverride {
                    addr: upstream,
                    plaintext: true,
                }),
                ..test_config()
            };
            let proxy = start(Arc::clone(&ca), config).await.expect("start");
            let (stream, _head) =
                connect_through(proxy.local_addr(), "assetdelivery.roblox.com", 443).await;
            let (status, headers, body) = tls_request(
                stream,
                trusting_config(&ca),
                "assetdelivery.roblox.com",
                "/asset/?id=1818",
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                headers
                    .get(header::CONTENT_ENCODING)
                    .and_then(|value| value.to_str().ok()),
                Some(encoding.content_encoding())
            );
            let decoded = encoding.decode(&body).expect("client decodes");
            assert_eq!(
                String::from_utf8(decoded).expect("utf8"),
                String::from_utf8(payload.to_vec())
                    .expect("utf8")
                    .to_ascii_uppercase(),
                "{encoding:?}"
            );
            proxy.shutdown().await.expect("shutdown");
        }
    }

    /// One GET through a fresh CONNECT tunnel, with extra request headers.
    async fn tls_get(
        proxy: SocketAddr,
        config: Arc<rustls::ClientConfig>,
        host: &str,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let (stream, _) = connect_through(proxy, host, 443).await;
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from(host.to_owned()).expect("server name");
        let session = connector.connect(name, stream).await.expect("tls");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(session))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, host);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Full::new(Bytes::new())).expect("request");
        let response = sender.send_request(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.expect("body").to_bytes().to_vec();
        (parts.status, parts.headers, body)
    }

    #[tokio::test]
    async fn cached_client_settings_polls_are_held_and_answered_locally() {
        use crate::addons::custom_fflags::{CustomFflagConfig, CustomFflagModifier};

        let (_dir, ca) = test_ca();
        let upstream_body = br#"{"applicationSettings":{"FFlagUpstream":"True"}}"#.to_vec();
        let (upstream, seen) = spawn_http_upstream(
            StatusCode::OK,
            vec![
                ("content-type", "application/json".to_owned()),
                ("cache-control", "public".to_owned()),
            ],
            upstream_body,
        )
        .await;

        let mut flags = serde_json::Map::new();
        flags.insert(
            "FFlagCustom".to_owned(),
            serde_json::Value::String("True".to_owned()),
        );
        let modifier = Arc::new(CustomFflagModifier::new(CustomFflagConfig {
            enabled: true,
            flags,
            ..CustomFflagConfig::default()
        }));
        let merge = Arc::clone(&modifier);
        let interceptor: Arc<dyn ResponseInterceptor> =
            Arc::new(move |context: &ResponseContext<'_>, body: Vec<u8>| {
                if !CustomFflagModifier::handles_path(context.path) {
                    return None;
                }
                let merged = merge.merge_response(context.path, body.clone());
                merged.modified(&body).then_some(merged.body)
            });

        let mut config = test_config();
        config.upstream_override = Some(UpstreamOverride {
            addr: upstream,
            plaintext: true,
        });
        config.interceptor = Some(interceptor);
        config.custom_fflags = Some(Arc::clone(&modifier));
        config.client_settings_hold = Duration::from_millis(120);
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let client = trusting_config(&ca);
        let host = "clientsettingscdn.roblox.com";
        let path = "/v2/settings/application/PCDesktopClient";

        // The first fetch reaches Roblox and delivers the merged flags.
        let (status, _, body) =
            tls_get(proxy.local_addr(), Arc::clone(&client), host, path, &[]).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("FFlagCustom"), "merged body: {text}");
        assert!(text.contains("DFIntSecondsBetweenDynamicVariableReloading"));
        assert_eq!(seen.lock().expect("lock").len(), 1);

        // An unconditional poll is held for the full window and answered from
        // the snapshot: no second upstream request.
        let started = Instant::now();
        let (status, headers, held_body) =
            tls_get(proxy.local_addr(), Arc::clone(&client), host, path, &[]).await;
        let elapsed = started.elapsed();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(held_body, body);
        assert!(
            elapsed >= Duration::from_millis(100),
            "unconditional poll was not held: {elapsed:?}"
        );
        assert_eq!(seen.lock().expect("lock").len(), 1);
        let etag = headers.get(header::ETAG).expect("local etag").clone();

        // A matching validator is still long-polled, then answered with 304.
        let started = Instant::now();
        let (status, _, not_modified) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", etag.to_str().expect("etag"))],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(not_modified.is_empty());
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(seen.lock().expect("lock").len(), 1);

        // A stale validator gets the cached body immediately, never a 304.
        let (status, _, stale_body) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", "\"stale\"")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stale_body, body);
        assert_eq!(seen.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn a_flag_edit_wakes_the_hold_and_the_refetch_is_cached() {
        use crate::addons::custom_fflags::{CustomFflagConfig, CustomFflagModifier};

        let (_dir, ca) = test_ca();
        let settings_dir = tempfile::tempdir().expect("temp");
        let settings_path = settings_dir.path().join("settings.json");
        let write_settings = |value: &str| {
            std::fs::write(
                &settings_path,
                format!(
                    "{{\"custom_fflags_enabled\":true,\"custom_fflags\":{{\"FFlagCustom\":\"{value}\"}}}}"
                ),
            )
            .expect("settings");
        };
        write_settings("First");

        // A mutable upstream: the refetch after the edit must see new bytes, so
        // a snapshot that is not written back cannot pass by re-rendering.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let upstream = listener.local_addr().expect("addr");
        let current = Arc::new(std::sync::Mutex::new(
            br#"{"applicationSettings":{"FFlagUpstream":"True"}}"#.to_vec(),
        ));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let current = Arc::clone(&current);
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let body = current.lock().expect("lock").clone();
                    let log = Arc::clone(&seen);
                    tokio::spawn(async move {
                        let service = service_fn(move |request: Request<ClientIncoming>| {
                            let log = Arc::clone(&log);
                            let body = body.clone();
                            async move {
                                log.lock().expect("lock").push(format!(
                                    "{} {}",
                                    request.method(),
                                    request.uri()
                                ));
                                let mut response = Response::new(Full::new(Bytes::from(body)));
                                response.headers_mut().insert(
                                    header::CONTENT_TYPE,
                                    http::HeaderValue::from_static("application/json"),
                                );
                                response.headers_mut().insert(
                                    header::CACHE_CONTROL,
                                    http::HeaderValue::from_static("public"),
                                );
                                Ok::<_, Infallible>(response)
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            });
        }

        let modifier = Arc::new(CustomFflagModifier::with_settings_path(
            CustomFflagConfig {
                enabled: true,
                ..CustomFflagConfig::default()
            },
            settings_path.clone(),
        ));
        let merge = Arc::clone(&modifier);
        let interceptor: Arc<dyn ResponseInterceptor> =
            Arc::new(move |context: &ResponseContext<'_>, body: Vec<u8>| {
                if !CustomFflagModifier::handles_path(context.path) {
                    return None;
                }
                let merged = merge.merge_response(context.path, body.clone());
                merged.modified(&body).then_some(merged.body)
            });

        let mut config = test_config();
        config.upstream_override = Some(UpstreamOverride {
            addr: upstream,
            plaintext: true,
        });
        config.interceptor = Some(interceptor);
        config.custom_fflags = Some(Arc::clone(&modifier));
        config.client_settings_hold = Duration::from_millis(150);
        let proxy = start(Arc::clone(&ca), config).await.expect("start");
        let client = trusting_config(&ca);
        let host = "clientsettingscdn.roblox.com";
        let path = "/v2/settings/application/PCDesktopClient";

        // First fetch, then one held poll, which carries the local validator.
        let (status, _, first) =
            tls_get(proxy.local_addr(), Arc::clone(&client), host, path, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&first).contains("\"FFlagCustom\":\"First\""));
        let (_, held_headers, _) =
            tls_get(proxy.local_addr(), Arc::clone(&client), host, path, &[]).await;
        let first_etag = held_headers.get(header::ETAG).expect("local etag").clone();
        assert_eq!(seen.lock().expect("lock").len(), 1);

        // Editing the stored flags wakes a held conditional poll early, and the
        // fresh upstream representation is delivered.
        *current.lock().expect("lock") =
            br#"{"applicationSettings":{"FFlagUpstream":"Changed"}}"#.to_vec();
        let edit_path = settings_path.clone();
        let edit = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            std::fs::write(
                &edit_path,
                "{\"custom_fflags_enabled\":true,\"custom_fflags\":{\"FFlagCustom\":\"Second\"}}",
            )
            .expect("edit");
        });
        let started = Instant::now();
        let (status, _, changed) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", first_etag.to_str().expect("etag"))],
        )
        .await;
        edit.await.expect("edit task");
        let elapsed = started.elapsed();
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&changed);
        assert!(text.contains("\"FFlagCustom\":\"Second\""), "body: {text}");
        assert!(
            text.contains("\"FFlagUpstream\":\"Changed\""),
            "the refetch did not deliver the new upstream body: {text}"
        );
        assert!(
            elapsed >= Duration::from_millis(30),
            "the reply did not wait for the edit: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "the hold expired instead of waking on the edit: {elapsed:?}"
        );
        assert_eq!(
            seen.lock().expect("lock").len(),
            2,
            "a changed flag set must be refetched from upstream"
        );

        // The refetch was stored: the next poll is answered from the snapshot
        // that carries the new upstream bytes and flag set, and the validator it
        // hands out settles to 304 instead of re-rendering a 200 every time.
        let (_, settled_headers, settled) =
            tls_get(proxy.local_addr(), Arc::clone(&client), host, path, &[]).await;
        let settled_text = String::from_utf8_lossy(&settled);
        assert!(settled_text.contains("\"FFlagCustom\":\"Second\""));
        assert!(
            settled_text.contains("\"FFlagUpstream\":\"Changed\""),
            "the refetch was not stored; a later poll re-rendered the old document: {settled_text}"
        );
        let second_etag = settled_headers
            .get(header::ETAG)
            .expect("local etag")
            .clone();
        assert_eq!(seen.lock().expect("lock").len(), 2);

        let (status, _, body) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", second_etag.to_str().expect("etag"))],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(seen.lock().expect("lock").len(), 2);

        // An edit made while no poll is in flight is re-rendered from the
        // cached document, written back, and its validator settles too.
        write_settings("Third");
        let (status, rendered_headers, rendered) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", second_etag.to_str().expect("etag"))],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&rendered).contains("\"FFlagCustom\":\"Third\""));
        assert_eq!(
            seen.lock().expect("lock").len(),
            2,
            "a re-render must not hit upstream"
        );
        let third_etag = rendered_headers
            .get(header::ETAG)
            .expect("local etag")
            .clone();
        let (status, _, body) = tls_get(
            proxy.local_addr(),
            Arc::clone(&client),
            host,
            path,
            &[("if-none-match", third_etag.to_str().expect("etag"))],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(seen.lock().expect("lock").len(), 2);
    }

    #[tokio::test]
    async fn non_connect_requests_are_rejected() {
        let (_ca_dir, ca) = test_ca();
        let config = test_config();
        let proxy = start(ca, config).await.expect("start");
        let mut stream = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect");
        stream
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("write");
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut byte).await.expect("read");
            if read == 0 {
                break;
            }
            head.push(byte[0]);
            assert!(head.len() < 8192);
        }
        let head = String::from_utf8(head).expect("utf8");
        assert!(head.starts_with("HTTP/1.1 403"), "unexpected reply: {head}");
        assert!(head.to_ascii_lowercase().contains("connection: close"));

        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn failed_tunnel_upstream_returns_bad_gateway() {
        let (_ca_dir, ca) = test_ca();
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            listener.local_addr().expect("addr")
        };
        let config = test_config();
        let proxy = start(ca, config).await.expect("start");
        let (_stream, head) = connect_through(proxy.local_addr(), "127.0.0.1", closed.port()).await;
        assert!(head.starts_with("HTTP/1.1 502"), "unexpected reply: {head}");
        proxy.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn shutdown_closes_the_listener() {
        let (_ca_dir, ca) = test_ca();
        let config = test_config();
        let proxy = start(ca, config).await.expect("start");
        let addr = proxy.local_addr();
        assert!(TcpStream::connect(addr).await.is_ok());
        proxy.shutdown().await.expect("shutdown");
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener still accepting after shutdown"
        );
    }

    #[tokio::test]
    async fn shutdown_force_closes_an_open_tunnel_after_the_grace_period() {
        let (_ca_dir, ca) = test_ca();
        let echo = spawn_echo().await;
        let config = test_config();
        let proxy = start(ca, config).await.expect("start");
        let (mut stream, head) =
            connect_through(proxy.local_addr(), "127.0.0.1", echo.port()).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        stream.write_all(b"still open").await.expect("write");
        let mut echoed = [0_u8; 10];
        stream.read_exact(&mut echoed).await.expect("echo");

        let started = std::time::Instant::now();
        timeout(Duration::from_secs(5), proxy.shutdown())
            .await
            .expect("shutdown must not hang")
            .expect("shutdown");
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "shutdown skipped the grace period"
        );

        // The long-lived tunnel is gone once shutdown returns.
        let mut buffer = [0_u8; 4];
        let read = timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .expect("read must finish")
            .expect("read");
        assert_eq!(read, 0, "tunnel still open after shutdown");
    }
}
