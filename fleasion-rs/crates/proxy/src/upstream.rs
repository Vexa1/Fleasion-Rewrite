//! Upstream transports for the interception proxy.
//!
//! Ports `proxy/upstream.py`: direct-IP connects, HTTP `CONNECT` proxies with
//! Basic auth, SOCKS5 with username/password, the `auto` connector with its
//! per-host preferred method and short unhealthy cooldowns, plus the
//! VPN-compatibility connection caps (`vpn_compat_max_*`).
//!
//! Connectors hand back a plain TCP stream to the target; TLS is layered on
//! top by the caller (`server.rs`), which keeps hostname validation and SNI
//! under the caller's control exactly like Python's `ssl_ctx` argument.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use url::Url;

/// Transport selection for upstream connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamMode {
    /// Try direct, then any detected/configured proxy.
    Auto,
    /// Resolve-and-connect directly (optionally to a remembered IP).
    DirectIp,
    /// HTTP `CONNECT` through the detected system proxy.
    SystemProxy,
    /// HTTP `CONNECT` through a manually configured proxy.
    HttpConnect,
    /// SOCKS5 through a manually configured proxy.
    Socks5,
}

impl UpstreamMode {
    /// Wire name Python stores in settings.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::DirectIp => "direct_ip",
            Self::SystemProxy => "system_proxy",
            Self::HttpConnect => "http_connect",
            Self::Socks5 => "socks5",
        }
    }

    /// Parse a setting value; unknown values fall back to `auto`.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "direct_ip" => Self::DirectIp,
            "system_proxy" => Self::SystemProxy,
            "http_connect" => Self::HttpConnect,
            "socks5" => Self::Socks5,
            _ => Self::Auto,
        }
    }
}

/// One connect target: a host plus an optional remembered IP.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamEndpoint {
    /// Hostname used for TLS SNI and the Host header.
    pub host: String,
    /// TCP port (443 for TLS).
    pub port: u16,
    /// Remembered address that bypasses OS name resolution.
    pub ip: Option<String>,
}

impl UpstreamEndpoint {
    /// Endpoint for a hostname on the default HTTPS port.
    #[must_use]
    pub fn host(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            port: 443,
            ip: None,
        }
    }

    /// Endpoint pinned to a remembered IP.
    #[must_use]
    pub fn ip(host: &str, ip: &str) -> Self {
        Self {
            host: host.to_owned(),
            port: 443,
            ip: Some(ip.to_owned()),
        }
    }
}

/// HTTP proxy details, including optional Basic credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyConfig {
    /// Proxy hostname.
    pub host: String,
    /// Proxy port.
    pub port: u16,
    /// Basic-auth user name.
    pub username: Option<String>,
    /// Basic-auth password.
    pub password: Option<String>,
}

impl HttpProxyConfig {
    /// Parse `http://user:pass@host:port` (a missing port defaults to 8080).
    #[must_use]
    pub fn from_url(value: &str) -> Option<Self> {
        let url = Url::parse(value).ok()?;
        let host = url.host_str()?.to_owned();
        let port = url.port().unwrap_or(8080);
        let username = if url.username().is_empty() {
            None
        } else {
            Some(url.username().to_owned())
        };
        let password = url.password().map(str::to_owned);
        Some(Self {
            host,
            port,
            username,
            password,
        })
    }
}

/// SOCKS5 proxy details, including optional username/password auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5ProxyConfig {
    /// Proxy hostname.
    pub host: String,
    /// Proxy port (1080 by default when parsed from a URL).
    pub port: u16,
    /// Auth user name.
    pub username: Option<String>,
    /// Auth password.
    pub password: Option<String>,
}

impl Socks5ProxyConfig {
    /// Parse `socks5://user:pass@host:port` (a missing port defaults to 1080).
    #[must_use]
    pub fn from_url(value: &str) -> Option<Self> {
        let url = Url::parse(value).ok()?;
        let host = url.host_str()?.to_owned();
        let username = if url.username().is_empty() {
            None
        } else {
            Some(url.username().to_owned())
        };
        Some(Self {
            host,
            port: url.port().unwrap_or(1080),
            username,
            password: url.password().map(str::to_owned),
        })
    }
}

/// One connection attempt's outcome.
#[derive(Debug)]
pub struct UpstreamConnectResult {
    /// Connected TCP stream, when a transport succeeded.
    pub stream: Option<TcpStream>,
    /// Transport that was used (or tried, on failure).
    pub method: String,
    /// Target/route description for diagnostics.
    pub endpoint: String,
    /// Last error, when nothing connected.
    pub error: Option<String>,
    /// Errors from transports tried before a later one succeeded.
    pub prior_errors: Vec<String>,
}

impl UpstreamConnectResult {
    /// Whether a stream is available.
    #[must_use]
    pub fn connected(&self) -> bool {
        self.stream.is_some()
    }

    fn failure(method: &str, endpoint: String, error: String) -> Self {
        Self {
            stream: None,
            method: method.to_owned(),
            endpoint,
            error: Some(error),
            prior_errors: Vec::new(),
        }
    }
}

/// Read until the end of an HTTP header block, one byte at a time so no body
/// bytes are consumed from the tunnel.
async fn read_header_block(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| format!("proxy closed during CONNECT: {error}"))?;
        if read == 0 {
            return Err("proxy closed during CONNECT".to_owned());
        }
        buffer.push(byte[0]);
        if buffer.len() >= 4 && buffer.ends_with(b"\r\n\r\n") {
            return Ok(buffer);
        }
        if buffer.len() > 65_536 {
            return Err("proxy CONNECT response too large".to_owned());
        }
    }
}

/// Build the HTTP `CONNECT` request Python sends.
#[must_use]
pub fn http_connect_request(
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Vec<u8> {
    let mut request = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(username) = username {
        let raw = format!("{username}:{}", password.unwrap_or(""));
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(raw.as_bytes())
        ));
    }
    request.push_str("\r\n");
    request.into_bytes()
}

fn status_code(header: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(header);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let _http = parts.next()?;
    parts.next()?.parse().ok()
}

/// Open a TCP connection through an HTTP `CONNECT` proxy.
pub async fn connect_http_proxy(
    proxy: &HttpProxyConfig,
    target_host: &str,
    target_port: u16,
    handshake_timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = timeout(
        handshake_timeout,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| format!("proxy connect timed out: {}:{}", proxy.host, proxy.port))?
    .map_err(|error| {
        format!(
            "proxy connect failed: {}:{}: {error}",
            proxy.host, proxy.port
        )
    })?;

    let request = http_connect_request(
        target_host,
        target_port,
        proxy.username.as_deref(),
        proxy.password.as_deref(),
    );
    timeout(handshake_timeout, stream.write_all(&request))
        .await
        .map_err(|_| "proxy CONNECT write timed out".to_owned())?
        .map_err(|error| format!("proxy CONNECT write failed: {error}"))?;

    let header = timeout(handshake_timeout, read_header_block(&mut stream))
        .await
        .map_err(|_| "proxy CONNECT read timed out".to_owned())??;
    let code = status_code(&header)
        .ok_or_else(|| format!("proxy CONNECT failed: {}", String::from_utf8_lossy(&header)))?;
    if code != 200 {
        let line = String::from_utf8_lossy(&header)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        fleasion_core::flog!(
            warn,
            Tls,
            "Upstream HTTP proxy {}:{} refused CONNECT {target_host}:{target_port}: {line}",
            proxy.host,
            proxy.port
        );
        return Err(format!("proxy CONNECT failed: {line}"));
    }
    Ok(stream)
}

async fn read_exact(stream: &mut TcpStream, length: usize) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0u8; length];
    stream
        .read_exact(&mut buffer)
        .await
        .map_err(|error| format!("SOCKS5 proxy closed connection: {error}"))?;
    Ok(buffer)
}

async fn socks5_negotiate(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), String> {
    let mut methods = vec![0x00u8];
    if username.is_some() {
        methods.push(0x02);
    }
    let mut greeting = vec![0x05, u8::try_from(methods.len()).unwrap_or(1)];
    greeting.extend_from_slice(&methods);
    stream
        .write_all(&greeting)
        .await
        .map_err(|error| format!("SOCKS5 greeting failed: {error}"))?;

    let response = read_exact(stream, 2).await?;
    if response[0] != 0x05 {
        return Err(format!("SOCKS5 bad greeting response: {response:?}"));
    }
    match response[1] {
        0x02 => {
            let user = username.unwrap_or_default().as_bytes();
            let pass = password.unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 username/password too long".to_owned());
            }
            let mut auth = vec![0x01, u8::try_from(user.len()).unwrap_or(0)];
            auth.extend_from_slice(user);
            auth.push(u8::try_from(pass.len()).unwrap_or(0));
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .await
                .map_err(|error| format!("SOCKS5 auth failed: {error}"))?;
            let reply = read_exact(stream, 2).await?;
            if reply != [0x01, 0x00] {
                return Err(format!("SOCKS5 username/password rejected: {reply:?}"));
            }
        }
        0x00 => {}
        other => return Err(format!("SOCKS5 no-auth rejected: [5, {other:?}]")),
    }
    Ok(())
}

async fn socks5_connect_target(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    if !target_host.is_ascii() {
        return Err("SOCKS5 target host must be ASCII".to_owned());
    }
    if target_host.len() > 255 {
        return Err("SOCKS5 target host too long".to_owned());
    }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, target_host.len() as u8];
    request.extend_from_slice(target_host.as_bytes());
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|error| format!("SOCKS5 connect failed: {error}"))?;

    let response = read_exact(stream, 4).await?;
    if response[0] != 0x05 || response[1] != 0 {
        return Err(format!("SOCKS5 connect failed: {response:?}"));
    }
    match response[3] {
        1 => {
            read_exact(stream, 4).await?;
        }
        3 => {
            let length = read_exact(stream, 1).await?[0] as usize;
            read_exact(stream, length).await?;
        }
        4 => {
            read_exact(stream, 16).await?;
        }
        other => {
            return Err(format!("SOCKS5 unknown address type: {other}"));
        }
    }
    read_exact(stream, 2).await?;
    Ok(())
}

/// Open a TCP connection through a SOCKS5 proxy.
pub async fn connect_socks5_proxy(
    proxy: &Socks5ProxyConfig,
    target_host: &str,
    target_port: u16,
    handshake_timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = timeout(
        handshake_timeout,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| format!("SOCKS5 connect timed out: {}:{}", proxy.host, proxy.port))?
    .map_err(|error| {
        format!(
            "SOCKS5 connect failed: {}:{}: {error}",
            proxy.host, proxy.port
        )
    })?;

    timeout(
        handshake_timeout,
        socks5_negotiate(
            &mut stream,
            proxy.username.as_deref(),
            proxy.password.as_deref(),
        ),
    )
    .await
    .map_err(|_| "SOCKS5 negotiation timed out".to_owned())??;
    timeout(
        handshake_timeout,
        socks5_connect_target(&mut stream, target_host, target_port),
    )
    .await
    .map_err(|_| "SOCKS5 connect timed out".to_owned())??;
    Ok(stream)
}

/// Connect directly, trying remembered IPs before OS name resolution.
pub async fn connect_direct(
    host: &str,
    endpoints: &[UpstreamEndpoint],
    connect_timeout: Duration,
) -> Result<TcpStream, String> {
    let targets: Vec<UpstreamEndpoint> = if endpoints.is_empty() {
        vec![UpstreamEndpoint::host(host)]
    } else {
        endpoints.to_vec()
    };
    let mut failures: Vec<String> = Vec::new();
    for endpoint in &targets {
        let target = endpoint.ip.as_deref().unwrap_or(host);
        let address = match endpoint
            .ip
            .as_deref()
            .and_then(|value| value.parse::<IpAddr>().ok())
        {
            Some(ip) => SocketAddr::new(ip, endpoint.port),
            None => match tokio::net::lookup_host((target, endpoint.port)).await {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => address,
                    None => {
                        failures.push(format!("{target}=no addresses"));
                        continue;
                    }
                },
                Err(error) => {
                    failures.push(format!("{target}={error}"));
                    continue;
                }
            },
        };
        match timeout(connect_timeout, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => failures.push(format!("{target}={error}")),
            Err(_) => failures.push(format!("{target}=timed out")),
        }
    }
    Err(failures.join(", "))
}

/// Per-host transport preference remembered by the `auto` connector.
#[derive(Debug, Default, Clone)]
pub struct HostTransportState {
    /// Transport that most recently worked for this host.
    pub preferred_method: Option<String>,
    /// When the preference expires.
    pub preferred_until: Option<Instant>,
    /// Direct connects are skipped until this instant.
    pub direct_ip_unhealthy_until: Option<Instant>,
    /// Last transport that succeeded.
    pub last_success_method: Option<String>,
}

/// Tries the preferred transport, then direct, then configured proxies.
#[derive(Debug, Default)]
pub struct AutoConnector {
    /// Detected system HTTP proxy.
    pub system_http_proxy: Option<HttpProxyConfig>,
    /// Manually configured HTTP proxy.
    pub manual_http_proxy: Option<HttpProxyConfig>,
    /// Manually configured SOCKS5 proxy.
    pub manual_socks5: Option<Socks5ProxyConfig>,
    /// How long a preference or direct-IP failure is remembered.
    pub cooldown: Duration,
    states: Mutex<HashMap<String, HostTransportState>>,
}

impl AutoConnector {
    /// Build an auto connector with Python's 120 s cooldown.
    #[must_use]
    pub fn new(
        system_http_proxy: Option<HttpProxyConfig>,
        manual_http_proxy: Option<HttpProxyConfig>,
        manual_socks5: Option<Socks5ProxyConfig>,
    ) -> Self {
        Self {
            system_http_proxy,
            manual_http_proxy,
            manual_socks5,
            cooldown: Duration::from_secs(120),
            states: Mutex::new(HashMap::new()),
        }
    }

    /// State for one host.
    #[must_use]
    pub fn state_for(&self, host: &str) -> HostTransportState {
        self.states
            .lock()
            .ok()
            .and_then(|states| states.get(host).cloned())
            .unwrap_or_default()
    }

    /// Remember a transport for a host after an explicit success.
    pub fn prime_host(&self, host: &str, method: &str) {
        let until = Instant::now() + self.cooldown;
        if let Ok(mut states) = self.states.lock() {
            let state = states.entry(host.to_owned()).or_default();
            state.direct_ip_unhealthy_until = Some(until);
            state.preferred_method = Some(method.to_owned());
            state.preferred_until = Some(until);
            state.last_success_method = Some(method.to_owned());
        }
    }

    /// Clear a previous direct-path failure after a refreshed retry works.
    pub fn note_direct_success(&self, host: &str) {
        if let Ok(mut states) = self.states.lock() {
            let state = states.entry(host.to_owned()).or_default();
            state.direct_ip_unhealthy_until = None;
            state.preferred_method = None;
            state.preferred_until = None;
            state.last_success_method = Some(UpstreamMode::DirectIp.as_str().to_owned());
        }
    }

    fn has_fallback_transport(&self) -> bool {
        self.system_http_proxy.is_some()
            || self.manual_http_proxy.is_some()
            || self.manual_socks5.is_some()
    }

    /// Connect using the auto strategy.
    pub async fn connect(
        &self,
        host: &str,
        endpoints: &[UpstreamEndpoint],
        connect_timeout: Duration,
    ) -> UpstreamConnectResult {
        let result = self.connect_inner(host, endpoints, connect_timeout).await;
        match &result.error {
            None => fleasion_core::flog!(
                debug,
                Tls,
                "Upstream transport {} connected for {host} via {}",
                result.method,
                result.endpoint
            ),
            Some(error) => fleasion_core::flog!(
                warn,
                Tls,
                "All upstream transports failed for {host}: {error}"
            ),
        }
        result
    }

    /// The transport ladder itself, without the outcome log.
    async fn connect_inner(
        &self,
        host: &str,
        endpoints: &[UpstreamEndpoint],
        connect_timeout: Duration,
    ) -> UpstreamConnectResult {
        let now = Instant::now();
        let state = self.state_for(host);
        let mut failures: Vec<String> = Vec::new();
        let mut attempted: Vec<String> = Vec::new();
        let target_port = endpoints.first().map_or(443, |endpoint| endpoint.port);

        if let Some(preferred) = state.preferred_method.clone() {
            if state.preferred_until.is_some_and(|until| until > now) {
                attempted.push(preferred.clone());
                if let Some(result) = self
                    .try_named(&preferred, host, target_port, endpoints, connect_timeout)
                    .await
                {
                    match result {
                        Ok(stream) => {
                            if let Ok(mut states) = self.states.lock() {
                                let state = states.entry(host.to_owned()).or_default();
                                state.last_success_method = Some(preferred.clone());
                                state.preferred_until = Some(Instant::now() + self.cooldown);
                            }
                            return UpstreamConnectResult {
                                stream: Some(stream),
                                method: preferred,
                                endpoint: host.to_owned(),
                                error: None,
                                prior_errors: failures,
                            };
                        }
                        Err(error) => failures.push(format!("{preferred}: {error}")),
                    }
                }
            }
        }

        let direct_unhealthy = state
            .direct_ip_unhealthy_until
            .is_some_and(|until| until > now)
            && self.has_fallback_transport();
        if !attempted.iter().any(|method| method == "direct_ip") {
            if direct_unhealthy {
                failures.push("direct_ip: skipped during short unhealthy cooldown".to_owned());
            } else {
                attempted.push("direct_ip".to_owned());
                match connect_direct(host, endpoints, connect_timeout).await {
                    Ok(stream) => {
                        if let Ok(mut states) = self.states.lock() {
                            let state = states.entry(host.to_owned()).or_default();
                            state.last_success_method = Some("direct_ip".to_owned());
                            state.preferred_method = None;
                            state.preferred_until = None;
                        }
                        return UpstreamConnectResult {
                            stream: Some(stream),
                            method: "direct_ip".to_owned(),
                            endpoint: host.to_owned(),
                            error: None,
                            prior_errors: failures,
                        };
                    }
                    Err(error) => {
                        failures.push(format!("direct_ip: {error}"));
                        if let Ok(mut states) = self.states.lock() {
                            states
                                .entry(host.to_owned())
                                .or_default()
                                .direct_ip_unhealthy_until = Some(Instant::now() + self.cooldown);
                        }
                    }
                }
            }
        }

        let mut fallbacks: Vec<(&str, Option<&HttpProxyConfig>, Option<&Socks5ProxyConfig>)> = vec![
            ("system_http_connect", self.system_http_proxy.as_ref(), None),
            ("http_connect", self.manual_http_proxy.as_ref(), None),
            ("socks5", None, self.manual_socks5.as_ref()),
        ];
        for (method, http, socks) in fallbacks.drain(..) {
            if attempted.iter().any(|candidate| candidate == method) {
                continue;
            }
            if http.is_none() && socks.is_none() {
                continue;
            }
            attempted.push(method.to_owned());
            let result = match (http, socks) {
                (Some(proxy), _) => {
                    connect_http_proxy(proxy, host, target_port, connect_timeout).await
                }
                (_, Some(proxy)) => {
                    connect_socks5_proxy(proxy, host, target_port, connect_timeout).await
                }
                _ => continue,
            };
            match result {
                Ok(stream) => {
                    if let Ok(mut states) = self.states.lock() {
                        let state = states.entry(host.to_owned()).or_default();
                        state.preferred_method = Some(method.to_owned());
                        state.preferred_until = Some(Instant::now() + self.cooldown);
                        state.last_success_method = Some(method.to_owned());
                    }
                    return UpstreamConnectResult {
                        stream: Some(stream),
                        method: method.to_owned(),
                        endpoint: host.to_owned(),
                        error: None,
                        prior_errors: failures,
                    };
                }
                Err(error) => failures.push(format!("{method}: {error}")),
            }
        }

        UpstreamConnectResult::failure(
            "auto",
            host.to_owned(),
            if failures.is_empty() {
                "no upstream transport attempted".to_owned()
            } else {
                failures.join(" | ")
            },
        )
    }

    async fn try_named(
        &self,
        method: &str,
        host: &str,
        target_port: u16,
        endpoints: &[UpstreamEndpoint],
        connect_timeout: Duration,
    ) -> Option<Result<TcpStream, String>> {
        match method {
            "direct_ip" => Some(connect_direct(host, endpoints, connect_timeout).await),
            "system_http_connect" => Some(match &self.system_http_proxy {
                Some(proxy) => connect_http_proxy(proxy, host, target_port, connect_timeout).await,
                None => Err("system proxy is not configured".to_owned()),
            }),
            "http_connect" => Some(match &self.manual_http_proxy {
                Some(proxy) => connect_http_proxy(proxy, host, target_port, connect_timeout).await,
                None => Err("HTTP proxy is not configured".to_owned()),
            }),
            "socks5" => Some(match &self.manual_socks5 {
                Some(proxy) => {
                    connect_socks5_proxy(proxy, host, target_port, connect_timeout).await
                }
                None => Err("SOCKS5 proxy is not configured".to_owned()),
            }),
            _ => None,
        }
    }
}

/// Connection caps for VPN compatibility.
///
/// Asset-delivery traffic is limited to 16 sockets and CDN traffic to 32 by
/// default, matching `vpn_compat_max_assetdelivery_connections` and
/// `vpn_compat_max_cdn_connections`.
#[derive(Debug)]
pub struct VpnCaps {
    assetdelivery: Arc<Semaphore>,
    cdn: Arc<Semaphore>,
}

impl VpnCaps {
    /// Build caps with Python's defaults (16 / 32, each at least 1).
    #[must_use]
    pub fn new(assetdelivery: usize, cdn: usize) -> Self {
        Self {
            assetdelivery: Arc::new(Semaphore::new(assetdelivery.max(1))),
            cdn: Arc::new(Semaphore::new(cdn.max(1))),
        }
    }

    /// Classify a host as asset-delivery, CDN or unrestricted.
    #[must_use]
    pub fn classify(host: &str) -> Option<TrafficClass> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host == "assetdelivery.roblox.com" {
            return Some(TrafficClass::AssetDelivery);
        }
        if host == "fts.rbxcdn.com" || host.ends_with(".rbxcdn.com") {
            return Some(TrafficClass::Cdn);
        }
        None
    }

    /// Wait for a slot for this host, when the host is capped.
    pub async fn acquire(&self, host: &str) -> Option<OwnedSemaphorePermit> {
        let semaphore = match Self::classify(host)? {
            TrafficClass::AssetDelivery => Arc::clone(&self.assetdelivery),
            TrafficClass::Cdn => Arc::clone(&self.cdn),
        };
        semaphore.acquire_owned().await.ok()
    }

    /// Take a slot without waiting; `None` means uncapped or currently full.
    #[must_use]
    pub fn try_acquire(&self, host: &str) -> Option<OwnedSemaphorePermit> {
        let semaphore = match Self::classify(host)? {
            TrafficClass::AssetDelivery => Arc::clone(&self.assetdelivery),
            TrafficClass::Cdn => Arc::clone(&self.cdn),
        };
        semaphore.try_acquire_owned().ok()
    }
}

/// Which connection cap applies to a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficClass {
    /// `assetdelivery.roblox.com`.
    AssetDelivery,
    /// `fts.rbxcdn.com` and other rbxcdn hosts.
    Cdn,
}

/// Detect an HTTP proxy from the process environment (system proxy).
#[must_use]
pub fn system_proxy_from_env() -> Option<HttpProxyConfig> {
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        let Ok(value) = std::env::var(name) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if let Some(proxy) = HttpProxyConfig::from_url(value) {
            if !is_loopback_host(&proxy.host) {
                return Some(proxy);
            }
        }
    }
    None
}

/// Whether a host resolves to the local machine without DNS.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn modes_round_trip_and_fall_back_to_auto() {
        for mode in [
            UpstreamMode::Auto,
            UpstreamMode::DirectIp,
            UpstreamMode::SystemProxy,
            UpstreamMode::HttpConnect,
            UpstreamMode::Socks5,
        ] {
            assert_eq!(UpstreamMode::parse(mode.as_str()), mode);
        }
        assert_eq!(UpstreamMode::parse("nonsense"), UpstreamMode::Auto);
    }

    #[test]
    fn proxy_urls_parse_credentials_ports_and_defaults() {
        let http =
            HttpProxyConfig::from_url("http://alice:secret@proxy.local:3128").expect("http proxy");
        assert_eq!(http.host, "proxy.local");
        assert_eq!(http.port, 3128);
        assert_eq!(http.username.as_deref(), Some("alice"));
        assert_eq!(http.password.as_deref(), Some("secret"));

        let plain = HttpProxyConfig::from_url("http://proxy.local").expect("default port");
        assert_eq!(plain.port, 8080);
        assert_eq!(plain.username, None);

        let socks = Socks5ProxyConfig::from_url("socks5://bob:pw@socks.local").expect("socks");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.username.as_deref(), Some("bob"));
    }

    #[test]
    fn connect_request_matches_python_auth_header() {
        let request = http_connect_request("example.com", 443, Some("user"), Some("pass"));
        let text = String::from_utf8(request).unwrap();
        assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(text.contains("Proxy-Connection: Keep-Alive\r\n"));
        assert!(text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert!(text.ends_with("\r\n\r\n"));

        let anonymous = http_connect_request("example.com", 443, None, None);
        assert!(!String::from_utf8(anonymous)
            .unwrap()
            .contains("Proxy-Authorization"));
    }

    #[tokio::test]
    async fn http_connect_handshake_succeeds_and_returns_the_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 4096];
            let read = socket.read(&mut buffer).await.unwrap();
            let request = String::from_utf8_lossy(&buffer[..read]).to_string();
            assert!(request.contains("CONNECT target.example:443 HTTP/1.1"));
            assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            socket.write_all(b"tunnel bytes").await.unwrap();
        });

        let proxy = HttpProxyConfig {
            host: "127.0.0.1".to_owned(),
            port: address.port(),
            username: Some("user".to_owned()),
            password: Some("pass".to_owned()),
        };
        let mut stream = connect_http_proxy(&proxy, "target.example", 443, Duration::from_secs(2))
            .await
            .expect("tunnel");
        let mut payload = [0u8; 12];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"tunnel bytes");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_rejects_non_200_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer).await;
            socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                .await
                .unwrap();
        });
        let proxy = HttpProxyConfig {
            host: "127.0.0.1".to_owned(),
            port: address.port(),
            username: None,
            password: None,
        };
        let error = connect_http_proxy(&proxy, "target.example", 443, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(error.contains("403"));
    }

    #[tokio::test]
    async fn socks5_handshake_with_auth_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let greeting = read_exact(&mut socket, 4).await;
            assert_eq!(&greeting[..3], &[0x05, 0x02, 0x00]);
            assert_eq!(greeting[3], 0x02);
            socket.write_all(&[0x05, 0x02]).await.unwrap();

            let auth = read_exact(&mut socket, 2).await;
            let user_len = auth[1] as usize;
            let user = read_exact(&mut socket, user_len).await;
            let pass_len = read_exact(&mut socket, 1).await[0] as usize;
            let pass = read_exact(&mut socket, pass_len).await;
            assert_eq!(user, b"bob");
            assert_eq!(pass, b"pw");
            socket.write_all(&[0x01, 0x00]).await.unwrap();

            let request = read_exact(&mut socket, 5).await;
            let host_len = request[4] as usize;
            let host = read_exact(&mut socket, host_len).await;
            assert_eq!(host, b"target.example");
            let port = read_exact(&mut socket, 2).await;
            assert_eq!(u16::from_be_bytes([port[0], port[1]]), 443);
            socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            socket.write_all(b"ok").await.unwrap();
        });

        async fn read_exact(socket: &mut TcpStream, length: usize) -> Vec<u8> {
            let mut buffer = vec![0u8; length];
            socket.read_exact(&mut buffer).await.unwrap();
            buffer
        }

        let proxy = Socks5ProxyConfig {
            host: "127.0.0.1".to_owned(),
            port: address.port(),
            username: Some("bob".to_owned()),
            password: Some("pw".to_owned()),
        };
        let mut stream =
            connect_socks5_proxy(&proxy, "target.example", 443, Duration::from_secs(2))
                .await
                .expect("socks tunnel");
        let mut payload = [0u8; 2];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn auto_falls_back_to_the_http_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).await.unwrap();
            assert!(String::from_utf8_lossy(&buffer[..read]).contains("CONNECT fallback.test:443"));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });

        let connector = AutoConnector::new(
            None,
            Some(HttpProxyConfig {
                host: "127.0.0.1".to_owned(),
                port: address.port(),
                username: None,
                password: None,
            }),
            None,
        );
        let result = connector
            .connect(
                "fallback.test",
                &[UpstreamEndpoint {
                    host: "fallback.test".to_owned(),
                    port: 443,
                    ip: Some("192.0.2.1".to_owned()),
                }],
                Duration::from_millis(150),
            )
            .await;
        assert!(result.connected(), "{:?}", result.error);
        assert_eq!(result.method, "http_connect");
        assert_eq!(
            connector
                .state_for("fallback.test")
                .last_success_method
                .as_deref(),
            Some("http_connect")
        );
        server.await.unwrap();
    }

    #[test]
    fn vpn_caps_classify_and_exist() {
        assert_eq!(
            VpnCaps::classify("assetdelivery.roblox.com"),
            Some(TrafficClass::AssetDelivery)
        );
        assert_eq!(
            VpnCaps::classify("fts.rbxcdn.com."),
            Some(TrafficClass::Cdn)
        );
        assert_eq!(VpnCaps::classify("apis.roblox.com"), None);
        let caps = VpnCaps::new(0, 0);
        assert!(caps.assetdelivery.available_permits() >= 1);
    }

    #[tokio::test]
    async fn vpn_caps_limit_parallel_connections() {
        let caps = VpnCaps::new(1, 1);
        let first = caps.try_acquire("assetdelivery.roblox.com");
        assert!(first.is_some());
        assert!(caps.try_acquire("assetdelivery.roblox.com").is_none());
        drop(first);
        assert!(caps.try_acquire("assetdelivery.roblox.com").is_some());
        assert!(caps.try_acquire("apis.roblox.com").is_none());
        assert!(caps.acquire("assetdelivery.roblox.com").await.is_some());
    }

    #[test]
    fn environment_proxy_detection_skips_loopback() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(!is_loopback_host("proxy.example"));
    }
}
