//! Background proxy runtime and the channels the dashboard talks to it over.
//!
//! The UI thread never awaits: it sends [`ProxyCommand`] values into an
//! unbounded channel and drains [`ProxyEvent`] values from a standard channel.
//! A dedicated thread owns a single-threaded Tokio runtime, so starting,
//! stopping and graceful shutdown all happen off the render loop — exactly what
//! `start`/`stop`/`shutdown` of [`fleasion_proxy::RunningProxy`] expect.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use fleasion_proxy::addons::custom_fflags::CustomFflagModifier;
use fleasion_proxy::ca::CertificateAuthority;
use fleasion_proxy::{
    default_bind_addr, start, InterceptTlsVersion, ProxyConfig, ProxyLogEvent, ProxyObserver,
    ResponseInterceptor,
};
use tokio::sync::mpsc as tokio_mpsc;

/// Commands sent from the dashboard to the proxy thread.
pub enum ProxyCommand {
    /// Start listening. `ca_dir` overrides the user CA directory (tests).
    Start {
        /// Loopback address to bind; port 0 lets the OS choose.
        bind_addr: SocketAddr,
        /// Where the proxy CA lives; `None` uses the user's `proxy_ca/`.
        ca_dir: Option<PathBuf>,
        /// Response body rewriter (the custom-FastFlag ClientSettings merge).
        interceptor: Option<Arc<dyn ResponseInterceptor>>,
        /// ClientSettings modifier driving the proxy-local snapshot cache.
        custom_fflags: Option<Arc<CustomFflagModifier>>,
        /// Client-facing TLS version policy for intercepted connections.
        intercept_tls_version: InterceptTlsVersion,
    },
    /// Reload the CA the listener signs with, after a reset or regeneration.
    ReloadCa,
    /// Stop accepting and drain in-flight connections.
    Stop,
    /// Stop and end the worker thread.
    Shutdown,
}

impl std::fmt::Debug for ProxyCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start {
                bind_addr,
                ca_dir,
                interceptor,
                custom_fflags,
                intercept_tls_version,
            } => formatter
                .debug_struct("Start")
                .field("bind_addr", bind_addr)
                .field("ca_dir", ca_dir)
                .field("has_interceptor", &interceptor.is_some())
                .field("has_custom_fflags", &custom_fflags.is_some())
                .field("intercept_tls_version", intercept_tls_version)
                .finish(),
            Self::ReloadCa => formatter.write_str("ReloadCa"),
            Self::Stop => formatter.write_str("Stop"),
            Self::Shutdown => formatter.write_str("Shutdown"),
        }
    }
}

/// Events reported back to the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEvent {
    /// A start command is being handled.
    Starting {
        /// Port requested by the command.
        requested_port: u16,
    },
    /// The listener is up.
    Running {
        /// Actual bound address.
        addr: SocketAddr,
    },
    /// A stop command is being handled.
    Stopping,
    /// The listener is down.
    Stopped,
    /// One proxy traffic line for the dashboard log.
    Traffic {
        /// Formatted event text.
        message: String,
        /// Whether this is an error rather than a routine line.
        error: bool,
    },
    /// Asset traffic reached the proxy in this session (sent once).
    AssetTraffic,
    /// Startup failed; both lines are shown to the user.
    Failed {
        /// User-facing one-line reason.
        summary: String,
        /// Underlying error text for the details row.
        detail: String,
    },
}

impl ProxyEvent {
    /// One-line log text for the dashboard log panel.
    #[must_use]
    pub fn log_message(&self) -> String {
        match self {
            Self::Starting { requested_port } => {
                format!("Starting the local proxy on 127.0.0.1:{requested_port}.")
            }
            Self::Running { addr } => format!("Proxy listening on {addr}."),
            Self::Stopping => "Stopping the local proxy.".to_owned(),
            Self::Stopped => "Proxy stopped.".to_owned(),
            Self::Traffic { message, .. } => message.clone(),
            Self::AssetTraffic => "Asset traffic reached the proxy.".to_owned(),
            Self::Failed { summary, detail } => format!("{summary} {detail}"),
        }
    }
}

/// Bridges proxy traffic events into the dashboard event channel.
struct WorkerObserver {
    events: Mutex<std_mpsc::Sender<ProxyEvent>>,
    asset_traffic_seen: AtomicBool,
}

impl ProxyObserver for WorkerObserver {
    fn event(&self, event: ProxyLogEvent) {
        if event == ProxyLogEvent::AssetTraffic {
            if !self.asset_traffic_seen.swap(true, Ordering::Relaxed) {
                if let Ok(events) = self.events.lock() {
                    let _ = events.send(ProxyEvent::AssetTraffic);
                }
            }
            return;
        }
        let message = event.message();
        let error = event.is_error();
        if let Ok(events) = self.events.lock() {
            let _ = events.send(ProxyEvent::Traffic { message, error });
        }
    }
}

/// Handle held by the dashboard; dropping it asks the worker to shut down.
pub struct ProxyWorker {
    commands: tokio_mpsc::UnboundedSender<ProxyCommand>,
    events: std_mpsc::Receiver<ProxyEvent>,
    thread: Option<JoinHandle<()>>,
}

impl ProxyWorker {
    /// Spawn the proxy runtime thread.
    #[must_use]
    pub fn spawn() -> Self {
        let (command_tx, mut command_rx) = tokio_mpsc::unbounded_channel();
        let (event_tx, event_rx) = std_mpsc::channel();

        let thread = thread::Builder::new()
            .name("fleasion-proxy".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = event_tx.send(ProxyEvent::Failed {
                            summary:
                                "Fleasion could not create its background proxy runtime.".to_owned(),
                            detail: error.to_string(),
                        });
                        return;
                    }
                };

                runtime.block_on(async move {
                    let mut running: Option<fleasion_proxy::RunningProxy> = None;
                    while let Some(command) = command_rx.recv().await {
                        match command {
                            ProxyCommand::Start {
                                bind_addr,
                                ca_dir,
                                interceptor,
                                custom_fflags,
                                intercept_tls_version,
                            } => {
                                if running.is_some() {
                                    let _ = event_tx.send(ProxyEvent::Failed {
                                        summary: "The local proxy is already running.".to_owned(),
                                        detail: format!(
                                            "Listening on {}",
                                            running
                                                .as_ref()
                                                .map(|proxy| proxy.local_addr().to_string())
                                                .unwrap_or_default()
                                        ),
                                    });
                                    continue;
                                }

                                let requested_port = bind_addr.port();
                                let _ = event_tx.send(ProxyEvent::Starting { requested_port });

                                let authority = match ca_dir {
                                    Some(dir) => CertificateAuthority::ensure(dir),
                                    None => CertificateAuthority::ensure_default(),
                                };
                                let authority = match authority {
                                    Ok(authority) => Arc::new(authority),
                                    Err(error) => {
                                        let _ = event_tx.send(ProxyEvent::Failed {
                                            summary: "Fleasion could not load or create its proxy certificate authority.".to_owned(),
                                            detail: error.to_string(),
                                        });
                                        continue;
                                    }
                                };

                                let observer = Arc::new(WorkerObserver {
                                    events: Mutex::new(event_tx.clone()),
                                    asset_traffic_seen: AtomicBool::new(false),
                                });
                                let config = ProxyConfig {
                                    bind_addr,
                                    interceptor,
                                    custom_fflags,
                                    observer: Some(observer),
                                    intercept_tls_version,
                                    ..ProxyConfig::default()
                                };
                                match start(authority, config).await {
                                    Ok(proxy) => {
                                        let addr = proxy.local_addr();
                                        let _ = event_tx.send(ProxyEvent::Running { addr });
                                        running = Some(proxy);
                                    }
                                    Err(error) => {
                                        let _ = event_tx.send(ProxyEvent::Failed {
                                            summary: format!(
                                                "Fleasion could not start its local proxy on port {requested_port}."
                                            ),
                                            detail: error.to_string(),
                                        });
                                    }
                                }
                            }
                            ProxyCommand::ReloadCa => {
                                match CertificateAuthority::ensure_default() {
                                    Ok(ca) => {
                                        let ca = Arc::new(ca);
                                        ca.log_signer("Reload requested");
                                        let pairs = ca.key_pair_matches();
                                        match running.as_ref() {
                                            Some(proxy) => {
                                                proxy.reload_ca(Arc::clone(&ca));
                                                let _ = event_tx.send(ProxyEvent::Traffic {
                                                    message: format!(
                                                        "Proxy certificate reloaded: CA {}; certificate and signing key {}.",
                                                        ca.fingerprint_sha256(),
                                                        if pairs { "match" } else { "MISMATCH" }
                                                    ),
                                                    error: !pairs,
                                                });
                                            }
                                            None => {
                                                let _ = event_tx.send(ProxyEvent::Traffic {
                                                    message: format!(
                                                        "Loaded the proxy CA {} for the next start.",
                                                        ca.fingerprint_sha256()
                                                    ),
                                                    error: false,
                                                });
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        let _ = event_tx.send(ProxyEvent::Traffic {
                                            message: format!(
                                                "The proxy CA could not be reloaded: {error}"
                                            ),
                                            error: true,
                                        });
                                    }
                                }
                            }
                            ProxyCommand::Stop => {
                                let _ = event_tx.send(ProxyEvent::Stopping);
                                if let Some(proxy) = running.take() {
                                    if let Err(error) = proxy.shutdown().await {
                                        let _ = event_tx.send(ProxyEvent::Failed {
                                            summary:
                                                "The local proxy stopped with an error.".to_owned(),
                                            detail: error.to_string(),
                                        });
                                    }
                                }
                                let _ = event_tx.send(ProxyEvent::Stopped);
                            }
                            ProxyCommand::Shutdown => {
                                if let Some(proxy) = running.take() {
                                    let _ = proxy.shutdown().await;
                                }
                                break;
                            }
                        }
                    }
                });
            })
            .ok();

        Self {
            commands: command_tx,
            events: event_rx,
            thread,
        }
    }

    /// Queue a command; returns `false` when the worker is gone.
    pub fn send(&self, command: ProxyCommand) -> bool {
        self.commands.send(command).is_ok()
    }

    /// Start on the env-proxy loopback port with the user's CA.
    pub fn start(
        &self,
        interceptor: Option<Arc<dyn ResponseInterceptor>>,
        custom_fflags: Option<Arc<CustomFflagModifier>>,
        intercept_tls_version: InterceptTlsVersion,
    ) -> bool {
        self.send(ProxyCommand::Start {
            bind_addr: default_bind_addr(),
            ca_dir: None,
            interceptor,
            custom_fflags,
            intercept_tls_version,
        })
    }

    /// Reload the CA the running listener signs with.
    pub fn reload_ca(&self) -> bool {
        self.send(ProxyCommand::ReloadCa)
    }

    /// Stop the listener.
    pub fn stop(&self) -> bool {
        self.send(ProxyCommand::Stop)
    }

    /// Drain pending events without blocking.
    pub fn poll(&self) -> Vec<ProxyEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            events.push(event);
        }
        events
    }

    /// Stop the worker; called from [`Drop`].
    pub fn shutdown(&mut self) {
        let _ = self.commands.send(ProxyCommand::Shutdown);
    }
}

impl Drop for ProxyWorker {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(thread) = self.thread.take() {
            // The worker drains the listener with a short grace period; wait
            // for it so a quit does not leave a loopback listener behind.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn wait_for(
        worker: &ProxyWorker,
        predicate: impl Fn(&ProxyEvent) -> bool,
    ) -> Option<ProxyEvent> {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            for event in worker.poll() {
                if predicate(&event) {
                    return Some(event);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }

    #[test]
    fn starts_stops_and_reports_over_channels() {
        let dir = tempfile::tempdir().expect("temp");
        let worker = ProxyWorker::spawn();
        assert!(worker.send(ProxyCommand::Start {
            bind_addr: "127.0.0.1:0".parse().expect("addr"),
            ca_dir: Some(dir.path().join("proxy_ca")),
            interceptor: None,
            custom_fflags: None,
            intercept_tls_version: InterceptTlsVersion::default(),
        }));

        let running = wait_for(&worker, |event| matches!(event, ProxyEvent::Running { .. }))
            .expect("proxy should start");
        let ProxyEvent::Running { addr } = running else {
            unreachable!()
        };
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert_ne!(addr.port(), 0);

        assert!(worker.stop());
        assert!(wait_for(&worker, |event| matches!(event, ProxyEvent::Stopped)).is_some());
    }

    #[test]
    fn reports_a_bind_failure_with_the_reason() {
        // Hold the port so the proxy cannot bind it, whatever the test user is.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let port = occupied.local_addr().expect("addr").port();
        let dir = tempfile::tempdir().expect("temp");
        let worker = ProxyWorker::spawn();
        assert!(worker.send(ProxyCommand::Start {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            ca_dir: Some(dir.path().join("proxy_ca")),
            interceptor: None,
            custom_fflags: None,
            intercept_tls_version: InterceptTlsVersion::default(),
        }));
        let event = wait_for(&worker, |event| matches!(event, ProxyEvent::Failed { .. }))
            .expect("start should fail");
        let ProxyEvent::Failed { summary, detail } = event else {
            unreachable!()
        };
        assert!(summary.contains(&format!("could not start its local proxy on port {port}")));
        assert!(!detail.is_empty());
    }

    #[test]
    fn events_have_log_text() {
        assert_eq!(
            ProxyEvent::Running {
                addr: "127.0.0.1:58443".parse().unwrap()
            }
            .log_message(),
            "Proxy listening on 127.0.0.1:58443."
        );
        assert!(ProxyEvent::Failed {
            summary: "bad".to_owned(),
            detail: "bind".to_owned()
        }
        .log_message()
        .contains("bad bind"));
    }
}
