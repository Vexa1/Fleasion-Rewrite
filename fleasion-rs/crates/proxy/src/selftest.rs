//! Startup self-test: can a client that trusts only the CA stored in Roblox's
//! `ssl/cacert.pem` reach Roblox's settings API through our proxy?
//!
//! This is the check that reproduces the user-visible failure directly. Roblox
//! validates the intercepted `clientsettings.roblox.com` connection against the
//! bundle inside its own `Contents/Resources/ssl/cacert.pem`, and reports
//! `HttpError: TlsVerificationFail` when the leaf there is not signed by that
//! exact CA. The probe trusts nothing but the PEM handed to it — no system
//! store, no Mozilla roots — so a mismatch fails here instead of inside Roblox
//! after launch.
//!
//! The listener is an **HTTP proxy**, so the probe speaks the same protocol
//! Roblox does: open a TCP connection, send `CONNECT <host>:443` with a `Host`
//! header, require a `200` answer, and only then start TLS over that same
//! socket. Handshaking straight on the port cannot work — the proxy would reply
//! with a plain-HTTP status line and the client would report
//! `received corrupt message of type InvalidContentType`.

use std::fmt;
use std::io::{self, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::ca::fingerprint_sha256_der;
use crate::tls::provider;

/// How long the probe waits for the loopback listener and each read.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// Largest HTTP response head the probe reads before giving up.
const HEAD_LIMIT: usize = 16 * 1024;

/// `User-Agent` the probe sends on its `CONNECT` request.
///
/// The proxy serves the probe like any other client, but a probe closes its
/// tunnel right after the handshake on purpose, so the proxy has to be able to
/// tell it apart from a client that rejected the certificate.
pub const CONNECT_USER_AGENT: &str = "Fleasion self-test";

/// Result of a successful probe, including the timing of every step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// Hostname the certificate was validated for.
    pub host: String,
    /// Loopback address that answered.
    pub addressed: SocketAddr,
    /// Time to open the TCP connection.
    pub connect_time: Duration,
    /// Status line returned by the proxy's `CONNECT` answer.
    pub proxy_status_line: String,
    /// Status code from that line, e.g. `200`.
    pub proxy_status: u16,
    /// Time from opening the socket to the end of the `CONNECT` answer.
    pub proxy_time: Duration,
    /// Negotiated TLS version, e.g. `TLSv1_3`.
    pub protocol: String,
    /// SHA-256 fingerprint of the certificate the proxy presented.
    pub leaf_fingerprint: String,
    /// Time spent on the TLS handshake.
    pub handshake_time: Duration,
    /// Status line of the small `GET` sent after the handshake.
    pub http_status_line: String,
    /// Time spent on that request and its answer.
    pub http_time: Duration,
    /// SHA-256 fingerprints of the CA certificates the probe was allowed to trust.
    pub trusted_fingerprints: Vec<String>,
}

impl ProbeReport {
    /// One line per step, with timings, for the dashboard log.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        vec![
            format!(
                "connect: TCP to {} in {}",
                self.addressed,
                millis(self.connect_time)
            ),
            format!(
                "CONNECT: {} ({}) in {}",
                self.proxy_status_line,
                self.proxy_status,
                millis(self.proxy_time)
            ),
            format!(
                "TLS: handshake OK for {} ({}), leaf SHA-256 {}, in {}",
                self.host,
                self.protocol,
                self.leaf_fingerprint,
                millis(self.handshake_time)
            ),
        ]
        .into_iter()
        .chain((!self.http_status_line.is_empty()).then(|| {
            format!(
                "HTTP: {} in {}",
                self.http_status_line,
                millis(self.http_time)
            )
        }))
        .collect()
    }

    /// One-line summary for the dashboard log.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "connect {:.0} ms, CONNECT {} {:.0} ms, TLS {} {:.0} ms, HTTP {} {:.0} ms; leaf SHA-256 {}",
            self.connect_time.as_secs_f64() * 1000.0,
            self.proxy_status,
            self.proxy_time.as_secs_f64() * 1000.0,
            self.protocol,
            self.handshake_time.as_secs_f64() * 1000.0,
            if self.http_status_line.is_empty() {
                "no response"
            } else {
                self.http_status_line.as_str()
            },
            self.http_time.as_secs_f64() * 1000.0,
            self.leaf_fingerprint
        )
    }
}

fn millis(duration: Duration) -> String {
    format!("{:.0} ms", duration.as_secs_f64() * 1000.0)
}

/// Why a probe failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// None of the supplied PEM inputs held a usable certificate.
    NoTrustAnchor,
    /// The loopback listener could not be reached.
    Connect {
        /// Address that was tried.
        addressed: SocketAddr,
        /// Underlying error text.
        reason: String,
    },
    /// The proxy answered `CONNECT` with something other than `200`.
    ProxyStatus {
        /// The status line that was read.
        line: String,
    },
    /// The `CONNECT` exchange itself failed.
    ProxyIo(String),
    /// The handshake was rejected; this is the `TlsVerificationFail` case.
    Tls(String),
    /// The proxy completed the handshake but sent no certificate.
    NoPeerCertificate,
    /// The hostname cannot be used as a TLS server name.
    InvalidHost(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTrustAnchor => write!(f, "no Fleasion CA certificate was found to trust"),
            Self::Connect { addressed, reason } => {
                write!(f, "could not reach the proxy at {addressed}: {reason}")
            }
            Self::ProxyStatus { line } => write!(
                f,
                "the proxy refused CONNECT with {line:?} instead of a 200 status"
            ),
            Self::ProxyIo(reason) => write!(f, "the proxy CONNECT exchange failed: {reason}"),
            Self::Tls(reason) => write!(f, "TLS verification failed: {reason}"),
            Self::NoPeerCertificate => {
                write!(f, "the proxy completed the handshake without a certificate")
            }
            Self::InvalidHost(host) => write!(f, "invalid hostname for a TLS probe: {host:?}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Reach `host` through the HTTP proxy at `addressed`, trusting only `ca_pems`.
///
/// Every certificate block in `ca_pems` is added as a root; anything that is
/// not a certificate is ignored, so a whole `cacert.pem` can be passed in.
pub fn probe_via_proxy(
    addressed: SocketAddr,
    host: &str,
    ca_pems: &[String],
) -> Result<ProbeReport, ProbeError> {
    probe(addressed, host, ca_pems, true)
}

/// Verify the TLS handshake only, without sending a request afterwards.
///
/// This is what the per-host sweep uses: the certificate is the subject, the
/// sweep runs for every intercepted host, and a request would wait for the
/// upstream connection (which is not part of TLS verification).
pub fn probe_handshake_via_proxy(
    addressed: SocketAddr,
    host: &str,
    ca_pems: &[String],
) -> Result<ProbeReport, ProbeError> {
    probe(addressed, host, ca_pems, false)
}

fn probe(
    addressed: SocketAddr,
    host: &str,
    ca_pems: &[String],
    fetch: bool,
) -> Result<ProbeReport, ProbeError> {
    let mut roots = RootCertStore::empty();
    let mut trusted = Vec::new();
    for pem in ca_pems {
        for der in pem_certificates(pem) {
            if roots.add(CertificateDer::from(der.clone())).is_ok() {
                trusted.push(fingerprint_sha256_der(&der));
            }
        }
    }
    if roots.is_empty() {
        return Err(ProbeError::NoTrustAnchor);
    }

    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| ProbeError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| ProbeError::InvalidHost(host.to_owned()))?;

    // Step 1: TCP.
    let started = Instant::now();
    let mut socket = TcpStream::connect_timeout(&addressed, PROBE_TIMEOUT).map_err(|error| {
        ProbeError::Connect {
            addressed,
            reason: error.to_string(),
        }
    })?;
    let connect_time = started.elapsed();
    socket.set_read_timeout(Some(PROBE_TIMEOUT)).ok();
    socket.set_write_timeout(Some(PROBE_TIMEOUT)).ok();

    // Step 2: the proxy's CONNECT tunnel, exactly as Roblox asks for it.
    let started = Instant::now();
    let request = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nUser-Agent: {CONNECT_USER_AGENT}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    socket
        .write_all(request.as_bytes())
        .and_then(|()| socket.flush())
        .map_err(|error| ProbeError::ProxyIo(error.to_string()))?;
    let head = read_until(&mut socket, b"\r\n\r\n", HEAD_LIMIT)
        .map_err(|error| ProbeError::ProxyIo(error.to_string()))?;
    let proxy_status_line = first_line(&head);
    let proxy_status = status_code(&proxy_status_line).ok_or_else(|| ProbeError::ProxyStatus {
        line: proxy_status_line.clone(),
    })?;
    let proxy_time = started.elapsed();
    if proxy_status != 200 {
        return Err(ProbeError::ProxyStatus {
            line: proxy_status_line,
        });
    }

    // Step 3: TLS over the tunnel, with only the bundle's CA trusted.
    let started = Instant::now();
    let mut connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| ProbeError::Tls(error.to_string()))?;
    while connection.is_handshaking() {
        match connection.complete_io(&mut socket) {
            Ok((0, 0)) => {
                return Err(ProbeError::Tls(
                    "the proxy closed the connection during the handshake".to_owned(),
                ));
            }
            Ok(_) => {}
            Err(error) => {
                let reason = error
                    .get_ref()
                    .map_or_else(|| error.to_string(), ToString::to_string);
                return Err(ProbeError::Tls(reason));
            }
        }
    }
    let handshake_time = started.elapsed();

    let leaf = connection
        .peer_certificates()
        .and_then(<[CertificateDer<'_>]>::first)
        .ok_or(ProbeError::NoPeerCertificate)?
        .clone();
    let protocol = connection
        .protocol_version()
        .map_or_else(|| "unknown".to_owned(), |version| format!("{version:?}"));

    // Step 4: a small request so the status line can be logged. A failure here
    // is reported but does not fail the check: the certificate already proved
    // itself in the handshake.
    let (http_status_line, http_time) = if fetch {
        let started = Instant::now();
        let mut stream = StreamOwned::new(connection, socket);
        let request = format!(
            "GET /v2/client-version/MacPlayer HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let line = match stream.write_all(request.as_bytes()) {
            Ok(()) => {
                let _ = stream.flush();
                match read_until(&mut stream, b"\n", HEAD_LIMIT) {
                    Ok(line) => first_line(&line),
                    Err(_) => String::new(),
                }
            }
            Err(_) => String::new(),
        };
        (line, started.elapsed())
    } else {
        (String::new(), Duration::ZERO)
    };

    Ok(ProbeReport {
        host: host.to_owned(),
        addressed,
        connect_time,
        proxy_status_line,
        proxy_status,
        proxy_time,
        protocol,
        leaf_fingerprint: fingerprint_sha256_der(leaf.as_ref()),
        handshake_time,
        http_status_line,
        http_time,
        trusted_fingerprints: trusted,
    })
}

/// Read from `source` until `marker` ends the buffer, one byte at a time.
///
/// Bytes are never pulled past the marker, so whatever follows (a TLS
/// `ServerHello`, the next response) stays in the socket for the caller.
fn read_until(source: &mut impl io::Read, marker: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut collected = Vec::new();
    let mut byte = [0u8; 1];
    while collected.len() < limit {
        match source.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                collected.push(byte[0]);
                if collected.ends_with(marker) {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(collected)
}

/// First line of an HTTP head, without its line ending.
fn first_line(head: &[u8]) -> String {
    let text = String::from_utf8_lossy(head);
    text.lines().next().unwrap_or_default().trim().to_owned()
}

/// Status code from an HTTP status line (`HTTP/1.1 200 Connection established`).
fn status_code(line: &str) -> Option<u16> {
    line.split_whitespace()
        .find_map(|token| token.parse::<u16>().ok())
}

/// DER payloads of every certificate block in `text`.
#[must_use]
pub fn pem_certificates(text: &str) -> Vec<Vec<u8>> {
    let mut certificates = Vec::new();
    let mut search_from = 0;
    while let Some(begin) = text[search_from..].find("-----BEGIN CERTIFICATE-----") {
        let begin = search_from + begin;
        let Some(length) = text[begin..].find("-----END CERTIFICATE-----") else {
            break;
        };
        let end = begin + length + "-----END CERTIFICATE-----".len();
        if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(&text.as_bytes()[begin..end]) {
            certificates.push(pem.contents);
        }
        search_from = end;
    }
    certificates
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    use rustls::{ServerConnection, StreamOwned as ServerStream};

    use super::*;
    use crate::ca::CertificateAuthority;
    use crate::tls::server_config;

    const HOST: &str = "clientsettings.roblox.com";

    /// A stand-in for the proxy: answer `CONNECT`, then (for a 200) upgrade the
    /// same socket to TLS and answer the probe's `GET`.
    fn serve(listener: TcpListener, ca: Arc<CertificateAuthority>, status_line: &'static str) {
        let (mut socket, _) = listener.accept().expect("accept");
        socket.set_read_timeout(Some(PROBE_TIMEOUT)).ok();
        socket.set_write_timeout(Some(PROBE_TIMEOUT)).ok();

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match socket.read(&mut byte) {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(byte[0]),
            }
        }
        let head = String::from_utf8_lossy(&head);
        assert!(
            head.starts_with(&format!("CONNECT {HOST}:443 HTTP/1.1")),
            "unexpected proxy request: {head:?}"
        );
        assert!(head.contains(&format!("Host: {HOST}:443")));

        if socket
            .write_all(format!("{status_line}\r\n\r\n").as_bytes())
            .is_err()
        {
            return;
        }
        if !status_line.contains(" 200 ") {
            return;
        }

        let config = server_config(&ca, HOST).expect("server config");
        let connection = ServerConnection::new(config).expect("server connection");
        let mut stream = ServerStream::new(connection, socket);
        let mut buffer = [0u8; 512];
        // Read the GET, then answer it.
        let _ = stream.read(&mut buffer);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let _ = stream.flush();
    }

    fn ca(dir: &std::path::Path) -> Arc<CertificateAuthority> {
        Arc::new(CertificateAuthority::ensure(dir.join("ca")).expect("ca"))
    }

    #[test]
    fn probe_connects_then_handshakes_with_the_bundle_ca_only() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca, "HTTP/1.1 200 Connection established"))
        };

        // Only the CA block that Roblox's cacert.pem would hold.
        let bundle = format!("{}\n", ca.certificate_pem());
        let report = probe_via_proxy(addr, HOST, &[bundle]).expect("self-test passes");

        assert_eq!(report.proxy_status, 200);
        assert_eq!(
            report.proxy_status_line,
            "HTTP/1.1 200 Connection established"
        );
        assert_eq!(report.host, HOST);
        assert_eq!(report.trusted_fingerprints, vec![ca.fingerprint_sha256()]);
        assert!(!report.leaf_fingerprint.is_empty());
        assert_eq!(report.http_status_line, "HTTP/1.1 200 OK");
        assert!(report.connect_time <= PROBE_TIMEOUT);
        let lines = report.lines();
        assert_eq!(lines.len(), 4, "lines: {lines:?}");
        assert!(lines[0].starts_with("connect: TCP to 127.0.0.1:"));
        assert!(lines[1].contains("200"));
        assert!(lines[2].starts_with("TLS: handshake OK"));
        assert!(lines[3].starts_with("HTTP: HTTP/1.1 200 OK"));
        server.join().expect("server thread");
    }

    #[test]
    fn the_handshake_only_probe_stops_after_tls() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca, "HTTP/1.1 200 Connection established"))
        };
        let report = probe_handshake_via_proxy(addr, HOST, &[ca.certificate_pem().to_owned()])
            .expect("the handshake must verify");

        assert_eq!(report.proxy_status, 200);
        assert_eq!(report.host, HOST);
        assert!(!report.leaf_fingerprint.is_empty());
        assert!(
            report.http_status_line.is_empty(),
            "no request is sent when only TLS is checked"
        );
        assert_eq!(report.lines().len(), 3, "lines: {:?}", report.lines());
        server.join().expect("server thread");
    }

    #[test]
    fn probe_reports_a_non_200_connect_answer() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca, "HTTP/1.1 502 Bad Gateway"))
        };

        let error = probe_via_proxy(addr, HOST, &[ca.certificate_pem().to_owned()])
            .expect_err("a refused tunnel must fail");
        assert!(
            matches!(&error, ProbeError::ProxyStatus { line } if line.contains("502")),
            "error: {error:?}"
        );
        server.join().expect("server thread");
    }

    #[test]
    fn probe_rejects_a_bundle_with_a_different_ca() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca(dir.path());
        let other = CertificateAuthority::ensure(dir.path().join("other")).expect("other ca");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca, "HTTP/1.1 200 Connection established"))
        };

        let error = probe_via_proxy(addr, HOST, &[other.certificate_pem().to_owned()])
            .expect_err("a stale CA must fail the self-test");
        assert!(matches!(error, ProbeError::Tls(_)), "error: {error:?}");
        server.join().expect("server thread");
    }

    #[test]
    fn probe_without_a_certificate_reports_the_missing_anchor() {
        let address = SocketAddr::from(([127, 0, 0, 1], 9));
        assert_eq!(
            probe_via_proxy(address, HOST, &["not a certificate".to_owned()])
                .expect_err("no anchor"),
            ProbeError::NoTrustAnchor
        );
    }

    #[test]
    fn status_codes_are_read_from_the_first_line() {
        assert_eq!(
            status_code("HTTP/1.1 200 Connection established"),
            Some(200)
        );
        assert_eq!(
            status_code("HTTP/1.0 407 Proxy Authentication Required"),
            Some(407)
        );
        assert_eq!(status_code("garbage"), None);
    }

    #[test]
    fn read_until_stops_exactly_at_the_marker() {
        let mut source = &b"head\r\n\r\nTLSBYTES"[..];
        let head = read_until(&mut source, b"\r\n\r\n", 64).expect("read");
        assert_eq!(head, b"head\r\n\r\n");
        assert_eq!(source, b"TLSBYTES");
    }

    #[test]
    fn pem_scan_ignores_garbage_and_truncated_blocks() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        let text = format!(
            "junk\n{}\ntrailer\n-----BEGIN CERTIFICATE-----\n",
            ca.certificate_pem()
        );
        assert_eq!(pem_certificates(&text).len(), 1);
    }

    /// A plain `TcpStream` client is what used to produce
    /// `received corrupt message of type InvalidContentType`; the probe must
    /// never speak TLS before the tunnel exists.
    #[test]
    fn probe_speaks_http_before_tls() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&observed);
        let server = thread::spawn(move || {
            let (mut socket, _): (TcpStream, _) = listener.accept().expect("accept");
            let mut buffer = [0u8; 64];
            let read = socket.read(&mut buffer).expect("read");
            seen.lock().unwrap().extend_from_slice(&buffer[..read]);
            let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        });
        let _ = probe_via_proxy(addr, HOST, &[ca.certificate_pem().to_owned()]);
        server.join().expect("server thread");
        let observed = observed.lock().unwrap().clone();
        let text = String::from_utf8_lossy(&observed);
        assert!(
            text.starts_with(&format!("CONNECT {HOST}:443 HTTP/1.1")),
            "first bytes must be a CONNECT request, got {text:?}"
        );
    }
}
