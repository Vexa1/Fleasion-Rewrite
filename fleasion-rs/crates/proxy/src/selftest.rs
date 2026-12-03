//! Startup self-test: can a client that trusts only the CA stored in Roblox's
//! `ssl/cacert.pem` complete a TLS handshake with our proxy?
//!
//! This is the check that reproduces the user-visible failure directly. Roblox
//! validates the intercepted `clientsettings.roblox.com` connection against the
//! bundle inside its own `Contents/Resources/ssl/cacert.pem`, and reports
//! `HttpError: TlsVerificationFail` when the leaf there is not signed by that
//! exact CA. The probe below trusts nothing but the PEM handed to it — no
//! system store, no Mozilla roots — so a mismatch fails here instead of inside
//! Roblox after launch.

use std::fmt;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use crate::ca::fingerprint_sha256_der;
use crate::tls::provider;

/// How long the probe waits for the loopback listener and the handshake.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// Result of a successful probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// Hostname the certificate was validated for.
    pub host: String,
    /// Loopback address that answered.
    pub addressed: SocketAddr,
    /// Negotiated TLS version, e.g. `TLSv1_3`.
    pub protocol: String,
    /// SHA-256 fingerprint of the certificate the proxy presented.
    pub leaf_fingerprint: String,
    /// SHA-256 fingerprints of the CA certificates the probe was allowed to trust.
    pub trusted_fingerprints: Vec<String>,
}

impl ProbeReport {
    /// One-line summary for the dashboard log.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "self-test passed for {} via {} ({}, leaf SHA-256 {})",
            self.host, self.addressed, self.protocol, self.leaf_fingerprint
        )
    }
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
            Self::NoTrustAnchor => {
                write!(f, "no Fleasion CA certificate was found to trust")
            }
            Self::Connect { addressed, reason } => {
                write!(f, "could not reach the proxy at {addressed}: {reason}")
            }
            Self::Tls(reason) => write!(f, "TLS verification failed: {reason}"),
            Self::NoPeerCertificate => {
                write!(f, "the proxy completed the handshake without a certificate")
            }
            Self::InvalidHost(host) => write!(f, "invalid hostname for a TLS probe: {host:?}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Complete a TLS handshake with `addressed` for `host`, trusting only `ca_pems`.
///
/// Every certificate block in `ca_pems` is added as a root; anything that is
/// not a certificate is ignored, so a whole `cacert.pem` can be passed in.
pub fn probe_tls(
    addressed: SocketAddr,
    host: &str,
    ca_pems: &[String],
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
    let mut connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| ProbeError::Tls(error.to_string()))?;

    let mut socket = TcpStream::connect_timeout(&addressed, PROBE_TIMEOUT).map_err(|error| {
        ProbeError::Connect {
            addressed,
            reason: error.to_string(),
        }
    })?;
    socket.set_read_timeout(Some(PROBE_TIMEOUT)).ok();
    socket.set_write_timeout(Some(PROBE_TIMEOUT)).ok();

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

    let leaf = connection
        .peer_certificates()
        .and_then(<[CertificateDer<'_>]>::first)
        .ok_or(ProbeError::NoPeerCertificate)?;
    let protocol = connection
        .protocol_version()
        .map_or_else(|| "unknown".to_owned(), |version| format!("{version:?}"));

    Ok(ProbeReport {
        host: host.to_owned(),
        addressed,
        protocol,
        leaf_fingerprint: fingerprint_sha256_der(leaf.as_ref()),
        trusted_fingerprints: trusted,
    })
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
        if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(text[begin..end].as_bytes()) {
            certificates.push(pem.contents);
        }
        search_from = end;
    }
    certificates
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use rustls::{ServerConnection, StreamOwned};

    use super::*;
    use crate::ca::CertificateAuthority;
    use crate::tls::server_config;

    const HOST: &str = "clientsettings.roblox.com";

    /// Serve one TLS handshake on `listener` using `ca`'s leaf for [`HOST`].
    fn serve(listener: TcpListener, ca: Arc<CertificateAuthority>) {
        let config = server_config(&ca, HOST).expect("server config");
        let (socket, _) = listener.accept().expect("accept");
        socket.set_read_timeout(Some(PROBE_TIMEOUT)).ok();
        socket.set_write_timeout(Some(PROBE_TIMEOUT)).ok();
        let connection = ServerConnection::new(config).expect("server connection");
        let mut stream = StreamOwned::new(connection, socket);
        // Drive the handshake; a failed read just ends the exchange.
        let mut buffer = [0u8; 1024];
        use std::io::Read as _;
        let _ = stream.read(&mut buffer);
    }

    #[test]
    fn probe_accepts_a_chain_built_from_the_bundle_ca_only() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = Arc::new(CertificateAuthority::ensure(dir.path().join("ca")).expect("ca"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca))
        };

        // Only the CA block that Roblox's cacert.pem would hold.
        let bundle = format!("{}\n", ca.certificate_pem());
        let report = probe_tls(addr, HOST, &[bundle]).expect("self-test passes");
        assert_eq!(report.host, HOST);
        assert_eq!(report.trusted_fingerprints, vec![ca.fingerprint_sha256()]);
        assert!(!report.leaf_fingerprint.is_empty());
        server.join().expect("server thread");
    }

    #[test]
    fn probe_rejects_a_bundle_with_a_different_ca() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = Arc::new(CertificateAuthority::ensure(dir.path().join("ca")).expect("ca"));
        let other = CertificateAuthority::ensure(dir.path().join("other")).expect("other ca");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = {
            let ca = Arc::clone(&ca);
            thread::spawn(move || serve(listener, ca))
        };

        let error = probe_tls(addr, HOST, &[other.certificate_pem().to_owned()])
            .expect_err("a stale CA must fail the self-test");
        assert!(matches!(error, ProbeError::Tls(_)), "error: {error:?}");
        server.join().expect("server thread");
    }

    #[test]
    fn probe_without_a_certificate_reports_the_missing_anchor() {
        let address = SocketAddr::from(([127, 0, 0, 1], 9));
        assert_eq!(
            probe_tls(address, HOST, &["not a certificate".to_owned()]).expect_err("no anchor"),
            ProbeError::NoTrustAnchor
        );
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
}
