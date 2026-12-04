//! TLS material for the interception proxy.
//!
//! Everything here runs on the pure-Rust `rustls` crypto provider, so the
//! workspace never needs a C toolchain (no `ring`, no `aws-lc-rs`, no OpenSSL).

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::ca::CertificateAuthority;
use crate::error::ProxyError;

/// The process-wide pure-Rust crypto provider.
///
/// `rustls` uses it for both directions: signing our leaf certificates on the
/// client-facing handshake and verifying Roblox's chain upstream.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls_provider_rustcrypto_pq::provider())))
}

/// Mozilla's root bundle, the trust store used for upstream Roblox connections.
#[must_use]
pub fn default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();
    roots
}

/// Client-facing TLS version policy for intercepted connections.
///
/// Python caps the local handshake at TLS 1.2 (`PROXY_TLS_MAX_VERSION` in
/// `proxy/server.py`, "for Windows compatibility") and can relax it at runtime
/// through `set_local_tls_max_version`, which is why `Auto` exists here as
/// well.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InterceptTlsVersion {
    /// Offer TLS 1.2 and 1.3 and let the client choose.
    Auto,
    /// TLS 1.2 only, Python's default ceiling.
    #[default]
    Tls12Only,
    /// TLS 1.3 only.
    Tls13Only,
}

impl InterceptTlsVersion {
    /// Keys used by `settings.json` and the dashboard picker.
    pub const KEYS: [&'static str; 3] = ["auto", "tls12", "tls13"];

    /// Parse a settings key, defaulting to [`Self::Tls12Only`].
    #[must_use]
    pub fn from_key(key: &str) -> Self {
        match key.trim().to_ascii_lowercase().as_str() {
            "auto" => Self::Auto,
            "tls13" => Self::Tls13Only,
            _ => Self::Tls12Only,
        }
    }

    /// Stable settings key for this policy.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tls12Only => "tls12",
            Self::Tls13Only => "tls13",
        }
    }

    /// Dashboard label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (TLS 1.2 and 1.3)",
            Self::Tls12Only => "TLS 1.2 only",
            Self::Tls13Only => "TLS 1.3 only",
        }
    }

    /// The policy that pins the other version, used by the per-host fallback.
    /// `Auto` has no single other version, so the caller decides from what was
    /// actually negotiated.
    #[must_use]
    pub fn alternate(self) -> Option<Self> {
        match self {
            Self::Tls12Only => Some(Self::Tls13Only),
            Self::Tls13Only => Some(Self::Tls12Only),
            Self::Auto => None,
        }
    }
}

/// Build the client-facing TLS configuration for one intercepted host.
///
/// The certificate is a leaf issued by the local CA for exactly that host, so a
/// client that trusts the CA sees a normal `https://<host>` connection.
pub fn server_config(
    ca: &CertificateAuthority,
    host: &str,
) -> Result<Arc<ServerConfig>, ProxyError> {
    server_config_with_version(ca, host, InterceptTlsVersion::default())
}

/// Build the client-facing TLS configuration for one host and version policy.
pub fn server_config_with_version(
    ca: &CertificateAuthority,
    host: &str,
    policy: InterceptTlsVersion,
) -> Result<Arc<ServerConfig>, ProxyError> {
    let leaf = ca.leaf_for_host(host)?;
    // The chain is the leaf followed by the CA: a client that trusts the root
    // from its own bundle completes it either way, and a client that has to
    // learn the issue chain from the handshake can
    let chain = ca.chain_for_leaf(&leaf);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_der().to_vec()));

    let builder = ServerConfig::builder_with_provider(provider());
    let builder = match policy {
        InterceptTlsVersion::Auto => builder.with_safe_default_protocol_versions()?,
        InterceptTlsVersion::Tls12Only => {
            builder.with_protocol_versions(&[&rustls::version::TLS12])?
        }
        InterceptTlsVersion::Tls13Only => {
            builder.with_protocol_versions(&[&rustls::version::TLS13])?
        }
    };
    let mut config = builder.with_no_client_auth().with_single_cert(chain, key)?;
    // Intercepted traffic is HTTP/1.1 only; never let a client negotiate h2 we
    // would then have to translate frame by frame.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No session tickets in either version: a resumed session skips the
    // certificate checks this proxy exists to exercise, and a ticket would hide
    // a rejection behind a resumption. TLS 1.3 tickets are switched off here and
    // the server session cache is a no-op for TLS 1.2 session IDs.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

/// Build the upstream TLS client configuration against Mozilla's roots.
pub fn client_config() -> Result<Arc<ClientConfig>, ProxyError> {
    client_config_with_roots(default_roots())
}

/// Build an upstream TLS client configuration against an explicit trust store.
///
/// Used by the tests to talk to a loopback upstream through a private CA.
pub fn client_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, ProxyError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_reports_tls12_and_tls13_suites() {
        let crypto = provider();
        assert!(crypto
            .cipher_suites
            .iter()
            .any(|suite| suite.version() == &rustls::version::TLS12));
        assert!(crypto
            .cipher_suites
            .iter()
            .any(|suite| suite.version() == &rustls::version::TLS13));
        assert!(
            Arc::ptr_eq(&crypto, &provider()),
            "provider must be constructed once"
        );
    }

    #[test]
    fn default_roots_are_a_full_mozilla_bundle() {
        let roots = default_roots();
        assert!(roots.len() > 50, "unexpectedly small root bundle");
    }

    #[test]
    fn server_config_serves_the_ca_issued_leaf() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path()).expect("ca");
        let config = server_config(&ca, "assetdelivery.roblox.com").expect("config");
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(config.max_early_data_size, 0);
    }

    #[test]
    fn client_config_offers_http11_alpn_only() {
        let config = client_config().expect("config");
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    const HOST: &str = "clientsettingscdn.roblox.com";

    #[test]
    fn the_default_policy_is_tls12_only_without_tickets() {
        assert_eq!(
            InterceptTlsVersion::default(),
            InterceptTlsVersion::Tls12Only
        );
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path()).expect("ca");
        let config =
            server_config_with_version(&ca, HOST, InterceptTlsVersion::Tls12Only).expect("config");
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(config.send_tls13_tickets, 0, "session tickets are off");
    }

    #[test]
    fn policy_keys_and_labels_round_trip() {
        for policy in [
            InterceptTlsVersion::Auto,
            InterceptTlsVersion::Tls12Only,
            InterceptTlsVersion::Tls13Only,
        ] {
            assert_eq!(InterceptTlsVersion::from_key(policy.key()), policy);
            assert!(!policy.label().is_empty());
        }
        assert_eq!(
            InterceptTlsVersion::from_key("nonsense"),
            InterceptTlsVersion::Tls12Only
        );
        assert_eq!(
            InterceptTlsVersion::Tls12Only.alternate(),
            Some(InterceptTlsVersion::Tls13Only)
        );
        assert_eq!(
            InterceptTlsVersion::Tls13Only.alternate(),
            Some(InterceptTlsVersion::Tls12Only)
        );
        assert_eq!(InterceptTlsVersion::Auto.alternate(), None);
        assert_eq!(InterceptTlsVersion::KEYS.len(), 3);
    }

    enum ClientVersions {
        Default,
        Tls12,
        Tls13,
    }

    fn client_for(ca: &CertificateAuthority, versions: ClientVersions) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                ca.certificate_der().to_vec(),
            ))
            .expect("add ca");
        let builder = ClientConfig::builder_with_provider(provider());
        let builder = match versions {
            ClientVersions::Default => builder
                .with_safe_default_protocol_versions()
                .expect("versions"),
            ClientVersions::Tls12 => builder
                .with_protocol_versions(&[&rustls::version::TLS12])
                .expect("tls12"),
            ClientVersions::Tls13 => builder
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13"),
        };
        let mut config = builder.with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    /// Run one real handshake and report the negotiated version.
    async fn negotiate(
        policy: InterceptTlsVersion,
        client_versions: ClientVersions,
    ) -> Result<rustls::ProtocolVersion, String> {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        let server = server_config_with_version(&ca, HOST, policy).expect("server config");
        let client = client_for(&ca, client_versions);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let acceptor = tokio_rustls::TlsAcceptor::from(server);
            let accepted = acceptor
                .accept(stream)
                .await
                .map_err(|error| error.to_string())?;
            Ok::<rustls::ProtocolVersion, String>(
                accepted
                    .get_ref()
                    .1
                    .protocol_version()
                    .unwrap_or(rustls::ProtocolVersion::TLSv1_2),
            )
        });
        let connector = tokio_rustls::TlsConnector::from(client);
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|error| error.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(HOST.to_owned()).expect("name");
        let client_version = match connector.connect(name, stream).await {
            Ok(session) => session.get_ref().1.protocol_version(),
            Err(error) => {
                let _ = task.await;
                return Err(error.to_string());
            }
        };
        let server_version = task.await.expect("task")?;
        assert_eq!(server_version, client_version.expect("client version"));
        Ok(server_version)
    }

    #[tokio::test]
    async fn tls12_only_refuses_a_tls13_client() {
        let result = negotiate(InterceptTlsVersion::Tls12Only, ClientVersions::Tls13).await;
        assert!(
            result.is_err(),
            "a TLS 1.3-only client must not reach a TLS 1.2-only server: {result:?}"
        );
    }

    #[tokio::test]
    async fn each_policy_negotiates_the_expected_version() {
        assert_eq!(
            negotiate(InterceptTlsVersion::Tls12Only, ClientVersions::Default)
                .await
                .expect("tls12"),
            rustls::ProtocolVersion::TLSv1_2
        );
        assert_eq!(
            negotiate(InterceptTlsVersion::Tls13Only, ClientVersions::Default)
                .await
                .expect("tls13"),
            rustls::ProtocolVersion::TLSv1_3
        );
        assert_eq!(
            negotiate(InterceptTlsVersion::Auto, ClientVersions::Tls12)
                .await
                .expect("auto tls12"),
            rustls::ProtocolVersion::TLSv1_2
        );
        assert_eq!(
            negotiate(InterceptTlsVersion::Auto, ClientVersions::Tls13)
                .await
                .expect("auto tls13"),
            rustls::ProtocolVersion::TLSv1_3
        );
    }
}
