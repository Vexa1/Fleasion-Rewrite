//! TLS material for the interception proxy.
//!
//! Everything here runs on the pure-Rust `rustls` crypto provider, so the
//! workspace never needs a C toolchain (no `ring`, no `aws-lc-rs`, no OpenSSL).

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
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

/// Build the client-facing TLS configuration for one intercepted host.
///
/// The certificate is a leaf issued by the local CA for exactly that host, so a
/// client that trusts the CA sees a normal `https://<host>` connection.
pub fn server_config(
    ca: &CertificateAuthority,
    host: &str,
) -> Result<Arc<ServerConfig>, ProxyError> {
    let leaf = ca.leaf_for_host(host)?;
    let certificate = CertificateDer::from(leaf.certificate_der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_der().to_vec()));

    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    // Intercepted traffic is HTTP/1.1 only; never let a client negotiate h2 we
    // would then have to translate frame by frame.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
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
}
