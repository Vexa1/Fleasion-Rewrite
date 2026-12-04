//! Local root CA and per-host leaf certificates, ported from
//! `src/fleasion/utils/certs.py`.
//!
//! One CA is generated per installation into `<config>/proxy_ca/` and reused
//! until it is close to expiry, mismatched with its key or unreadable. Leaf
//! certificates are signed on demand for any hostname and cached next to the
//! CA, so a repeated interception reuses the same files.
//!
//! Everything here matches `certs.py` exactly, because Roblox validates the
//! proxy against the certificate that is copied into its own `ssl/cacert.pem`
//! and rejects anything it does not expect with `TlsVerificationFail`:
//!
//! * RSA-2048 keys for the CA and for every leaf, with `sha256WithRSAEncryption`
//!   signatures (RustCrypto's `rsa`, still pure Rust, so no C toolchain).
//! * Private keys stored as PKCS#1 PEM (`RSA PRIVATE KEY`), the encoding
//!   `cryptography`'s `TraditionalOpenSSL` format writes.
//! * `CN=Fleasion Proxy CA, O=Fleasion`, critical `basicConstraints`,
//!   critical `keyUsage`, a SHA-1 subject key identifier over the DER-encoded
//!   SubjectPublicKeyInfo, 3650 CA days and a one-day-backdated CA `notBefore`.
//! * Leaves whose validity is at most 397 days and always sits inside the CA's
//!   own window: a leaf starts one day back but never before the CA, and never
//!   ends after the CA. Apple's TLS policy, which Roblox's Security framework applies,
//!   rejects a server certificate whose `notAfter - notBefore` exceeds 398 days,
//!   so the span is kept a day under that limit. Python's 825-day leaves are
//!   what this replaces.
//! * Leaves are served as a chain: the leaf first, then this CA.
//!
//! File names, the "regenerate before expiry" margins, owner-only key
//! permissions and the reuse rules also follow Python.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore as _};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RemoteKeyPair, SanType,
    SerialNumber, SignatureAlgorithm, PKCS_RSA_SHA256,
};
use rsa::pkcs1::{DecodeRsaPrivateKey as _, EncodeRsaPrivateKey as _, EncodeRsaPublicKey as _};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
    LineEnding,
};
use rsa::signature::{SignatureEncoding as _, Signer as _, Verifier as _};
use rsa::traits::PublicKeyParts as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use rustls::pki_types::CertificateDer;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer as _;

use fleasion_core::paths::proxy_ca_dir;

/// CA certificate file name inside the CA directory.
pub const CA_CERT_FILE: &str = "ca.crt";
/// CA private key file name inside the CA directory.
pub const CA_KEY_FILE: &str = "ca.key";
/// `commonName` of the generated root certificate.
pub const CA_COMMON_NAME: &str = "Fleasion Proxy CA";
/// `organizationName` of the generated root certificate.
pub const CA_ORGANIZATION: &str = "Fleasion";

/// Lifetime of a generated root certificate, in days.
pub const CA_VALIDITY_DAYS: i64 = 3650;
/// A root with less time than this left is regenerated.
pub const CA_MIN_REMAINING_DAYS: i64 = 30;
/// Validity span of a generated leaf certificate, in days.
///
/// This is `notAfter - notBefore`, not "days from today": Apple's TLS policy
/// rejects a server certificate whose validity span is longer than 398 days, so
/// a leaf asks for 397 and keeps one day of margin under that limit.
pub const LEAF_CERT_VALIDITY_DAYS: i64 = 397;
/// How far in the past a leaf starts, in days, so a client clock that is behind
/// cannot treat a fresh leaf as "not valid yet".
pub const LEAF_NOT_VALID_BEFORE_DAYS: i64 = 1;
/// A leaf with less time than this left is regenerated.
pub const LEAF_MIN_REMAINING_DAYS: i64 = 7;
/// How far in the past a CA starts, in days.
///
/// A root is backdated by the same day a leaf is, so a fresh leaf still starts
/// on or after the CA's own `notBefore` instead of outside it.
pub const CA_NOT_VALID_BEFORE_DAYS: i64 = 1;
/// Key size for the CA and every leaf, matching Python's `rsa.generate_private_key`.
pub const RSA_KEY_BITS: usize = 2048;

/// Everything that can go wrong while creating or caching certificates.
#[derive(Debug)]
pub enum CaError {
    /// A file operation failed.
    Io {
        /// Path that was being read or written.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// The hostname cannot be used for a certificate.
    InvalidHost(String),
    /// The stored certificate could not be parsed.
    CorruptCertificate {
        /// Certificate that failed to parse.
        path: PathBuf,
        /// Why parsing failed.
        reason: String,
    },
    /// The stored private key could not be parsed.
    CorruptKey {
        /// Key that failed to parse.
        path: PathBuf,
        /// Why parsing failed.
        reason: String,
    },
    /// Certificate and key do not belong together.
    KeyMismatch {
        /// Certificate path.
        cert: PathBuf,
        /// Key path.
        key: PathBuf,
    },
    /// `rcgen` refused to build or sign a certificate.
    Certificate(String),
    /// A cryptographic operation failed.
    Crypto(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to access {}: {source}", path.display())
            }
            Self::InvalidHost(host) => write!(f, "invalid hostname for a certificate: {host:?}"),
            Self::CorruptCertificate { path, reason } => {
                write!(f, "corrupt certificate {}: {reason}", path.display())
            }
            Self::CorruptKey { path, reason } => {
                write!(f, "corrupt private key {}: {reason}", path.display())
            }
            Self::KeyMismatch { cert, key } => write!(
                f,
                "certificate {} does not match key {}",
                cert.display(),
                key.display()
            ),
            Self::Certificate(message) => write!(f, "certificate generation failed: {message}"),
            Self::Crypto(message) => write!(f, "cryptographic operation failed: {message}"),
        }
    }
}

impl std::error::Error for CaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl CaError {
    fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// A leaf certificate and its private key, ready for a TLS server.
#[derive(Debug)]
pub struct HostCertificate {
    host: String,
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    cert_path: PathBuf,
    key_path: PathBuf,
    /// SHA-256 of the CA certificate that issued this leaf.
    ca_fingerprint: String,
}

impl HostCertificate {
    /// Hostname (or IP address) this certificate is valid for.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Certificate chain as PEM, without a trailing newline.
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Private key as PKCS#1 PEM (`RSA PRIVATE KEY`), like Python's.
    #[must_use]
    pub fn private_key_pem(&self) -> &str {
        &self.key_pem
    }

    /// DER bytes of the certificate, the form `rustls` consumes.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// DER bytes of the PKCS#8 private key, the form `rustls` consumes.
    #[must_use]
    pub fn private_key_der(&self) -> &[u8] {
        &self.key_der
    }

    /// On-disk certificate path.
    #[must_use]
    pub fn certificate_path(&self) -> &Path {
        &self.cert_path
    }

    /// On-disk private-key path.
    #[must_use]
    pub fn private_key_path(&self) -> &Path {
        &self.key_path
    }

    /// SHA-256 of the CA certificate that issued this leaf.
    ///
    /// Served in the handshake log and compared with the loaded CA before a
    /// cached leaf is reused, so a leaf from an older CA can never be served
    /// under a newer one.
    #[must_use]
    pub fn ca_fingerprint(&self) -> &str {
        &self.ca_fingerprint
    }
}

/// The local root CA, plus the leaf certificates it has issued.
///
/// Cheap to share: `Arc<CertificateAuthority>` can be handed to every proxy
/// listener, and the leaf cache serialises signing per host.
pub struct CertificateAuthority {
    dir: PathBuf,
    cert_pem: String,
    cert_der: Vec<u8>,
    subject: String,
    key_id: Vec<u8>,
    public_key: RsaPublicKey,
    issuer: Certificate,
    key_pair: KeyPair,
    generated: bool,
    /// SHA-256 of the CA certificate (the value in every trust store).
    fingerprint: String,
    /// SHA-256 of the certificate's SubjectPublicKeyInfo.
    ca_public_key_fingerprint: String,
    /// SHA-256 of the private key's public half, encoded the same way.
    signing_key_fingerprint: String,
    /// The CA's own `notBefore`, in unix seconds.
    valid_from: i64,
    /// The CA's own `notAfter`, in unix seconds.
    valid_until: i64,
    leaves: Mutex<HashMap<String, Arc<HostCertificate>>>,
}

impl fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("dir", &self.dir)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Load the CA stored in `dir`, generating (and saving) it when missing,
    /// stale, corrupt or mismatched with its key.
    pub fn ensure(dir: impl Into<PathBuf>) -> Result<Self, CaError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|error| CaError::io(&dir, error))?;

        if let Some(ca) = Self::load_existing(&dir)? {
            fleasion_core::flog!(
                info,
                Cert,
                "Loaded CA from {} (SHA-256 {})",
                ca.certificate_path().display(),
                ca.fingerprint_sha256()
            );
            fleasion_core::flog!(debug, Cert, "Loaded CA certificate fields:");
            for line in describe_certificate(&ca.cert_der) {
                fleasion_core::flog!(debug, Cert, "  {line}");
            }
            // A leaf cached next to a CA that was replaced in place cannot be
            // served: its authority key identifier points at the old CA
            ca.purge_stale_leaves();
            ca.log_signer("CA loaded");
            return Ok(ca);
        }
        let ca = Self::generate(&dir)?;
        fleasion_core::flog!(
            info,
            Cert,
            "Generated a new CA at {} (SHA-256 {})",
            ca.certificate_path().display(),
            ca.fingerprint_sha256()
        );
        // Every leaf in the folder was signed by the CA this one replaced, so
        // drop the in-memory cache and the files before anything can serve one
        let removed = ca.reset_leaf_cache();
        fleasion_core::flog!(
            info,
            Cert,
            "A new CA was generated; cleared its leaf cache and deleted {removed} cached leaf file(s)"
        );
        ca.log_signer("CA generated");
        Ok(ca)
    }

    /// Load or create the CA in the application data folder
    /// (`~/Library/Application Support/FleasionNT/proxy_ca`).
    pub fn ensure_default() -> Result<Self, CaError> {
        Self::ensure(proxy_ca_dir())
    }

    /// Directory holding the CA and cached leaf certificates.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Root certificate as PEM, for installing into a trust store.
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Root certificate as DER.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Upper-case hex SHA-256 fingerprint of the root certificate, the value
    /// logged whenever the CA is installed into a Roblox bundle or keychain.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> String {
        self.fingerprint.clone()
    }

    /// SHA-256 of the certificate's SubjectPublicKeyInfo.
    #[must_use]
    pub fn ca_public_key_fingerprint(&self) -> &str {
        &self.ca_public_key_fingerprint
    }

    /// SHA-256 of the private key's public half, encoded as SubjectPublicKeyInfo.
    #[must_use]
    pub fn signing_key_fingerprint(&self) -> &str {
        &self.signing_key_fingerprint
    }

    /// The CA's own `notBefore`, in unix seconds.
    #[must_use]
    pub fn valid_from(&self) -> i64 {
        self.valid_from
    }

    /// The CA's own `notAfter`, in unix seconds.
    #[must_use]
    pub fn valid_until(&self) -> i64 {
        self.valid_until
    }

    /// Whether the certificate and the private key carry the same public key.
    #[must_use]
    pub fn key_pair_matches(&self) -> bool {
        self.ca_public_key_fingerprint == self.signing_key_fingerprint
    }

    /// Log the signer identity, so a mismatch between what is served and what
    /// the bundles trust is visible on one line.
    pub fn log_signer(&self, context: &str) {
        fleasion_core::flog!(
            info,
            Cert,
            "{context}: CA certificate SHA-256 {}; cert public-key SHA-256 {}; signing-key SHA-256 {}; pair match {}; {} cached leaf(s); {}",
            self.fingerprint,
            self.ca_public_key_fingerprint,
            self.signing_key_fingerprint,
            self.key_pair_matches(),
            self.cached_leaf_count(),
            self.certificate_path().display()
        );
    }

    /// Number of leaves held in the in-memory cache.
    #[must_use]
    pub fn cached_leaf_count(&self) -> usize {
        self.leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether this CA was minted by [`Self::ensure`] instead of loaded from
    /// disk. A freshly generated CA must be re-installed wherever the old one
    /// was trusted, so callers re-run the bundle patch and keychain trust.
    #[must_use]
    pub fn was_generated(&self) -> bool {
        self.generated
    }

    /// Path of the root certificate file.
    #[must_use]
    pub fn certificate_path(&self) -> PathBuf {
        self.dir.join(CA_CERT_FILE)
    }

    /// Path of the root private-key file.
    #[must_use]
    pub fn private_key_path(&self) -> PathBuf {
        self.dir.join(CA_KEY_FILE)
    }

    /// Certificate and key for `host`, signed by this CA.
    ///
    /// The result is cached twice: in memory for the lifetime of the CA, and on
    /// disk as `<host>.crt`/`<host>.key` so a restart reuses the same files. A
    /// cached pair is only reused when it is still valid, covers the host, was
    /// signed by this CA and matches its private key.
    pub fn leaf_for_host(&self, host: &str) -> Result<Arc<HostCertificate>, CaError> {
        let host = normalise_host(host)?;

        let mut leaves = self
            .leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(certificate) = leaves.get(&host) {
            return Ok(Arc::clone(certificate));
        }

        let (cert_path, key_path) = self.leaf_paths(&host);
        let certificate = match self.load_leaf(&host, &cert_path, &key_path)? {
            Some(cached) => cached,
            None => self.sign_leaf(&host, &cert_path, &key_path)?,
        };
        fleasion_core::flog!(
            debug,
            Cert,
            "Leaf certificate ready for {host}: {}",
            certificate.certificate_path().display()
        );
        let certificate = Arc::new(certificate);
        leaves.insert(host, Arc::clone(&certificate));
        Ok(certificate)
    }

    /// Leaf certificate signed earlier in this process, without touching disk.
    #[must_use]
    pub fn cached_leaf_for_host(&self, host: &str) -> Option<Arc<HostCertificate>> {
        let host = normalise_host(host).ok()?;
        let leaves = self
            .leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        leaves.get(&host).map(Arc::clone)
    }

    /// Certificate chain served for `leaf`: the leaf, then this CA.
    ///
    /// A client that trusts the CA from its own bundle (Roblox copies it into
    /// `ssl/cacert.pem`) needs only the leaf, but sending the root as well lets
    /// any other client complete the chain from the handshake.
    #[must_use]
    pub fn chain_for_leaf(&self, leaf: &HostCertificate) -> Vec<CertificateDer<'static>> {
        vec![
            CertificateDer::from(leaf.certificate_der().to_vec()),
            CertificateDer::from(self.cert_der.clone()),
        ]
    }

    /// Delete cached leaf certificates that this CA did not issue.
    ///
    /// Every leaf carries this CA's subject key identifier as its authority key
    /// identifier, so a cached `.crt` whose identifier is missing or different
    /// came from another CA and can never be reused. [`Self::ensure`] runs this
    /// on every load, which also cleans up after a regenerated CA.
    ///
    /// Returns the files that were deleted.
    pub fn purge_stale_leaves(&self) -> Vec<PathBuf> {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return removed;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .map_or(true, |extension| extension != "crt")
                || path == self.certificate_path()
            {
                continue;
            }
            let key_path = path.with_extension("key");
            let parsed = fs::read_to_string(&path)
                .ok()
                .and_then(|text| decode_pem(&text).ok())
                .and_then(|der| parse_certificate(&der).ok());
            let stale = match &parsed {
                Some(parsed) => {
                    parsed.authority_key_id != self.key_id || parsed.authority_key_id.is_empty()
                }
                // A file that is not one of our certificates is only removed
                // when it comes as a leaf pair, so other files are left alone
                None => key_path.is_file(),
            };
            if !stale {
                continue;
            }
            let reason = match &parsed {
                Some(parsed) if parsed.authority_key_id.is_empty() => {
                    "it has no authority key identifier".to_owned()
                }
                Some(_) => "its authority key identifier is not this CA's".to_owned(),
                None => "it could not be read as a certificate".to_owned(),
            };
            let issuer_path = issuer_sidecar_path(&path);
            for target in [&path, &key_path, &issuer_path] {
                match fs::remove_file(target) {
                    Ok(()) => removed.push(target.clone()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => fleasion_core::flog!(
                        error,
                        Cert,
                        "Could not delete the stale leaf file {}: {error}",
                        target.display()
                    ),
                }
            }
            fleasion_core::flog!(
                warn,
                Cert,
                "Deleted cached leaf certificate {} because {reason}",
                path.display()
            );
        }
        if removed.is_empty() {
            fleasion_core::flog!(
                debug,
                Cert,
                "No stale leaf certificate in {}",
                self.dir.display()
            );
        }
        removed
    }

    /// Forget the in-memory leaf cache; files on disk are untouched.
    pub fn clear_leaf_cache(&self) {
        let mut leaves = self
            .leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        leaves.clear();
    }

    /// Forget every cached leaf and delete the leaf files on disk.
    ///
    /// A regenerated CA must never serve a leaf that another CA signed, and the
    /// files are the only thing a restarted process would reuse, so both are
    /// dropped together. The CA certificate and key are kept.
    ///
    /// Returns how many files were deleted.
    pub fn reset_leaf_cache(&self) -> usize {
        self.clear_leaf_cache();
        let ca_cert = self.certificate_path();
        let ca_key = self.private_key_path();
        let mut removed = 0;
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return removed;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || path == ca_cert || path == ca_key {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if !(name.ends_with(".crt") || name.ends_with(".key") || name.ends_with(".crt.issuer"))
            {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(error) => fleasion_core::flog!(
                    error,
                    Cert,
                    "Could not delete the cached leaf file {}: {error}",
                    path.display()
                ),
            }
        }
        fleasion_core::flog!(
            info,
            Cert,
            "Cleared the in-memory leaf cache and deleted {removed} cached leaf file(s) in {}",
            self.dir.display()
        );
        removed
    }

    fn leaf_paths(&self, host: &str) -> (PathBuf, PathBuf) {
        let stem = safe_cert_stem(host);
        (
            self.dir.join(format!("{stem}.crt")),
            self.dir.join(format!("{stem}.key")),
        )
    }

    /// Reuse a CA from disk when it is still trustworthy.
    fn load_existing(dir: &Path) -> Result<Option<Self>, CaError> {
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);
        if !cert_path.exists() || !key_path.exists() {
            return Ok(None);
        }

        let cert_pem = match fs::read_to_string(&cert_path) {
            Ok(text) => text,
            Err(error) => return Err(CaError::io(&cert_path, error)),
        };
        let key_pem = match fs::read_to_string(&key_path) {
            Ok(text) => text,
            Err(error) => return Err(CaError::io(&key_path, error)),
        };

        match Self::from_files(dir, &cert_pem, &key_pem, &cert_path, &key_path) {
            Ok(Some(ca)) => {
                secure_private_key(&key_path);
                Ok(Some(ca))
            }
            // A stale, mismatched or unreadable CA is replaced, like Python.
            Ok(None) => Ok(None),
            Err(CaError::Io { .. }) => {
                Err(CaError::io(&cert_path, io::Error::other("read failed")))
            }
            Err(CaError::CorruptCertificate { .. } | CaError::CorruptKey { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn from_files(
        dir: &Path,
        cert_pem: &str,
        key_pem: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Option<Self>, CaError> {
        let cert_der = decode_pem(cert_pem).map_err(|reason| CaError::CorruptCertificate {
            path: cert_path.to_path_buf(),
            reason,
        })?;
        let private = load_private_key(key_pem, key_path)?;

        let parsed =
            parse_certificate(&cert_der).map_err(|reason| CaError::CorruptCertificate {
                path: cert_path.to_path_buf(),
                reason,
            })?;

        // Same rules as Python's `generate_ca` reuse check: the key must match
        // the certificate, have enough validity left and carry a key id. A CA
        // left over from the old ECDSA build fails the RSA parse above, so it
        // is replaced rather than kept next to an RSA leaf.
        let key_spki = private_spki(&private);
        if parsed.spki_der != key_spki {
            // The two files are only ever written together; a pair that does not
            // match means one of them is from another generation (an interrupted
            // write or a leftover from an older build). Log it, then let
            // `ensure` regenerate both instead of signing with a key that no
            // bundle trusts.
            fleasion_core::flog!(
                warn,
                Cert,
                "CA certificate {} does not match the private key {}: certificate public-key SHA-256 {} vs key public-key SHA-256 {}; regenerating both",
                cert_path.display(),
                key_path.display(),
                fingerprint_sha256_der(&parsed.spki_der),
                fingerprint_sha256_der(&key_spki)
            );
            return Ok(None);
        }
        if parsed.key_id.is_empty() {
            return Ok(None);
        }
        if !has_enough_validity(parsed.not_after, CA_MIN_REMAINING_DAYS) {
            return Ok(None);
        }

        let key_pair = key_pair_from_private(&private)?;
        let issuer = issuer_from_der(&cert_der, &key_pair, &parsed.key_id)?;
        let ca_fingerprint_value = fingerprint_sha256_der(&cert_der);

        Ok(Some(Self {
            dir: dir.to_path_buf(),
            cert_pem: cert_pem.to_owned(),
            cert_der,
            subject: parsed.subject,
            key_id: parsed.key_id,
            public_key: private.to_public_key(),
            issuer,
            key_pair,
            generated: false,
            fingerprint: ca_fingerprint_value,
            ca_public_key_fingerprint: fingerprint_sha256_der(&parsed.spki_der),
            signing_key_fingerprint: fingerprint_sha256_der(&key_spki),
            valid_from: parsed.not_before,
            valid_until: parsed.not_after,
            leaves: Mutex::new(HashMap::new()),
        }))
    }

    /// Create a new root CA and write it to `dir`, replacing any leftovers.
    fn generate(dir: &Path) -> Result<Self, CaError> {
        let private = RsaPrivateKey::new(&mut OsRng, RSA_KEY_BITS)
            .map_err(|error| CaError::Crypto(error.to_string()))?;
        let key_pair = key_pair_from_private(&private)?;
        let key_pem = private
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(|error| CaError::Crypto(error.to_string()))?
            .to_string();

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = {
            let mut name = DistinguishedName::new();
            name.push(DnType::CommonName, CA_COMMON_NAME);
            name.push(DnType::OrganizationName, CA_ORGANIZATION);
            name
        };
        // One day back, like a leaf: the CA must start no later than the leaf
        // it signs, and a clock that is behind must not reject the root either.
        let ca_not_before = now - Duration::days(CA_NOT_VALID_BEFORE_DAYS);
        let ca_not_after = now + Duration::days(CA_VALIDITY_DAYS);
        params.not_before = ca_not_before;
        params.not_after = ca_not_after;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.serial_number = Some(random_serial());
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(key_id_of(&private_spki(&private)));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];

        let certificate = params
            .self_signed(&key_pair)
            .map_err(|error| CaError::Certificate(error.to_string()))?;
        let cert_der = certificate.der().to_vec();
        let cert_pem = certificate.pem();
        let parsed =
            parse_certificate(&cert_der).map_err(|reason| CaError::CorruptCertificate {
                path: dir.join(CA_CERT_FILE),
                reason,
            })?;

        fleasion_core::flog!(info, Cert, "New CA certificate:");
        for line in describe_certificate(&cert_der) {
            fleasion_core::flog!(info, Cert, "  {line}");
        }

        let key_path = dir.join(CA_KEY_FILE);
        let cert_path = dir.join(CA_CERT_FILE);
        let ca_fingerprint_value = fingerprint_sha256_der(&cert_der);
        write_private_key(&key_path, key_pem.as_bytes())?;
        fs::write(&cert_path, cert_pem.as_bytes())
            .map_err(|error| CaError::io(&cert_path, error))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            cert_pem,
            cert_der,
            subject: parsed.subject,
            key_id: parsed.key_id,
            public_key: private.to_public_key(),
            issuer: certificate,
            key_pair,
            generated: true,
            fingerprint: ca_fingerprint_value,
            ca_public_key_fingerprint: fingerprint_sha256_der(&parsed.spki_der),
            signing_key_fingerprint: fingerprint_sha256_der(&private_spki(&private)),
            valid_from: ca_not_before.unix_timestamp(),
            valid_until: ca_not_after.unix_timestamp(),
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Load a cached leaf when every reuse rule still holds.
    fn load_leaf(
        &self,
        host: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Option<HostCertificate>, CaError> {
        if !cert_path.exists() || !key_path.exists() {
            return Ok(None);
        }
        let (Ok(cert_pem), Ok(key_pem)) =
            (fs::read_to_string(cert_path), fs::read_to_string(key_path))
        else {
            return Ok(None);
        };
        let Ok(cert_der) = decode_pem(&cert_pem) else {
            return Ok(None);
        };
        let Ok(private) = load_private_key(&key_pem, key_path) else {
            return Ok(None);
        };
        let Ok(parsed) = parse_certificate(&cert_der) else {
            return Ok(None);
        };

        let covers_host = parsed.covers_host(host);
        let matching_key = parsed.spki_der == private_spki(&private);
        // The issuer fingerprint written next to the pair is what makes a cache
        // hit safe: a leaf signed by another CA is rejected here even before the
        // signature check below
        let stored_issuer = fs::read_to_string(issuer_sidecar_path(cert_path))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
        let issuer_matches = stored_issuer.eq_ignore_ascii_case(&self.fingerprint);
        let fresh = has_enough_validity(parsed.not_after, LEAF_MIN_REMAINING_DAYS);
        let currently_valid = parsed.not_before <= current_unix_timestamp();
        let signed_by_us = parsed.issuer == self.subject
            && !parsed.key_id.is_empty()
            && !parsed.authority_key_id.is_empty()
            && parsed.authority_key_id == self.key_id
            && parsed.rsa_sha256
            && parsed.server_auth
            && self.verify_signature(&parsed.tbs, &parsed.signature);

        if !(covers_host
            && matching_key
            && fresh
            && currently_valid
            && signed_by_us
            && issuer_matches
            && parsed.covers_common_name(host))
        {
            if !issuer_matches {
                let stored = if stored_issuer.is_empty() {
                    "missing".to_owned()
                } else {
                    stored_issuer.clone()
                };
                fleasion_core::flog!(
                    warn,
                    Cert,
                    "Cached leaf for {host} was issued by {stored}, not by the loaded CA {}; regenerating it",
                    self.fingerprint
                );
            }
            return Ok(None);
        }

        fleasion_core::flog!(
            debug,
            Cert,
            "Reusing the cached leaf certificate for {host}:"
        );
        for line in describe_certificate(&cert_der) {
            fleasion_core::flog!(debug, Cert, "  {line}");
        }
        secure_private_key(key_path);
        Ok(Some(HostCertificate {
            host: host.to_owned(),
            cert_pem,
            key_pem,
            cert_der,
            key_der: private
                .to_pkcs8_der()
                .map_err(|error| CaError::Crypto(error.to_string()))?
                .as_bytes()
                .to_vec(),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            ca_fingerprint: self.fingerprint.clone(),
        }))
    }

    /// Sign a fresh leaf for `host` and persist it.
    fn sign_leaf(
        &self,
        host: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<HostCertificate, CaError> {
        let private = RsaPrivateKey::new(&mut OsRng, RSA_KEY_BITS)
            .map_err(|error| CaError::Crypto(error.to_string()))?;
        let key_pair = key_pair_from_private(&private)?;
        let key_pem = private
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(|error| CaError::Crypto(error.to_string()))?
            .to_string();

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = {
            let mut name = DistinguishedName::new();
            name.push(DnType::CommonName, host);
            name
        };
        // One day back so a slow client clock accepts a fresh leaf, and a span
        // of 397 days so the platform's 398-day limit is never reached. Both
        // ends are clamped to the CA's own window: a leaf that starts before
        // its issuer or outlives it is rejected by strict validators.
        let desired_start = now - Duration::days(LEAF_NOT_VALID_BEFORE_DAYS);
        let not_before = if desired_start.unix_timestamp() < self.valid_from {
            OffsetDateTime::from_unix_timestamp(self.valid_from).unwrap_or(desired_start)
        } else {
            desired_start
        };
        let desired_end = not_before + Duration::days(LEAF_CERT_VALIDITY_DAYS);
        let not_after = if desired_end.unix_timestamp() > self.valid_until {
            OffsetDateTime::from_unix_timestamp(self.valid_until).unwrap_or(desired_end)
        } else {
            desired_end
        };
        if not_after <= not_before {
            return Err(CaError::Certificate(format!(
                "CA {} expires at {} and cannot issue a leaf for {host}",
                self.fingerprint, self.valid_until
            )));
        }
        fleasion_core::flog!(
            debug,
            Cert,
            "Leaf window for {host}: {} to {} UTC, inside CA {} to {} UTC",
            not_before.unix_timestamp(),
            not_after.unix_timestamp(),
            self.valid_from,
            self.valid_until
        );
        params.not_before = not_before;
        params.not_after = not_after;
        // `ExplicitNoCa` makes rcgen emit `basicConstraints: CA=false` plus a
        // subject key identifier, matching the Python leaf certificates.
        params.is_ca = IsCa::ExplicitNoCa;
        params.serial_number = Some(random_serial());
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(key_id_of(&private_spki(&private)));
        params.use_authority_key_identifier_extension = true;
        params.subject_alt_names = vec![san_for_host(host)?];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let certificate = params
            .signed_by(&key_pair, &self.issuer, &self.key_pair)
            .map_err(|error| CaError::Certificate(error.to_string()))?;
        let cert_der = certificate.der().to_vec();
        let cert_pem = certificate.pem();
        let parsed =
            parse_certificate(&cert_der).map_err(|reason| CaError::CorruptCertificate {
                path: cert_path.to_path_buf(),
                reason,
            })?;
        // Never serve a leaf this CA did not sign: a stale signer is exactly
        // what a client reports as BadSignature
        let authority_matches = parsed.authority_key_id == self.key_id;
        if !authority_matches || !self.verify_signature(&parsed.tbs, &parsed.signature) {
            return Err(CaError::Certificate(format!(
                "the new leaf for {host} does not verify against CA {} (authority key identifier {}, signature {})",
                self.fingerprint,
                if authority_matches { "ok" } else { "mismatch" },
                if authority_matches { "invalid" } else { "unchecked" }
            )));
        }

        fleasion_core::flog!(info, Cert, "New leaf certificate for {host}:");
        for line in describe_certificate(&cert_der) {
            fleasion_core::flog!(info, Cert, "  {line}");
        }

        write_private_key(key_path, key_pem.as_bytes())?;
        fs::write(cert_path, cert_pem.as_bytes()).map_err(|error| CaError::io(cert_path, error))?;
        let issuer_path = issuer_sidecar_path(cert_path);
        fs::write(&issuer_path, format!("{}\n", self.fingerprint))
            .map_err(|error| CaError::io(&issuer_path, error))?;
        fleasion_core::flog!(
            info,
            Cert,
            "Leaf for {host} verified against CA {} (issuer fingerprint recorded)",
            self.fingerprint
        );

        Ok(HostCertificate {
            host: host.to_owned(),
            cert_pem,
            key_pem,
            cert_der,
            key_der: private
                .to_pkcs8_der()
                .map_err(|error| CaError::Crypto(error.to_string()))?
                .as_bytes()
                .to_vec(),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            ca_fingerprint: self.fingerprint.clone(),
        })
    }

    /// Verify a leaf signature with this CA's RSA public key.
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = RsaSignature::try_from(signature) else {
            return false;
        };
        RsaVerifyingKey::<Sha256>::new(self.public_key.clone())
            .verify(message, &signature)
            .is_ok()
    }
}

/// File holding the SHA-256 of the CA that signed a cached leaf.
fn issuer_sidecar_path(cert_path: &Path) -> PathBuf {
    let mut path = cert_path.as_os_str().to_owned();
    path.push(".issuer");
    PathBuf::from(path)
}

/// Signing key handed to `rcgen`; keeps every RSA private key inside `rsa`.
///
/// `rcgen` hands the DER-encoded `tbsCertificate` to [`RemoteKeyPair::sign`]
/// and expects the raw signature back, so this is a plain PKCS#1 v1.5
/// SHA-256 signature — the same bytes `cryptography`'s `.sign(key, SHA256())`
/// produces for Python's RSA leaves.
struct RsaSigner {
    signing_key: RsaSigningKey<Sha256>,
    /// `RSAPublicKey` DER, the raw key bits an X.509 SubjectPublicKeyInfo wraps.
    public_key_der: Vec<u8>,
}

impl RsaSigner {
    fn new(private: &RsaPrivateKey) -> Self {
        Self {
            signing_key: RsaSigningKey::<Sha256>::new(private.clone()),
            public_key_der: private
                .to_public_key()
                .to_pkcs1_der()
                .map(|der| der.as_bytes().to_vec())
                .unwrap_or_default(),
        }
    }
}

impl RemoteKeyPair for RsaSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key_der
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing_key.sign(msg).to_vec())
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

/// Subject key identifier: SHA-1 of the DER-encoded SubjectPublicKeyInfo, the
/// exact input Python's `x509.SubjectKeyIdentifier.from_public_key` and
/// OpenSSL's `X509V3_EXT_SKID` use.
fn key_id_of(spki_der: &[u8]) -> Vec<u8> {
    Sha1::digest(spki_der).to_vec()
}

/// Upper-case hex SHA-256 fingerprint of a DER certificate.
#[must_use]
pub fn fingerprint_sha256_der(der: &[u8]) -> String {
    use sha2::Digest as _;
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// Positive 63-bit random serial, matching `x509.random_serial_number()`.
fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[7] = 1;
    }
    SerialNumber::from(bytes.to_vec())
}

fn key_pair_from_private(private: &RsaPrivateKey) -> Result<KeyPair, CaError> {
    KeyPair::from_remote(Box::new(RsaSigner::new(private)))
        .map_err(|error| CaError::Certificate(error.to_string()))
}

/// Load one of our own PKCS#1 (`RSA PRIVATE KEY`) keys.
///
/// PKCS#8 is accepted as a fallback so a key written by an older build still
/// loads instead of forcing a needless regeneration.
fn load_private_key(pem: &str, path: &Path) -> Result<RsaPrivateKey, CaError> {
    if let Ok(private) = RsaPrivateKey::from_pkcs1_pem(pem) {
        return Ok(private);
    }
    RsaPrivateKey::from_pkcs8_pem(pem).map_err(|error| CaError::CorruptKey {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })
}

/// Rebuild the signing issuer from a stored CA certificate.
///
/// `rcgen` only issues leaves from a `Certificate`, and it cannot rebuild one
/// from DER without its `x509-parser` feature, which would pull a C crypto
/// backend in through `ring`. The reconstruction below reuses the stored
/// subject, validity and key identifier, then checks that the rebuilt subject
/// matches the file exactly; a CA that cannot be reproduced faithfully is
/// treated as stale and regenerated.
fn issuer_from_der(der: &[u8], key_pair: &KeyPair, key_id: &[u8]) -> Result<Certificate, CaError> {
    let (_, stored) =
        X509Certificate::from_der(der).map_err(|error| CaError::Certificate(error.to_string()))?;

    let mut name = DistinguishedName::new();
    if let Some(common_name) = stored
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
    {
        name.push(DnType::CommonName, common_name);
    }
    if let Some(organization) = stored
        .subject()
        .iter_organization()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
    {
        name.push(DnType::OrganizationName, organization);
    }

    let mut params = CertificateParams::default();
    params.distinguished_name = name;
    params.not_before =
        OffsetDateTime::from_unix_timestamp(stored.validity().not_before.timestamp())
            .map_err(|error| CaError::Certificate(error.to_string()))?;
    params.not_after = OffsetDateTime::from_unix_timestamp(stored.validity().not_after.timestamp())
        .map_err(|error| CaError::Certificate(error.to_string()))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.serial_number = Some(random_serial());
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_id.to_vec());

    let issuer = params
        .self_signed(key_pair)
        .map_err(|error| CaError::Certificate(error.to_string()))?;

    let (_, rebuilt) = X509Certificate::from_der(issuer.der())
        .map_err(|error| CaError::Certificate(error.to_string()))?;
    if rebuilt.subject().to_string() != stored.subject().to_string() {
        return Err(CaError::Certificate(
            "stored CA subject cannot be reproduced".to_owned(),
        ));
    }
    Ok(issuer)
}

/// DER SubjectPublicKeyInfo of an RSA public key.
fn public_key_spki(public: &RsaPublicKey) -> Vec<u8> {
    public
        .to_public_key_der()
        .map(|document| document.as_bytes().to_vec())
        .unwrap_or_default()
}

/// DER SubjectPublicKeyInfo of an RSA private key's public half.
fn private_spki(private: &RsaPrivateKey) -> Vec<u8> {
    public_key_spki(&private.to_public_key())
}

/// Facts about a certificate needed for reuse checks.
struct ParsedCertificate {
    subject: String,
    issuer: String,
    not_before: i64,
    not_after: i64,
    /// DER SubjectPublicKeyInfo, compared against the private key's public half.
    spki_der: Vec<u8>,
    key_id: Vec<u8>,
    authority_key_id: Vec<u8>,
    dns_names: Vec<String>,
    ip_addresses: Vec<String>,
    common_names: Vec<String>,
    server_auth: bool,
    /// `sha256WithRSAEncryption`, the only signature algorithm Python emits.
    rsa_sha256: bool,
    tbs: Vec<u8>,
    signature: Vec<u8>,
}

impl ParsedCertificate {
    fn covers_host(&self, host: &str) -> bool {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            self.ip_addresses
                .iter()
                .any(|entry| *entry == ip.to_string())
        } else {
            self.dns_names
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(host))
        }
    }

    fn covers_common_name(&self, host: &str) -> bool {
        self.common_names
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(host))
    }
}

fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|error| error.to_string())?;

    let mut common_names = Vec::new();
    for attribute in cert.subject().iter_common_name() {
        if let Ok(value) = attribute.as_str() {
            common_names.push(value.to_owned());
        }
    }

    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Ok(Some(extension)) = cert.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(name) => dns_names.push((*name).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Some(address) = format_ip(bytes) {
                        ip_addresses.push(address);
                    }
                }
                _ => {}
            }
        }
    }

    let mut key_id = Vec::new();
    let mut authority_key_id = Vec::new();
    let mut server_auth = false;
    for extension in cert.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(identifier) => {
                key_id = identifier.0.iter().copied().collect();
            }
            ParsedExtension::AuthorityKeyIdentifier(identifier) => {
                if let Some(bytes) = &identifier.key_identifier {
                    authority_key_id = bytes.0.to_vec();
                }
            }
            ParsedExtension::ExtendedKeyUsage(usage) => server_auth = usage.server_auth,
            _ => {}
        }
    }

    let signature = cert.signature_value.data.to_vec();
    let rsa_sha256 = cert.signature_algorithm.algorithm.to_id_string() == "1.2.840.113549.1.1.11";

    Ok(ParsedCertificate {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        spki_der: cert.public_key().raw.to_vec(),
        key_id,
        authority_key_id,
        dns_names,
        ip_addresses,
        common_names,
        server_auth,
        rsa_sha256,
        tbs: cert.tbs_certificate.as_ref().to_vec(),
        signature,
    })
}

/// Every field and extension of a DER certificate, one line each.
///
/// Used when a CA or leaf is created and by the CA audit, so a pasted log shows
/// exactly what a client is asked to trust: `basicConstraints` with its
/// criticality, `keyUsage`, `extendedKeyUsage`, the subject and authority key
/// identifiers, `subjectAltName`, the signature algorithm, key size, serial
/// number and validity.
#[must_use]
pub fn describe_certificate(der: &[u8]) -> Vec<String> {
    let (_, cert) = match X509Certificate::from_der(der) {
        Ok(parsed) => parsed,
        Err(error) => return vec![format!("certificate: unreadable DER ({error})")],
    };
    let algorithm_oid = cert.signature_algorithm.algorithm.to_id_string();
    let key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let key_bits =
        RsaPublicKey::from_public_key_der(&cert.public_key().raw).map_or(0, |key| key.n().bits());
    let public_key = if key_bits > 0 {
        format!("RSA {key_bits} bits")
    } else {
        format!("OID {key_oid} (key size unreadable)")
    };
    let not_before = cert.validity().not_before;
    let not_after = cert.validity().not_after;
    let span_days = (not_after.timestamp() - not_before.timestamp()).div_euclid(86_400);

    let mut lines = vec![
        format!("subject: {}", cert.subject()),
        format!("issuer: {}", cert.issuer()),
        format!("serial: 0x{}", hex_plain(cert.raw_serial())),
        format!(
            "signature algorithm: {} ({algorithm_oid})",
            signature_algorithm_name(&algorithm_oid)
        ),
        format!("public key: {public_key}"),
        format!(
            "validity: {not_before} to {not_after} UTC ({span_days} days, unix {}..{})",
            not_before.timestamp(),
            not_after.timestamp()
        ),
        format!("extensions: {}", cert.extensions().len()),
    ];
    for extension in cert.extensions() {
        lines.push(format!(
            "  {} {}: {}",
            extension.oid.to_id_string(),
            if extension.critical {
                "critical"
            } else {
                "non-critical"
            },
            describe_extension(extension.parsed_extension())
        ));
    }
    lines
}

/// One X.509 extension written the way RFC 5280 spells its fields.
fn describe_extension(extension: &ParsedExtension<'_>) -> String {
    match extension {
        ParsedExtension::BasicConstraints(basic) => match basic.path_len_constraint {
            Some(length) => format!("CA:{} pathLen:{length}", yes_no(basic.ca)),
            None => format!("CA:{}", yes_no(basic.ca)),
        },
        ParsedExtension::KeyUsage(usage) => {
            let mut set = Vec::new();
            for (enabled, name) in [
                (usage.digital_signature(), "digitalSignature"),
                (usage.non_repudiation(), "nonRepudiation"),
                (usage.key_encipherment(), "keyEncipherment"),
                (usage.data_encipherment(), "dataEncipherment"),
                (usage.key_agreement(), "keyAgreement"),
                (usage.key_cert_sign(), "keyCertSign"),
                (usage.crl_sign(), "cRLSign"),
                (usage.encipher_only(), "encipherOnly"),
                (usage.decipher_only(), "decipherOnly"),
            ] {
                if enabled {
                    set.push(name);
                }
            }
            if set.is_empty() {
                "none".to_owned()
            } else {
                set.join(", ")
            }
        }
        ParsedExtension::ExtendedKeyUsage(usage) => {
            let mut set = Vec::new();
            for (enabled, name) in [
                (usage.any, "anyExtendedKeyUsage"),
                (usage.server_auth, "serverAuth"),
                (usage.client_auth, "clientAuth"),
                (usage.code_signing, "codeSigning"),
                (usage.email_protection, "emailProtection"),
                (usage.time_stamping, "timeStamping"),
                (usage.ocsp_signing, "OCSPSigning"),
            ] {
                if enabled {
                    set.push(name.to_owned());
                }
            }
            for oid in &usage.other {
                set.push(oid.to_id_string());
            }
            if set.is_empty() {
                "none".to_owned()
            } else {
                set.join(", ")
            }
        }
        ParsedExtension::SubjectKeyIdentifier(identifier) => hex_colon(identifier.0),
        ParsedExtension::AuthorityKeyIdentifier(identifier) => {
            let mut parts = Vec::new();
            if let Some(key) = &identifier.key_identifier {
                parts.push(format!("keyIdentifier {}", hex_colon(key.0)));
            }
            if let Some(issuer) = &identifier.authority_cert_issuer {
                let names: Vec<String> = issuer.iter().map(describe_general_name).collect();
                parts.push(format!("authorityCertIssuer {}", names.join(", ")));
            }
            if let Some(serial) = identifier.authority_cert_serial {
                parts.push(format!("authorityCertSerial 0x{}", hex_plain(serial)));
            }
            if parts.is_empty() {
                "empty".to_owned()
            } else {
                parts.join(", ")
            }
        }
        ParsedExtension::SubjectAlternativeName(names) => {
            let rendered: Vec<String> = names
                .general_names
                .iter()
                .map(describe_general_name)
                .collect();
            if rendered.is_empty() {
                "empty".to_owned()
            } else {
                rendered.join(", ")
            }
        }
        ParsedExtension::UnsupportedExtension { oid } => {
            format!("unsupported extension {}", oid.to_id_string())
        }
        ParsedExtension::ParseError { error } => format!("could not be parsed: {error:?}"),
        other => format!("{other:?}"),
    }
}

/// One `GeneralName` as `DNS:host` or `IP:1.2.3.4`.
fn describe_general_name(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(value) => format!("DNS:{value}"),
        GeneralName::IPAddress(bytes) => format_ip(bytes).map_or_else(
            || format!("IP:{bytes:02X?}"),
            |address| format!("IP:{address}"),
        ),
        GeneralName::RFC822Name(value) => format!("email:{value}"),
        GeneralName::URI(value) => format!("URI:{value}"),
        GeneralName::DirectoryName(value) => format!("dirname:{value}"),
        GeneralName::RegisteredID(oid) => format!("registeredID:{}", oid.to_id_string()),
        GeneralName::OtherName(oid, _) => format!("otherName:{}", oid.to_id_string()),
        GeneralName::X400Address(_) => "x400Address".to_owned(),
        GeneralName::EDIPartyName(_) => "ediPartyName".to_owned(),
    }
}

/// Name of a signature algorithm OID, in the spelling `openssl x509 -text` uses.
fn signature_algorithm_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        _ => "unknown signature algorithm",
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "TRUE"
    } else {
        "FALSE"
    }
}

/// `AB:CD:EF`, the form key identifiers are printed in.
fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// `ABCDEF`, the form a serial number is printed in.
fn hex_plain(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn format_ip(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(std::net::Ipv6Addr::from(octets).to_string())
        }
        _ => None,
    }
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn has_enough_validity(not_after: i64, minimum_days: i64) -> bool {
    let now = current_unix_timestamp();
    now <= not_after && not_after - now > minimum_days * 86_400
}

/// Normalise a hostname the way Python's `_normalise_hosts` does, while
/// rejecting anything that could leave the CA directory.
fn normalise_host(host: &str) -> Result<String, CaError> {
    let trimmed = host.trim().to_lowercase();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains(':')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(CaError::InvalidHost(host.to_owned()));
    }
    Ok(trimmed)
}

fn safe_cert_stem(host: &str) -> String {
    host.replace('*', "_wildcard_")
}

fn san_for_host(host: &str) -> Result<SanType, CaError> {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(SanType::IpAddress(ip)),
        Err(_) => {
            let name = rcgen::Ia5String::try_from(host.to_owned())
                .map_err(|error| CaError::Certificate(error.to_string()))?;
            Ok(SanType::DnsName(name))
        }
    }
}

/// Read the DER payload out of a single PEM block.
fn decode_pem(text: &str) -> Result<Vec<u8>, String> {
    let (_, pem) = parse_x509_pem(text.as_bytes()).map_err(|error| error.to_string())?;
    Ok(pem.contents)
}

fn secure_private_key(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.exists() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Write a private key owner-only, without a world-readable window.
fn write_private_key(path: &Path, data: &[u8]) -> Result<(), CaError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| CaError::io(path, error))?;
    file.write_all(data)
        .map_err(|error| CaError::io(path, error))?;
    secure_private_key(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw serial number bytes of a DER certificate.
    fn raw_serial(der: &[u8]) -> Vec<u8> {
        let (_, cert) = X509Certificate::from_der(der).expect("certificate parses");
        cert.raw_serial().to_vec()
    }

    fn open_ca(dir: &Path) -> CertificateAuthority {
        CertificateAuthority::ensure(dir).expect("certificate authority")
    }

    fn parsed(cert: &HostCertificate) -> ParsedCertificate {
        parse_certificate(cert.certificate_der()).expect("parsed certificate")
    }

    fn verify_with_ca(ca: &CertificateAuthority, cert: &HostCertificate) {
        let leaf = parsed(cert);
        assert!(leaf.rsa_sha256, "leaves must use sha256WithRSAEncryption");
        let ca_parsed = parse_certificate(ca.certificate_der()).expect("CA parses");
        let public = RsaPublicKey::from_public_key_der(&ca_parsed.spki_der).expect("CA key");
        let signature = RsaSignature::try_from(leaf.signature.as_slice()).expect("signature");
        RsaVerifyingKey::<Sha256>::new(public)
            .verify(&leaf.tbs, &signature)
            .expect("leaf is signed by the CA");
    }

    #[test]
    fn ca_is_generated_once_and_reused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = open_ca(dir.path());
        assert!(first.certificate_path().exists());
        assert!(first.private_key_path().exists());

        let pem = first.certificate_pem().to_owned();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));

        let second = open_ca(dir.path());
        assert_eq!(second.certificate_pem(), pem, "existing CA must be reused");
    }

    #[test]
    fn ca_has_python_shape_and_extension_set() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let (_, cert) =
            X509Certificate::from_der(ca.certificate_der()).expect("CA certificate parses");

        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attribute| attribute.as_str().ok())
            .unwrap_or_default();
        assert_eq!(cn, CA_COMMON_NAME);
        let org = cert
            .subject()
            .iter_organization()
            .next()
            .and_then(|attribute| attribute.as_str().ok())
            .unwrap_or_default();
        assert_eq!(org, CA_ORGANIZATION);

        assert!(cert.is_ca(), "root certificate must be a CA");
        assert!(!parse_certificate(ca.certificate_der())
            .expect("parsed CA")
            .key_id
            .is_empty());

        let remaining = cert.validity().not_after.timestamp()
            - SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_secs() as i64;
        let days = remaining / 86_400;
        assert!(
            (CA_VALIDITY_DAYS - 2..=CA_VALIDITY_DAYS).contains(&days),
            "unexpected lifetime: {days} days"
        );
    }

    #[test]
    fn ca_key_is_owner_only() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().expect("temp dir");
            let ca = open_ca(dir.path());
            let mode = fs::metadata(ca.private_key_path())
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn leaf_covers_dns_ip_and_wildcard_hosts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());

        let dns = ca
            .leaf_for_host("AssetDelivery.Roblox.com")
            .expect("dns leaf");
        let dns_parsed = parsed(&dns);
        assert_eq!(dns.host(), "assetdelivery.roblox.com");
        assert!(dns_parsed.covers_host("assetdelivery.roblox.com"));
        assert!(dns_parsed.covers_common_name("assetdelivery.roblox.com"));
        assert!(dns_parsed.rsa_sha256);
        assert_eq!(dns_parsed.authority_key_id, ca.key_id);
        verify_with_ca(&ca, &dns);

        let ip = ca.leaf_for_host("127.0.0.1").expect("ip leaf");
        assert!(parsed(&ip).covers_host("127.0.0.1"));
        assert!(ip.certificate_path().ends_with("127.0.0.1.crt"));

        let wildcard = ca.leaf_for_host("*.rbxcdn.com").expect("wildcard leaf");
        assert!(wildcard
            .certificate_path()
            .ends_with("_wildcard_.rbxcdn.com.crt"));
        assert!(parsed(&wildcard).covers_host("*.rbxcdn.com"));
    }

    #[test]
    fn leaf_has_sans_valid_dates_and_server_auth() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64;

        for host in ["assetdelivery.roblox.com", "apis.roblox.com"] {
            let leaf = ca.leaf_for_host(host).expect("dns leaf");
            let parsed = parsed(&leaf);
            assert!(parsed.not_before <= now, "{host} is not valid yet");
            // `now` is read before the leaf is signed, so a few seconds of key
            // generation show up here
            let backdated = now - parsed.not_before;
            assert!(
                (86_400 - 10..=86_400 + 60).contains(&backdated),
                "{host} must start one day in the past, not {backdated} s"
            );
            assert!(parsed.not_after > now, "{host} is already expired");
            let span = (parsed.not_after - parsed.not_before).div_euclid(86_400);
            assert_eq!(
                span, LEAF_CERT_VALIDITY_DAYS,
                "{host} has an unexpected validity span"
            );
            assert!(span <= 397, "{host} exceeds the 397-day limit");
            let ahead = (parsed.not_after - now).div_euclid(86_400);
            assert!(
                (394..=396).contains(&ahead),
                "{host} expires in {ahead} days"
            );
            assert_eq!(parsed.dns_names, vec![host.to_owned()]);
            assert!(parsed.ip_addresses.is_empty());
            assert!(parsed.server_auth, "{host} is missing serverAuth");
        }

        let ip = ca.leaf_for_host("127.0.0.1").expect("ip leaf");
        let ip_parsed = parsed(&ip);
        assert!(ip_parsed.dns_names.is_empty());
        assert_eq!(ip_parsed.ip_addresses, vec!["127.0.0.1"]);
        assert!(ip_parsed.server_auth);

        let wildcard = ca.leaf_for_host("*.rbxcdn.com").expect("wildcard leaf");
        let wildcard_parsed = parsed(&wildcard);
        assert_eq!(wildcard_parsed.dns_names, vec!["*.rbxcdn.com"]);
        assert!(wildcard_parsed.server_auth);
    }

    #[test]
    fn leaf_validity_sits_inside_the_ca_window() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let now = current_unix_timestamp();
        let ca_parsed = parse_certificate(ca.certificate_der()).expect("CA parses");
        let ca_backdate = now - ca_parsed.not_before;
        assert!(
            (86_400 - 10..=86_400 + 60).contains(&ca_backdate),
            "the CA must start one day in the past, not {ca_backdate} s"
        );
        assert_eq!(ca.valid_from(), ca_parsed.not_before);
        assert_eq!(ca.valid_until(), ca_parsed.not_after);
        for host in ["apis.roblox.com", "127.0.0.1"] {
            let leaf = parsed(&ca.leaf_for_host(host).expect("leaf"));
            assert!(
                leaf.not_before >= ca_parsed.not_before,
                "{host} starts before the CA"
            );
            assert!(
                leaf.not_after <= ca_parsed.not_after,
                "{host} outlives the CA"
            );
        }
    }

    #[test]
    fn leaf_is_reused_from_memory_and_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let first = ca.leaf_for_host("assetdelivery.roblox.com").expect("leaf");
        let first_der = first.certificate_der().to_vec();

        let again = ca.leaf_for_host("assetdelivery.roblox.com").expect("leaf");
        assert_eq!(again.certificate_der(), first_der.as_slice());

        // A new manager (as after a restart) reuses the files on disk.
        let reopened = open_ca(dir.path());
        let cached = reopened
            .leaf_for_host("assetdelivery.roblox.com")
            .expect("cached leaf");
        assert_eq!(cached.certificate_der(), first_der.as_slice());
        assert_eq!(cached.private_key_pem(), first.private_key_pem());
    }

    #[test]
    fn leaf_is_replaced_when_the_ca_changes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first_ca = open_ca(dir.path());
        let old_leaf = first_ca.leaf_for_host("apis.roblox.com").expect("leaf");
        let old_der = old_leaf.certificate_der().to_vec();

        // Force a new CA, keeping the old leaf files behind.
        fs::remove_file(first_ca.certificate_path()).expect("remove cert");
        fs::remove_file(first_ca.private_key_path()).expect("remove key");
        let new_ca = open_ca(dir.path());
        assert_ne!(new_ca.certificate_der(), first_ca.certificate_der());

        let new_leaf = new_ca.leaf_for_host("apis.roblox.com").expect("leaf");
        assert_ne!(
            new_leaf.certificate_der(),
            old_der.as_slice(),
            "a leaf from the previous CA must not be reused"
        );
        verify_with_ca(&new_ca, &new_leaf);
    }

    #[test]
    fn corrupt_ca_files_are_replaced() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::create_dir_all(dir.path()).expect("dir");
        fs::write(dir.path().join(CA_CERT_FILE), "not a certificate").expect("seed cert");
        fs::write(dir.path().join(CA_KEY_FILE), "not a key").expect("seed key");

        let ca = open_ca(dir.path());
        let (_, cert) =
            X509Certificate::from_der(ca.certificate_der()).expect("regenerated certificate");
        assert!(cert.is_ca());
    }

    #[test]
    fn stale_leaf_is_signed_again() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let path = ca.dir().join("thumbnails.roblox.com.crt");
        ca.leaf_for_host("thumbnails.roblox.com").expect("leaf");

        // A truncated file is not reusable, so the next start re-signs it.
        fs::write(&path, "-----BEGIN CERTIFICATE-----\n").expect("truncate");
        let reopened = open_ca(dir.path());
        let leaf = reopened
            .leaf_for_host("thumbnails.roblox.com")
            .expect("regenerated leaf");
        verify_with_ca(&reopened, &leaf);
        assert!(fs::read_to_string(&path)
            .expect("read")
            .contains("END CERTIFICATE"));
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        for host in ["", "   ", "../escape", "a/b", "host:443", ".."] {
            assert!(
                matches!(ca.leaf_for_host(host), Err(CaError::InvalidHost(_))),
                "expected {host:?} to be rejected"
            );
        }
    }

    #[test]
    fn pem_round_trips_and_der_matches() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        assert_eq!(
            decode_pem(&ca.certificate_pem()).expect("pem"),
            ca.certificate_der()
        );
        assert!(ca.certificate_pem().ends_with('\n'));

        let leaf = ca.leaf_for_host("gamejoin.roblox.com").expect("leaf");
        assert_eq!(
            decode_pem(&leaf.certificate_pem()).expect("pem"),
            leaf.certificate_der()
        );
        assert!(!leaf.private_key_der().is_empty());
        assert!(
            leaf.private_key_pem()
                .starts_with("-----BEGIN RSA PRIVATE KEY-----"),
            "leaves must be stored the way Python stores them"
        );
        assert!(fs::read_to_string(ca.private_key_path())
            .expect("CA key")
            .starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    }

    #[test]
    fn keys_and_signatures_match_the_python_shape() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());

        let ca_parsed = parse_certificate(ca.certificate_der()).expect("CA parses");
        let ca_public = RsaPublicKey::from_public_key_der(&ca_parsed.spki_der).expect("CA key");
        assert_eq!(ca_public.n().bits(), RSA_KEY_BITS, "CA must be RSA-2048");

        let leaf = ca.leaf_for_host("clientsettings.roblox.com").expect("leaf");
        let leaf_parsed = parsed(&leaf);
        let leaf_public =
            RsaPublicKey::from_public_key_der(&leaf_parsed.spki_der).expect("leaf key");
        assert_eq!(
            leaf_public.n().bits(),
            RSA_KEY_BITS,
            "leaf must be RSA-2048"
        );
        assert_eq!(
            leaf_public.e().to_bytes_be(),
            vec![0x01, 0x00, 0x01],
            "leaves must use e=65537"
        );
        // The subject key identifier is SHA-1 over the DER SubjectPublicKeyInfo,
        // exactly as `x509.SubjectKeyIdentifier.from_public_key` computes it.
        assert_eq!(leaf_parsed.key_id, key_id_of(&leaf_parsed.spki_der));
        assert_eq!(leaf_parsed.authority_key_id, ca_parsed.key_id);
    }

    /// `(OID, critical)` for every extension, so criticality can be compared
    /// with Python's `cryptography` builder flags.
    fn extension_criticalities(der: &[u8]) -> Vec<(String, bool)> {
        let (_, cert) = X509Certificate::from_der(der).expect("certificate parses");
        cert.extensions()
            .iter()
            .map(|extension| (extension.oid.to_id_string(), extension.critical))
            .collect()
    }

    #[test]
    fn extensions_match_the_python_criticality() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());

        let ca_extensions = extension_criticalities(ca.certificate_der());
        assert!(
            ca_extensions.contains(&("2.5.29.19".to_owned(), true)),
            "CA basicConstraints must be critical: {ca_extensions:?}"
        );
        assert!(
            ca_extensions.contains(&("2.5.29.15".to_owned(), true)),
            "CA keyUsage must be critical: {ca_extensions:?}"
        );
        assert!(
            ca_extensions.contains(&("2.5.29.14".to_owned(), false)),
            "CA subjectKeyIdentifier must not be critical: {ca_extensions:?}"
        );
        let (_, ca_parsed) = X509Certificate::from_der(ca.certificate_der()).expect("CA parses");
        let ca_usage = ca_parsed
            .key_usage()
            .expect("CA key usage")
            .expect("present");
        assert!(ca_usage.value.key_cert_sign(), "CA must be allowed to sign");

        let leaf = ca.leaf_for_host("clientsettings.roblox.com").expect("leaf");
        let leaf_extensions = extension_criticalities(leaf.certificate_der());
        assert!(
            leaf_extensions.contains(&("2.5.29.19".to_owned(), true)),
            "leaf basicConstraints must be critical: {leaf_extensions:?}"
        );
        assert!(
            leaf_extensions.contains(&("2.5.29.15".to_owned(), true)),
            "leaf keyUsage must be critical: {leaf_extensions:?}"
        );
        assert!(
            leaf_extensions.contains(&("2.5.29.37".to_owned(), false)),
            "leaf extendedKeyUsage must not be critical: {leaf_extensions:?}"
        );
        assert!(
            leaf_extensions.contains(&("2.5.29.35".to_owned(), false)),
            "leaf authorityKeyIdentifier must not be critical: {leaf_extensions:?}"
        );
        let (_, leaf_parsed) =
            X509Certificate::from_der(leaf.certificate_der()).expect("leaf parses");
        let basic = leaf_parsed
            .basic_constraints()
            .expect("query")
            .expect("present");
        assert!(!basic.value.ca, "leaf must not be a CA");
        let usage = leaf_parsed.key_usage().expect("query").expect("present");
        assert!(usage.value.digital_signature() && usage.value.key_encipherment());
        assert!(!usage.value.key_cert_sign());
    }

    #[test]
    fn chain_verifies_with_rustls_using_only_the_bundle_ca() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc as StdArc;

        use rustls::pki_types::{CertificateDer, ServerName};
        use rustls::{ClientConnection, RootCertStore, ServerConnection, StreamOwned};

        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let host = "clientsettings.roblox.com";

        // Simulate Roblox: an upstream bundle with unrelated blocks, then ours
        // appended exactly as `cert_bundle::ensure_ca` would write it.
        let other = open_ca(&dir.path().join("other"));
        let other_leaf = other
            .leaf_for_host("assetdelivery.roblox.com")
            .expect("leaf");
        let bundle = format!("{}{}\n", other_leaf.certificate_pem(), ca.certificate_pem());
        let cacert = dir.path().join("cacert.pem");
        fs::write(&cacert, &bundle).expect("write bundle");

        // Read the bundle back and trust every certificate in it, like Roblox.
        let text = fs::read_to_string(&cacert).expect("read bundle");
        let mut roots = RootCertStore::empty();
        for der in crate::selftest::pem_certificates(&text) {
            roots.add(CertificateDer::from(der)).expect("root parses");
        }
        assert_eq!(roots.len(), 2, "both bundle certificates must be trusted");

        let server_config = crate::tls::server_config(&ca, host).expect("server config");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let connection = ServerConnection::new(server_config).expect("server connection");
            let mut stream = StreamOwned::new(connection, socket);
            let mut buffer = [0u8; 64];
            let _ = stream.read(&mut buffer);
        });

        let mut client_config = ClientConnection::new(
            StdArc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::provider())
                    .with_safe_default_protocol_versions()
                    .expect("versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
            ServerName::try_from(host.to_owned()).expect("name"),
        )
        .expect("client connection");

        let mut socket = TcpStream::connect(addr).expect("connect");
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .ok();
        while client_config.is_handshaking() {
            client_config
                .complete_io(&mut socket)
                .expect("handshake must verify with the bundle CA only");
        }
        let mut stream = StreamOwned::new(client_config, socket);
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: clientsettings.roblox.com\r\n\r\n")
            .expect("request");
        stream.flush().expect("flush");
        server.join().expect("server thread");
    }

    #[test]
    fn certificate_descriptions_list_every_extension() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());

        let ca_text = describe_certificate(ca.certificate_der()).join("\n");
        assert!(
            ca_text.contains("subject: CN=Fleasion Proxy CA, O=Fleasion"),
            "got {ca_text}"
        );
        assert!(
            ca_text
                .contains("signature algorithm: sha256WithRSAEncryption (1.2.840.113549.1.1.11)"),
            "got {ca_text}"
        );
        assert!(
            ca_text.contains("public key: RSA 2048 bits"),
            "got {ca_text}"
        );
        assert!(ca_text.contains("serial: 0x"), "got {ca_text}");
        assert!(
            ca_text.contains("2.5.29.19 critical: CA:TRUE"),
            "got {ca_text}"
        );
        assert!(
            ca_text.contains("2.5.29.15 critical: digitalSignature, keyCertSign, cRLSign"),
            "got {ca_text}"
        );
        assert!(
            ca_text.contains("2.5.29.14 non-critical: "),
            "got {ca_text}"
        );

        let host = "clientsettingscdn.roblox.com";
        let leaf = ca.leaf_for_host(host).expect("leaf");
        let leaf_text = describe_certificate(leaf.certificate_der()).join("\n");
        assert!(
            leaf_text.contains(&format!("subject: CN={host}")),
            "got {leaf_text}"
        );
        assert!(
            leaf_text.contains(&format!("2.5.29.17 non-critical: DNS:{host}")),
            "got {leaf_text}"
        );
        assert!(
            leaf_text.contains("2.5.29.19 critical: CA:FALSE"),
            "got {leaf_text}"
        );
        assert!(
            leaf_text.contains("2.5.29.15 critical: digitalSignature, keyEncipherment"),
            "got {leaf_text}"
        );
        assert!(
            leaf_text.contains("2.5.29.37 non-critical: serverAuth"),
            "got {leaf_text}"
        );
        assert!(
            leaf_text.contains("2.5.29.35 non-critical: keyIdentifier "),
            "got {leaf_text}"
        );
        let ca_key_id = hex_colon(&ca.key_id);
        assert!(
            leaf_text.contains(&ca_key_id),
            "the leaf AKI must equal the CA SKI: {leaf_text}"
        );
    }

    #[test]
    fn the_served_chain_is_the_leaf_followed_by_the_ca() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let leaf = ca.leaf_for_host("apis.roblox.com").expect("leaf");

        let chain = ca.chain_for_leaf(&leaf);
        assert_eq!(chain.len(), 2, "the chain is the leaf plus the CA");
        assert_eq!(chain[0].as_ref(), leaf.certificate_der());
        assert_eq!(chain[1].as_ref(), ca.certificate_der());
    }

    #[test]
    fn serials_are_positive_and_distinct() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let ca_serial = raw_serial(ca.certificate_der());
        assert!(ca_serial[0] & 0x80 == 0, "the CA serial must be positive");
        assert!(
            ca_serial.iter().any(|byte| *byte != 0),
            "the CA serial must not be zero"
        );

        let first = ca.leaf_for_host("apis.roblox.com").expect("leaf");
        let second = ca.leaf_for_host("gamejoin.roblox.com").expect("leaf");
        let first = raw_serial(first.certificate_der());
        let second = raw_serial(second.certificate_der());
        assert!(first[0] & 0x80 == 0, "serial must be positive");
        assert_ne!(first, second, "each leaf needs its own serial");
    }

    #[test]
    fn leaves_from_another_ca_are_deleted_on_the_next_load() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = open_ca(dir.path());
        let old = first
            .leaf_for_host("assetdelivery.roblox.com")
            .expect("leaf");
        let old_cert = old.certificate_path().to_path_buf();
        let old_key = old.private_key_path().to_path_buf();
        let old_der = old.certificate_der().to_vec();
        assert!(old_cert.is_file() && old_key.is_file());

        // Swap only the CA files, as a regenerated CA would leave them
        let replacement = open_ca(&dir.path().join("replacement"));
        fs::copy(replacement.certificate_path(), first.certificate_path()).expect("copy ca.crt");
        fs::copy(replacement.private_key_path(), first.private_key_path()).expect("copy ca.key");

        let reopened = open_ca(dir.path());
        assert!(
            !old_cert.exists(),
            "a stale leaf certificate must be deleted"
        );
        assert!(!old_key.exists(), "a stale leaf key must be deleted");

        let fresh = reopened
            .leaf_for_host("assetdelivery.roblox.com")
            .expect("fresh leaf");
        assert_ne!(fresh.certificate_der(), old_der.as_slice());
        assert_eq!(
            parse_certificate(fresh.certificate_der())
                .expect("parses")
                .authority_key_id,
            reopened.key_id
        );
    }

    #[test]
    fn leaves_from_the_same_ca_survive_a_reload() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ca = open_ca(dir.path());
        let leaf = ca.leaf_for_host("thumbnails.roblox.com").expect("leaf");
        let der = leaf.certificate_der().to_vec();

        let reopened = open_ca(dir.path());
        assert!(
            leaf.certificate_path().is_file(),
            "a leaf from the current CA must not be deleted"
        );
        assert_eq!(
            reopened
                .leaf_for_host("thumbnails.roblox.com")
                .expect("cached leaf")
                .certificate_der(),
            der.as_slice()
        );
    }
}
