//! Local root CA and per-host leaf certificates, ported from
//! `src/fleasion/utils/certs.py`.
//!
//! One CA is generated per installation into `<config>/proxy_ca/` and reused
//! until it is close to expiry, mismatched with its key or unreadable. Leaf
//! certificates are signed on demand for any hostname and cached next to the
//! CA, so a repeated interception reuses the same files.
//!
//! Differences from the Python implementation, both deliberate:
//!
//! * Keys are ECDSA P-256 rather than RSA-2048. Signing and key generation stay
//!   in pure Rust (`p256`), which keeps cross-compiling free of a C toolchain,
//!   and P-256 key generation is instant on a 2012 CPU.
//! * Private keys are stored as PKCS#8 PEM (`PRIVATE KEY`) instead of Python's
//!   PKCS#1 (`RSA PRIVATE KEY`). Nothing but Fleasion reads these files.
//!
//! File names, the CA/LF validity windows, the "regenerate before expiry"
//! margins, owner-only key permissions and the reuse rules follow Python.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use p256::SecretKey;
use rand_core::{OsRng, RngCore as _};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RemoteKeyPair, SanType,
    SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256,
};
use sha1::{Digest as _, Sha1};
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
/// Lifetime of a generated leaf certificate, in days.
pub const LEAF_CERT_VALIDITY_DAYS: i64 = 825;
/// A leaf with less time than this left is regenerated.
pub const LEAF_MIN_REMAINING_DAYS: i64 = 7;
/// Certificates start slightly in the past so a slow clock cannot reject them.
pub const NOT_VALID_BEFORE_SKEW_MINUTES: i64 = 5;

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

    /// Private key as PKCS#8 PEM.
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
    verifying_key: VerifyingKey,
    issuer: Certificate,
    key_pair: KeyPair,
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
            return Ok(ca);
        }
        Self::generate(&dir)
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

    /// Forget the in-memory leaf cache; files on disk are untouched.
    pub fn clear_leaf_cache(&self) {
        let mut leaves = self
            .leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        leaves.clear();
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
        let secret = SecretKey::from_pkcs8_pem(key_pem).map_err(|error| CaError::CorruptKey {
            path: key_path.to_path_buf(),
            reason: error.to_string(),
        })?;

        let parsed =
            parse_certificate(&cert_der).map_err(|reason| CaError::CorruptCertificate {
                path: cert_path.to_path_buf(),
                reason,
            })?;

        // Same rules as Python's `generate_ca` reuse check: the key must match
        // the certificate, have enough validity left and carry a key id.
        if parsed.raw_public_key != secret_public_point(&secret) {
            return Ok(None);
        }
        if parsed.key_id.is_empty() {
            return Ok(None);
        }
        if !has_enough_validity(parsed.not_after, CA_MIN_REMAINING_DAYS) {
            return Ok(None);
        }

        let key_pair = key_pair_from_secret(&secret)?;
        let issuer = issuer_from_der(&cert_der, &key_pair, &parsed.key_id)?;
        let verifying_key = VerifyingKey::from_sec1_bytes(&parsed.raw_public_key)
            .map_err(|error| CaError::Crypto(error.to_string()))?;

        Ok(Some(Self {
            dir: dir.to_path_buf(),
            cert_pem: cert_pem.to_owned(),
            cert_der,
            subject: parsed.subject,
            key_id: parsed.key_id,
            verifying_key,
            issuer,
            key_pair,
            leaves: Mutex::new(HashMap::new()),
        }))
    }

    /// Create a new root CA and write it to `dir`, replacing any leftovers.
    fn generate(dir: &Path) -> Result<Self, CaError> {
        let secret = SecretKey::random(&mut OsRng);
        let key_pair = key_pair_from_secret(&secret)?;
        let key_pem = secret
            .to_pkcs8_pem(LineEnding::LF)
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
        params.not_before = now - Duration::minutes(NOT_VALID_BEFORE_SKEW_MINUTES);
        params.not_after = now + Duration::days(CA_VALIDITY_DAYS);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.serial_number = Some(random_serial());
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(key_id_of(&secret_public_point(&secret)));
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

        let key_path = dir.join(CA_KEY_FILE);
        let cert_path = dir.join(CA_CERT_FILE);
        write_private_key(&key_path, key_pem.as_bytes())?;
        fs::write(&cert_path, cert_pem.as_bytes())
            .map_err(|error| CaError::io(&cert_path, error))?;

        let verifying_key = VerifyingKey::from_sec1_bytes(&parsed.raw_public_key)
            .map_err(|error| CaError::Crypto(error.to_string()))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            cert_pem,
            cert_der,
            subject: parsed.subject,
            key_id: parsed.key_id,
            verifying_key,
            issuer: certificate,
            key_pair,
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
        let Ok(secret) = SecretKey::from_pkcs8_pem(&key_pem) else {
            return Ok(None);
        };
        let Ok(parsed) = parse_certificate(&cert_der) else {
            return Ok(None);
        };

        let covers_host = parsed.covers_host(host);
        let matching_key = parsed.raw_public_key == secret_public_point(&secret);
        let fresh = has_enough_validity(parsed.not_after, LEAF_MIN_REMAINING_DAYS);
        let currently_valid = parsed.not_before <= current_unix_timestamp();
        let signed_by_us = parsed.issuer == self.subject
            && !parsed.key_id.is_empty()
            && !parsed.authority_key_id.is_empty()
            && parsed.authority_key_id == self.key_id
            && parsed.ecdsa_sha256
            && parsed.server_auth
            && self
                .verifying_key
                .verify(&parsed.tbs, &parsed.signature)
                .is_ok();

        if !(covers_host
            && matching_key
            && fresh
            && currently_valid
            && signed_by_us
            && parsed.covers_common_name(host))
        {
            return Ok(None);
        }

        secure_private_key(key_path);
        Ok(Some(HostCertificate {
            host: host.to_owned(),
            cert_pem,
            key_pem,
            cert_der,
            key_der: secret
                .to_pkcs8_der()
                .map_err(|error| CaError::Crypto(error.to_string()))?
                .as_bytes()
                .to_vec(),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        }))
    }

    /// Sign a fresh leaf for `host` and persist it.
    fn sign_leaf(
        &self,
        host: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<HostCertificate, CaError> {
        let secret = SecretKey::random(&mut OsRng);
        let key_pair = key_pair_from_secret(&secret)?;
        let key_pem = secret
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|error| CaError::Crypto(error.to_string()))?
            .to_string();

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = {
            let mut name = DistinguishedName::new();
            name.push(DnType::CommonName, host);
            name
        };
        params.not_before = now - Duration::minutes(NOT_VALID_BEFORE_SKEW_MINUTES);
        params.not_after = now + Duration::days(LEAF_CERT_VALIDITY_DAYS);
        // `ExplicitNoCa` makes rcgen emit `basicConstraints: CA=false` plus a
        // subject key identifier, matching the Python leaf certificates.
        params.is_ca = IsCa::ExplicitNoCa;
        params.serial_number = Some(random_serial());
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(key_id_of(&secret_public_point(&secret)));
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

        write_private_key(key_path, key_pem.as_bytes())?;
        fs::write(cert_path, cert_pem.as_bytes()).map_err(|error| CaError::io(cert_path, error))?;

        Ok(HostCertificate {
            host: host.to_owned(),
            cert_pem,
            key_pem,
            cert_der,
            key_der: secret
                .to_pkcs8_der()
                .map_err(|error| CaError::Crypto(error.to_string()))?
                .as_bytes()
                .to_vec(),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        })
    }
}

/// Signing key handed to `rcgen`; keeps every private key inside `p256`.
#[derive(Debug)]
struct P256Signer {
    signing_key: SigningKey,
    raw_public_key: Vec<u8>,
}

impl P256Signer {
    fn new(secret: &SecretKey) -> Self {
        let signing_key = SigningKey::from(secret.clone());
        let raw_public_key = signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Self {
            signing_key,
            raw_public_key,
        }
    }
}

impl RemoteKeyPair for P256Signer {
    fn public_key(&self) -> &[u8] {
        &self.raw_public_key
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature: Signature = self.signing_key.sign(msg);
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// Subject key identifier: SHA-1 of the raw public key, as OpenSSL and
/// Python's `x509.SubjectKeyIdentifier.from_public_key` compute it.
fn key_id_of(raw_public_key: &[u8]) -> Vec<u8> {
    Sha1::digest(raw_public_key).to_vec()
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

fn key_pair_from_secret(secret: &SecretKey) -> Result<KeyPair, CaError> {
    KeyPair::from_remote(Box::new(P256Signer::new(secret)))
        .map_err(|error| CaError::Certificate(error.to_string()))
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

fn secret_public_point(secret: &SecretKey) -> Vec<u8> {
    secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

/// Facts about a certificate needed for reuse checks.
struct ParsedCertificate {
    subject: String,
    issuer: String,
    not_before: i64,
    not_after: i64,
    raw_public_key: Vec<u8>,
    key_id: Vec<u8>,
    authority_key_id: Vec<u8>,
    dns_names: Vec<String>,
    ip_addresses: Vec<String>,
    common_names: Vec<String>,
    server_auth: bool,
    ecdsa_sha256: bool,
    tbs: Vec<u8>,
    signature: Signature,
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

    let signature_der = cert.signature_value.data.to_vec();
    let signature = Signature::from_der(&signature_der).map_err(|error| error.to_string())?;
    let ecdsa_sha256 = cert.signature_algorithm.algorithm.to_id_string() == "1.2.840.10045.4.3.2";

    Ok(ParsedCertificate {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        raw_public_key: cert.public_key().subject_public_key.data.to_vec(),
        key_id,
        authority_key_id,
        dns_names,
        ip_addresses,
        common_names,
        server_auth,
        ecdsa_sha256,
        tbs: cert.tbs_certificate.as_ref().to_vec(),
        signature,
    })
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

    fn open_ca(dir: &Path) -> CertificateAuthority {
        CertificateAuthority::ensure(dir).expect("certificate authority")
    }

    fn parsed(cert: &HostCertificate) -> ParsedCertificate {
        parse_certificate(cert.certificate_der()).expect("parsed certificate")
    }

    fn verify_with_ca(ca: &CertificateAuthority, cert: &HostCertificate) {
        let leaf = parsed(cert);
        let ca_key = VerifyingKey::from_sec1_bytes(
            &parse_certificate(ca.certificate_der())
                .expect("CA parses")
                .raw_public_key,
        )
        .expect("CA key");
        ca_key
            .verify(&leaf.tbs, &leaf.signature)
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
        assert!(dns_parsed.ecdsa_sha256);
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
            assert!(
                now - parsed.not_before <= (NOT_VALID_BEFORE_SKEW_MINUTES * 60) + 60,
                "{host} has an unexpected notBefore skew"
            );
            assert!(parsed.not_after > now, "{host} is already expired");
            let days = (parsed.not_after - now) / 86_400;
            assert!(
                (LEAF_CERT_VALIDITY_DAYS - 2..=LEAF_CERT_VALIDITY_DAYS).contains(&days),
                "{host} has an unexpected lifetime: {days} days"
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
        assert!(leaf
            .private_key_pem()
            .starts_with("-----BEGIN PRIVATE KEY-----"));
    }
}
