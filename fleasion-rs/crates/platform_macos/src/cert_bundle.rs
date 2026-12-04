//! Roblox's `ssl/cacert.pem` bundle: install the local CA, verify it and strip
//! it again.
//!
//! Ported from the `cacert.pem` helpers in `src/fleasion/proxy/master.py`
//! (`_analyze_and_strip_fleasion_cas`, `_upsert_fleasion_ca_in_cacert`,
//! `_describe_cacert_state`). Python keeps exactly one *current* Fleasion CA in
//! every bundle and removes stale or duplicated copies of it, which is also
//! what makes a Roblox update self-heal: the new upstream bundle has none, so
//! the next pass appends ours again.
//!
//! On top of that, the original file is copied to `<config>/roblox_backups`
//! before Fleasion's first write, so [`restore`] can either strip our block or
//! put the exact original bytes back.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fleasion_proxy::ca::fingerprint_sha256_der;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use crate::backup::BackupStore;
use crate::fsutil;

/// `commonName` of the CA blocks Fleasion owns inside a bundle.
pub const CA_COMMON_NAME: &str = "Fleasion Proxy CA";
/// `organizationName` of the CA blocks Fleasion owns inside a bundle.
pub const CA_ORGANIZATION: &str = "Fleasion";
/// A bundle smaller than this is treated as damaged, as Python does.
pub const MIN_HEALTHY_SIZE_BYTES: u64 = 4096;
/// A bundle with fewer certificates than this is treated as damaged.
pub const MIN_HEALTHY_CERTIFICATES: usize = 2;

const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const END_MARKER: &str = "-----END CERTIFICATE-----";

/// What can go wrong while patching a bundle.
#[derive(Debug)]
pub enum BundleError {
    /// `ssl/cacert.pem` does not exist, so there is no trust store to extend.
    Missing(PathBuf),
    /// A file operation failed.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(path) => write!(f, "no CA bundle at {}", path.display()),
            Self::Io { path, source } => write!(f, "failed to access {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Missing(_) => None,
        }
    }
}

impl BundleError {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Why a bundle is or is not launch-healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleHealth {
    /// The bundle has enough certificates and exactly our current CA.
    Healthy,
    /// The file does not exist.
    Missing,
    /// The file is smaller than [`MIN_HEALTHY_SIZE_BYTES`].
    TooSmall,
    /// The file holds fewer than [`MIN_HEALTHY_CERTIFICATES`] certificates.
    TooFewCertificates,
    /// Our CA is not in the bundle.
    CaMissing,
    /// Our CA appears more than once or in a stale copy.
    CaDuplicateOrStale,
    /// Our CA is present but not the current certificate.
    CaNotCurrent,
}

impl BundleHealth {
    /// Stable label used in logs, matching Python's `health_reason`.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Missing => "missing_bundle",
            Self::TooSmall => "bundle_too_small",
            Self::TooFewCertificates => "too_few_certificates",
            Self::CaMissing => "fleasion_ca_missing",
            Self::CaDuplicateOrStale => "fleasion_ca_duplicate_or_stale",
            Self::CaNotCurrent => "fleasion_ca_not_current",
        }
    }
}

/// Snapshot of a bundle used for logging and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleState {
    /// Bundle path.
    pub path: PathBuf,
    /// File size in bytes.
    pub size: u64,
    /// Total PEM certificate blocks.
    pub total_certificates: usize,
    /// Certificate blocks recognised as Fleasion CAs.
    pub fleasion_certificates: usize,
    /// Recognised blocks identical to the current CA.
    pub current_certificates: usize,
    /// SHA-256 fingerprint of the single Fleasion CA block in the file, when
    /// there is exactly one.
    pub current_fingerprint: Option<String>,
    /// Health verdict.
    pub health: BundleHealth,
}

impl BundleState {
    /// Whether the bundle is ready for Roblox to launch against.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.health == BundleHealth::Healthy
    }
}

/// Result of one install pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaPatch {
    /// Whether the file changed.
    pub changed: bool,
    /// Health after the write.
    pub state: BundleState,
    /// Whether a stale or duplicate copy of our CA was removed.
    pub replaced_existing: bool,
    /// SHA-256 fingerprint of the CA the proxy signs with.
    pub expected_fingerprint: Option<String>,
    /// SHA-256 fingerprint of the Fleasion CA block re-read from the file.
    pub bundle_fingerprint: Option<String>,
    /// Whether the read-back block is byte-for-byte the proxy's CA.
    pub fingerprint_matches: bool,
}

impl CaPatch {
    /// One-line fingerprint comparison for the dashboard log.
    #[must_use]
    pub fn fingerprint_report(&self) -> String {
        format!(
            "CA fingerprint {}; bundle fingerprint {}; {}",
            self.expected_fingerprint.as_deref().unwrap_or("unreadable"),
            self.bundle_fingerprint.as_deref().unwrap_or("missing"),
            if self.fingerprint_matches {
                "match"
            } else {
                "MISMATCH"
            }
        )
    }
}

/// Install `ca_pem` into `cacert` as the only Fleasion CA block.
pub fn ensure_ca(
    cacert: &Path,
    ca_pem: &str,
    backups: &BackupStore,
) -> Result<CaPatch, BundleError> {
    ensure_ca_at(cacert, ca_pem, Some(backups))
}

/// Install `ca_pem` without keeping a backup of the original.
pub fn ensure_ca_at(
    cacert: &Path,
    ca_pem: &str,
    backups: Option<&BackupStore>,
) -> Result<CaPatch, BundleError> {
    let metadata = fs::metadata(cacert).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => BundleError::Missing(cacert.to_path_buf()),
        _ => BundleError::io(cacert, error),
    })?;
    if !metadata.is_file() {
        return Err(BundleError::Missing(cacert.to_path_buf()));
    }

    let existing =
        fsutil::read_text_lossy(cacert).map_err(|error| BundleError::io(cacert, error))?;
    let normalized_existing = normalize_newlines(&existing);
    let (cleaned, fleasion_count, current_count) = analyze_and_strip(&normalized_existing, ca_pem);
    let current = normalize_pem_block(ca_pem);

    let cleaned = cleaned.trim_end_matches('\n');
    let updated = if cleaned.is_empty() {
        current
    } else {
        format!("{cleaned}\n{current}")
    };
    let changed = updated != normalized_existing;

    if changed {
        if let Some(backups) = backups {
            if fleasion_count == 0 {
                // The bundle currently has none of our CA blocks, so it is a
                // fresh Roblox original (often after an update). Refresh the
                // saved original instead of restoring an obsolete version.
                backups
                    .refresh_backup(cacert)
                    .map_err(|error| BundleError::io(cacert, error))?;
            } else {
                backups
                    .ensure_backup(cacert)
                    .map_err(|error| BundleError::io(cacert, error))?;
            }
        }
        fsutil::write_preserving_mode(cacert, updated.as_bytes())
            .map_err(|error| BundleError::io(cacert, error))?;
    }

    let state = bundle_state(cacert, ca_pem)?;

    // Read the file back and compare fingerprints: the certificate Roblox will
    // trust has to be the exact one this proxy's leaves are signed with, or the
    // first settings fetch fails with `TlsVerificationFail` before any FastFlag
    // applies.
    let read_back =
        fsutil::read_text_lossy(cacert).map_err(|error| BundleError::io(cacert, error))?;
    let expected_fingerprint = pem_fingerprint(ca_pem);
    let read_back_fingerprints = fleasion_ca_fingerprints(&read_back);
    let bundle_fingerprint = match read_back_fingerprints.len() {
        1 => read_back_fingerprints.first().cloned(),
        _ => None,
    };
    let fingerprint_matches = match (&expected_fingerprint, &bundle_fingerprint) {
        (Some(expected), Some(found)) => expected == found && read_back_fingerprints.len() == 1,
        _ => false,
    };

    Ok(CaPatch {
        changed,
        state,
        replaced_existing: fleasion_count > 0 && (fleasion_count != 1 || current_count != 1),
        expected_fingerprint,
        bundle_fingerprint,
        fingerprint_matches,
    })
}

/// SHA-256 fingerprint of the first certificate block in `pem`.
#[must_use]
pub fn pem_fingerprint(pem: &str) -> Option<String> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    Some(fingerprint_sha256_der(&block.contents))
}

/// SHA-256 fingerprints of every Fleasion CA block in a bundle.
#[must_use]
pub fn fleasion_ca_fingerprints(bundle: &str) -> Vec<String> {
    let normalized = normalize_newlines(bundle);
    pem_blocks(&normalized)
        .into_iter()
        .filter(|block| is_fleasion_ca_block(block))
        .filter_map(pem_fingerprint)
        .collect()
}

/// Canonical PEM of every Fleasion CA block in a bundle.
#[must_use]
pub fn fleasion_ca_pems(bundle: &str) -> Vec<String> {
    let normalized = normalize_newlines(bundle);
    pem_blocks(&normalized)
        .into_iter()
        .filter(|block| is_fleasion_ca_block(block))
        .map(normalize_pem_block)
        .collect()
}

/// Remove every Fleasion CA block from `cacert`, leaving the rest untouched.
///
/// Returns `true` when the file changed.
pub fn restore(cacert: &Path) -> Result<bool, BundleError> {
    if !cacert.exists() {
        return Ok(false);
    }
    let existing =
        fsutil::read_text_lossy(cacert).map_err(|error| BundleError::io(cacert, error))?;
    let normalized_existing = normalize_newlines(&existing);
    let (cleaned, fleasion_count, _) = analyze_and_strip(&normalized_existing, "");

    if fleasion_count == 0 {
        return Ok(false);
    }
    let cleanup = cleaned.trim_end_matches('\n');
    let updated = if cleanup.is_empty() {
        String::new()
    } else {
        format!("{cleanup}\n")
    };
    fsutil::write_preserving_mode(cacert, updated.as_bytes())
        .map_err(|error| BundleError::io(cacert, error))?;
    Ok(true)
}

/// Put the exact bytes recorded before Fleasion's first write back in place.
///
/// Returns `true` when a backup existed and was used.
pub fn restore_from_backup(cacert: &Path, backups: &BackupStore) -> Result<bool, BundleError> {
    backups
        .restore(cacert)
        .map_err(|error| BundleError::io(cacert, error))
}

/// Current state of `cacert` relative to `ca_pem`.
pub fn bundle_state(cacert: &Path, ca_pem: &str) -> Result<BundleState, BundleError> {
    let metadata = match fs::metadata(cacert) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(BundleState {
                path: cacert.to_path_buf(),
                size: 0,
                total_certificates: 0,
                fleasion_certificates: 0,
                current_certificates: 0,
                current_fingerprint: None,
                health: BundleHealth::Missing,
            });
        }
        Err(error) => return Err(BundleError::io(cacert, error)),
    };

    let text = fsutil::read_text_lossy(cacert).map_err(|error| BundleError::io(cacert, error))?;
    let normalized = normalize_newlines(&text);
    let total = pem_blocks(&normalized).len();
    let (_, fleasion, current) = analyze_and_strip(&normalized, ca_pem);
    let fingerprints = fleasion_ca_fingerprints(&normalized);
    let current_fingerprint = match fingerprints.len() {
        1 => fingerprints.first().cloned(),
        _ => None,
    };
    let expected_fingerprint = pem_fingerprint(ca_pem);
    let fingerprint_matches =
        current_fingerprint.is_some() && current_fingerprint == expected_fingerprint;

    let health = if metadata.len() < MIN_HEALTHY_SIZE_BYTES {
        BundleHealth::TooSmall
    } else if total < MIN_HEALTHY_CERTIFICATES {
        BundleHealth::TooFewCertificates
    } else if fleasion == 0 {
        BundleHealth::CaMissing
    } else if fleasion != 1 {
        BundleHealth::CaDuplicateOrStale
    } else if current != 1 || !fingerprint_matches {
        BundleHealth::CaNotCurrent
    } else {
        BundleHealth::Healthy
    };

    Ok(BundleState {
        path: cacert.to_path_buf(),
        size: metadata.len(),
        total_certificates: total,
        fleasion_certificates: fleasion,
        current_certificates: current,
        current_fingerprint,
        health,
    })
}

/// Remove Fleasion CA blocks, returning `(cleaned_bundle, fleasion, current)`.
#[must_use]
pub fn analyze_and_strip(bundle: &str, current_ca_pem: &str) -> (String, usize, usize) {
    let normalized = normalize_newlines(bundle);
    let current = normalize_pem_block(current_ca_pem);

    let mut parts = String::with_capacity(normalized.len());
    let mut last_end = 0;
    let mut fleasion_count = 0;
    let mut current_count = 0;

    for (start, end) in block_ranges(&normalized) {
        parts.push_str(&normalized[last_end..start]);
        let block = &normalized[start..end];
        if is_fleasion_ca_block(block) {
            fleasion_count += 1;
            if !current_ca_pem.is_empty() && normalize_pem_block(block) == current {
                current_count += 1;
            }
        } else {
            parts.push_str(block);
        }
        last_end = end;
    }
    parts.push_str(&normalized[last_end..]);
    (parts, fleasion_count, current_count)
}

/// Remove every Fleasion CA block from `cacert`, leaving the rest untouched.
///
/// Returns how many blocks were removed; a missing file counts as zero.
/// "Reset certificates" runs this before a fresh CA is generated so no copy of
/// an old CA can survive in any bundle.
pub fn strip_fleasion_cas(cacert: &Path) -> Result<usize, BundleError> {
    if !cacert.is_file() {
        return Ok(0);
    }
    let bundle = std::fs::read_to_string(cacert).map_err(|error| BundleError::io(cacert, error))?;
    let (cleaned, fleasion, _) = analyze_and_strip(&bundle, "");
    if fleasion == 0 {
        return Ok(0);
    }
    crate::fsutil::write_preserving_mode(cacert, cleaned.as_bytes())
        .map_err(|error| BundleError::io(cacert, error))?;
    Ok(fleasion)
}

/// Whether a bundle already holds exactly one copy of `ca_pem`.
#[must_use]
pub fn contains_current_ca(bundle: &str, ca_pem: &str) -> bool {
    let (_, fleasion, current) = analyze_and_strip(bundle, ca_pem);
    fleasion == 1 && current == 1
}

/// True when a PEM block is a self-signed `CN=Fleasion Proxy CA, O=Fleasion`
/// certificate, i.e. one of ours.
#[must_use]
pub fn is_fleasion_ca_block(block: &str) -> bool {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(block.as_bytes()) else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(&pem.contents) else {
        return false;
    };

    let subject = cert.subject().to_string();
    if subject != cert.issuer().to_string() {
        return false;
    }
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok());
    let organization = cert
        .subject()
        .iter_organization()
        .next()
        .and_then(|attribute| attribute.as_str().ok());
    common_name == Some(CA_COMMON_NAME) && organization == Some(CA_ORGANIZATION)
}

/// Canonical PEM block: LF newlines, no surrounding whitespace, trailing LF.
#[must_use]
pub fn normalize_pem_block(pem: &str) -> String {
    format!("{}\n", normalize_newlines(pem).trim())
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Byte ranges of complete certificate blocks, in order.
fn block_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut search_from = 0;
    while let Some(begin) = text[search_from..].find(BEGIN_MARKER) {
        let begin = search_from + begin;
        let Some(end_offset) = text[begin..].find(END_MARKER) else {
            break;
        };
        let end = begin + end_offset + END_MARKER.len();
        ranges.push((begin, end));
        search_from = end;
    }
    ranges
}

/// Every complete certificate block, as slices.
fn pem_blocks(text: &str) -> Vec<&str> {
    block_ranges(text)
        .into_iter()
        .map(|(start, end)| &text[start..end])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_pem(tag: &str) -> String {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.path().join(tag))
            .expect("certificate authority");
        ca.certificate_pem().to_owned()
    }

    fn leaf_pem(tag: &str) -> String {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.path().join(tag))
            .expect("certificate authority");
        ca.leaf_for_host("assetdelivery.roblox.com")
            .expect("leaf")
            .certificate_pem()
            .to_owned()
    }

    /// A bundle roughly the size of Roblox's, made of unrelated certificates.
    fn upstream_bundle(tag: &str) -> String {
        let mut text = String::new();
        for index in 0..3 {
            text.push_str(&leaf_pem(&format!("{tag}-{index}")));
        }
        text.push_str(&"x".repeat(MIN_HEALTHY_SIZE_BYTES as usize));
        text
    }

    fn write_bundle(dir: &Path, contents: &str) -> PathBuf {
        let certs = dir.join("ssl");
        fs::create_dir_all(&certs).expect("ssl");
        let cacert = certs.join("cacert.pem");
        fs::write(&cacert, contents).expect("write bundle");
        cacert
    }

    #[test]
    fn installs_exactly_one_current_ca_and_is_idempotent() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca_pem("ca");
        let cacert = write_bundle(dir.path(), &upstream_bundle("up"));
        let backups = BackupStore::at(dir.path().join("backups"));

        let first = ensure_ca(&cacert, &ca, &backups).expect("install");
        assert!(first.changed);
        assert!(first.state.healthy(), "state: {first:?}");
        assert_eq!(first.state.fleasion_certificates, 1);

        let text = fs::read_to_string(&cacert).expect("read");
        assert!(text.trim_end().ends_with("-----END CERTIFICATE-----"));
        assert!(text.starts_with("-----BEGIN CERTIFICATE-----"));

        let second = ensure_ca(&cacert, &ca, &backups).expect("install again");
        assert!(!second.changed, "a current bundle must not be rewritten");
        assert!(second.state.healthy());
    }

    #[test]
    fn replaces_a_stale_or_duplicated_ca() {
        let dir = tempfile::tempdir().expect("temp");
        let old_ca = ca_pem("old");
        let new_ca = ca_pem("new");
        let bundle = format!("{}{}{}", upstream_bundle("up"), old_ca, old_ca);
        let cacert = write_bundle(dir.path(), &bundle);
        let backups = BackupStore::at(dir.path().join("backups"));

        let patch = ensure_ca(&cacert, &new_ca, &backups).expect("install");
        assert!(patch.changed);
        assert!(patch.replaced_existing);
        assert!(patch.state.healthy(), "state: {patch:?}");
        assert_eq!(patch.state.fleasion_certificates, 1);
        assert_eq!(patch.state.current_certificates, 1);
    }

    #[test]
    fn detects_damaged_bundles() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca_pem("ca");
        let cacert = write_bundle(dir.path(), "-----BEGIN CERTIFICATE-----\nshort\n");

        let state = bundle_state(&cacert, &ca).expect("state");
        assert_eq!(state.health, BundleHealth::TooSmall);
        assert!(!state.healthy());

        let missing = dir.path().join("ssl").join("missing.pem");
        assert_eq!(
            bundle_state(&missing, &ca).expect("state").health,
            BundleHealth::Missing
        );
        assert!(matches!(
            ensure_ca(&missing, &ca, &BackupStore::at(dir.path().join("b"))),
            Err(BundleError::Missing(_))
        ));
    }

    #[test]
    fn restore_removes_only_our_blocks() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca_pem("ca");
        let upstream = upstream_bundle("up");
        let cacert = write_bundle(dir.path(), &upstream);
        let backups = BackupStore::at(dir.path().join("backups"));

        ensure_ca(&cacert, &ca, &backups).expect("install");
        assert!(restore(&cacert).expect("restore"));

        let text = fs::read_to_string(&cacert).expect("read");
        assert!(!text.contains(CA_COMMON_NAME));
        assert_eq!(
            bundle_state(&cacert, &ca).expect("state").health,
            BundleHealth::CaMissing
        );
        assert!(!restore(&cacert).expect("restore again"));
    }

    #[test]
    fn backup_is_refreshed_when_roblox_replaces_the_bundle() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca_pem("ca");
        let first = upstream_bundle("first");
        let cacert = write_bundle(dir.path(), &first);
        let backups = BackupStore::at(dir.path().join("backups"));

        ensure_ca(&cacert, &ca, &backups).expect("install");
        let updated = upstream_bundle("updated");
        fs::write(&cacert, &updated).expect("replace with update");
        ensure_ca(&cacert, &ca, &backups).expect("repair");

        assert!(restore_from_backup(&cacert, &backups).expect("restore"));
        assert_eq!(fs::read_to_string(&cacert).expect("read"), updated);
    }

    #[test]
    fn restore_from_backup_returns_the_original_bytes() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = ca_pem("ca");
        let upstream = upstream_bundle("up");
        let cacert = write_bundle(dir.path(), &upstream);
        let backups = BackupStore::at(dir.path().join("backups"));

        ensure_ca(&cacert, &ca, &backups).expect("install");
        assert!(restore_from_backup(&cacert, &backups).expect("restore"));
        assert_eq!(fs::read_to_string(&cacert).expect("read"), upstream);
    }

    #[test]
    fn leaf_certificates_are_not_mistaken_for_our_ca() {
        let leaf = leaf_pem("leaf");
        assert!(!is_fleasion_ca_block(&leaf));
        let ca = ca_pem("ca");
        assert!(is_fleasion_ca_block(&ca));
    }

    #[test]
    fn block_scan_ignores_truncated_blocks() {
        let text = format!(
            "{}{}",
            upstream_bundle("up"),
            "-----BEGIN CERTIFICATE-----\n"
        );
        let (_, fleasion, _) = analyze_and_strip(&text, &ca_pem("ca"));
        assert_eq!(fleasion, 0);
    }
}
