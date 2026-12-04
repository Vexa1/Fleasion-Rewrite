//! Reset every certificate Fleasion installed.
//!
//! Python has no equivalent: it only replaces a CA when the file on disk is
//! missing or stale. A launch that keeps failing with `TlsVerificationFail`
//! despite a healthy bundle is the case the reset exists for, because the
//! things that can go wrong (a second CA in a bundle, a stale CA still trusted
//! in the login keychain, leaves signed by a previous CA) are invisible to the
//! bundle check on their own.
//!
//! The order matters and follows the phase brief: strip the keychain, strip
//! every `cacert.pem`, delete the CA folder (which holds the cached leaves),
//! mint a fresh CA, then re-apply the bundle patches and the keychain trust.
//! The caller re-runs the self-tests afterwards.

use fleasion_core::flog;
use fleasion_proxy::ca::CertificateAuthority;

use crate::{fsutil, keychain, patcher::RobloxPatcher};

/// Host whose leaf is also verified during a trust pass.
const AUDIT_HOST: &str = "clientsettingscdn.roblox.com";

/// What one certificate reset did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateReset {
    /// Lines to append to the dashboard log, in order.
    pub messages: Vec<String>,
    /// Fleasion CAs removed from the login keychain.
    pub removed_keychain: usize,
    /// `cacert.pem` files that lost at least one block.
    pub stripped_bundles: usize,
    /// CA blocks removed from bundles in total.
    pub removed_blocks: usize,
    /// Cached leaf certificates deleted with the old CA.
    pub leaves_deleted: usize,
    /// SHA-256 fingerprint of the CA that was replaced.
    pub old_fingerprint: Option<String>,
    /// SHA-256 fingerprint of the CA that is trusted now.
    pub new_fingerprint: Option<String>,
    /// Why the reset stopped, when it did.
    pub error: Option<String>,
}

/// Remove every trace of the current CA and install a freshly generated one.
///
/// Never fails with `Err`: the report carries the reason instead, and whatever
/// step failed already left a message in [`CertificateReset::messages`].
#[must_use]
pub fn reset_certificates() -> CertificateReset {
    let report = reset_inner();
    for message in &report.messages {
        flog!(info, Cert, "{message}");
    }
    match &report.error {
        Some(error) => flog!(error, Cert, "Certificate reset stopped: {error}"),
        None => flog!(
            info,
            Cert,
            "Certificate reset finished: replaced CA {} with {}",
            report.old_fingerprint.as_deref().unwrap_or("none"),
            report.new_fingerprint.as_deref().unwrap_or("unreadable")
        ),
    }
    report
}

fn reset_inner() -> CertificateReset {
    let mut report = CertificateReset::default();

    let old = match CertificateAuthority::ensure_default() {
        Ok(ca) => Some(ca),
        Err(error) => {
            report.messages.push(format!(
                "The existing proxy CA could not be loaded ({error}); resetting anyway."
            ));
            None
        }
    };
    report.old_fingerprint = old.as_ref().map(CertificateAuthority::fingerprint_sha256);
    flog!(
        info,
        Cert,
        "Certificate reset started; current CA {}",
        report.old_fingerprint.as_deref().unwrap_or("none")
    );

    // 1. The login keychain: every Fleasion CA, current or stale.
    let stripped = keychain::strip_trust();
    report.removed_keychain = stripped.removed_stale;
    if let Some(error) = &stripped.error {
        report
            .messages
            .push(format!("The login keychain could not be cleaned: {error}"));
    } else {
        report.messages.push(format!(
            "Removed {} Fleasion CA(s) from the login keychain.",
            stripped.removed_stale
        ));
    }

    // 2. Every cacert.pem this patcher manages, including installer copies.
    let ca_pem = old
        .as_ref()
        .map_or_else(String::new, |ca| ca.certificate_pem().to_owned());
    let stripped_bundles = RobloxPatcher::new(ca_pem).strip_ca();
    report.stripped_bundles = stripped_bundles.changed.len();
    report.removed_blocks = stripped_bundles.removed;
    report.messages.push(format!(
        "Removed {} Fleasion CA block(s) from {} cacert.pem file(s).",
        stripped_bundles.removed,
        stripped_bundles.changed.len()
    ));
    for error in stripped_bundles.errors {
        report
            .messages
            .push(format!("A cacert.pem could not be cleaned: {error}"));
    }

    // 3. The CA folder, which also holds every cached leaf.
    if let Some(ca) = &old {
        match delete_ca_directory(ca) {
            Ok(leaves) => {
                report.leaves_deleted = leaves;
                report.messages.push(format!(
                    "Deleted the old CA and {leaves} cached leaf certificate(s) from {}.",
                    ca.dir().display()
                ));
            }
            Err(error) => {
                report.error = Some(error);
                return report;
            }
        }
    }

    // 4. A fresh CA in the same place.
    let fresh = match CertificateAuthority::ensure_default() {
        Ok(ca) => ca,
        Err(error) => {
            report.error = Some(format!("a new CA could not be generated: {error}"));
            return report;
        }
    };
    report.new_fingerprint = Some(fresh.fingerprint_sha256());
    report.messages.push(format!(
        "Generated a new Fleasion CA (SHA-256 {}).",
        fresh.fingerprint_sha256()
    ));

    // 5. Re-apply the bundles and the keychain trust with the new CA.
    let patcher = RobloxPatcher::new(fresh.certificate_pem().to_owned());
    let applied = patcher.apply();
    report.messages.push(format!(
        "Re-applied the new CA to {} Roblox install(s) ({} failed).",
        applied.patched(),
        applied.failed()
    ));
    if applied.failed() > 0 {
        for install in &applied.installs {
            if let Some(error) = &install.error {
                report
                    .messages
                    .push(format!("{}: {error}", install.resources.display()));
            }
        }
    }

    let leaf = fresh
        .leaf_for_host(AUDIT_HOST)
        .ok()
        .map(|leaf| leaf.certificate_path().to_path_buf());
    let trust = keychain::install_trust(
        &fresh.certificate_path(),
        fresh.certificate_pem(),
        leaf.as_deref(),
    );
    if trust.trusted {
        report.messages.push(format!(
            "Trusted the new CA in {} (verified: {}).",
            trust.keychain.display(),
            trust.verified
        ));
    } else {
        report.error =
            Some(trust.error.unwrap_or_else(|| {
                "the new CA could not be trusted in the login keychain".to_owned()
            }));
    }

    // Item 5: every copy trust depends on, logged with the fresh CA.
    crate::diagnostics::log_trust_chain(&fresh);
    report
}

/// Delete the CA directory after unlocking its files, counting cached leaves.
fn delete_ca_directory(ca: &CertificateAuthority) -> Result<usize, String> {
    let dir = ca.dir().to_path_buf();
    if !dir.exists() {
        return Ok(0);
    }
    let ca_cert = ca.certificate_path();
    let mut leaves = 0;
    let entries = std::fs::read_dir(&dir)
        .map_err(|error| format!("{} could not be read: {error}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        // The read-only guard may have locked the CA files.
        let _ = fsutil::make_writable(&path);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.ends_with(".crt") && path != ca_cert {
            leaves += 1;
        }
    }
    std::fs::remove_dir_all(&dir)
        .map_err(|error| format!("{} could not be deleted: {error}", dir.display()))?;
    Ok(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ca_removes_every_fleasion_block_and_keeps_the_rest() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        let resources = dir
            .path()
            .join("Roblox.app")
            .join("Contents")
            .join("Resources");
        std::fs::create_dir_all(resources.join("ssl")).expect("ssl dir");
        let cacert = resources.join("ssl").join("cacert.pem");
        std::fs::write(
            &cacert,
            format!(
                "# top\n{}{}# bottom\n",
                ca.certificate_pem(),
                ca.certificate_pem()
            ),
        )
        .expect("write bundle");

        let patcher = RobloxPatcher::for_dirs(ca.certificate_pem().to_owned(), vec![resources]);
        let stripped = patcher.strip_ca();
        assert_eq!(stripped.removed, 2);
        assert_eq!(stripped.changed, vec![cacert.clone()]);
        assert!(stripped.errors.is_empty(), "{:?}", stripped.errors);

        let left = std::fs::read_to_string(&cacert).expect("read bundle");
        assert!(!left.contains("BEGIN CERTIFICATE"));
        assert!(left.contains("# top") && left.contains("# bottom"));

        // A second pass finds nothing, and a missing bundle is not an error.
        assert_eq!(patcher.strip_ca().removed, 0);
        assert_eq!(
            crate::cert_bundle::strip_fleasion_cas(&dir.path().join("missing.pem"))
                .expect("missing"),
            0
        );
    }
}
