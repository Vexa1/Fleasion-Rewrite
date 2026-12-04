//! Login-keychain trust for the Fleasion proxy CA.
//!
//! Ported from `proxy/master.py::_install_ca_into_macos_login_keychain`. Roblox
//! reads its patched `Resources/ssl/cacert.pem` while
//! `DFFlagHttpUseEmbeddedCaCerts` is true, but with that flag false — and for
//! every other HTTPS client the signed-in user launches (Froststrap, AppleBlox,
//! browsers, `curl`) — macOS validates against the system store instead. Python
//! therefore trusts the CA in the login keychain and aborts proxy startup when
//! that fails, so this module mirrors it rather than being optional.
//!
//! Nothing here needs `sudo`: `security add-trusted-cert -k <login keychain>`
//! runs as the current user and only asks to unlock the keychain.

use std::path::{Path, PathBuf};
use std::process::Command;

use fleasion_core::flog;

use crate::cert_bundle::{is_fleasion_ca_block, normalize_pem_block, pem_fingerprint};
use crate::commands;

/// `/usr/bin/security`, the only tool used for keychain trust.
const SECURITY: &str = "/usr/bin/security";
/// Common name shared by every CA Fleasion has ever generated.
pub const CA_COMMON_NAME: &str = "Fleasion Proxy CA";

/// One Fleasion CA already stored in a keychain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    /// Upper-case SHA-1 hex hash, as printed by `security -Z`.
    pub thumbprint: String,
    /// Normalised PEM block.
    pub pem: String,
}

/// Outcome of one keychain trust pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustReport {
    /// The current CA is trusted after this call.
    pub trusted: bool,
    /// This call added or removed something.
    pub changed: bool,
    /// Stale Fleasion CAs that were deleted first.
    pub removed_stale: usize,
    /// Second or later copies of the current CA that were deleted.
    pub removed_duplicates: usize,
    /// Keychain that was touched.
    pub keychain: PathBuf,
    /// SHA-256 fingerprint of the CA that was trusted.
    pub fingerprint: Option<String>,
    /// `security verify-cert` accepted the CA for the SSL policy.
    pub verified: bool,
    /// Why `security verify-cert` was not conclusive, when it was not.
    pub verify_error: Option<String>,
    /// Why the pass failed, when it did.
    pub error: Option<String>,
    /// The three checks logged for this pass, when the keychain was found.
    pub audit: Option<TrustAudit>,
}

/// The user-domain trust settings `security dump-trust-settings` reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustSettings {
    /// Every non-empty output line.
    pub lines: Vec<String>,
    /// Lines that name a Fleasion CA.
    pub fleasion_entries: usize,
    /// Why the dump did not run, when it did not.
    pub error: Option<String>,
}

/// Result of the keychain checks: user-domain trust settings, plus
/// `security verify-cert -p ssl` for the CA and for one intercepted leaf.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAudit {
    /// `security dump-trust-settings` output for the user domain.
    pub user_settings: TrustSettings,
    /// Verdict for the CA.
    pub ca: Option<Result<(), String>>,
    /// Verdict for the leaf, with the certificate path that was checked.
    pub leaf: Option<(PathBuf, Result<(), String>)>,
    /// Domains this port deliberately does not write.
    pub skipped_domains: Vec<&'static str>,
}

/// The signed-in user's login keychain, when it exists.
#[must_use]
pub fn login_keychain() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let keychain = PathBuf::from(home)
        .join("Library")
        .join("Keychains")
        .join("login.keychain-db");
    keychain.is_file().then_some(keychain)
}

/// Parse combined `security find-certificate -a -p -Z` output.
///
/// Each certificate is a `SHA-1 hash:` line followed by its PEM block; blocks
/// that are not a Fleasion CA are ignored, exactly like Python's
/// `_macos_fleasion_keychain_thumbprints`.
#[must_use]
pub fn parse_find_certificate_output(output: &str) -> Vec<StoredCertificate> {
    let mut stored = Vec::new();
    let mut thumbprint: Option<String> = None;
    let mut pem = String::new();
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("SHA-1 hash:") {
            thumbprint = Some(rest.trim().to_ascii_uppercase());
            continue;
        }
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            pem.clear();
        }
        if !pem.is_empty() || line.starts_with("-----BEGIN CERTIFICATE-----") {
            pem.push_str(line);
            pem.push('\n');
        }
        if line.starts_with("-----END CERTIFICATE-----") {
            if is_fleasion_ca_block(&pem) {
                if let Some(hash) = thumbprint.take() {
                    stored.push(StoredCertificate {
                        thumbprint: hash,
                        pem: normalize_pem_block(&pem),
                    });
                }
            } else {
                thumbprint = None;
            }
            pem.clear();
        }
    }
    stored
}

/// Every Fleasion CA currently stored in `keychain`.
#[must_use]
pub fn stored_certificates(keychain: &Path) -> Vec<StoredCertificate> {
    let mut command = Command::new(SECURITY);
    command
        .args(["find-certificate", "-a", "-p", "-Z", "-c", CA_COMMON_NAME])
        .arg(keychain);
    let output = commands::output(&mut command);
    match output {
        Ok(output) if output.status.success() => {
            parse_find_certificate_output(&String::from_utf8_lossy(&output.stdout))
        }
        _ => Vec::new(),
    }
}

/// Delete one certificate by its SHA-1 hash.
fn delete_certificate(keychain: &Path, thumbprint: &str) -> bool {
    let mut command = Command::new(SECURITY);
    command
        .args(["delete-certificate", "-Z", thumbprint])
        .arg(keychain);
    commands::status(&mut command).is_ok_and(|status| status.success())
}

/// Ask `security` to evaluate a certificate for the SSL policy.
///
/// This is the check macOS itself uses when a client validates against the
/// system store, so it catches a trust setting that was stored but ignored.
pub fn verify_certificate(cert: &Path, keychain: &Path) -> Result<(), String> {
    let mut command = Command::new(SECURITY);
    command
        .args(["verify-cert", "-c"])
        .arg(cert)
        .args(["-p", "ssl", "-k"])
        .arg(keychain);
    let output = commands::output(&mut command)
        .map_err(|error| format!("could not run security verify-cert: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(if text.is_empty() {
        format!("security verify-cert exited with {}", output.status)
    } else {
        text
    })
}

/// Run `security dump-trust-settings` for the user domain only.
///
/// The admin domain (`-d`) and the system keychain are deliberately not
/// checked: Python's `_install_ca_into_macos_login_keychain` never writes them,
/// so anything there is not Fleasion's and reading it would only be noise.
#[must_use]
pub fn dump_user_trust_settings() -> TrustSettings {
    let mut command = Command::new(SECURITY);
    command.arg("dump-trust-settings");
    match commands::output(&mut command) {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let lines: Vec<String> = text
                .lines()
                .map(str::trim_end)
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect();
            let fleasion_entries = lines
                .iter()
                .filter(|line| line.contains(CA_COMMON_NAME))
                .count();
            TrustSettings {
                lines,
                fleasion_entries,
                error: None,
            }
        }
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            TrustSettings {
                lines: Vec::new(),
                fleasion_entries: 0,
                error: Some(if text.is_empty() {
                    format!("security dump-trust-settings exited with {}", output.status)
                } else {
                    text
                }),
            }
        }
        Err(error) => TrustSettings {
            lines: Vec::new(),
            fleasion_entries: 0,
            error: Some(format!(
                "could not run security dump-trust-settings: {error}"
            )),
        },
    }
}

/// Put the user-domain trust settings into the log, one line at a time.
fn log_trust_settings(settings: &TrustSettings) {
    if let Some(error) = &settings.error {
        flog!(
            warn,
            Keychain,
            "security dump-trust-settings (user domain) failed: {error}"
        );
        return;
    }
    if settings.lines.is_empty() {
        flog!(
            info,
            Keychain,
            "security dump-trust-settings (user domain): no user trust settings are stored"
        );
        return;
    }
    flog!(
        info,
        Keychain,
        "security dump-trust-settings (user domain): {} line(s), {} mentioning {CA_COMMON_NAME}",
        settings.lines.len(),
        settings.fleasion_entries
    );
    // A user domain normally holds a handful of entries; a runaway dump is cut
    // so it cannot flood the log or the copied report.
    for line in settings.lines.iter().take(200) {
        flog!(info, Keychain, "trust-settings: {line}");
    }
    if settings.lines.len() > 200 {
        flog!(
            warn,
            Keychain,
            "trust-settings: {} more line(s) not logged",
            settings.lines.len() - 200
        );
    }
}

/// Check the user-domain trust settings and verify the CA and one leaf.
///
/// Every result is logged through `flog!` (`Keychain`), so a launch that never
/// opened the dashboard still shows what macOS answered.
#[must_use]
pub fn audit_trust(ca_cert: &Path, leaf_cert: Option<&Path>, keychain: &Path) -> TrustAudit {
    let user_settings = dump_user_trust_settings();
    log_trust_settings(&user_settings);

    let ca = verify_certificate(ca_cert, keychain);
    match &ca {
        Ok(()) => flog!(
            info,
            Keychain,
            "security verify-cert -p ssl accepted the CA {}",
            ca_cert.display()
        ),
        Err(error) => flog!(
            warn,
            Keychain,
            "security verify-cert -p ssl did not accept the CA {}: {error}",
            ca_cert.display()
        ),
    }

    let leaf = leaf_cert.map(|path| {
        let verdict = verify_certificate(path, keychain);
        match &verdict {
            Ok(()) => flog!(
                info,
                Keychain,
                "security verify-cert -p ssl accepted the leaf {}",
                path.display()
            ),
            Err(error) => flog!(
                warn,
                Keychain,
                "security verify-cert -p ssl did not accept the leaf {}: {error}",
                path.display()
            ),
        }
        (path.to_path_buf(), verdict)
    });

    // Python writes the login keychain only; say so instead of quietly not
    // touching the admin or system domain.
    let skipped_domains = vec!["admin", "system"];
    flog!(
        info,
        Keychain,
        "Trust domains: admin and system skipped; the Python proxy trusts the CA in the user's login keychain only (proxy/master.py, _install_ca_into_macos_login_keychain)"
    );

    TrustAudit {
        user_settings,
        ca: Some(ca),
        leaf,
        skipped_domains,
    }
}

/// Thumbprints to delete before trusting the current CA: every stale Fleasion
/// CA and every copy of the current one after the first.
///
/// Returns the removals and whether the current CA is already stored.
#[must_use]
pub fn plan_removals(stored: &[StoredCertificate], current: &str) -> (Vec<String>, bool) {
    let mut seen_current = false;
    let mut removals = Vec::new();
    for entry in stored {
        if entry.pem == current {
            if seen_current {
                removals.push(entry.thumbprint.clone());
            } else {
                seen_current = true;
            }
        } else {
            removals.push(entry.thumbprint.clone());
        }
    }
    (removals, seen_current)
}

/// Trust `ca_cert` in the login keychain, removing stale Fleasion CAs first.
///
/// Returns a report instead of failing the caller so the dashboard can show the
/// exact `security` error; Python aborts proxy startup in the same situation.
#[must_use]
pub fn install_trust(ca_cert: &Path, ca_pem: &str, leaf_cert: Option<&Path>) -> TrustReport {
    let report = install_trust_inner(ca_cert, ca_pem, leaf_cert);
    log_report("install", &report);
    report
}

fn install_trust_inner(ca_cert: &Path, ca_pem: &str, leaf_cert: Option<&Path>) -> TrustReport {
    let Some(keychain) = login_keychain() else {
        return TrustReport {
            trusted: false,
            changed: false,
            removed_stale: 0,
            removed_duplicates: 0,
            keychain: PathBuf::new(),
            fingerprint: pem_fingerprint(ca_pem),
            verified: false,
            verify_error: None,
            error: Some("the login keychain was not found".to_owned()),
            audit: None,
        };
    };
    let fingerprint = pem_fingerprint(ca_pem);
    let current = normalize_pem_block(ca_pem);
    let stored = stored_certificates(&keychain);
    let (removals, already_current) = plan_removals(&stored, &current);
    let mut removed_stale = 0;
    let mut removed_duplicates = 0;
    let mut changed = false;
    for thumbprint in &removals {
        // A removal of the current PEM is a duplicate, anything else is stale.
        let duplicate = stored
            .iter()
            .any(|entry| entry.thumbprint == *thumbprint && entry.pem == current);
        if !delete_certificate(&keychain, thumbprint) {
            continue;
        }
        if duplicate {
            removed_duplicates += 1;
        } else {
            removed_stale += 1;
        }
        changed = true;
    }
    if removed_stale > 0 || removed_duplicates > 0 {
        flog!(
            info,
            Keychain,
            "Removed {removed_stale} stale and {removed_duplicates} duplicate Fleasion CA(s) from {} before trusting the current one",
            keychain.display()
        );
    }

    let (trusted, error) = if already_current {
        (true, None)
    } else {
        let mut command = Command::new(SECURITY);
        command
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(&keychain)
            .arg(ca_cert);
        match commands::output(&mut command) {
            Ok(output) if output.status.success() => {
                changed = true;
                (true, None)
            }
            Ok(output) => {
                let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                (
                    false,
                    Some(if text.is_empty() {
                        format!("security exited with {}", output.status)
                    } else {
                        text
                    }),
                )
            }
            Err(error) => (false, Some(format!("could not run security: {error}"))),
        }
    };

    // Item 1 runs on every pass, whether the CA was new or already stored: the
    // trust settings and both verify-cert verdicts are what the user needs to
    // diagnose a launch failure.
    let audit = audit_trust(ca_cert, leaf_cert, &keychain);
    let (verified, verify_error) = match &audit.ca {
        Some(Ok(())) => (true, None),
        Some(Err(error)) => (false, Some(error.clone())),
        None => (false, None),
    };

    TrustReport {
        trusted,
        changed,
        removed_stale,
        removed_duplicates,
        keychain,
        fingerprint,
        verified,
        verify_error,
        error,
        audit: Some(audit),
    }
}

/// Remove every Fleasion CA from the login keychain.
///
/// Python only deletes stale CAs while installing; full removal belongs to the
/// user-requested "Restore everything" action.
#[must_use]
pub fn strip_trust() -> TrustReport {
    let report = strip_trust_inner();
    log_report("strip", &report);
    report
}

fn strip_trust_inner() -> TrustReport {
    let Some(keychain) = login_keychain() else {
        return TrustReport {
            trusted: false,
            changed: false,
            removed_stale: 0,
            removed_duplicates: 0,
            keychain: PathBuf::new(),
            fingerprint: None,
            verified: false,
            verify_error: None,
            error: Some("the login keychain was not found".to_owned()),
            audit: None,
        };
    };
    let stored = stored_certificates(&keychain);
    let mut removed_stale = 0;
    for entry in &stored {
        if delete_certificate(&keychain, &entry.thumbprint) {
            removed_stale += 1;
        }
    }
    TrustReport {
        trusted: false,
        changed: removed_stale > 0,
        removed_stale,
        removed_duplicates: 0,
        keychain,
        fingerprint: None,
        verified: false,
        verify_error: None,
        error: None,
        audit: None,
    }
}

/// Put one trust pass into the log, including every failure reason.
fn log_report(action: &str, report: &TrustReport) {
    flog!(
        info,
        Keychain,
        "security {action}: trusted={} changed={} removed_stale={} removed_duplicates={} keychain={} fingerprint={} verified={}",
        report.trusted,
        report.changed,
        report.removed_stale,
        report.removed_duplicates,
        if report.keychain.as_os_str().is_empty() {
            "missing".to_owned()
        } else {
            report.keychain.display().to_string()
        },
        report.fingerprint.as_deref().unwrap_or("unreadable"),
        report.verified
    );
    if let Some(error) = &report.error {
        flog!(warn, Keychain, "security {action} failed: {error}");
    }
    if let Some(error) = &report.verify_error {
        flog!(
            warn,
            Keychain,
            "security verify-cert did not accept the CA: {error}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fleasion_ca_pem(dir: &Path) -> String {
        fleasion_proxy::ca::CertificateAuthority::ensure(dir.join("proxy_ca"))
            .expect("generate CA")
            .certificate_pem()
            .to_owned()
    }

    #[test]
    fn parses_hash_and_pem_pairs() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_ca_pem(dir.path());
        let output = format!("SHA-1 hash: 00aa11bb\n{ca}SHA-1 hash: 22CC33DD\n{ca}");
        let parsed = parse_find_certificate_output(&output);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].thumbprint, "00AA11BB");
        assert_eq!(parsed[1].thumbprint, "22CC33DD");
        assert_eq!(parsed[0].pem, normalize_pem_block(&ca));
    }

    #[test]
    fn ignores_non_fleasion_certificates() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_ca_pem(dir.path());
        let foreign = "-----BEGIN CERTIFICATE-----\nnot a fleasion ca\n-----END CERTIFICATE-----\n";
        let output = format!("SHA-1 hash: FFEE\n{foreign}SHA-1 hash: 1234\n{ca}");
        let parsed = parse_find_certificate_output(&output);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].thumbprint, "1234");
    }

    #[test]
    fn ignores_empty_output() {
        assert!(parse_find_certificate_output("").is_empty());
    }

    fn stored(pem: &str, thumbprint: &str) -> StoredCertificate {
        StoredCertificate {
            thumbprint: thumbprint.to_owned(),
            pem: pem.to_owned(),
        }
    }

    #[test]
    fn stale_cas_and_duplicates_are_removed_before_trusting() {
        let current = "CURRENT";
        let entries = vec![
            stored("OLD-1", "AA"),
            stored(current, "BB"),
            stored(current, "BB"),
            stored("OLD-2", "CC"),
        ];
        let (removals, already_current) = plan_removals(&entries, current);
        assert!(already_current);
        assert_eq!(
            removals,
            vec!["AA".to_owned(), "BB".to_owned(), "CC".to_owned()]
        );
    }

    #[test]
    fn a_missing_current_ca_has_only_stale_removals() {
        let entries = vec![stored("OLD", "AA")];
        let (removals, already_current) = plan_removals(&entries, "CURRENT");
        assert!(!already_current);
        assert_eq!(removals, vec!["AA".to_owned()]);
    }

    #[test]
    fn only_the_current_ca_is_kept() {
        let (removals, already_current) = plan_removals(&[stored("CURRENT", "BB")], "CURRENT");
        assert!(already_current);
        assert!(removals.is_empty());
    }

    #[test]
    fn trust_settings_lines_name_fleasion_entries() {
        let settings = TrustSettings {
            lines: vec![
                "Number of trust settings : 2".to_owned(),
                "\"Fleasion Proxy CA\"".to_owned(),
            ],
            fleasion_entries: 1,
            error: None,
        };
        assert_eq!(
            settings
                .lines
                .iter()
                .filter(|line| line.contains(CA_COMMON_NAME))
                .count(),
            settings.fleasion_entries
        );
    }
}
