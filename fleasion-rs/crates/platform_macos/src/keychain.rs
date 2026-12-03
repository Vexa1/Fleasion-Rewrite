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
const CA_COMMON_NAME: &str = "Fleasion Proxy CA";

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

/// Ask `security` to evaluate the CA for the SSL policy.
///
/// This is the check macOS itself uses when a client validates against the
/// system store, so it catches a trust setting that was stored but ignored.
fn verify_trust(ca_cert: &Path, keychain: &Path) -> Result<(), String> {
    let mut command = Command::new(SECURITY);
    command
        .args(["verify-cert", "-c"])
        .arg(ca_cert)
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

/// Trust `ca_cert` in the login keychain, removing stale Fleasion CAs first.
///
/// Returns a report instead of failing the caller so the dashboard can show the
/// exact `security` error; Python aborts proxy startup in the same situation.
#[must_use]
pub fn install_trust(ca_cert: &Path, ca_pem: &str) -> TrustReport {
    let report = install_trust_inner(ca_cert, ca_pem);
    log_report("install", &report);
    report
}

fn install_trust_inner(ca_cert: &Path, ca_pem: &str) -> TrustReport {
    let Some(keychain) = login_keychain() else {
        return TrustReport {
            trusted: false,
            changed: false,
            removed_stale: 0,
            keychain: PathBuf::new(),
            fingerprint: pem_fingerprint(ca_pem),
            verified: false,
            verify_error: None,
            error: Some("the login keychain was not found".to_owned()),
        };
    };
    let fingerprint = pem_fingerprint(ca_pem);
    let current = normalize_pem_block(ca_pem);
    let stored = stored_certificates(&keychain);
    let already_current = stored.iter().any(|entry| entry.pem == current);
    let mut removed_stale = 0;
    let mut changed = false;
    for entry in &stored {
        if entry.pem == current {
            continue;
        }
        if delete_certificate(&keychain, &entry.thumbprint) {
            removed_stale += 1;
            changed = true;
        }
    }
    if already_current {
        let (verified, verify_error) = match verify_trust(ca_cert, &keychain) {
            Ok(()) => (true, None),
            Err(error) => (false, Some(error)),
        };
        return TrustReport {
            trusted: true,
            changed,
            removed_stale,
            keychain,
            fingerprint,
            verified,
            verify_error,
            error: None,
        };
    }

    let mut command = Command::new(SECURITY);
    command
        .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
        .arg(&keychain)
        .arg(ca_cert);
    match commands::output(&mut command) {
        Ok(output) if output.status.success() => {
            let (verified, verify_error) = match verify_trust(ca_cert, &keychain) {
                Ok(()) => (true, None),
                Err(error) => (false, Some(error)),
            };
            TrustReport {
                trusted: true,
                changed: true,
                removed_stale,
                keychain,
                fingerprint,
                verified,
                verify_error,
                error: None,
            }
        }
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            TrustReport {
                trusted: false,
                changed,
                removed_stale,
                keychain,
                fingerprint,
                verified: false,
                verify_error: None,
                error: Some(if text.is_empty() {
                    format!("security exited with {}", output.status)
                } else {
                    text
                }),
            }
        }
        Err(error) => TrustReport {
            trusted: false,
            changed,
            removed_stale,
            keychain,
            fingerprint,
            verified: false,
            verify_error: None,
            error: Some(format!("could not run security: {error}")),
        },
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
            keychain: PathBuf::new(),
            fingerprint: None,
            verified: false,
            verify_error: None,
            error: Some("the login keychain was not found".to_owned()),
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
        keychain,
        fingerprint: None,
        verified: false,
        verify_error: None,
        error: None,
    }
}

/// Put one trust pass into the log, including every failure reason.
fn log_report(action: &str, report: &TrustReport) {
    flog!(
        info,
        Keychain,
        "security {action}: trusted={} changed={} removed_stale={} keychain={} fingerprint={} verified={}",
        report.trusted,
        report.changed,
        report.removed_stale,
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
}
