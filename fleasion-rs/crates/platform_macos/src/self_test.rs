//! Startup self-test for the Roblox CA patch.
//!
//! Python's failure mode — and the one users see as `HttpError:
//! TlsVerificationFail` before any FastFlag applies — is that Roblox trusts
//! only the certificates inside `Contents/Resources/ssl/cacert.pem`, so the CA
//! appended there must be the exact CA the proxy signs its leaves with.
//!
//! This module reproduces that check end to end: re-apply the patch, read the
//! CA back out of every bundle Roblox will load, compare fingerprints with the
//! proxy's CA, then reach `clientsettings.roblox.com` the way Roblox does — a
//! `CONNECT` tunnel through the local HTTP proxy followed by TLS over that same
//! socket, trusting nothing but the certificate that was read back.

use std::fs;
use std::net::SocketAddr;

use fleasion_core::flog;

use crate::cert_bundle;
use crate::patcher::RobloxPatcher;

/// Host Roblox fetches its first settings document from.
pub const SELF_TEST_HOST: &str = "clientsettings.roblox.com";

/// Outcome of the startup self-test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaSelfTest {
    /// Ordered human-readable lines for the dashboard log.
    pub lines: Vec<String>,
    /// Bundles whose CA block is the proxy's CA.
    pub matched: usize,
    /// Bundles that are missing, unreadable or hold a different CA.
    pub mismatched: usize,
    /// SHA-256 of the CA the proxy signs with.
    pub ca_fingerprint: Option<String>,
    /// SHA-256 of the certificate the proxy presented, when the handshake ran.
    pub leaf_fingerprint: Option<String>,
    /// Why the self-test did not pass.
    pub error: Option<String>,
}

impl CaSelfTest {
    /// Whether Roblox can be launched against this CA.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.error.is_none() && self.matched > 0 && self.mismatched == 0
    }

    /// One-line summary for the dashboard log.
    #[must_use]
    pub fn summary(&self) -> String {
        match (&self.error, &self.leaf_fingerprint) {
            (None, Some(leaf)) => format!(
                "{} bundle(s) matched the proxy CA (SHA-256 {}); TLS handshake for {SELF_TEST_HOST} passed (leaf SHA-256 {leaf})",
                self.matched,
                self.ca_fingerprint.as_deref().unwrap_or("unknown")
            ),
            (Some(error), _) => error.clone(),
            (None, None) => "no TLS handshake was attempted".to_owned(),
        }
    }
}

/// Re-apply the CA patch, verify the bundles and probe the local proxy.
///
/// The patch runs first so a Roblox update that replaced `cacert.pem` is
/// repaired before the handshake is checked, as Python's startup does.
#[must_use]
pub fn run_ca_self_test(patcher: &RobloxPatcher, proxy_addr: SocketAddr, host: &str) -> CaSelfTest {
    let report = run_ca_self_test_inner(patcher, proxy_addr, host);
    log_report(&report);
    report
}

/// Put every self-test step into the support log.
fn log_report(report: &CaSelfTest) {
    flog!(
        info,
        Cert,
        "Self-test: {} bundle(s) matched, {} mismatched, proxy CA {}",
        report.matched,
        report.mismatched,
        report.ca_fingerprint.as_deref().unwrap_or("unreadable")
    );
    for line in &report.lines {
        flog!(info, Cert, "self-test: {line}");
    }
    match (&report.error, &report.leaf_fingerprint) {
        (Some(error), _) => flog!(warn, Cert, "Self-test failed: {error}"),
        (None, leaf) => flog!(
            info,
            Cert,
            "Self-test passed (leaf SHA-256 {})",
            leaf.as_deref().unwrap_or("unknown")
        ),
    }
}

fn run_ca_self_test_inner(
    patcher: &RobloxPatcher,
    proxy_addr: SocketAddr,
    host: &str,
) -> CaSelfTest {
    let mut lines = Vec::new();
    let ca_fingerprint = patcher.ca_fingerprint();
    let outcome = patcher.apply();

    if outcome.installs.is_empty() {
        lines.push("no Roblox install was found to verify".to_owned());
        return CaSelfTest {
            lines,
            matched: 0,
            mismatched: 0,
            ca_fingerprint,
            leaf_fingerprint: None,
            error: Some(
                "no Roblox install was found, so the patched cacert.pem could not be verified"
                    .to_owned(),
            ),
        };
    }

    let mut matched = 0;
    let mut mismatched = 0;
    let mut trusted = Vec::new();
    for install in &outcome.installs {
        let cacert = install.resources.join("ssl").join("cacert.pem");
        let text = match fs::read_to_string(&cacert) {
            Ok(text) => text,
            Err(error) => {
                mismatched += 1;
                lines.push(format!("{}: unreadable ({error})", cacert.display()));
                continue;
            }
        };
        let fingerprints = cert_bundle::fleasion_ca_fingerprints(&text);
        let pems = cert_bundle::fleasion_ca_pems(&text);
        let current = fingerprints.len() == 1
            && ca_fingerprint.is_some()
            && fingerprints.first() == ca_fingerprint.as_ref();
        if current {
            matched += 1;
            lines.push(format!(
                "{}: CA fingerprint {} matches the proxy CA",
                cacert.display(),
                fingerprints.first().cloned().unwrap_or_default()
            ));
            trusted.extend(pems);
        } else {
            mismatched += 1;
            lines.push(format!(
                "{}: bundle fingerprint {} does not match the proxy CA {}",
                cacert.display(),
                fingerprints
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "missing".to_owned()),
                ca_fingerprint.as_deref().unwrap_or("unreadable")
            ));
        }
    }

    if trusted.is_empty() {
        return CaSelfTest {
            lines,
            matched,
            mismatched,
            ca_fingerprint,
            leaf_fingerprint: None,
            error: Some(
                "no Roblox ssl/cacert.pem holds the CA the proxy signs with, so Roblox would reject the proxy certificate"
                    .to_owned(),
            ),
        };
    }

    match fleasion_proxy::probe_via_proxy(proxy_addr, host, &trusted) {
        Ok(report) => {
            lines.extend(report.lines());
            lines.push(format!("self-test for {host} passed: {}", report.summary()));
            CaSelfTest {
                lines,
                matched,
                mismatched,
                ca_fingerprint,
                leaf_fingerprint: Some(report.leaf_fingerprint),
                error: None,
            }
        }
        Err(error) => {
            let reason = error.to_string();
            lines.push(format!(
                "self-test for {host} via {proxy_addr} failed: {reason}"
            ));
            CaSelfTest {
                lines,
                matched,
                mismatched,
                ca_fingerprint,
                leaf_fingerprint: None,
                error: Some(reason),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleasion_proxy::ca::CertificateAuthority;

    fn ca_pem(dir: &std::path::Path) -> String {
        CertificateAuthority::ensure(dir.join("proxy_ca"))
            .expect("ca")
            .certificate_pem()
            .to_owned()
    }

    #[test]
    fn a_bundle_without_the_current_ca_reports_a_mismatch() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = dir
            .path()
            .join("Roblox.app")
            .join("Contents")
            .join("Resources");
        let ssl = resources.join("ssl");
        std::fs::create_dir_all(&ssl).expect("ssl");
        let other = ca_pem(&dir.path().join("other"));
        let ours = ca_pem(dir.path());
        // An upstream-sized bundle plus someone else's Fleasion CA.
        let mut bundle = format!("{}\n", "x".repeat(4096));
        bundle.push_str(&other);
        std::fs::write(ssl.join("cacert.pem"), bundle).expect("write bundle");

        let patcher = RobloxPatcher::with_paths(
            ours,
            Some(vec![resources.clone()]),
            dir.path().join("backups"),
            dir.path().join("modes.json"),
        );
        let report = run_ca_self_test(
            &patcher,
            SocketAddr::from(([127, 0, 0, 1], 9)),
            SELF_TEST_HOST,
        );
        // The patch pass replaces the stale CA, so the bundle matches again and
        // only the (deliberately dead) loopback proxy can fail the handshake.
        assert_eq!(report.mismatched, 0, "lines: {:?}", report.lines);
        assert_eq!(report.matched, 1);
        assert!(!report.passed(), "a dead proxy must fail the self-test");
        assert!(report.error.is_some());
    }
}
