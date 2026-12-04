//! Startup self-test for the Roblox CA patch, run the way Roblox's own TLS
//! clients run it.
//!
//! Python's failure mode — and the one users see as `HttpError:
//! TlsVerificationFail` before any FastFlag applies — is that Roblox trusts
//! only the certificates inside `Contents/Resources/ssl/cacert.pem`, so the CA
//! appended there must be the exact CA the proxy signs its leaves with.
//!
//! Three clients check every host the proxy intercepts:
//!
//! * `rustls`, the stack the proxy itself serves with, opens a `CONNECT` tunnel
//!   through the local proxy and completes a handshake trusting **only** the CA
//!   read back from Roblox's bundle;
//! * `/usr/bin/openssl` (LibreSSL on macOS 10.15) runs
//!   `verify -CAfile <bundle> -purpose sslserver -untrusted <ca.crt> <leaf.crt>`
//!   and checks the hostname separately from the leaf's SAN in
//!   `openssl x509 -text -noout`, because LibreSSL has no `-verify_hostname`;
//! * `/usr/bin/curl` fetches `https://<host>/` through the proxy for every host
//!   with `--cacert` pointing at the patched bundle and no other trust anchor,
//!   which is the whole path Roblox takes.
//!
//! The full output of every tool is logged: a LibreSSL error text is what
//! identifies a certificate it dislikes, and rustls accepting a certificate
//! LibreSSL rejects is exactly the case this exists to catch.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;

use fleasion_core::flog;
use fleasion_proxy::ca::CertificateAuthority;
use fleasion_proxy::INTERCEPTED_HOSTS;

use crate::cert_bundle;
use crate::commands;
use crate::patcher::RobloxPatcher;

/// Host Roblox fetches its first settings document from.
pub const SELF_TEST_HOST: &str = "clientsettings.roblox.com";

/// Hosts whose verification failure stops a launch.
///
/// The Player fetches both settings endpoints before it can start: the
/// compressed settings document from `clientsettingscdn` applies the flags, and
/// `clientsettings` answers the version and flag calls.
pub const LAUNCH_CRITICAL_HOSTS: [&str; 2] =
    ["clientsettings.roblox.com", "clientsettingscdn.roblox.com"];

/// `openssl` as shipped with macOS 10.15 (LibreSSL).
pub const OPENSSL: &str = "/usr/bin/openssl";

/// `curl` as shipped with macOS 10.15 (LibreSSL, no TLS 1.3).
pub const CURL: &str = "/usr/bin/curl";

/// How long one `curl` request may take, in seconds.
pub const CURL_MAX_TIME_SECONDS: u32 = 5;

/// Lines of one tool's output kept in the report.
const TOOL_OUTPUT_LINE_LIMIT: usize = 400;

/// What one client said about one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckResult {
    /// The client accepted the certificate.
    Passed,
    /// The client rejected it; the value is the client's own error text.
    Failed(String),
    /// The check could not run; the value says why.
    Skipped(String),
}

impl CheckResult {
    /// Whether the client accepted the certificate.
    #[must_use]
    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }

    /// Whether the client rejected the certificate.
    #[must_use]
    pub fn failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }

    /// `PASS`, `FAIL` or `SKIP` for the dashboard table.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Passed => "PASS",
            Self::Failed(_) => "FAIL",
            Self::Skipped(_) => "SKIP",
        }
    }

    /// Why the check failed or was skipped, or `None` after a pass.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Passed => None,
            Self::Failed(reason) | Self::Skipped(reason) => Some(reason),
        }
    }
}

/// One host verified with every client implementation we can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCheck {
    /// Intercepted host that was checked.
    pub host: String,
    /// The probe using the same TLS stack the proxy serves with.
    pub rustls: CheckResult,
    /// `/usr/bin/openssl verify`.
    pub openssl: CheckResult,
    /// `/usr/bin/curl` through the proxy.
    pub curl: CheckResult,
}

impl HostCheck {
    /// Whether every client that ran accepted the certificate.
    fn all_passed(&self) -> bool {
        self.rustls.passed() && self.openssl.passed() && self.curl.passed()
    }

    /// Whether any client rejected the certificate.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.rustls.failed() || self.openssl.failed() || self.curl.failed()
    }

    /// One dashboard line, e.g. `apis.roblox.com: rustls PASS, openssl PASS, curl SKIP (…)`.
    #[must_use]
    pub fn line(&self) -> String {
        let cell = |result: &CheckResult| match result.detail() {
            Some(detail) => format!("{} ({detail})", result.label()),
            None => result.label().to_owned(),
        };
        format!(
            "{}: rustls {}, openssl {}, curl {}",
            self.host,
            cell(&self.rustls),
            cell(&self.openssl),
            cell(&self.curl)
        )
    }
}

/// Outcome of the startup self-test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaSelfTest {
    /// Ordered human-readable lines for the dashboard log.
    pub lines: Vec<String>,
    /// Per-host results, one entry per intercepted host.
    pub hosts: Vec<HostCheck>,
    /// Bundles whose CA block is the proxy's CA.
    pub matched: usize,
    /// Bundles that are missing, unreadable or hold a different CA.
    pub mismatched: usize,
    /// SHA-256 of the CA the proxy signs with.
    pub ca_fingerprint: Option<String>,
    /// SHA-256 of the certificate the proxy presented, when the handshake ran.
    pub leaf_fingerprint: Option<String>,
    /// Why the bundles could not be verified at all.
    pub error: Option<String>,
}

impl CaSelfTest {
    /// Whether Roblox must not be launched.
    ///
    /// Only the two settings hosts can block a launch: a healthy Roblox install
    /// always fetches both, and any other intercepted host that fails can be
    /// retried after launch. A bundle that does not hold our CA fails the
    /// handshake for those hosts anyway, so it blocks too.
    #[must_use]
    pub fn blocks_launch(&self) -> bool {
        self.matched == 0
            || self.mismatched > 0
            || self
                .hosts
                .iter()
                .any(|check| LAUNCH_CRITICAL_HOSTS.contains(&check.host.as_str()) && check.failed())
    }

    /// Whether a launch may proceed.
    #[must_use]
    pub fn passed(&self) -> bool {
        !self.blocks_launch()
    }

    /// Whether every client accepted every host.
    #[must_use]
    pub fn all_hosts_passed(&self) -> bool {
        !self.hosts.is_empty() && self.hosts.iter().all(HostCheck::all_passed)
    }

    /// Whether any client rejected the certificate on any host.
    ///
    /// A skip does not count: a missing tool says nothing about the
    /// certificate, and resetting for it would only churn the CA. This is the
    /// condition the automatic reset runs on.
    #[must_use]
    pub fn any_failed(&self) -> bool {
        self.hosts.iter().any(HostCheck::failed)
    }

    /// One-line summary for the dashboard log.
    #[must_use]
    pub fn summary(&self) -> String {
        if let Some(error) = &self.error {
            return error.clone();
        }
        let failed: Vec<String> = self
            .hosts
            .iter()
            .filter(|check| check.failed())
            .map(HostCheck::line)
            .collect();
        if failed.is_empty() {
            format!(
                "every client accepted all {} intercepted host(s) ({} bundle(s) matched the proxy CA)",
                self.hosts.len(),
                self.matched
            )
        } else {
            failed.join("; ")
        }
    }

    /// One dashboard line per host.
    #[must_use]
    pub fn host_lines(&self) -> Vec<String> {
        self.hosts.iter().map(HostCheck::line).collect()
    }
}

/// Re-apply the CA patch, verify the bundles and check every intercepted host.
///
/// The patch runs first so a Roblox update that replaced `cacert.pem` is
/// repaired before the certificates are checked, as Python's startup does.
/// `ca` is the CA whose leaves will be served; when it is not the CA found in
/// the bundles, the file-based checks are skipped instead of reporting a false
/// failure.
#[must_use]
pub fn run_ca_self_test(
    patcher: &RobloxPatcher,
    proxy_addr: SocketAddr,
    ca: Option<&CertificateAuthority>,
) -> CaSelfTest {
    let report = run_ca_self_test_inner(patcher, proxy_addr, ca);
    log_report(&report);
    report
}

/// Put every self-test step into the support log, full tool output included.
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
    for line in report.host_lines() {
        if report.blocks_launch() {
            flog!(warn, Cert, "self-test {line}");
        } else {
            flog!(info, Cert, "self-test {line}");
        }
    }
    if report.blocks_launch() {
        flog!(
            warn,
            Cert,
            "Self-test failed, Launch Roblox is blocked until it passes: {}",
            report.summary()
        );
    } else if report.all_hosts_passed() {
        flog!(
            info,
            Cert,
            "Self-test passed for every intercepted host (leaf SHA-256 {})",
            report.leaf_fingerprint.as_deref().unwrap_or("unknown")
        );
    } else {
        flog!(
            warn,
            Cert,
            "Self-test passed for {} but some hosts were not verified: {}",
            LAUNCH_CRITICAL_HOSTS.join(" and "),
            report.summary()
        );
    }
}

fn run_ca_self_test_inner(
    patcher: &RobloxPatcher,
    proxy_addr: SocketAddr,
    ca: Option<&CertificateAuthority>,
) -> CaSelfTest {
    let mut lines = Vec::new();
    let ca_fingerprint = patcher.ca_fingerprint();
    let outcome = patcher.apply();
    // The launch gate patches synchronously and has no dashboard pass to log
    // through, so every path this pass wrote or verified goes to the support log
    // here, in the same words the dashboard uses
    for line in crate::patcher::outcome_lines(&outcome) {
        match line.level {
            crate::patcher::PatchLogLevel::Info => flog!(info, Cert, "{}", line.text),
            crate::patcher::PatchLogLevel::Warn => flog!(warn, Cert, "{}", line.text),
            crate::patcher::PatchLogLevel::Error => flog!(error, Cert, "{}", line.text),
        }
    }
    let mut report = CaSelfTest {
        lines: Vec::new(),
        hosts: Vec::new(),
        matched: 0,
        mismatched: 0,
        ca_fingerprint: ca_fingerprint.clone(),
        leaf_fingerprint: None,
        error: None,
    };

    if outcome.installs.is_empty() {
        lines.push("no Roblox install was found to verify".to_owned());
        report.lines = lines;
        report.error = Some(
            "no Roblox install was found, so the patched cacert.pem could not be verified"
                .to_owned(),
        );
        return report;
    }

    let mut trusted = Vec::new();
    let mut bundle: Option<PathBuf> = None;
    for install in &outcome.installs {
        let cacert = install.resources.join("ssl").join("cacert.pem");
        let text = match fs::read_to_string(&cacert) {
            Ok(text) => text,
            Err(error) => {
                report.mismatched += 1;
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
            report.matched += 1;
            lines.push(format!(
                "{}: CA fingerprint {} matches the proxy CA",
                cacert.display(),
                fingerprints.first().cloned().unwrap_or_default()
            ));
            trusted.extend(pems);
            if bundle.is_none() {
                bundle = Some(cacert);
            }
        } else {
            report.mismatched += 1;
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
        report.lines = lines;
        report.error = Some(
            "no Roblox ssl/cacert.pem holds the CA the proxy signs with, so Roblox would reject the proxy certificate"
                .to_owned(),
        );
        return report;
    }

    // The leaves on disk must come from the CA the bundles trust; otherwise the
    // file checks would judge a certificate the proxy is not serving
    let leaves = ca.filter(|ca| {
        ca_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| fingerprint == ca.fingerprint_sha256())
    });
    if leaves.is_none() {
        lines.push(
            "the proxy CA is unavailable or is not the CA in the bundles, so the openssl and curl checks are skipped"
                .to_owned(),
        );
    }
    if let Some(ca) = leaves {
        dump_certificate(&mut lines, "proxy CA", &ca.certificate_path());
    }

    for host in INTERCEPTED_HOSTS {
        let mut check = HostCheck {
            host: host.to_owned(),
            rustls: CheckResult::Skipped("not run".to_owned()),
            openssl: CheckResult::Skipped("not run".to_owned()),
            curl: CheckResult::Skipped("not run".to_owned()),
        };

        match fleasion_proxy::probe_handshake_via_proxy(proxy_addr, host, &trusted) {
            Ok(probe) => {
                lines.extend(probe.lines());
                if host == SELF_TEST_HOST {
                    report.leaf_fingerprint = Some(probe.leaf_fingerprint.clone());
                }
                check.rustls = CheckResult::Passed;
            }
            Err(error) => {
                let reason = error.to_string();
                lines.push(format!("rustls {host} via {proxy_addr} failed: {reason}"));
                check.rustls = CheckResult::Failed(reason);
            }
        }

        check.openssl = match (leaves, &bundle) {
            (Some(ca), Some(bundle)) => match ca.leaf_for_host(host) {
                Ok(leaf) => openssl_verify(
                    host,
                    bundle,
                    &ca.certificate_path(),
                    leaf.certificate_path(),
                    &mut lines,
                ),
                Err(error) => {
                    CheckResult::Skipped(format!("the leaf could not be prepared: {error}"))
                }
            },
            (None, _) => {
                CheckResult::Skipped("the proxy CA is not the CA in the bundles".to_owned())
            }
            (_, None) => CheckResult::Skipped("no patched cacert.pem was found".to_owned()),
        };

        // Every intercepted host goes through curl: it is the only check that
        // exercises the whole path Roblox takes (CONNECT, TLS, HTTP), and a host
        // that fails here cannot be explained by a missing tool.
        check.curl = match &bundle {
            Some(bundle) => curl_through_proxy(host, proxy_addr, bundle, &mut lines),
            None => CheckResult::Skipped("no patched cacert.pem was found".to_owned()),
        };

        report.hosts.push(check);
    }

    if let Some(ca) = leaves {
        if let Ok(leaf) = ca.leaf_for_host(SELF_TEST_HOST) {
            dump_certificate(&mut lines, SELF_TEST_HOST, leaf.certificate_path());
        }
    }

    report.lines = lines;
    report
}

/// `openssl x509 -text -noout` for one certificate, full output kept.
fn dump_certificate(lines: &mut Vec<String>, label: &str, path: &Path) {
    let path_text = path.to_string_lossy().into_owned();
    lines.push(format!(
        "openssl x509 -text -noout for {label}: {path_text}"
    ));
    match commands::run(OPENSSL, &["x509", "-text", "-noout", "-in", &path_text]) {
        Ok(output) => {
            for line in tool_output(&output) {
                lines.push(format!("  {line}"));
            }
            if !output.status.success() {
                lines.push(format!(
                    "  openssl x509 for {label} ended with {}",
                    commands::describe_status(&output.status)
                ));
            }
        }
        Err(error) => lines.push(format!("  openssl could not run: {error}")),
    }
}

/// Verify the served leaf with LibreSSL, then check its SAN by hand.
///
/// `-verify_hostname` is deliberately absent: the `/usr/bin/openssl` on macOS
/// 10.15 is LibreSSL, which does not know the option and answers with its
/// `usage:` text, so every host failed before verifying anything. The hostname
/// is read from `openssl x509 -text -noout` instead, which both LibreSSL and
/// OpenSSL print in the same shape.
fn openssl_verify(
    host: &str,
    bundle: &Path,
    ca_cert: &Path,
    leaf: &Path,
    lines: &mut Vec<String>,
) -> CheckResult {
    let bundle_text = bundle.to_string_lossy().into_owned();
    let ca_text = ca_cert.to_string_lossy().into_owned();
    let leaf_text = leaf.to_string_lossy().into_owned();
    lines.push(format!(
        "openssl verify for {host}: -CAfile {bundle_text} -purpose sslserver -untrusted {ca_text} {leaf_text}"
    ));
    let verify = match commands::run(
        OPENSSL,
        &[
            "verify",
            "-CAfile",
            &bundle_text,
            "-purpose",
            "sslserver",
            "-untrusted",
            &ca_text,
            &leaf_text,
        ],
    ) {
        Ok(output) => output,
        Err(error) => {
            let reason = format!("openssl could not run: {error}");
            lines.push(format!("  {reason}"));
            return CheckResult::Skipped(reason);
        }
    };
    let output = tool_output(&verify);
    for line in &output {
        lines.push(format!("  {line}"));
    }
    let chain = if verify.status.success() {
        Ok(())
    } else {
        Err(first_error(&output, verify.status))
    };

    let san = openssl_san_check(host, &leaf_text, lines);
    match (chain, san) {
        (Ok(()), Ok(())) => CheckResult::Passed,
        (Err(chain), Ok(())) => CheckResult::Failed(format!("openssl verify: {chain}")),
        (Ok(()), Err(san)) => CheckResult::Failed(format!("the leaf does not cover {host}: {san}")),
        (Err(chain), Err(san)) => {
            CheckResult::Failed(format!("openssl verify: {chain}; SAN: {san}"))
        }
    }
}

/// The first non-empty line of a tool's output, or its exit status.
fn first_error(output: &[String], status: std::process::ExitStatus) -> String {
    output
        .iter()
        .find(|line| !line.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| commands::describe_status(&status))
}

/// Read the leaf's SAN list from `openssl x509 -text -noout` and match `host`.
fn openssl_san_check(host: &str, leaf: &str, lines: &mut Vec<String>) -> Result<(), String> {
    lines.push(format!(
        "openssl x509 -text -noout (SAN check for {host}): {leaf}"
    ));
    let output = commands::run(OPENSSL, &["x509", "-text", "-noout", "-in", leaf])
        .map_err(|error| format!("openssl could not run: {error}"))?;
    let text = tool_output(&output);
    for line in &text {
        lines.push(format!("  {line}"));
    }
    if !output.status.success() {
        return Err(first_error(&text, output.status));
    }
    let names = san_names(&text);
    if names.is_empty() {
        return Err("the leaf has no SAN entry".to_owned());
    }
    if names.iter().any(|name| name.eq_ignore_ascii_case(host)) {
        return Ok(());
    }
    Err(format!("its SAN is {}", names.join(", ")))
}

/// Every distinct `DNS:` name in `openssl x509` text output.
fn san_names(lines: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in lines {
        for part in line.split("DNS:").skip(1) {
            let name = part
                .split([',', ' ', ')'])
                .next()
                .unwrap_or_default()
                .trim();
            if !name.is_empty() && !names.iter().any(|known| known == name) {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// One `curl` request through the proxy trusting only the patched bundle.
fn curl_through_proxy(
    host: &str,
    proxy_addr: SocketAddr,
    bundle: &Path,
    lines: &mut Vec<String>,
) -> CheckResult {
    let proxy = format!("http://127.0.0.1:{}", proxy_addr.port());
    let url = format!("https://{host}/");
    let bundle = bundle.to_string_lossy().into_owned();
    let max_time = CURL_MAX_TIME_SECONDS.to_string();
    lines.push(format!(
        "curl for {url} through {proxy}: --cacert {bundle} --noproxy \"\" --max-time {max_time}"
    ));
    let output = match commands::run(
        CURL,
        &[
            "--proxy",
            &proxy,
            "--cacert",
            &bundle,
            // An inherited NO_PROXY must not turn this into a direct request
            "--noproxy",
            "",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "3",
            "--max-time",
            &max_time,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} verify=%{ssl_verify_result}",
            &url,
        ],
    ) {
        Ok(output) => output,
        Err(error) => {
            let reason = format!("curl could not run: {error}");
            lines.push(format!("  {reason}"));
            return CheckResult::Skipped(reason);
        }
    };
    for line in tool_output(&output) {
        lines.push(format!("  {line}"));
    }

    if output.status.success() {
        return CheckResult::Passed;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let verify_result = stdout
        .split("verify=")
        .nth(1)
        .and_then(|value| value.trim().parse::<i64>().ok());
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let code = output
        .status
        .code()
        .map_or_else(|| "terminated".to_owned(), |code| code.to_string());
    match verify_result {
        // Anything but 0 is a certificate verdict, which is what this blocks on
        Some(result) if result != 0 => CheckResult::Failed(format!(
            "curl rejected the certificate (verify result {result}): {}",
            if stderr.is_empty() {
                "no error text"
            } else {
                &stderr
            }
        )),
        _ => CheckResult::Skipped(format!(
            "curl could not complete the request (exit {code}): {}",
            if stderr.is_empty() {
                "no error text"
            } else {
                &stderr
            }
        )),
    }
}

/// Every line a tool printed, stdout first, with a marker if either was cut.
fn tool_output(output: &Output) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cut = false;
    for stream in [&output.stdout, &output.stderr] {
        for line in String::from_utf8_lossy(stream).lines() {
            if lines.len() >= TOOL_OUTPUT_LINE_LIMIT {
                cut = true;
                break;
            }
            lines.push(line.trim_end().to_owned());
        }
    }
    if cut {
        lines.push(format!("… output cut after {TOOL_OUTPUT_LINE_LIMIT} lines"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(
        host: &str,
        rustls: CheckResult,
        openssl: CheckResult,
        curl: CheckResult,
    ) -> HostCheck {
        HostCheck {
            host: host.to_owned(),
            rustls,
            openssl,
            curl,
        }
    }

    fn report(hosts: Vec<HostCheck>) -> CaSelfTest {
        CaSelfTest {
            lines: Vec::new(),
            hosts,
            matched: 1,
            mismatched: 0,
            ca_fingerprint: Some("AA".to_owned()),
            leaf_fingerprint: None,
            error: None,
        }
    }

    #[test]
    fn only_the_settings_hosts_block_a_launch() {
        let mut other_failed = report(vec![
            result(
                "clientsettings.roblox.com",
                CheckResult::Passed,
                CheckResult::Passed,
                CheckResult::Skipped("no patched cacert.pem was found".to_owned()),
            ),
            result(
                "clientsettingscdn.roblox.com",
                CheckResult::Passed,
                CheckResult::Passed,
                CheckResult::Passed,
            ),
            result(
                "apis.roblox.com",
                CheckResult::Failed("handshake failed".to_owned()),
                CheckResult::Passed,
                CheckResult::Skipped("not run".to_owned()),
            ),
        ]);
        assert!(
            !other_failed.blocks_launch(),
            "a non-critical host cannot block"
        );

        other_failed.hosts[1].openssl = CheckResult::Failed("verify error".to_owned());
        assert!(other_failed.blocks_launch(), "a critical host must block");
    }

    #[test]
    fn a_bundle_mismatch_always_blocks() {
        let mut mismatched = report(vec![]);
        mismatched.mismatched = 1;
        assert!(mismatched.blocks_launch());

        let mut missing = report(vec![]);
        missing.matched = 0;
        assert!(missing.blocks_launch());
    }

    #[test]
    fn host_lines_name_every_client() {
        let check = result(
            "apis.roblox.com",
            CheckResult::Passed,
            CheckResult::Failed("leaf: C = US".to_owned()),
            CheckResult::Skipped("no patched cacert.pem was found".to_owned()),
        );
        assert_eq!(
            check.line(),
            "apis.roblox.com: rustls PASS, openssl FAIL (leaf: C = US), curl SKIP (no patched cacert.pem was found)"
        );
        assert!(check.failed());
        assert!(!result(
            "apis.roblox.com",
            CheckResult::Passed,
            CheckResult::Passed,
            CheckResult::Passed
        )
        .failed());
    }

    #[test]
    fn results_carry_labels_and_details() {
        assert_eq!(CheckResult::Passed.label(), "PASS");
        assert_eq!(CheckResult::Failed("x".to_owned()).label(), "FAIL");
        assert_eq!(CheckResult::Skipped("x".to_owned()).label(), "SKIP");
        assert_eq!(CheckResult::Passed.detail(), None);
        assert_eq!(CheckResult::Failed("x".to_owned()).detail(), Some("x"));
    }

    #[test]
    fn san_names_reads_every_dns_entry() {
        let text = vec![
            "            X509v3 Subject Alternative Name:".to_owned(),
            "                DNS:clientsettings.roblox.com, DNS:clientsettingscdn.roblox.com"
                .to_owned(),
            "    Signature Algorithm: sha256WithRSAEncryption".to_owned(),
        ];
        assert_eq!(
            san_names(&text),
            vec![
                "clientsettings.roblox.com".to_owned(),
                "clientsettingscdn.roblox.com".to_owned()
            ]
        );
        let empty: Vec<String> = Vec::new();
        assert!(san_names(&empty).is_empty());
    }

    #[test]
    fn skips_do_not_trigger_a_reset() {
        let mut skipped = report(vec![result(
            "apis.roblox.com",
            CheckResult::Passed,
            CheckResult::Skipped("openssl is not installed".to_owned()),
            CheckResult::Skipped("openssl is not installed".to_owned()),
        )]);
        assert!(!skipped.any_failed(), "a skip is not a failure");

        skipped.hosts[0].openssl = CheckResult::Failed("leaf: C = US".to_owned());
        assert!(skipped.any_failed(), "a real failure must reset");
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
        let ca = CertificateAuthority::ensure(dir.path().join("proxy_ca")).expect("ca");
        let other = CertificateAuthority::ensure(dir.path().join("other")).expect("other ca");
        // An upstream-sized bundle plus someone else's Fleasion CA.
        let mut bundle = format!("{}\n", "x".repeat(4096));
        bundle.push_str(other.certificate_pem());
        std::fs::write(ssl.join("cacert.pem"), bundle).expect("write bundle");

        let patcher = RobloxPatcher::with_paths(
            ca.certificate_pem().to_owned(),
            Some(vec![resources.clone()]),
            dir.path().join("backups"),
            dir.path().join("modes.json"),
        );
        let report = run_ca_self_test(&patcher, SocketAddr::from(([127, 0, 0, 1], 9)), Some(&ca));
        // The patch pass replaces the stale CA, so the bundle matches again and
        // only the (deliberately dead) loopback proxy can fail the handshake.
        assert_eq!(report.mismatched, 0, "lines: {:?}", report.lines);
        assert_eq!(report.matched, 1);
        assert_eq!(report.hosts.len(), INTERCEPTED_HOSTS.len());
        assert!(
            report.hosts.iter().all(|check| check.rustls.failed()),
            "every host must fail against a dead proxy: {:?}",
            report.host_lines()
        );
        assert!(report.blocks_launch());
        assert!(!report.passed());
        // The files themselves are valid: openssl must accept them when it is
        // installed, which is what proves the certificate (not the proxy) is
        // what rustls was judging
        if let Some(check) = report
            .hosts
            .iter()
            .find(|check| check.host == SELF_TEST_HOST)
        {
            assert!(
                !check.openssl.failed(),
                "openssl rejected our own certificate: {}",
                check.line()
            );
        }
    }
}
