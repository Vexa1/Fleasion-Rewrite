//! Support diagnostics: the CA audit and the system report.
//!
//! Both functions log every line they produce (`cert`, `keychain`, `fflag` or
//! `app`) and return the same lines, so the dashboard can copy them into a
//! report without re-reading anything.
//!
//! The CA audit is the one that answers "why does Roblox reject the proxy
//! certificate": it lists the proxy CA, the copy inside every Roblox
//! `ssl/cacert.pem`, the login-keychain copy, the backup file, the
//! `DFFlagHttpUseEmbeddedCaCerts` value and what `security verify-cert` says,
//! each compared by SHA-256 fingerprint.

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use fleasion_core::flog;
use fleasion_core::logging::utc_parts;
use fleasion_proxy::ca::CertificateAuthority;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use crate::backup::BackupStore;
use crate::cert_bundle;
use crate::client_settings::{self, EMBEDDED_CA_FLAG};
use crate::commands;
use crate::discovery;
use crate::keychain;

/// Header printed before the CA audit block.
pub const CA_AUDIT_HEADER: &str = "CA audit";
/// Header printed before the system report block.
pub const SYSTEM_REPORT_HEADER: &str = "System report";

/// How many `pgrep` lines the system report keeps.
pub const PROCESS_LINE_LIMIT: usize = 20;

/// Who a line belongs to, so it is logged with the right component tag.
#[derive(Clone, Copy)]
enum Origin {
    Cert,
    Keychain,
    Fflag,
    App,
}

/// Lines collected while auditing, each also sent to the log.
struct Audit {
    lines: Vec<String>,
}

impl Audit {
    fn new() -> Self {
        Self { lines: Vec::new() }
    }

    fn cert(&mut self, line: impl Into<String>) {
        self.push(Origin::Cert, line);
    }

    fn keychain(&mut self, line: impl Into<String>) {
        self.push(Origin::Keychain, line);
    }

    fn fflag(&mut self, line: impl Into<String>) {
        self.push(Origin::Fflag, line);
    }

    fn app(&mut self, line: impl Into<String>) {
        self.push(Origin::App, line);
    }

    fn cert_warn(&mut self, line: impl Into<String>) {
        self.warn(Origin::Cert, line);
    }

    fn keychain_warn(&mut self, line: impl Into<String>) {
        self.warn(Origin::Keychain, line);
    }

    fn push(&mut self, origin: Origin, line: impl Into<String>) {
        let line = line.into();
        match origin {
            Origin::Cert => flog!(info, Cert, "{}", line),
            Origin::Keychain => flog!(info, Keychain, "{}", line),
            Origin::Fflag => flog!(info, Fflag, "{}", line),
            Origin::App => flog!(info, App, "{}", line),
        }
        self.lines.push(line);
    }

    fn warn(&mut self, origin: Origin, line: impl Into<String>) {
        let line = line.into();
        match origin {
            Origin::Cert => flog!(warn, Cert, "{}", line),
            Origin::Keychain => flog!(warn, Keychain, "{}", line),
            Origin::Fflag => flog!(warn, Fflag, "{}", line),
            Origin::App => flog!(warn, App, "{}", line),
        }
        self.lines.push(line);
    }
}

/// Facts about one certificate the audit cares about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateFacts {
    /// `RSA`, `EC` or the raw OID.
    pub key_type: String,
    /// Key size in bits, or `0` when unknown.
    pub key_bits: usize,
    /// Not-before date as printed by the certificate.
    pub not_before: String,
    /// Not-after date as printed by the certificate.
    pub not_after: String,
}

/// Audit the proxy CA, every Roblox bundle, the keychain and the CA flag.
///
/// Logs every line and returns them in order, starting with the proxy CA so a
/// reader sees what everything else is compared against.
#[must_use]
pub fn ca_audit() -> Vec<String> {
    let mut audit = Audit::new();

    let ca = match CertificateAuthority::ensure_default() {
        Ok(ca) => Some(ca),
        Err(error) => {
            audit.cert_warn(format!("Proxy CA: unavailable ({error})"));
            None
        }
    };
    let expected = ca.as_ref().map(CertificateAuthority::fingerprint_sha256);

    if let Some(ca) = &ca {
        audit.cert(format!(
            "Proxy CA certificate: {} ({})",
            ca.certificate_path().display(),
            file_facts(&ca.certificate_path())
        ));
        let fingerprint = ca.fingerprint_sha256();
        audit.cert(format!(
            "Proxy CA SHA-256 fingerprint: {fingerprint}{}",
            if ca.was_generated() {
                " (generated this run)"
            } else {
                ""
            }
        ));
        match certificate_facts(ca.certificate_pem()) {
            Some(facts) => audit.cert(format!(
                "Proxy CA key: {} {} bits, valid {} to {}",
                facts.key_type, facts.key_bits, facts.not_before, facts.not_after
            )),
            None => audit.cert_warn("Proxy CA: the certificate could not be parsed"),
        }
        audit.cert(format!(
            "Proxy CA private key: {} ({})",
            ca.private_key_path().display(),
            file_facts(&ca.private_key_path())
        ));
    }
    audit.cert(format!(
        "Proxy CA directory: {}",
        fleasion_core::paths::proxy_ca_dir().display()
    ));

    let installs = discovery::find_roblox_resource_dirs(true);
    if installs.is_empty() {
        audit.cert_warn("Roblox: no install was found, so no ssl/cacert.pem could be audited");
    }
    let backups = BackupStore::new();
    for resources in &installs {
        audit_install(&mut audit, resources, expected.as_deref(), &backups);
    }

    audit_keychain(&mut audit, expected.as_deref());
    audit_verify_cert(&mut audit, ca.as_ref());

    audit.lines
}

fn audit_install(
    audit: &mut Audit,
    resources: &Path,
    expected: Option<&str>,
    backups: &BackupStore,
) {
    let cacert = resources.join("ssl").join("cacert.pem");
    audit.cert(format!("Roblox install: {}", resources.display()));
    audit.cert(format!(
        "Roblox bundle: {} ({})",
        cacert.display(),
        file_facts(&cacert)
    ));

    match fs::read_to_string(&cacert) {
        Ok(text) => {
            let fingerprints = cert_bundle::fleasion_ca_fingerprints(&text);
            if fingerprints.is_empty() {
                audit.cert_warn(format!(
                    "{}: no Fleasion CA in the bundle (MISMATCH)",
                    cacert.display()
                ));
            }
            for fingerprint in fingerprints {
                audit.cert(format!(
                    "{}: Fleasion CA SHA-256 {fingerprint} {}",
                    cacert.display(),
                    match_label(expected, &fingerprint)
                ));
            }
        }
        Err(error) => audit.cert_warn(format!("{}: unreadable ({error})", cacert.display())),
    }

    let backup = backups.data_path(&cacert);
    audit.cert(format!(
        "Roblox bundle backup: {} ({})",
        backup.display(),
        if backup.is_file() {
            file_facts(&backup)
        } else {
            "missing".to_owned()
        }
    ));

    let settings = client_settings::settings_paths(resources);
    if settings.is_empty() {
        audit.fflag(format!(
            "{EMBEDDED_CA_FLAG}: no ClientAppSettings.json for {}",
            resources.display()
        ));
    }
    for path in settings {
        let value = client_settings::flag_value(&path, EMBEDDED_CA_FLAG);
        match value {
            Some(value) => audit.fflag(format!(
                "{EMBEDDED_CA_FLAG} in {} ({}) is {value}",
                path.display(),
                file_facts(&path)
            )),
            None => audit.fflag(format!(
                "{EMBEDDED_CA_FLAG}: missing from {} ({})",
                path.display(),
                file_facts(&path)
            )),
        }
    }
}

fn audit_keychain(audit: &mut Audit, expected: Option<&str>) {
    let Some(keychain_path) = keychain::login_keychain() else {
        audit.keychain_warn("Login keychain: not found");
        return;
    };
    audit.keychain(format!(
        "Login keychain: {} ({})",
        keychain_path.display(),
        file_facts(&keychain_path)
    ));
    let stored = keychain::stored_certificates(&keychain_path);
    if stored.is_empty() {
        audit.keychain_warn(format!(
            "Login keychain: no Fleasion CA is trusted in {} (MISMATCH)",
            keychain_path.display()
        ));
        return;
    }
    for entry in stored {
        let fingerprint =
            cert_bundle::pem_fingerprint(&entry.pem).unwrap_or_else(|| "unreadable".to_owned());
        audit.keychain(format!(
            "Login keychain: Fleasion CA SHA-1 {} SHA-256 {fingerprint} {}",
            entry.thumbprint,
            match_label(expected, &fingerprint)
        ));
    }
}

fn audit_verify_cert(audit: &mut Audit, ca: Option<&CertificateAuthority>) {
    let Some(ca) = ca else {
        return;
    };
    let keychain_path = keychain::login_keychain();
    let arguments = verify_cert_arguments(&ca.certificate_path(), keychain_path.as_deref());
    let line = commands::format_command_line("/usr/bin/security", &arguments);
    let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match commands::run("/usr/bin/security", &borrowed) {
        Ok(output) if output.status.success() => {
            audit.keychain(format!("security verify-cert passed: {line}"));
        }
        Ok(output) => {
            let stderr = first_line(&String::from_utf8_lossy(&output.stderr));
            audit.keychain_warn(format!("security verify-cert failed: {line} -> {stderr}"));
        }
        Err(error) => {
            audit.keychain_warn(format!("security verify-cert could not run: {error}"));
        }
    }
}

/// `security verify-cert` arguments for the SSL policy in the login keychain.
#[must_use]
pub fn verify_cert_arguments(ca_cert: &Path, keychain: Option<&Path>) -> Vec<String> {
    let mut arguments = vec![
        "verify-cert".to_owned(),
        "-c".to_owned(),
        ca_cert.display().to_string(),
        "-p".to_owned(),
        "ssl".to_owned(),
    ];
    if let Some(keychain) = keychain {
        arguments.push("-k".to_owned());
        arguments.push(keychain.display().to_string());
    }
    arguments
}

/// Report the machine, the Fleasion build and Roblox's installed and running
/// state.
#[must_use]
pub fn system_report() -> Vec<String> {
    let mut audit = Audit::new();
    audit.app(format!(
        "Fleasion {} ({} {})",
        fleasion_core::APP_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    ));

    match commands::run("/usr/bin/sw_vers", &[]) {
        Ok(output) if output.status.success() => {
            for (key, value) in key_value_lines(&String::from_utf8_lossy(&output.stdout)) {
                audit.app(format!("{key}: {value}"));
            }
        }
        Ok(output) => audit.app(format!("sw_vers exited with {}", output.status)),
        Err(error) => audit.app(format!("sw_vers could not run: {error}")),
    }

    match commands::run("/usr/bin/uname", &["-m"]) {
        Ok(output) if output.status.success() => {
            audit.app(format!(
                "CPU architecture: {}",
                String::from_utf8_lossy(&output.stdout).trim()
            ));
        }
        Ok(output) => audit.app(format!("uname -m exited with {}", output.status)),
        Err(error) => audit.app(format!("uname -m could not run: {error}")),
    }

    let apps = discovery::player_app_candidates();
    if apps.is_empty() {
        audit.app("Roblox Player: no install bundle was found");
    }
    for app in apps {
        let executable = app.join("Contents").join("MacOS").join("RobloxPlayer");
        match installed_app_version(&app) {
            Some(version) => audit.app(format!(
                "Roblox Player: {} version {version} (executable {})",
                app.display(),
                if executable.is_file() {
                    "present"
                } else {
                    "MISSING"
                }
            )),
            None => audit.app(format!(
                "Roblox Player: {} (version unreadable, executable {})",
                app.display(),
                if executable.is_file() {
                    "present"
                } else {
                    "MISSING"
                }
            )),
        }
    }
    match discovery::running_player_executable() {
        Some(executable) => audit.app(format!(
            "Roblox process: running from {}",
            executable.display()
        )),
        None => audit.app("Roblox process: not running"),
    }

    match commands::run("/usr/bin/pgrep", &["-fl", "Roblox"]) {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let rendered = truncate_lines(&text, PROCESS_LINE_LIMIT);
            if rendered.is_empty() {
                audit.app("pgrep -fl Roblox: no matching process");
            } else {
                audit.app(format!("pgrep -fl Roblox: {rendered}"));
            }
        }
        Err(error) => audit.app(format!("pgrep -fl Roblox could not run: {error}")),
    }

    audit.lines
}

/// CA facts parsed from a PEM certificate.
#[must_use]
pub fn certificate_facts(pem: &str) -> Option<CertificateFacts> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let (_, certificate) = X509Certificate::from_der(&block.contents).ok()?;
    let key = certificate.public_key().parsed().ok()?;
    Some(CertificateFacts {
        key_type: key_type(&certificate.public_key().algorithm.algorithm.to_id_string()),
        key_bits: key.key_size(),
        not_before: certificate.validity().not_before.to_string(),
        not_after: certificate.validity().not_after.to_string(),
    })
}

fn key_type(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA".to_owned(),
        "1.2.840.10045.2.1" => "EC".to_owned(),
        "1.2.840.10040.4.1" => "DSA".to_owned(),
        other => format!("OID {other}"),
    }
}

/// `MATCH` when the fingerprint equals the proxy CA's, otherwise `MISMATCH`.
#[must_use]
pub fn match_label(expected: Option<&str>, actual: &str) -> &'static str {
    if expected == Some(actual) {
        "MATCH"
    } else {
        "MISMATCH"
    }
}

/// Size and modification time of a file, or why it could not be read.
#[must_use]
pub fn file_facts(path: &Path) -> String {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return "missing".to_owned(),
        Err(error) => return format!("unreadable: {error}"),
    };
    let modified = metadata
        .modified()
        .ok()
        .map(format_time)
        .unwrap_or_else(|| "unknown time".to_owned());
    format!("{} bytes, modified {modified}", metadata.len())
}

/// `YYYY-MM-DD HH:MM:SS.mmm` in UTC.
#[must_use]
pub fn format_time(time: SystemTime) -> String {
    utc_parts(time).format_ms()
}

/// One asset of a `Key: Value` command output, in order.
#[must_use]
pub fn key_value_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            let key = key.trim();
            let value = value.trim();
            if key.is_empty() || value.is_empty() {
                return None;
            }
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

/// First `max` lines of `text` joined with ` | `, noting how many were cut.
#[must_use]
pub fn truncate_lines(text: &str, max: usize) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let kept = lines.len().min(max);
    let mut rendered = lines[..kept].join(" | ");
    if lines.len() > kept {
        rendered.push_str(&format!(" | … {} more lines", lines.len() - kept));
    }
    rendered
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().trim().to_owned()
}

/// Roblox's version from an app bundle's `Contents/Info.plist`.
#[must_use]
pub fn installed_app_version(app: &Path) -> Option<String> {
    let plist = fs::read_to_string(app.join("Contents").join("Info.plist")).ok()?;
    app_version_from_plist(&plist)
}

/// `CFBundleShortVersionString` from an XML property list.
#[must_use]
pub fn app_version_from_plist(plist: &str) -> Option<String> {
    let marker = "<key>CFBundleShortVersionString</key>";
    let after = &plist[plist.find(marker)? + marker.len()..];
    let start = after.find("<string>")? + "<string>".len();
    let end = after[start..].find("</string>")?;
    let version = after[start..start + end].trim();
    (!version.is_empty()).then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_ca_facts_report_rsa_2048() {
        let dir = tempfile::tempdir().expect("temp");
        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        let facts = certificate_facts(ca.certificate_pem()).expect("facts");
        assert_eq!(facts.key_type, "RSA");
        assert_eq!(facts.key_bits, 2048);
        assert!(!facts.not_before.is_empty());
        assert!(!facts.not_after.is_empty());
    }

    #[test]
    fn match_labels_compare_fingerprints() {
        assert_eq!(match_label(Some("ab:cd"), "ab:cd"), "MATCH");
        assert_eq!(match_label(Some("ab:cd"), "00:11"), "MISMATCH");
        assert_eq!(match_label(None, "00:11"), "MISMATCH");
    }

    #[test]
    fn file_facts_report_size_and_missing_files() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("cacert.pem");
        fs::write(&file, b"12345").expect("write");
        let facts = file_facts(&file);
        assert!(facts.starts_with("5 bytes, modified "), "got {facts}");
        assert_eq!(file_facts(&dir.path().join("gone")), "missing");
    }

    #[test]
    fn sw_vers_output_is_split_into_pairs() {
        let text = "ProductName:\tmacOS\nProductVersion:\t10.15.7\nBuildVersion:\t19H2026\n\n";
        assert_eq!(
            key_value_lines(text),
            vec![
                ("ProductName".to_owned(), "macOS".to_owned()),
                ("ProductVersion".to_owned(), "10.15.7".to_owned()),
                ("BuildVersion".to_owned(), "19H2026".to_owned()),
            ]
        );
    }

    #[test]
    fn long_process_lists_are_truncated_with_a_count() {
        let text = (0..25)
            .map(|index| format!("{index} RobloxPlayer"))
            .collect::<Vec<_>>()
            .join("\n");
        let rendered = truncate_lines(&text, 20);
        assert!(rendered.ends_with("… 5 more lines"));
        assert_eq!(rendered.matches("RobloxPlayer").count(), 20);
        assert_eq!(truncate_lines("", 5), "");
        assert_eq!(truncate_lines("one\ntwo", 5), "one | two");
    }

    #[test]
    fn plist_versions_are_read_by_key() {
        let plist = r#"<dict>
    <key>CFBundleIdentifier</key>
    <string>com.roblox.RobloxPlayer</string>
    <key>CFBundleShortVersionString</key>
    <string>0.680.0.6801234</string>
</dict>"#;
        assert_eq!(
            app_version_from_plist(plist),
            Some("0.680.0.6801234".to_owned())
        );
        assert_eq!(app_version_from_plist("<dict></dict>"), None);
        assert_eq!(
            app_version_from_plist("<key>CFBundleShortVersionString</key><string></string>"),
            None
        );
    }

    #[test]
    fn verify_cert_arguments_name_the_certificate_and_keychain() {
        let arguments = verify_cert_arguments(
            Path::new("/Users/me/Library/ca.pem"),
            Some(Path::new("/Users/me/Library/Keychains/login.keychain-db")),
        );
        assert_eq!(arguments[0], "verify-cert");
        assert_eq!(arguments[1], "-c");
        assert_eq!(arguments[2], "/Users/me/Library/ca.pem");
        assert_eq!(arguments[3], "-p");
        assert_eq!(arguments[4], "ssl");
        assert_eq!(arguments[5], "-k");
        assert!(arguments[6].ends_with("login.keychain-db"));

        let without = verify_cert_arguments(Path::new("/tmp/ca.pem"), None);
        assert_eq!(without.len(), 5);
    }
}
