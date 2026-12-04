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
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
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
/// Header printed before the Roblox log block.
pub const ROBLOX_LOG_HEADER: &str = "Roblox Player log";
/// Header printed before the Roblox certificate-flag block.
pub const ROBLOX_SECURITY_HEADER: &str = "Roblox certificate flags";

/// The installed Player executable whose FastFlags are inspected.
#[must_use]
pub fn roblox_player_executable() -> Option<PathBuf> {
    let path = PathBuf::from(crate::direct_launch::ROBLOX_PLAYER_BINARY);
    path.is_file().then_some(path)
}

/// Where the background certificate scan reads from and caches to.
///
/// `None` when no Player executable is installed. The Roblox version from the
/// app bundle is part of the cache key, so an update triggers a fresh scan.
pub fn roblox_security_target() -> Option<fleasion_core::modifications::security_scan::ScanTarget> {
    use fleasion_core::modifications::security_scan::{default_cache_file, ScanTarget};

    let path = roblox_player_executable()?;
    let version = path
        .ancestors()
        .nth(3)
        .and_then(installed_app_version)
        .unwrap_or_else(|| "unknown".to_owned());
    Some(ScanTarget {
        path,
        version,
        cache_file: default_cache_file(),
    })
}

/// Every `ClientAppSettings.json` Fleasion patches for the installed Player.
///
/// The TLS experiments write one flag set into exactly these files and restore
/// them afterwards, so this is the same pair [`crate::client_settings`] owns.
#[must_use]
pub fn roblox_settings_paths() -> Vec<PathBuf> {
    let Some(executable) = roblox_player_executable() else {
        return Vec::new();
    };
    // <Roblox.app>/Contents/MacOS/RobloxPlayer -> <Roblox.app>/Contents
    let Some(contents) = executable.parent().and_then(Path::parent) else {
        return Vec::new();
    };
    let resources = contents.join("Resources");
    if !resources.is_dir() {
        return Vec::new();
    }
    client_settings::settings_paths(&resources)
}

/// The newest `*_Player_*_last.log` and its text, never a CrashHandler log.
///
/// The TLS experiments read this file after each launch: `TlsVerificationFail`
/// is printed by Roblox's own HTTP stack and appears nowhere else.
#[must_use]
pub fn newest_player_log() -> Option<(PathBuf, String)> {
    let folder = roblox_log_dir()?;
    let path = newest_log(&folder, is_player_log_name)?;
    let text = read_log(&path).ok()?;
    Some((path, text))
}

/// How many `pgrep` lines the system report keeps.
pub const PROCESS_LINE_LIMIT: usize = 20;

/// Lines kept from the start of the Player log.
pub const PLAYER_LOG_HEAD: usize = 20;
/// Lines kept from the end of the Player log.
pub const PLAYER_LOG_TAIL: usize = 40;
/// Matching Player log lines kept, so one noisy log cannot fill the report.
pub const PLAYER_LOG_MATCH_LIMIT: usize = 200;
/// Characters kept per Player log line.
pub const PLAYER_LOG_LINE_LIMIT: usize = 512;
/// Bytes read from one log file before only its ends are kept.
pub const PLAYER_LOG_BYTE_LIMIT: usize = 8 * 1024 * 1024;

/// Lowercase substrings that make a Roblox log line worth reporting.
pub const PLAYER_LOG_KEYWORDS: [&str; 11] = [
    "error",
    "tlsverificationfail",
    "fetch flag",
    "settingsurl",
    "cert",
    "ssl",
    "tls",
    "http",
    "curl",
    "fflag",
    "crash",
];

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
        audit.cert("Proxy CA certificate fields:");
        for line in fleasion_proxy::ca::describe_certificate(ca.certificate_der()) {
            audit.cert(format!("  {line}"));
        }
        audit_leaf_certificates(&mut audit, ca.dir());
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

/// Every cached leaf certificate with its full extension list.
///
/// The leaves are what Roblox actually validates against the CA it trusts, so
/// the audit shows the chain that will be served: criticality of
/// `basicConstraints`/`keyUsage`, `extendedKeyUsage`, subject and authority key
/// identifiers, SANs and the validity window.
fn audit_leaf_certificates(audit: &mut Audit, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        audit.cert(format!(
            "Cached leaf certificates: {} is unreadable",
            dir.display()
        ));
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "crt"))
        .filter(|path| path.file_name().is_some_and(|name| name != "ca.crt"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        audit.cert("Cached leaf certificates: none yet");
        return;
    }
    for path in paths {
        audit.cert(format!(
            "Cached leaf certificate: {} ({})",
            path.display(),
            file_facts(&path)
        ));
        match fs::read_to_string(&path) {
            Ok(text) => match fleasion_proxy::selftest::pem_certificates(&text).first() {
                Some(der) => {
                    for line in fleasion_proxy::ca::describe_certificate(der) {
                        audit.cert(format!("  {line}"));
                    }
                }
                None => audit.cert_warn(format!("{}: no PEM certificate", path.display())),
            },
            Err(error) => audit.cert_warn(format!("{}: unreadable ({error})", path.display())),
        }
    }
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

/// Log the CA the proxy signs with and every copy trust depends on.
///
/// Printed at proxy start and after a reset: the signer fingerprint, the
/// certificate and signing-key public-key fingerprints, the CA in every managed
/// `ssl/cacert.pem` and the CA in the login keychain, each marked `match` or
/// `MISMATCH` against the signer.
pub fn log_trust_chain(ca: &CertificateAuthority) {
    ca.log_signer("Trust chain");
    let expected = ca.fingerprint_sha256();
    let patcher = crate::patcher::RobloxPatcher::new(ca.certificate_pem().to_owned());
    let bundles = patcher.cacert_paths();
    if bundles.is_empty() {
        fleasion_core::flog!(
            warn,
            Cert,
            "Trust chain: no ssl/cacert.pem was found to check"
        );
    }
    for path in bundles {
        let found = std::fs::read_to_string(&path)
            .map(|bundle| cert_bundle::fleasion_ca_fingerprints(&bundle))
            .unwrap_or_default();
        if found.is_empty() {
            fleasion_core::flog!(
                warn,
                Cert,
                "Trust chain: no Fleasion CA in {}",
                path.display()
            );
            continue;
        }
        for fingerprint in found {
            fleasion_core::flog!(
                info,
                Cert,
                "Trust chain: {} holds CA {fingerprint} ({})",
                path.display(),
                if fingerprint == expected {
                    "match"
                } else {
                    "MISMATCH"
                }
            );
        }
    }
    match keychain::login_keychain() {
        Some(keychain) => {
            let stored = keychain::stored_certificates(&keychain);
            if stored.is_empty() {
                fleasion_core::flog!(
                    warn,
                    Cert,
                    "Trust chain: no Fleasion CA in {}",
                    keychain.display()
                );
            }
            for entry in stored {
                let fingerprint = cert_bundle::pem_fingerprint(&entry.pem)
                    .unwrap_or_else(|| "unreadable".to_owned());
                fleasion_core::flog!(
                    info,
                    Cert,
                    "Trust chain: {} holds CA {fingerprint} ({})",
                    keychain.display(),
                    if fingerprint == expected {
                        "match"
                    } else {
                        "MISMATCH"
                    }
                );
            }
        }
        None => fleasion_core::flog!(warn, Cert, "Trust chain: the login keychain was not found"),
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
    // What the user domain actually stores, not just what we asked it to store.
    let settings = keychain::dump_user_trust_settings();
    match &settings.error {
        Some(error) => audit.keychain_warn(format!(
            "security dump-trust-settings (user domain) failed: {error}"
        )),
        None if settings.lines.is_empty() => audit.keychain(
            "security dump-trust-settings (user domain): no user trust settings are stored"
                .to_owned(),
        ),
        None => {
            audit.keychain(format!(
                "security dump-trust-settings (user domain): {} line(s), {} mentioning {}",
                settings.lines.len(),
                settings.fleasion_entries,
                keychain::CA_COMMON_NAME
            ));
            for line in settings.lines.iter().take(200) {
                audit.keychain(format!("trust-settings: {line}"));
            }
        }
    }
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

    // One leaf as well: it is the certificate Roblox actually connects to, and a
    // trusted CA that cannot sign a chain for it would still fail the launch.
    match ca.leaf_for_host("clientsettingscdn.roblox.com") {
        Ok(leaf) => {
            let arguments =
                verify_cert_arguments(leaf.certificate_path(), keychain_path.as_deref());
            let line = commands::format_command_line("/usr/bin/security", &arguments);
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            match commands::run("/usr/bin/security", &borrowed) {
                Ok(output) if output.status.success() => {
                    audit.keychain(format!("security verify-cert passed for the leaf: {line}"));
                }
                Ok(output) => {
                    let stderr = first_line(&String::from_utf8_lossy(&output.stderr));
                    audit.keychain_warn(format!(
                        "security verify-cert failed for the leaf: {line} -> {stderr}"
                    ));
                }
                Err(error) => {
                    audit.keychain_warn(format!(
                        "security verify-cert could not run for the leaf: {error}"
                    ));
                }
            }
        }
        Err(error) => audit.keychain_warn(format!(
            "The clientsettingscdn.roblox.com leaf could not be prepared: {error}"
        )),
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

/// `~/Library/Logs/Roblox`, where the Player and its updater write.
#[must_use]
pub fn roblox_log_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Logs")
            .join("Roblox"),
    )
}

/// Excerpts of Roblox's own logs for the diagnostic report.
///
/// Roblox's Player log is the only place that records why its TLS client
/// rejected the proxy certificate (`TlsVerificationFail`, `fetch flag`, the
/// settings URL it was fetching), so the report carries the start of the newest
/// Player log, every error-ish line and its end. The newest updater log is
/// added when there is one. Every line is redacted and shortened before it is
/// returned, because this text is pasted into support requests.
#[must_use]
pub fn roblox_log_lines() -> Vec<String> {
    let mut lines = Vec::new();
    let Some(folder) = roblox_log_dir() else {
        lines.push("Folder: HOME is not set, so the Roblox log folder is unknown".to_owned());
        return lines;
    };
    lines.push(format!("Folder: {}", folder.display()));
    if !folder.is_dir() {
        lines.push("The Roblox log folder does not exist; Roblox has not run yet".to_owned());
        return lines;
    }
    match newest_log(&folder, is_player_log_name) {
        Some(path) => {
            flog!(info, App, "Roblox Player log: {}", path.display());
            lines.extend(player_log_excerpt(&path));
        }
        None => {
            lines.push("No *_Player_*_last.log file (CrashHandler logs are never used)".to_owned())
        }
    }
    match newest_log(&folder, is_updater_log_name) {
        Some(path) => {
            flog!(info, App, "Roblox updater log: {}", path.display());
            lines.extend(updater_log_excerpt(&path));
        }
        None => lines.push("Updater log: none found".to_owned()),
    }
    lines
}

/// Whether a file name looks like a Roblox Player session log.
#[must_use]
pub fn is_player_log_name(name: &str) -> bool {
    name.contains("_Player_")
        && name.ends_with("_last.log")
        && !name.to_ascii_lowercase().contains("crashhandler")
}

/// Whether a file name looks like a Roblox installer or updater log.
#[must_use]
pub fn is_updater_log_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.contains("installer") || lower.contains("updater")) && !lower.contains("crashhandler")
}

/// Whether a log line mentions an error, TLS, HTTP or a flag.
#[must_use]
pub fn is_interesting_log_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    PLAYER_LOG_KEYWORDS
        .iter()
        .any(|keyword| lower.contains(keyword))
}

/// Newest file in `folder` whose name `accept` likes.
fn newest_log(folder: &Path, accept: impl Fn(&str) -> bool) -> Option<PathBuf> {
    let entries = fs::read_dir(folder).ok()?;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !accept(&name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if best.as_ref().map_or(true, |(newest, _)| modified > *newest) {
            best = Some((modified, entry.path()));
        }
    }
    best.map(|(_, path)| path)
}

/// Start, matching lines and end of one Player log.
fn player_log_excerpt(path: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    let text = match read_log(path) {
        Ok(text) => text,
        Err(error) => {
            lines.push(format!(
                "Player log {} could not be read: {error}",
                path.display()
            ));
            return lines;
        }
    };
    let all: Vec<&str> = text.lines().collect();
    lines.push(format!(
        "Player log: {} ({})",
        path.display(),
        file_facts(path)
    ));

    lines.push(format!(
        "--- first {PLAYER_LOG_HEAD} lines of {} ---",
        all.len()
    ));
    for line in all.iter().take(PLAYER_LOG_HEAD) {
        lines.push(excerpt_line(line));
    }

    let matching: Vec<&str> = all
        .iter()
        .copied()
        .filter(|line| is_interesting_log_line(line))
        .collect();
    lines.push(format!(
        "--- {} line(s) mentioning errors, TLS, HTTP, flags or crashes ---",
        matching.len()
    ));
    if matching.is_empty() {
        lines.push("(no matching line)".to_owned());
    }
    for line in matching.iter().take(PLAYER_LOG_MATCH_LIMIT) {
        lines.push(excerpt_line(line));
    }
    if matching.len() > PLAYER_LOG_MATCH_LIMIT {
        lines.push(format!(
            "… {} more matching line(s) not shown",
            matching.len() - PLAYER_LOG_MATCH_LIMIT
        ));
    }

    lines.push(format!("--- last {PLAYER_LOG_TAIL} lines ---"));
    for line in &all[all.len().saturating_sub(PLAYER_LOG_TAIL)..] {
        lines.push(excerpt_line(line));
    }
    lines
}

/// End of one updater log.
fn updater_log_excerpt(path: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    match read_log(path) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            lines.push(format!(
                "Updater log: {} ({}); last {PLAYER_LOG_TAIL} line(s)",
                path.display(),
                file_facts(path)
            ));
            for line in &all[all.len().saturating_sub(PLAYER_LOG_TAIL)..] {
                lines.push(excerpt_line(line));
            }
        }
        Err(error) => lines.push(format!(
            "Updater log {} could not be read: {error}",
            path.display()
        )),
    }
    lines
}

/// Read a log file, keeping both ends of one too large to hold.
fn read_log(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let length = file.metadata()?.len();
    if length as usize <= PLAYER_LOG_BYTE_LIMIT {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    // The head names the version and the tail holds the failure, so the middle
    // is dropped rather than the part worth reading
    let head_length = PLAYER_LOG_BYTE_LIMIT / 4;
    let tail_length = PLAYER_LOG_BYTE_LIMIT - head_length;
    let mut head = vec![0_u8; head_length];
    file.read_exact(&mut head)?;
    file.seek(SeekFrom::End(-(tail_length as i64)))?;
    let mut tail = vec![0_u8; tail_length];
    file.read_exact(&mut tail)?;
    let mut text = String::from_utf8_lossy(&head).into_owned();
    text.push_str(&format!(
        "\n… {length} byte log, its middle was not read …\n"
    ));
    text.push_str(&String::from_utf8_lossy(&tail));
    Ok(text)
}

/// One log line, redacted and cut to [`PLAYER_LOG_LINE_LIMIT`].
fn excerpt_line(line: &str) -> String {
    let line = fleasion_core::logging::redact(line.trim_end());
    if line.len() <= PLAYER_LOG_LINE_LIMIT {
        return line;
    }
    let mut end = PLAYER_LOG_LINE_LIMIT;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &line[..end])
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
    fn player_log_names_exclude_crash_handler_files() {
        assert!(is_player_log_name(
            "0.749.0.7491426_20241203_101112_Player_4321_last.log"
        ));
        assert!(!is_player_log_name(
            "0.749.0.7491426_20241203_101112_CrashHandler_4321_last.log"
        ));
        assert!(!is_player_log_name("RobloxPlayerInstaller.log"));
        assert!(!is_player_log_name("0.749_first.log"));
    }

    #[test]
    fn updater_log_names_are_installer_logs() {
        assert!(is_updater_log_name("RobloxPlayerInstaller_2024.log"));
        assert!(is_updater_log_name("RobloxUpdater.log"));
        assert!(!is_updater_log_name("0.749_Player_4321_last.log"));
        assert!(!is_updater_log_name("CrashHandler_installer.log"));
    }

    #[test]
    fn interesting_lines_cover_the_reported_failures() {
        for line in [
            "Error fetch flag exception: HttpError: TlsVerificationFail",
            "Warning settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/abc.dcz",
            "Failed to access version URL, Http status code: 0",
            "curl error 60",
            "DFFlagHttpUseEmbeddedCaCerts=False",
            "ssl/cacert.pem was loaded",
            "the client crashed",
        ] {
            assert!(is_interesting_log_line(line), "missed {line}");
        }
        assert!(!is_interesting_log_line("Info: game joined"));
    }

    #[test]
    fn player_log_excerpt_has_head_matches_and_tail() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir
            .path()
            .join("0.749.0.7491426_20241203_101112_Player_4321_last.log");
        let mut text = String::from("Roblox Player starting\n");
        for index in 0..80 {
            text.push_str(&format!("filler line {index}\n"));
        }
        text.push_str("Error fetch flag exception: HttpError: TlsVerificationFail\n");
        text.push_str("the end of the log\n");
        fs::write(&path, text).expect("write");

        let lines = player_log_excerpt(&path);
        assert!(lines[0].starts_with("Player log: "), "got {}", lines[0]);
        assert!(lines[0].contains("bytes, modified "));
        assert!(
            lines[1].starts_with("--- first 20 lines"),
            "got {}",
            lines[1]
        );
        assert!(lines.iter().any(|line| line == "Roblox Player starting"));
        assert!(lines
            .iter()
            .any(|line| line.contains("TlsVerificationFail")));
        assert_eq!(lines.last().map(String::as_str), Some("the end of the log"));
        let matching_header = lines
            .iter()
            .find(|line| line.starts_with("--- 1 line(s) mentioning"))
            .expect("matching header");
        assert!(matching_header.contains("mentioning errors, TLS"));
    }

    #[test]
    fn log_lines_are_redacted_and_cut() {
        let secret = "Cookie: .ROBLOSECURITY=abcdef";
        let rendered = excerpt_line(secret);
        assert!(!rendered.contains("abcdef"), "cookie leaked: {rendered}");
        assert!(rendered.contains("<redacted>"), "got {rendered}");

        let long = "x".repeat(PLAYER_LOG_LINE_LIMIT + 50);
        let rendered = excerpt_line(&long);
        assert!(rendered.ends_with('…'));
        assert_eq!(rendered.len(), PLAYER_LOG_LINE_LIMIT + '…'.len_utf8());
        assert_eq!(excerpt_line("plain"), "plain");
    }

    #[test]
    fn the_newest_matching_log_is_chosen() {
        let dir = tempfile::tempdir().expect("temp");
        let older = dir.path().join("old_Player_1_last.log");
        let newer = dir.path().join("new_Player_2_last.log");
        let crash = dir.path().join("CrashHandler_Player_3_last.log");
        fs::write(&older, "old").expect("write");
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&newer, "new").expect("write");
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&crash, "crash").expect("write");
        assert_eq!(
            newest_log(dir.path(), is_player_log_name),
            Some(newer),
            "the CrashHandler log is never picked"
        );
        assert_eq!(newest_log(dir.path(), is_updater_log_name), None);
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
