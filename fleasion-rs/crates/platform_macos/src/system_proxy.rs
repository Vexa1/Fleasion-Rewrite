//! macOS System Proxy routing through `networksetup`.
//!
//! System Proxy mode points the HTTP and HTTPS proxies of every enabled network
//! service at Fleasion's loopback listener. Unlike hosts mode it needs no
//! `/etc/hosts` write and no privileged helper; `networksetup` itself requires
//! an administrator account, but not `sudo`.
//!
//! Every mutation is preceded by a snapshot of the exact previous state, stored
//! in a per-process `system_proxy_restore-<pid>.json`. It is restored on Stop, on a clean
//! application exit, and by [`recover_pending`] on the next launch after a hard
//! crash. A small watchdog child also consumes that journal: it inherits the
//! write end of a pipe, ignores terminal signals, and restores the snapshot when
//! the dashboard disappears for any reason, including SIGINT, SIGTERM and
//! SIGKILL.

use std::fs::{self, OpenOptions};
#[cfg(target_os = "macos")]
use std::io::Read;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

/// Version written into the restore journal.
pub const JOURNAL_VERSION: u32 = 1;

/// Prefix for the per-process journal below Fleasion's configuration directory.
pub const JOURNAL_FILE_PREFIX: &str = "system_proxy_restore-";

/// Suffix for the per-process journal.
pub const JOURNAL_FILE_SUFFIX: &str = ".json";

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const LOOPBACK_PROXY_HOST: &str = "127.0.0.1";
const LOOPBACK_BYPASS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

static SYSTEM_PROXY_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    SYSTEM_PROXY_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Journal for this process below the active Fleasion configuration directory.
///
/// The PID keeps a watchdog from a previous run from touching a newer
/// session's snapshot, even when the application is relaunched immediately.
#[must_use]
pub fn default_journal_path() -> PathBuf {
    fleasion_core::config_dir().join(format!(
        "{JOURNAL_FILE_PREFIX}{}{JOURNAL_FILE_SUFFIX}",
        std::process::id()
    ))
}

/// One manual proxy's saved state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySetting {
    /// Whether the proxy was enabled.
    pub enabled: bool,
    /// Saved server, empty when the system never configured one.
    pub server: String,
    /// Saved port.
    pub port: u16,
    /// Whether the proxy required a password. System Proxy mode refuses to
    /// touch authenticated proxies because `networksetup -get*proxy` cannot
    /// read the stored password back.
    pub authenticated: bool,
}

impl ProxySetting {
    #[cfg(test)]
    fn disabled() -> Self {
        Self {
            enabled: false,
            server: String::new(),
            port: 0,
            authenticated: false,
        }
    }

    fn is_authenticated(&self) -> bool {
        self.authenticated
    }
}

/// Everything System Proxy mode changes for one network service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    /// Network service name exactly as `networksetup` prints it.
    pub service: String,
    /// HTTP proxy.
    pub web: ProxySetting,
    /// HTTPS proxy.
    pub secure_web: ProxySetting,
    /// SOCKS proxy, disabled while System Proxy mode runs.
    pub socks: ProxySetting,
    /// Bypass domains, in `networksetup` order.
    pub bypass_domains: Vec<String>,
    /// Automatic proxy configuration URL (left untouched; only its on/off
    /// state is temporarily disabled).
    pub auto_proxy_url: String,
    /// Whether automatic proxy configuration was enabled.
    pub auto_proxy_enabled: bool,
    /// Whether automatic proxy discovery was enabled.
    pub auto_discovery: bool,
}

/// The journal written before any network service is changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxySnapshot {
    /// Journal format version.
    pub version: u32,
    /// Unix timestamp when the snapshot was taken.
    pub created_at: u64,
    /// Process that owns the live session. A second Fleasion instance must not
    /// restore a journal whose owner is still running.
    #[serde(default)]
    pub owner_pid: u32,
    /// One entry per enabled network service.
    pub services: Vec<ServiceSnapshot>,
}

impl SystemProxySnapshot {
    /// Number of network services captured.
    #[must_use]
    pub fn service_count(&self) -> usize {
        self.services.len()
    }
}

/// One service restored by a successful restore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Services whose saved settings were put back.
    pub services: Vec<String>,
    /// Non-fatal notes, such as a disabled Auto Proxy having been turned off.
    pub warnings: Vec<String>,
}

/// A System Proxy session whose journal and watchdog are active.
pub struct SystemProxySession {
    snapshot: SystemProxySnapshot,
    journal: PathBuf,
    runner: Box<dyn CommandRunner>,
    watchdog: Option<Watchdog>,
    restored: bool,
    warnings: Vec<String>,
}

impl SystemProxySession {
    /// Capture the current state and point every enabled service at
    /// `127.0.0.1:port`.
    pub fn apply(port: u16) -> Result<Self, SystemProxyError> {
        Self::apply_with_runner(
            Box::new(NetworksetupRunner::default()),
            default_journal_path(),
            port,
            true,
        )
    }

    /// Same as [`apply`](Self::apply), with an injected runner and journal.
    ///
    /// `with_watchdog` is false in tests so applying does not create a second
    /// process.
    pub fn apply_with_runner(
        runner: Box<dyn CommandRunner>,
        journal: PathBuf,
        port: u16,
        with_watchdog: bool,
    ) -> Result<Self, SystemProxyError> {
        let _guard = lock();

        // A journal left by an earlier crash takes precedence: restore it before
        // taking a new snapshot or the stale proxy values would be recorded as
        // the "original" state.
        if journal.exists() {
            let pending = read_journal(&journal)?;
            if journal_owner_is_live(&pending) {
                return Err(SystemProxyError::AnotherInstance(pending.owner_pid));
            }
            restore_snapshot_with(runner.as_ref(), &pending)?;
            remove_journal(&journal)?;
        }

        let services = list_services(runner.as_ref())?;
        if services.is_empty() {
            return Err(SystemProxyError::NoEnabledServices);
        }

        let mut snapshots = Vec::with_capacity(services.len());
        for service in services {
            snapshots.push(read_service(runner.as_ref(), service)?);
        }
        if let Some((service, kind)) = snapshots.iter().find_map(|snapshot| {
            [
                ("HTTP", &snapshot.web),
                ("HTTPS", &snapshot.secure_web),
                ("SOCKS", &snapshot.socks),
            ]
            .into_iter()
            .find(|(_, setting)| setting.is_authenticated())
            .map(|(kind, _)| (snapshot.service.clone(), kind))
        }) {
            return Err(SystemProxyError::AuthenticatedProxy { service, kind });
        }

        let snapshot = SystemProxySnapshot {
            version: JOURNAL_VERSION,
            created_at: unix_timestamp(),
            owner_pid: std::process::id(),
            services: snapshots,
        };
        write_journal(&journal, &snapshot)?;

        let watchdog = if with_watchdog {
            let Some(watchdog) = spawn_watchdog(&journal) else {
                // No network service has been changed yet, so removing the
                // journal is enough to leave the system exactly as it was.
                let _ = remove_journal(&journal);
                return Err(SystemProxyError::WatchdogUnavailable);
            };
            Some(watchdog)
        } else {
            None
        };
        let mut warnings = Vec::new();

        for service in &snapshot.services {
            if let Err(failure) = apply_service(runner.as_ref(), service, port) {
                // The first command can fail before any setting changed. In
                // that case do not touch the other services just to "restore"
                // values that were never modified.
                let restore = if failure.changed {
                    restore_snapshot_with(runner.as_ref(), &snapshot)
                } else {
                    Ok(RestoreReport::default())
                };
                if restore.is_ok() || !failure.changed {
                    let _ = remove_journal(&journal);
                }
                return Err(SystemProxyError::ApplyFailed {
                    service: service.service.clone(),
                    detail: failure.error.to_string(),
                    restored: restore.is_ok() || !failure.changed,
                });
            }
            if service.auto_proxy_enabled || service.auto_discovery {
                warnings.push(format!(
                    "{}: automatic proxy configuration was temporarily disabled and will be restored.",
                    service.service
                ));
            }
            if service.socks.enabled {
                warnings.push(format!(
                    "{}: SOCKS proxy was temporarily disabled and will be restored.",
                    service.service
                ));
            }
        }

        Ok(Self {
            snapshot,
            journal,
            runner,
            watchdog,
            restored: false,
            warnings,
        })
    }

    /// Services currently pointed at the Fleasion listener.
    #[must_use]
    pub fn services(&self) -> Vec<&str> {
        self.snapshot
            .services
            .iter()
            .map(|service| service.service.as_str())
            .collect()
    }

    /// Non-fatal notes collected while applying.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Put every saved setting back and remove the journal.
    pub fn restore(&mut self) -> Result<RestoreReport, SystemProxyError> {
        let _guard = lock();
        if self.restored {
            return Ok(RestoreReport::default());
        }
        let report = restore_snapshot_with(self.runner.as_ref(), &self.snapshot)?;
        remove_journal(&self.journal)?;
        self.restored = true;
        // Closing the pipe tells the watchdog that the restore succeeded.
        self.watchdog.take();
        Ok(report)
    }
}

impl Drop for SystemProxySession {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.restore();
        }
    }
}

/// Restore a journal left behind by an earlier crash.
///
/// Called once during dashboard startup. Returns `None` when there is nothing
/// to restore.
pub fn recover_pending() -> Result<Option<RestoreReport>, SystemProxyError> {
    let directory = fleasion_core::config_dir();
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(SystemProxyError::Io(error)),
    };

    let mut report = RestoreReport::default();
    let mut found = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.starts_with(JOURNAL_FILE_PREFIX) || !name.ends_with(JOURNAL_FILE_SUFFIX) {
            continue;
        }
        if let Some(part) = recover_pending_at(&path)? {
            found = true;
            report.services.extend(part.services);
            report.warnings.extend(part.warnings);
        }
    }
    Ok(found.then_some(report))
}

/// Restore one explicit journal, used by startup scanning and tests.
pub fn recover_pending_at(journal: &Path) -> Result<Option<RestoreReport>, SystemProxyError> {
    recover_pending_at_with_runner(&NetworksetupRunner::default(), journal)
}

fn recover_pending_at_with_runner(
    runner: &dyn CommandRunner,
    journal: &Path,
) -> Result<Option<RestoreReport>, SystemProxyError> {
    let _guard = lock();
    if !journal.exists() {
        return Ok(None);
    }
    let snapshot = read_journal(journal)?;
    if journal_owner_is_live(&snapshot) {
        // Another live dashboard owns these settings; it will restore them.
        return Ok(None);
    }
    let report = restore_snapshot_with(runner, &snapshot)?;
    remove_journal(journal)?;
    Ok(Some(report))
}

/// Watchdog entry point used by the hidden CLI mode.
///
/// The parent holds the other end of stdin. EOF means the dashboard has gone
/// away, so the journal is restored even when no Rust destructor ran.
#[cfg(target_os = "macos")]
pub fn watch_system_proxy(journal: PathBuf) {
    // A terminal Ctrl-C reaches the whole foreground process group. The
    // watchdog must outlive that signal long enough to restore the journal.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }

    let mut sink = Vec::new();
    let _ = io::stdin().lock().read_to_end(&mut sink);
    // The parent has exited, so its PID must not be treated as a live owner.
    // It may still be a zombie while its own parent reaps it.
    let _ = restore_journal_forced(&journal);
}

/// Watchdog entry point on non-macOS targets; never started there.
#[cfg(not(target_os = "macos"))]
pub fn watch_system_proxy(_journal: PathBuf) {}

#[derive(Debug)]
struct Watchdog {
    _child: Child,
    _stdin: ChildStdin,
}

#[cfg(target_os = "macos")]
fn spawn_watchdog(journal: &Path) -> Option<Watchdog> {
    let executable = std::env::current_exe().ok()?;
    let mut child = Command::new(executable)
        .arg(format!(
            "--fleasion-system-proxy-watchdog={}",
            journal.display()
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdin = child.stdin.take()?;
    Some(Watchdog {
        _child: child,
        _stdin: stdin,
    })
}

#[cfg(not(target_os = "macos"))]
fn spawn_watchdog(_journal: &Path) -> Option<Watchdog> {
    None
}

/// Runs one command and returns its stdout.
pub trait CommandRunner: std::fmt::Debug {
    /// Execute `networksetup` with these arguments.
    fn output(&self, arguments: &[String]) -> Result<String, SystemProxyError>;
}

/// Real runner around `/usr/sbin/networksetup`.
#[derive(Debug, Clone)]
pub struct NetworksetupRunner {
    program: PathBuf,
}

impl Default for NetworksetupRunner {
    fn default() -> Self {
        Self {
            program: PathBuf::from(NETWORKSETUP),
        }
    }
}

impl NetworksetupRunner {
    /// Runner using an explicit `networksetup` path (tests).
    #[must_use]
    pub fn at(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl CommandRunner for NetworksetupRunner {
    fn output(&self, arguments: &[String]) -> Result<String, SystemProxyError> {
        let mut command = Command::new(&self.program);
        command.args(arguments).stdin(Stdio::null());
        let output = crate::commands::output(&mut command).map_err(SystemProxyError::Io)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(SystemProxyError::Command {
                command: command_line(&self.program, arguments),
                status: output.status.code(),
                stderr,
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn command_line(program: &Path, arguments: &[String]) -> String {
    let mut line = program.display().to_string();
    for argument in arguments {
        line.push(' ');
        line.push_str(argument);
    }
    line
}

fn run(runner: &dyn CommandRunner, arguments: &[&str]) -> Result<String, SystemProxyError> {
    let arguments: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
    runner.output(&arguments)
}

fn list_services(runner: &dyn CommandRunner) -> Result<Vec<String>, SystemProxyError> {
    let output = run(runner, &["-listallnetworkservices"])?;
    let mut services = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.contains("denotes that a network service is disabled") {
            continue;
        }
        // Disabled services are prefixed with an asterisk and are not in use.
        if line.starts_with('*') {
            continue;
        }
        services.push(line.to_owned());
    }
    services.sort();
    services.dedup();
    Ok(services)
}

fn read_service(
    runner: &dyn CommandRunner,
    service: String,
) -> Result<ServiceSnapshot, SystemProxyError> {
    let web = read_proxy(runner, "-getwebproxy", &service)?;
    let secure_web = read_proxy(runner, "-getsecurewebproxy", &service)?;
    let socks = read_proxy(runner, "-getsocksfirewallproxy", &service)?;
    let bypass_domains = read_bypass_domains(runner, &service)?;
    let (auto_proxy_url, auto_proxy_enabled) = read_auto_proxy(runner, &service)?;
    let auto_discovery = read_auto_discovery(runner, &service)?;
    Ok(ServiceSnapshot {
        service,
        web,
        secure_web,
        socks,
        bypass_domains,
        auto_proxy_url,
        auto_proxy_enabled,
        auto_discovery,
    })
}

fn read_proxy(
    runner: &dyn CommandRunner,
    command: &str,
    service: &str,
) -> Result<ProxySetting, SystemProxyError> {
    let output = run(runner, &[command, service])?;
    parse_proxy(&output, command, service)
}

fn parse_proxy(
    output: &str,
    command: &str,
    service: &str,
) -> Result<ProxySetting, SystemProxyError> {
    let mut enabled = None;
    let mut server = String::new();
    let mut port = 0;
    let mut authenticated = false;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Enabled" => enabled = Some(value.eq_ignore_ascii_case("yes")),
            "Server" => server = value.to_owned(),
            "Port" => port = value.parse().unwrap_or(0),
            "Authenticated Proxy Enabled" => {
                authenticated = matches!(value, "1" | "Yes" | "yes" | "true" | "True");
            }
            _ => {}
        }
    }
    let Some(enabled) = enabled else {
        return Err(SystemProxyError::UnexpectedOutput {
            command: command.to_owned(),
            service: service.to_owned(),
            output: output.trim().to_owned(),
        });
    };
    Ok(ProxySetting {
        enabled,
        server,
        port,
        authenticated,
    })
}

fn read_bypass_domains(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<Vec<String>, SystemProxyError> {
    let output = run(runner, &["-getproxybypassdomains", service])?;
    Ok(parse_bypass_domains(&output))
}

fn parse_bypass_domains(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.contains("There aren't any bypass domains"))
        .filter(|line| !line.eq_ignore_ascii_case("empty"))
        .map(str::to_owned)
        .collect()
}

fn read_auto_proxy(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<(String, bool), SystemProxyError> {
    let output = run(runner, &["-getautoproxyurl", service])?;
    let mut url = String::new();
    let mut enabled = false;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "URL" if !value.is_empty() && value != "(null)" => url = value.to_owned(),
            "Enabled" => enabled = value.eq_ignore_ascii_case("yes"),
            _ => {}
        }
    }
    Ok((url, enabled))
}

fn read_auto_discovery(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<bool, SystemProxyError> {
    let output = run(runner, &["-getproxyautodiscovery", service])?;
    Ok(output
        .split_once(':')
        .is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case("on")))
}

struct ApplyFailure {
    error: SystemProxyError,
    changed: bool,
}

fn apply_service(
    runner: &dyn CommandRunner,
    service: &ServiceSnapshot,
    port: u16,
) -> Result<(), ApplyFailure> {
    let name = &service.service;
    let port = port.to_string();
    let mut changed = false;
    // Disable the automatic mechanisms first: they can otherwise override the
    // manual proxies and bypass Fleasion entirely.
    run(runner, &["-setautoproxystate", name, "off"])
        .map_err(|error| ApplyFailure { error, changed })?;
    changed = true;
    run(runner, &["-setproxyautodiscovery", name, "off"])
        .map_err(|error| ApplyFailure { error, changed })?;
    run(runner, &["-setsocksfirewallproxystate", name, "off"])
        .map_err(|error| ApplyFailure { error, changed })?;

    let mut bypass = vec!["-setproxybypassdomains", name];
    bypass.extend(LOOPBACK_BYPASS);
    run(runner, &bypass).map_err(|error| ApplyFailure { error, changed })?;

    run(
        runner,
        &[
            "-setwebproxy",
            name,
            LOOPBACK_PROXY_HOST,
            port.as_str(),
            "off",
        ],
    )
    .map_err(|error| ApplyFailure { error, changed })?;
    run(
        runner,
        &[
            "-setsecurewebproxy",
            name,
            LOOPBACK_PROXY_HOST,
            port.as_str(),
            "off",
        ],
    )
    .map_err(|error| ApplyFailure { error, changed })?;
    Ok(())
}

fn restore_snapshot_with(
    runner: &dyn CommandRunner,
    snapshot: &SystemProxySnapshot,
) -> Result<RestoreReport, SystemProxyError> {
    let mut report = RestoreReport::default();
    for service in &snapshot.services {
        restore_service(runner, service)?;
        report.services.push(service.service.clone());
        if service.auto_proxy_enabled || service.auto_discovery {
            report.warnings.push(format!(
                "{}: automatic proxy configuration restored.",
                service.service
            ));
        }
        if service.socks.enabled {
            report
                .warnings
                .push(format!("{}: SOCKS proxy restored.", service.service));
        }
    }
    Ok(report)
}

fn restore_service(
    runner: &dyn CommandRunner,
    service: &ServiceSnapshot,
) -> Result<(), SystemProxyError> {
    let name = &service.service;
    restore_proxy(
        runner,
        name,
        "-setwebproxy",
        "-setwebproxystate",
        &service.web,
    )?;
    restore_proxy(
        runner,
        name,
        "-setsecurewebproxy",
        "-setsecurewebproxystate",
        &service.secure_web,
    )?;
    restore_proxy(
        runner,
        name,
        "-setsocksfirewallproxy",
        "-setsocksfirewallproxystate",
        &service.socks,
    )?;

    if service.bypass_domains.is_empty() {
        run(runner, &["-setproxybypassdomains", name, "Empty"])?;
    } else {
        let mut arguments = vec!["-setproxybypassdomains", name];
        arguments.extend(service.bypass_domains.iter().map(String::as_str));
        run(runner, &arguments)?;
    }

    run(
        runner,
        &[
            "-setautoproxystate",
            name,
            if service.auto_proxy_enabled {
                "on"
            } else {
                "off"
            },
        ],
    )?;
    run(
        runner,
        &[
            "-setproxyautodiscovery",
            name,
            if service.auto_discovery { "on" } else { "off" },
        ],
    )?;
    Ok(())
}

fn restore_proxy(
    runner: &dyn CommandRunner,
    service: &str,
    set: &str,
    set_state: &str,
    setting: &ProxySetting,
) -> Result<(), SystemProxyError> {
    if setting.server.is_empty() {
        // networksetup cannot reliably erase a saved server with an empty
        // argument, but it is worth attempting before switching the proxy off.
        let _ = run(runner, &[set, service, "", "0", "off"]);
        run(runner, &[set_state, service, "off"])?;
        return Ok(());
    }

    let port = setting.port.to_string();
    run(
        runner,
        &[set, service, &setting.server, port.as_str(), "off"],
    )?;
    if !setting.enabled {
        run(runner, &[set_state, service, "off"])?;
    }
    Ok(())
}

fn write_journal(path: &Path, snapshot: &SystemProxySnapshot) -> Result<(), SystemProxyError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_vec_pretty(snapshot)
        .map_err(|error| SystemProxyError::Journal(error.to_string()))?;
    let temporary = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)?;
    file.write_all(&text)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    if let Some(parent) = path.parent() {
        // Best effort: the file itself is already durable.
        if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
            let _ = directory.sync_all();
        }
    }
    Ok(())
}

fn read_journal(path: &Path) -> Result<SystemProxySnapshot, SystemProxyError> {
    let text = fs::read_to_string(path)?;
    let snapshot: SystemProxySnapshot = serde_json::from_str(&text)
        .map_err(|error| SystemProxyError::Journal(format!("{}: {error}", path.display())))?;
    if snapshot.version != JOURNAL_VERSION {
        return Err(SystemProxyError::Journal(format!(
            "{} has journal version {}, expected {JOURNAL_VERSION}",
            path.display(),
            snapshot.version
        )));
    }
    Ok(snapshot)
}

#[cfg(target_os = "macos")]
fn restore_journal_forced(journal: &Path) -> Result<Option<RestoreReport>, SystemProxyError> {
    let _guard = lock();
    if !journal.exists() {
        return Ok(None);
    }
    let snapshot = read_journal(journal)?;
    let report = restore_snapshot_with(&NetworksetupRunner::default(), &snapshot)?;
    remove_journal(journal)?;
    Ok(Some(report))
}

fn journal_owner_is_live(snapshot: &SystemProxySnapshot) -> bool {
    snapshot.owner_pid != 0
        && snapshot.owner_pid != std::process::id()
        && process_is_alive(snapshot.owner_pid)
}

#[cfg(target_os = "macos")]
fn process_is_alive(pid: u32) -> bool {
    // EPERM still means the process exists.
    unsafe {
        libc::kill(pid as libc::pid_t, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

#[cfg(not(target_os = "macos"))]
fn process_is_alive(_pid: u32) -> bool {
    false
}

fn remove_journal(path: &Path) -> Result<(), SystemProxyError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SystemProxyError::Io(error)),
    }
}

fn unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// A System Proxy operation that could not be completed.
#[derive(Debug)]
pub enum SystemProxyError {
    /// File or process I/O failed.
    Io(io::Error),
    /// `networksetup` exited unsuccessfully.
    Command {
        /// Command line, for diagnostics.
        command: String,
        /// Exit status, when the process exited normally.
        status: Option<i32>,
        /// Captured stderr.
        stderr: String,
    },
    /// No enabled network services were returned.
    NoEnabledServices,
    /// An authenticated proxy cannot be snapshotted exactly.
    AuthenticatedProxy {
        /// Network service name.
        service: String,
        /// `HTTP`, `HTTPS` or `SOCKS`.
        kind: &'static str,
    },
    /// A read command returned an unexpected shape.
    UnexpectedOutput {
        /// Read command.
        command: String,
        /// Network service name.
        service: String,
        /// Captured stdout.
        output: String,
    },
    /// Applying one service failed after the snapshot was written.
    ApplyFailed {
        /// Service whose update failed.
        service: String,
        /// Underlying failure.
        detail: String,
        /// Whether every service was put back already.
        restored: bool,
    },
    /// The journal could not be decoded or written.
    Journal(String),
    /// Another live Fleasion process owns the current journal.
    AnotherInstance(u32),
    /// The crash watchdog could not be started, so System Proxy mode refused to
    /// change network settings without a guaranteed crash restore.
    WatchdogUnavailable,
}

impl std::fmt::Display for SystemProxyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "{error}"),
            Self::Command {
                command,
                status,
                stderr,
            } => {
                let status = status.map_or_else(|| "terminated".to_owned(), |code| code.to_string());
                if stderr.is_empty() {
                    write!(formatter, "{command} failed with status {status}")
                } else {
                    write!(formatter, "{command} failed with status {status}: {stderr}")
                }
            }
            Self::NoEnabledServices => write!(
                formatter,
                "macOS reported no enabled network services to configure"
            ),
            Self::AuthenticatedProxy { service, kind } => write!(
                formatter,
                "{service} uses an authenticated {kind} proxy; disable it before using System Proxy mode so it can be restored exactly"
            ),
            Self::UnexpectedOutput {
                command,
                service,
                output,
            } => write!(
                formatter,
                "unexpected output from networksetup {command} for {service}: {output}"
            ),
            Self::ApplyFailed {
                service,
                detail,
                restored,
            } => write!(
                formatter,
                "could not enable the system proxy for {service}: {detail}{}",
                if *restored {
                    "; the previous settings were restored"
                } else {
                    "; the previous settings could not be fully restored"
                }
            ),
            Self::Journal(error) => write!(formatter, "system proxy journal: {error}"),
            Self::AnotherInstance(pid) => write!(
                formatter,
                "Fleasion process {pid} is already managing the system proxy; close it before enabling System Proxy mode here"
            ),
            Self::WatchdogUnavailable => write!(
                formatter,
                "the System Proxy crash watchdog could not be started, so no network settings were changed"
            ),
        }
    }
}

impl std::error::Error for SystemProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SystemProxyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    #[derive(Debug, Clone, Default)]
    struct FakeRunner {
        services: Vec<String>,
        states: Rc<RefCell<BTreeMap<String, ServiceSnapshot>>>,
        commands: Rc<RefCell<Vec<Vec<String>>>>,
        fail_on: Option<&'static str>,
    }

    impl FakeRunner {
        fn new(service: &str) -> Self {
            Self {
                services: vec![service.to_owned()],
                states: Rc::new(RefCell::new(BTreeMap::new())),
                commands: Rc::new(RefCell::new(Vec::new())),
                fail_on: None,
            }
        }

        fn with_state(self, state: ServiceSnapshot) -> Self {
            self.states
                .borrow_mut()
                .insert(state.service.clone(), state);
            self
        }

        fn state(&self, service: &str) -> ServiceSnapshot {
            self.states
                .borrow()
                .get(service)
                .cloned()
                .expect("service state")
        }

        fn shared_state(&self) -> Rc<RefCell<BTreeMap<String, ServiceSnapshot>>> {
            Rc::clone(&self.states)
        }
    }

    impl CommandRunner for FakeRunner {
        fn output(&self, arguments: &[String]) -> Result<String, SystemProxyError> {
            self.commands.borrow_mut().push(arguments.to_vec());
            let command = arguments.first().map(String::as_str).unwrap_or_default();
            if self.fail_on == Some(command) {
                return Err(SystemProxyError::Command {
                    command: command.to_owned(),
                    status: Some(1),
                    stderr: "simulated failure".to_owned(),
                });
            }
            let service = arguments.get(1).cloned().unwrap_or_default();
            match command {
                "-listallnetworkservices" => Ok(format!(
                    "An asterisk (*) denotes that a network service is disabled.\n{}",
                    self.services.join("\n")
                )),
                "-getwebproxy" => Ok(render_proxy(&self.state(&service).web)),
                "-getsecurewebproxy" => Ok(render_proxy(&self.state(&service).secure_web)),
                "-getsocksfirewallproxy" => Ok(render_proxy(&self.state(&service).socks)),
                "-getproxybypassdomains" => {
                    let state = self.state(&service);
                    if state.bypass_domains.is_empty() {
                        Ok("There aren't any bypass domains set on this service.".to_owned())
                    } else {
                        Ok(state.bypass_domains.join("\n"))
                    }
                }
                "-getautoproxyurl" => {
                    let state = self.state(&service);
                    Ok(format!(
                        "URL: {}\nEnabled: {}",
                        state.auto_proxy_url,
                        if state.auto_proxy_enabled {
                            "Yes"
                        } else {
                            "No"
                        }
                    ))
                }
                "-getproxyautodiscovery" => {
                    let state = self.state(&service);
                    Ok(format!(
                        "Auto Proxy Discovery: {}",
                        if state.auto_discovery { "On" } else { "Off" }
                    ))
                }
                "-setwebproxy" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.web = ProxySetting {
                        enabled: true,
                        server: arguments.get(2).cloned().unwrap_or_default(),
                        port: arguments.get(3).and_then(|p| p.parse().ok()).unwrap_or(0),
                        authenticated: false,
                    };
                    Ok(String::new())
                }
                "-setsecurewebproxy" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.secure_web = ProxySetting {
                        enabled: true,
                        server: arguments.get(2).cloned().unwrap_or_default(),
                        port: arguments.get(3).and_then(|p| p.parse().ok()).unwrap_or(0),
                        authenticated: false,
                    };
                    Ok(String::new())
                }
                "-setsocksfirewallproxy" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.socks = ProxySetting {
                        enabled: true,
                        server: arguments.get(2).cloned().unwrap_or_default(),
                        port: arguments.get(3).and_then(|p| p.parse().ok()).unwrap_or(0),
                        authenticated: false,
                    };
                    Ok(String::new())
                }
                "-setwebproxystate" => {
                    set_proxy_state(self, &service, |state| &mut state.web, &arguments[2]);
                    Ok(String::new())
                }
                "-setsecurewebproxystate" => {
                    set_proxy_state(self, &service, |state| &mut state.secure_web, &arguments[2]);
                    Ok(String::new())
                }
                "-setsocksfirewallproxystate" => {
                    set_proxy_state(self, &service, |state| &mut state.socks, &arguments[2]);
                    Ok(String::new())
                }
                "-setproxybypassdomains" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.bypass_domains = if arguments.get(2).is_some_and(|arg| arg == "Empty") {
                        Vec::new()
                    } else {
                        arguments[2..].to_vec()
                    };
                    Ok(String::new())
                }
                "-setautoproxystate" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.auto_proxy_enabled = arguments.get(2).is_some_and(|arg| arg == "on");
                    Ok(String::new())
                }
                "-setproxyautodiscovery" => {
                    let mut states = self.states.borrow_mut();
                    let state = states.get_mut(&service).expect("service state");
                    state.auto_discovery = arguments.get(2).is_some_and(|arg| arg == "on");
                    Ok(String::new())
                }
                other => Ok(format!("ok:{other}:{service}")),
            }
        }
    }

    fn set_proxy_state(
        runner: &FakeRunner,
        service: &str,
        select: impl FnOnce(&mut ServiceSnapshot) -> &mut ProxySetting,
        value: &str,
    ) {
        let mut states = runner.states.borrow_mut();
        let state = states.get_mut(service).expect("service state");
        select(state).enabled = value == "on";
    }

    fn render_proxy(setting: &ProxySetting) -> String {
        format!(
            "Enabled: {}\nServer: {}\nPort: {}\nAuthenticated Proxy Enabled: {}",
            if setting.enabled { "Yes" } else { "No" },
            setting.server,
            setting.port,
            if setting.authenticated { 1 } else { 0 }
        )
    }

    fn sample_state(service: &str) -> ServiceSnapshot {
        ServiceSnapshot {
            service: service.to_owned(),
            web: ProxySetting::disabled(),
            secure_web: ProxySetting::disabled(),
            socks: ProxySetting::disabled(),
            bypass_domains: vec!["*.local".to_owned()],
            auto_proxy_url: String::new(),
            auto_proxy_enabled: false,
            auto_discovery: false,
        }
    }

    fn journal_path(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fleasion-system-proxy-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp dir");
        root.join(format!(
            "{JOURNAL_FILE_PREFIX}{}{JOURNAL_FILE_SUFFIX}",
            std::process::id()
        ))
    }

    #[test]
    fn parses_services_skipping_header_and_disabled_entries() {
        let runner = FakeRunner {
            services: vec!["Wi-Fi".to_owned(), "*Bluetooth PAN".to_owned()],
            ..FakeRunner::default()
        };
        let services = list_services(&runner).expect("services");
        assert_eq!(services, vec!["Wi-Fi".to_owned()]);
    }

    #[test]
    fn parses_proxy_output_with_empty_server() {
        let parsed = parse_proxy(
            "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0",
            "-getwebproxy",
            "Wi-Fi",
        )
        .expect("proxy");
        assert_eq!(parsed, ProxySetting::disabled());
    }

    #[test]
    fn apply_points_services_at_loopback_and_restore_is_exact() {
        let journal = journal_path("roundtrip");
        let mut original = sample_state("Wi-Fi");
        original.web = ProxySetting {
            enabled: false,
            server: "old.example".to_owned(),
            port: 8080,
            authenticated: false,
        };
        original.socks = ProxySetting {
            enabled: true,
            server: "127.0.0.1".to_owned(),
            port: 1080,
            authenticated: false,
        };
        original.auto_proxy_url = "http://pac.example/proxy.pac".to_owned();
        original.auto_proxy_enabled = true;
        original.auto_discovery = true;

        let runner = FakeRunner::new("Wi-Fi").with_state(original.clone());
        let shared = runner.shared_state();
        let mut session =
            SystemProxySession::apply_with_runner(Box::new(runner), journal.clone(), 58443, false)
                .expect("apply");

        assert!(journal.exists(), "journal is written before mutation");
        assert_eq!(session.services(), vec!["Wi-Fi"]);
        let applied = shared.borrow().get("Wi-Fi").cloned().expect("state");
        assert_eq!(applied.web.server, "127.0.0.1");
        assert_eq!(applied.web.port, 58443);
        assert!(applied.web.enabled);
        assert_eq!(applied.secure_web.server, "127.0.0.1");
        assert!(!applied.socks.enabled);
        assert_eq!(
            applied.bypass_domains,
            vec!["localhost", "127.0.0.1", "::1"]
        );
        assert!(!applied.auto_proxy_enabled);
        assert!(!applied.auto_discovery);
        assert!(session
            .warnings()
            .iter()
            .any(|warning| warning.contains("automatic proxy")));
        assert!(session
            .warnings()
            .iter()
            .any(|warning| warning.contains("SOCKS")));

        session.restore().expect("restore");
        assert!(!journal.exists(), "journal is removed after restore");
        assert_eq!(
            shared.borrow().get("Wi-Fi").cloned().expect("state"),
            original,
            "every saved proxy value is restored"
        );
    }

    #[test]
    fn authenticated_proxy_is_refused_before_any_mutation() {
        let journal = journal_path("authenticated");
        let mut state = sample_state("Wi-Fi");
        state.web.authenticated = true;
        let runner = FakeRunner::new("Wi-Fi").with_state(state);
        let shared = runner.shared_state();
        let result =
            SystemProxySession::apply_with_runner(Box::new(runner), journal.clone(), 58443, false);
        assert!(matches!(
            result,
            Err(SystemProxyError::AuthenticatedProxy { .. })
        ));
        assert!(!journal.exists());
        assert!(!shared.borrow().get("Wi-Fi").expect("state").web.enabled);
    }

    #[test]
    fn pending_journal_is_restored_and_removed() {
        let journal = journal_path("recovery");
        let original = sample_state("Wi-Fi");
        let mut proxied = original.clone();
        proxied.web = ProxySetting {
            enabled: true,
            server: "127.0.0.1".to_owned(),
            port: 58443,
            authenticated: false,
        };
        proxied.bypass_domains = vec!["localhost".to_owned()];
        let runner = FakeRunner::new("Wi-Fi").with_state(proxied);
        let shared = runner.shared_state();
        let snapshot = SystemProxySnapshot {
            version: JOURNAL_VERSION,
            created_at: 0,
            owner_pid: 0,
            services: vec![original.clone()],
        };
        write_journal(&journal, &snapshot).expect("write");
        let report = recover_pending_at_with_runner(&runner, &journal)
            .expect("recover")
            .expect("journal present");
        assert_eq!(report.services, vec!["Wi-Fi".to_owned()]);
        assert!(!journal.exists());
        assert_eq!(
            shared.borrow().get("Wi-Fi").cloned().expect("state"),
            original
        );
    }

    #[test]
    fn partial_apply_failure_rolls_everything_back() {
        let journal = journal_path("partial");
        let original = sample_state("Wi-Fi");
        let mut runner = FakeRunner::new("Wi-Fi").with_state(original.clone());
        runner.fail_on = Some("-setsecurewebproxy");
        let shared = runner.shared_state();
        let result =
            SystemProxySession::apply_with_runner(Box::new(runner), journal.clone(), 58443, false);
        match result {
            Err(SystemProxyError::ApplyFailed { restored, .. }) => assert!(restored),
            Ok(_) => panic!("apply unexpectedly succeeded"),
            Err(error) => panic!("unexpected error: {error}"),
        }
        assert!(!journal.exists());
        assert_eq!(
            shared.borrow().get("Wi-Fi").cloned().expect("state"),
            original,
            "rollback restores the partial HTTP change"
        );
    }
}
