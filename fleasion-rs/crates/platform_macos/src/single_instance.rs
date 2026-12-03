//! Single-instance ownership, the local control endpoint and restart handoff.
//!
//! Ported from `app/single_instance.py`, `app/restart.py`,
//! `app/restart_handoff.py`, `app/macos_reopen.py` and the relevant parts of
//! `app/process_control.py` and `app/core.py`.
//!
//! The Python build uses `QSharedMemory` for the instance marker and a
//! `QLocalServer` for commands. A pure Rust port cannot use Qt, so the same
//! semantics are carried by a mode-0600 lock file in the temp directory and a
//! Unix domain socket. Both are process-lifetime objects: the socket path is
//! removed on handoff or drop, and the lock file is only removed by the process
//! that owns it.
//!
//! Command payloads are byte-compatible with the Python endpoint so that a
//! mixed transition (old instance, new binary) still understands `quit`,
//! `quit-preserve-env-player` and `launch-roblox\n<uri>`.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Shared-memory key used by the Python build; kept for compatibility messages.
pub const SINGLE_INSTANCE_KEY: &str = "FleasionSingleInstance";

/// Local control endpoint name used by the Python build.
pub const CONTROL_SERVER_NAME: &str = "FleasionSingleInstanceControl";

/// Environment variable the Python build honours for the home directory.
const USER_HOME_ENV: &str = "FLEASION_USER_HOME";

/// Marker phases of the verified-restart protocol.
pub const RESTART_HANDOFF_PHASES: [&str; 4] = ["prepared", "release", "ready", "abort"];

/// How long the parent waits for each handoff phase.
pub const RESTART_HANDOFF_TIMEOUT: Duration = Duration::from_secs(45);

/// How long a failed handoff waits for the replacement to disappear.
pub const RESTART_ABORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Poll interval of the handoff loops (`time.sleep(0.05)`).
const HANDOFF_POLL: Duration = Duration::from_millis(50);

/// Control socket path in the per-user temp directory.
#[must_use]
pub fn control_socket_path() -> PathBuf {
    std::env::temp_dir().join(format!("{CONTROL_SERVER_NAME}.sock"))
}

/// Lock-file path in the per-user temp directory.
#[must_use]
pub fn instance_lock_path() -> PathBuf {
    std::env::temp_dir().join(format!("{SINGLE_INSTANCE_KEY}.lock"))
}

/// One command accepted by the control endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    /// Exit the application, leaving an env-proxied Player running.
    Quit,
    /// Exit and adopt/stop the env-proxied Player according to the exit setting.
    QuitPreserveEnvPlayer,
    /// Hand a `roblox:`/`roblox-player:` URI to the running instance.
    LaunchRoblox(String),
    /// Show the dashboard (`reopen` extension for the missing Qt activation path).
    ToggleDashboard,
    /// Raise the dashboard (macOS dock reopen equivalent).
    Reopen,
    /// Anything else; the payload is kept for logging.
    Unknown(String),
}

impl ControlCommand {
    /// Parse a raw command payload exactly like `handle_single_instance_command`.
    #[must_use]
    pub fn parse(payload: &str) -> Self {
        let command = payload.trim();
        if command.eq_ignore_ascii_case("quit") {
            return Self::Quit;
        }
        if command.eq_ignore_ascii_case("quit-preserve-env-player") {
            return Self::QuitPreserveEnvPlayer;
        }
        if let Some(rest) = command
            .strip_prefix("launch-roblox\n")
            .or_else(|| command.strip_prefix("launch-roblox\r\n"))
        {
            let target = rest.trim();
            if target.starts_with("roblox:") || target.starts_with("roblox-player:") {
                return Self::LaunchRoblox(target.to_owned());
            }
            return Self::Unknown(command.to_owned());
        }
        if command.eq_ignore_ascii_case("toggle-dashboard") {
            return Self::ToggleDashboard;
        }
        if command.eq_ignore_ascii_case("reopen") {
            return Self::Reopen;
        }
        Self::Unknown(command.to_owned())
    }

    /// Wire form understood by both the Python and Rust endpoints.
    #[must_use]
    pub fn to_wire(&self) -> Option<String> {
        match self {
            Self::Quit => Some("quit\n".to_owned()),
            Self::QuitPreserveEnvPlayer => Some("quit-preserve-env-player\n".to_owned()),
            Self::LaunchRoblox(target) => Some(format!("launch-roblox\n{target}\n")),
            Self::ToggleDashboard => Some("toggle-dashboard\n".to_owned()),
            Self::Reopen => Some("reopen\n".to_owned()),
            Self::Unknown(_) => None,
        }
    }
}

/// Build the payload used to ask a running instance to exit.
#[must_use]
pub fn exit_command(preserve_env_proxy_player: bool) -> String {
    if preserve_env_proxy_player {
        "quit-preserve-env-player\n".to_owned()
    } else {
        "quit\n".to_owned()
    }
}

/// Send a raw payload to the running instance.
///
/// Returns `Ok(false)` when nothing is listening, mirroring Python's
/// `waitForConnected` failure path.
pub fn send_command(payload: &str, timeout: Duration) -> io::Result<bool> {
    send_command_at(&control_socket_path(), payload, timeout)
}

/// Send a command to an explicit socket path.
pub fn send_command_at(path: &Path, payload: &str, timeout: Duration) -> io::Result<bool> {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return Ok(false);
    };
    stream.set_write_timeout(Some(timeout))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut sink = [0u8; 64];
    let _ = stream.read(&mut sink);
    Ok(true)
}

/// Outcome of claiming single-instance ownership.
#[derive(Debug)]
pub enum ClaimOutcome {
    /// This process now owns the instance slot.
    Claimed(SingleInstanceLock),
    /// Another live Fleasion GUI owns the slot.
    AlreadyRunning,
    /// The marker could not be written.
    Failed(io::Error),
}

/// Owned single-instance lock; dropping it releases the slot.
#[derive(Debug)]
pub struct SingleInstanceLock {
    path: PathBuf,
    held: bool,
}

impl SingleInstanceLock {
    /// Path of the marker file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Release the slot explicitly (the restart handoff does this before the
    /// replacement claims ownership).
    pub fn release(&mut self) {
        if self.held {
            let _ = fs::remove_file(&self.path);
            self.held = false;
        }
    }

    /// Re-claim the slot after a failed handoff.
    pub fn reacquire(&mut self) -> bool {
        if self.held {
            return true;
        }
        match claim_at(&self.path) {
            ClaimOutcome::Claimed(lock) => {
                self.path = lock.path.clone();
                self.held = true;
                std::mem::forget(lock);
                true
            }
            _ => false,
        }
    }
}

impl Drop for SingleInstanceLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// Claim the default single-instance slot.
#[must_use]
pub fn claim() -> ClaimOutcome {
    claim_at(&instance_lock_path())
}

/// Claim an explicit lock path.
///
/// A marker left behind by a hard kill is reclaimed when no other Fleasion GUI
/// process is running, which matches `should_reclaim_stale_single_instance`.
#[must_use]
pub fn claim_at(path: &Path) -> ClaimOutcome {
    match try_create(path) {
        Ok(lock) => ClaimOutcome::Claimed(lock),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let owner = fs::read_to_string(path)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok());
            let other_instances = other_fleasion_pids();
            if let Some(owner) = owner {
                if owner == std::process::id()
                    || (pid_is_alive(owner) && !other_instances.is_empty())
                {
                    return ClaimOutcome::AlreadyRunning;
                }
            }
            if !other_instances.is_empty() {
                return ClaimOutcome::AlreadyRunning;
            }
            let _ = fs::remove_file(path);
            match try_create(path) {
                Ok(lock) => ClaimOutcome::Claimed(lock),
                Err(error) => ClaimOutcome::Failed(error),
            }
        }
        Err(error) => ClaimOutcome::Failed(error),
    }
}

fn try_create(path: &Path) -> io::Result<SingleInstanceLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(std::process::id().to_string().as_bytes())?;
    file.sync_all()?;
    Ok(SingleInstanceLock {
        path: path.to_path_buf(),
        held: true,
    })
}

/// Whether a process id is alive (`kill(pid, 0)` semantics).
#[must_use]
pub fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::raw::c_int;
        extern "C" {
            fn kill(pid: c_int, signal: c_int) -> c_int;
        }
        // SAFETY: `kill` with signal 0 only probes existence; no signal is sent.
        let result = unsafe { kill(pid as c_int, 0) };
        if result == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(1) // EPERM: alive but not ours
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Parse `ps -axo pid=,ppid=,command=` output into Fleasion GUI pids.
#[must_use]
pub fn parse_posix_fleasion_pids(output: &str, safe_pids: &[u32]) -> Vec<u32> {
    let mut pids = Vec::new();
    for raw in output.lines() {
        let raw = raw.trim();
        let Some(pid_end) = raw.find(char::is_whitespace) else {
            continue;
        };
        let pid_text = &raw[..pid_end];
        let rest = raw[pid_end..].trim_start();
        let Some(ppid_end) = rest.find(char::is_whitespace) else {
            continue;
        };
        let command = rest[ppid_end..].trim_start();
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        if !safe_pids.contains(&pid) && looks_like_fleasion_gui_command(command) {
            pids.push(pid);
        }
    }
    pids
}

/// Whether a command line is the Fleasion GUI entry point.
///
/// Mirrors `_looks_like_fleasion_gui_command`: a shell or `uv` wrapper that
/// merely mentions Fleasion is not an application instance, and the Linux
/// proxy helper never counts.
#[must_use]
pub fn looks_like_fleasion_gui_command(command: &str) -> bool {
    let Some(tokens) = shlex_split(command) else {
        return false;
    };
    if tokens.is_empty() || tokens.iter().any(|token| token == "--linux-proxy-helper") {
        return false;
    }
    let executable = tokens[0]
        .trim_matches('"')
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let executable = executable.strip_suffix(".exe").unwrap_or(&executable);
    if executable == "fleasion" || executable.starts_with("fleasion-v") {
        return true;
    }
    if !executable.starts_with("python") && !executable.starts_with("pypy") {
        return false;
    }
    let mut index = 1;
    while index < tokens.len()
        && matches!(
            tokens[index].as_str(),
            "-B" | "-E" | "-I" | "-O" | "-OO" | "-s" | "-S" | "-u"
        )
    {
        index += 1;
    }
    let Some(token) = tokens.get(index) else {
        return false;
    };
    if token == "-m" {
        return tokens.get(index + 1).is_some_and(|module| {
            matches!(
                module.to_ascii_lowercase().as_str(),
                "fleasion" | "fleasion.__main__"
            )
        });
    }
    if token.starts_with('-') {
        return false;
    }
    token
        .trim_matches('"')
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .eq_ignore_ascii_case("fleasion")
}

fn shlex_split(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in command.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match quote {
            Some(active) if character == active => quote = None,
            Some(_) if character == '\\' => escaped = true,
            Some(_) => current.push(character),
            None if character == '\\' => escaped = true,
            None if character == '\'' || character == '"' => quote = Some(character),
            None if character.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(character),
        }
    }
    if quote.is_some() {
        return None;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Some(tokens)
}

/// Other Fleasion GUI processes, excluding this process and its parent.
#[must_use]
pub fn other_fleasion_pids() -> Vec<u32> {
    let mut command = Command::new("ps");
    command.args(["-axo", "pid=,ppid=,command="]);
    let output = crate::commands::poll(&mut command);
    let Ok(output) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let safe = [std::process::id(), std::os::unix::process::parent_id()];
    parse_posix_fleasion_pids(&text, &safe)
}

/// Ask any other GUI instance to exit and wait for it to disappear.
pub fn request_other_instances_exit(timeout: Duration, preserve_env_proxy_player: bool) -> bool {
    let others = other_fleasion_pids();
    if others.is_empty() {
        return true;
    }
    let sent = send_command(
        &exit_command(preserve_env_proxy_player),
        Duration::from_secs(2),
    )
    .unwrap_or(false);
    if !sent {
        return false;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if other_fleasion_pids().is_empty() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    other_fleasion_pids().is_empty()
}

/// A bound control endpoint.
#[derive(Debug)]
pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
}

impl ControlServer {
    /// Bind the default endpoint, replacing a socket left by a dead instance.
    pub fn bind_default() -> io::Result<Self> {
        Self::bind(&control_socket_path())
    }

    /// Bind an explicit socket path.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            // A live instance answers a connect; an unanswered socket is stale.
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "another instance already serves the control endpoint",
                    ));
                }
                Err(_) => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let listener = UnixListener::bind(path)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
        })
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read one pending command without blocking.
    pub fn try_accept(&self) -> io::Result<Option<ControlCommand>> {
        self.listener.set_nonblocking(true)?;
        match self.listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut payload = Vec::new();
                let _ = stream.read_to_end(&mut payload);
                Ok(Some(ControlCommand::parse(&String::from_utf8_lossy(
                    &payload,
                ))))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Block until one command arrives.
    pub fn accept(&self) -> io::Result<ControlCommand> {
        self.listener.set_nonblocking(false)?;
        let (mut stream, _) = self.listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut payload = Vec::new();
        let _ = stream.read_to_end(&mut payload);
        Ok(ControlCommand::parse(&String::from_utf8_lossy(&payload)))
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// A background accept loop that stops when dropped.
#[derive(Debug)]
pub struct ControlServerThread {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl ControlServerThread {
    /// Start serving commands on the default endpoint.
    pub fn spawn<F>(handler: F) -> io::Result<Self>
    where
        F: Fn(ControlCommand) + Send + 'static,
    {
        Self::spawn_at(&control_socket_path(), handler)
    }

    /// Start serving commands on an explicit endpoint.
    pub fn spawn_at<F>(path: &Path, handler: F) -> io::Result<Self>
    where
        F: Fn(ControlCommand) + Send + 'static,
    {
        let server = ControlServer::bind(path)?;
        server.listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("fleasion-control".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match server.try_accept() {
                        Ok(Some(command)) => handler(command),
                        Ok(None) => thread::sleep(Duration::from_millis(25)),
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
            path: path.to_path_buf(),
        })
    }

    /// Socket path being served.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop the loop and wait for the thread.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for ControlServerThread {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolve a restart protocol marker without accepting arbitrary paths.
#[must_use]
pub fn restart_handoff_path(dir: &Path, token: &str, phase: &str) -> Option<PathBuf> {
    if !RESTART_HANDOFF_PHASES.contains(&phase) || !is_restart_token(token) {
        return None;
    }
    Some(dir.join(format!(".restart-{phase}-{token}")))
}

/// Resolve a marker in the default config directory.
#[must_use]
pub fn restart_handoff_path_default(token: &str, phase: &str) -> Option<PathBuf> {
    restart_handoff_path(&fleasion_config_dir(), token, phase)
}

fn fleasion_config_dir() -> PathBuf {
    let home = std::env::var_os(USER_HOME_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("/"));
    home.join("Library")
        .join("Application Support")
        .join("FleasionNT")
}

/// A restart handoff token is exactly 32 lowercase hex characters.
#[must_use]
pub fn is_restart_token(token: &str) -> bool {
    token.len() == 32
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Fresh 32-character hex token (`secrets.token_hex(16)`).
#[must_use]
pub fn new_restart_token() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        // /dev/urandom is the documented fallback for platforms where the
        // syscall wrapper is unavailable; it never silently produces a
        // predictable token.
        if let Ok(mut file) = fs::File::open("/dev/urandom") {
            let _ = file.read_exact(&mut bytes);
        }
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Delete every marker for a token.
pub fn cleanup_restart_handoff(dir: &Path, token: &str, preserve_abort: bool) {
    for phase in RESTART_HANDOFF_PHASES {
        if preserve_abort && phase == "abort" {
            continue;
        }
        if let Some(path) = restart_handoff_path(dir, token, phase) {
            let _ = fs::remove_file(path);
        }
    }
}

/// Write a marker with the Python protocol's permissions and durability.
pub fn write_restart_marker(dir: &Path, token: &str, phase: &str, value: u32) -> bool {
    let Some(path) = restart_handoff_path(dir, token, phase) else {
        return false;
    };
    if value == 0 {
        return false;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path);
    let Ok(mut file) = created else {
        return false;
    };
    if file.write_all(value.to_string().as_bytes()).is_err() || file.sync_all().is_err() {
        return false;
    }
    true
}

/// Read a marker's positive integer value.
#[must_use]
pub fn read_restart_marker(dir: &Path, token: &str, phase: &str) -> Option<u32> {
    let path = restart_handoff_path(dir, token, phase)?;
    let text = fs::read_to_string(path).ok()?;
    let value = text.trim().parse::<u32>().ok()?;
    (value > 0).then_some(value)
}

/// Publish readiness from the replacement process.
#[must_use]
pub fn publish_restart_handoff(dir: &Path, token: &str) -> bool {
    write_restart_marker(dir, token, "ready", std::process::id())
}

/// Whether the parent asked this child to abandon the handoff.
#[must_use]
pub fn restart_abort_requested(dir: &Path, token: &str, parent_pid: u32) -> bool {
    read_restart_marker(dir, token, "abort") == Some(parent_pid)
}

/// Parent asks the child to abort.
pub fn request_restart_abort(dir: &Path, token: &str, parent_pid: u32) -> bool {
    if parent_pid == 0 {
        return false;
    }
    if let Some(existing) = read_restart_marker(dir, token, "abort") {
        return existing == parent_pid;
    }
    write_restart_marker(dir, token, "abort", parent_pid)
}

/// Wait for a token-authenticated marker while the replacement is alive.
#[must_use]
pub fn wait_for_restart_marker<F>(
    dir: &Path,
    token: &str,
    phase: &str,
    is_launcher_alive: F,
    expected_value: Option<u32>,
    timeout: Duration,
) -> Option<u32>
where
    F: Fn() -> bool,
{
    if restart_handoff_path(dir, token, phase).is_none() || expected_value == Some(0) {
        return None;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_launcher_alive() {
            return None;
        }
        if let Some(value) = read_restart_marker(dir, token, phase) {
            if expected_value.is_none_or(|expected| expected == value) {
                return is_launcher_alive().then_some(value);
            }
        }
        thread::sleep(HANDOFF_POLL);
    }
    None
}

/// Child-side first phase: publish `prepared`, then wait for ownership release.
pub fn join_restart_handoff(dir: &Path, token: &str, parent_pid: u32, timeout: Duration) -> bool {
    if !write_restart_marker(dir, token, "prepared", std::process::id()) {
        return false;
    }
    wait_for_restart_release(dir, token, parent_pid, timeout)
}

fn wait_for_restart_release(dir: &Path, token: &str, parent_pid: u32, timeout: Duration) -> bool {
    let Some(release_path) = restart_handoff_path(dir, token, "release") else {
        return false;
    };
    if parent_pid == 0 {
        return false;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if restart_abort_requested(dir, token, parent_pid) {
            if let Some(abort) = restart_handoff_path(dir, token, "abort") {
                let _ = fs::remove_file(abort);
            }
            return false;
        }
        if release_path.is_file() {
            let released_by = fs::read_to_string(&release_path).unwrap_or_default();
            if released_by.trim() == parent_pid.to_string() {
                let _ = fs::remove_file(&release_path);
                return true;
            }
        }
        thread::sleep(HANDOFF_POLL);
    }
    false
}

/// Ownership actions the parent performs around the handoff.
pub trait HandoffOwnership {
    /// Release the single-instance slot and control endpoint.
    fn suspend(&mut self) -> bool;
    /// Reclaim both after a failed handoff.
    fn resume(&mut self) -> bool;
}

/// A no-op ownership implementation for processes that hold no slot.
#[derive(Debug, Default)]
pub struct NoOwnership;

impl HandoffOwnership for NoOwnership {
    fn suspend(&mut self) -> bool {
        true
    }

    fn resume(&mut self) -> bool {
        true
    }
}

/// Handoff failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartHandoffError {
    /// The token or parent pid is invalid.
    Invalid,
    /// The replacement never reached a phase.
    Timeout(&'static str),
    /// This process could not release its single-instance slot.
    ReleaseFailed,
    /// The replacement exited and this process could not reclaim its slot.
    OwnershipUncertain(&'static str),
}

impl std::fmt::Display for RestartHandoffError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => write!(formatter, "invalid restart handoff credentials"),
            Self::Timeout(phase) => write!(formatter, "restart handoff timed out during {phase}"),
            Self::ReleaseFailed => write!(formatter, "single-instance release failed"),
            Self::OwnershipUncertain(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for RestartHandoffError {}

/// Parent-side `prepared -> release -> ready` state machine.
pub fn run_restart_handoff_parent<O, A, T>(
    dir: &Path,
    token: &str,
    ownership: &mut O,
    is_launcher_alive: A,
    terminate_launcher: T,
) -> Result<(), RestartHandoffError>
where
    O: HandoffOwnership,
    A: Fn() -> bool,
    T: Fn(),
{
    run_restart_handoff_parent_with_timeouts(
        dir,
        token,
        ownership,
        is_launcher_alive,
        terminate_launcher,
        RESTART_HANDOFF_TIMEOUT,
        RESTART_ABORT_TIMEOUT,
    )
}

/// Parent-side handoff with explicit phase and abort budgets (tests, callers
/// that need a shorter watchdog).
#[allow(clippy::too_many_arguments)]
pub fn run_restart_handoff_parent_with_timeouts<O, A, T>(
    dir: &Path,
    token: &str,
    ownership: &mut O,
    is_launcher_alive: A,
    terminate_launcher: T,
    handoff_timeout: Duration,
    abort_timeout: Duration,
) -> Result<(), RestartHandoffError>
where
    O: HandoffOwnership,
    A: Fn() -> bool,
    T: Fn(),
{
    if !is_restart_token(token) {
        return Err(RestartHandoffError::Invalid);
    }
    let parent_pid = std::process::id();
    let mut released = false;
    let mut succeeded = false;
    let mut application_pid: Option<u32> = None;

    let outcome = (|| {
        let prepared = wait_for_restart_marker(
            dir,
            token,
            "prepared",
            &is_launcher_alive,
            None,
            handoff_timeout,
        )
        .ok_or(RestartHandoffError::Timeout("prepared"))?;
        if !pid_is_alive(prepared) {
            return Err(RestartHandoffError::Timeout("prepared process"));
        }
        application_pid = Some(prepared);

        if !ownership.suspend() {
            return Err(RestartHandoffError::ReleaseFailed);
        }
        released = true;
        if !pid_is_alive(prepared) {
            return Err(RestartHandoffError::Timeout("replacement exit"));
        }
        if !write_restart_marker(dir, token, "release", parent_pid) {
            return Err(RestartHandoffError::Timeout("release"));
        }
        let ready = wait_for_restart_marker(
            dir,
            token,
            "ready",
            move || pid_is_alive(prepared),
            Some(prepared),
            handoff_timeout,
        )
        .ok_or(RestartHandoffError::Timeout("ready"))?;
        if ready != prepared {
            return Err(RestartHandoffError::Timeout("ready identity"));
        }
        succeeded = true;
        Ok(())
    })();

    if succeeded {
        cleanup_restart_handoff(dir, token, false);
        return Ok(());
    }

    let terminated = abort_restart_child_and_wait(
        dir,
        token,
        parent_pid,
        application_pid,
        &is_launcher_alive,
        &terminate_launcher,
        abort_timeout,
    );
    if released {
        if terminated {
            if !ownership.resume() {
                cleanup_restart_handoff(dir, token, false);
                return Err(RestartHandoffError::OwnershipUncertain(
                    "original process could not restore single-instance ownership",
                ));
            }
        } else {
            cleanup_restart_handoff(dir, token, true);
            return Err(RestartHandoffError::OwnershipUncertain(
                "replacement application may still own restart resources",
            ));
        }
    }
    cleanup_restart_handoff(dir, token, false);
    outcome
}

/// Abort a failed replacement and prove the application process is gone.
#[must_use]
pub fn abort_restart_child_and_wait<A, T>(
    dir: &Path,
    token: &str,
    parent_pid: u32,
    application_pid: Option<u32>,
    is_launcher_alive: &A,
    terminate_launcher: &T,
    timeout: Duration,
) -> bool
where
    A: Fn() -> bool,
    T: Fn(),
{
    request_restart_abort(dir, token, parent_pid);
    let deadline = Instant::now() + timeout;
    let mut outer_terminated = false;
    while Instant::now() < deadline {
        if let Some(pid) = application_pid {
            if !pid_is_alive(pid) {
                return true;
            }
        } else if !is_launcher_alive() {
            return true;
        }
        if !outer_terminated
            && deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(2)
        {
            terminate_launcher();
            outer_terminated = true;
        }
        thread::sleep(HANDOFF_POLL);
    }
    match application_pid {
        Some(pid) => !pid_is_alive(pid),
        None => !is_launcher_alive(),
    }
}

/// Drop stale protocol credentials before constructing a relaunch.
#[must_use]
pub fn strip_restart_handoff_args(args: &[String]) -> Vec<String> {
    let mut cleaned = Vec::new();
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--restart-handoff-token" || arg == "--restart-handoff-parent-pid" {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--restart-handoff-token=")
            || arg.starts_with("--restart-handoff-parent-pid=")
        {
            continue;
        }
        cleaned.push(arg.clone());
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("temp dir")
    }

    #[test]
    fn commands_parse_and_serialise_like_python() {
        assert_eq!(ControlCommand::parse("quit\n"), ControlCommand::Quit);
        assert_eq!(
            ControlCommand::parse(" QUIT-PRESERVE-ENV-PLAYER \n"),
            ControlCommand::QuitPreserveEnvPlayer
        );
        assert_eq!(
            ControlCommand::parse("launch-roblox\nroblox://placeId=1\n"),
            ControlCommand::LaunchRoblox("roblox://placeId=1".to_owned())
        );
        assert_eq!(
            ControlCommand::parse("launch-roblox\nhttps://example.com\n"),
            ControlCommand::Unknown("launch-roblox\nhttps://example.com".to_owned())
        );
        assert_eq!(ControlCommand::parse("reopen"), ControlCommand::Reopen);
        assert!(ControlCommand::Quit.to_wire().unwrap() == "quit\n");
        assert_eq!(
            ControlCommand::LaunchRoblox("roblox:foo".to_owned())
                .to_wire()
                .unwrap(),
            "launch-roblox\nroblox:foo\n"
        );
        assert!(ControlCommand::Unknown("x".to_owned()).to_wire().is_none());
        assert_eq!(exit_command(true), "quit-preserve-env-player\n");
    }

    #[test]
    fn command_line_matching_ignores_wrappers_and_helpers() {
        assert!(looks_like_fleasion_gui_command(
            "/Applications/Fleasion.app/Contents/MacOS/Fleasion --no-dashboard"
        ));
        assert!(looks_like_fleasion_gui_command(
            "fleasion-v2.4.2 --kill-others"
        ));
        assert!(looks_like_fleasion_gui_command(
            "/usr/bin/python3 -s -m fleasion --no-dashboard"
        ));
        assert!(looks_like_fleasion_gui_command(
            "/usr/bin/python3 /opt/fleasion"
        ));
        assert!(!looks_like_fleasion_gui_command(
            "bash -c 'fleasion --kill-others'"
        ));
        assert!(!looks_like_fleasion_gui_command(
            "python3 -m fleasion --linux-proxy-helper"
        ));
        assert!(!looks_like_fleasion_gui_command(
            "python3 -c 'import fleasion'"
        ));
        assert!(!looks_like_fleasion_gui_command(""));
    }

    #[test]
    fn ps_output_is_parsed_with_safe_pids() {
        let output = "\
  10   1 /Applications/Fleasion.app/Contents/MacOS/Fleasion --no-dashboard
  11  10 /usr/bin/python3 -m fleasion
  12   1 /bin/zsh -c fleasion
  13   1 python3 -m fleasion --linux-proxy-helper
";
        assert_eq!(parse_posix_fleasion_pids(output, &[11]), vec![10]);
    }

    #[test]
    fn lock_claim_is_exclusive_and_releases() {
        let dir = temp_dir();
        let path = dir.path().join("instance.lock");
        let ClaimOutcome::Claimed(mut lock) = claim_at(&path) else {
            panic!("first claim must succeed");
        };
        assert!(path.is_file());
        assert!(matches!(claim_at(&path), ClaimOutcome::AlreadyRunning));
        lock.release();
        assert!(!path.exists());
        assert!(matches!(claim_at(&path), ClaimOutcome::Claimed(_)));
    }

    #[test]
    fn stale_marker_is_reclaimed() {
        let dir = temp_dir();
        let path = dir.path().join("instance.lock");
        fs::write(&path, "4294967290").expect("stale marker");
        assert!(matches!(claim_at(&path), ClaimOutcome::Claimed(_)));
    }

    #[test]
    fn control_server_receives_commands_over_the_socket() {
        let dir = temp_dir();
        let path = dir.path().join("control.sock");
        let server = ControlServer::bind(&path).expect("bind");
        assert_eq!(server.path(), path);
        let sender = {
            let path = path.clone();
            thread::spawn(move || {
                for payload in ["quit\n", "launch-roblox\nroblox:one\n"] {
                    assert!(send_command_at(&path, payload, Duration::from_secs(2)).expect("send"));
                }
            })
        };
        assert_eq!(server.accept().expect("first"), ControlCommand::Quit);
        assert_eq!(
            server.accept().expect("second"),
            ControlCommand::LaunchRoblox("roblox:one".to_owned())
        );
        sender.join().expect("sender");
    }

    #[test]
    fn background_control_server_stops_and_unlinks() {
        let dir = temp_dir();
        let path = dir.path().join("control.sock");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let server = ControlServerThread::spawn_at(&path, move |command| {
            sink.lock().expect("lock").push(command);
        })
        .expect("spawn");
        assert!(send_command_at(&path, "quit\n", Duration::from_secs(2)).expect("send"));
        let deadline = Instant::now() + Duration::from_secs(2);
        while seen.lock().expect("lock").is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            seen.lock().expect("lock").as_slice(),
            &[ControlCommand::Quit]
        );
        let served_path = server.path().to_path_buf();
        server.stop();
        assert!(!served_path.exists());
    }

    #[test]
    fn restart_tokens_and_paths_are_validated() {
        let dir = temp_dir();
        let token = new_restart_token();
        assert!(is_restart_token(&token));
        assert_eq!(token.len(), 32);
        assert!(restart_handoff_path(dir.path(), &token, "prepared").is_some());
        assert!(restart_handoff_path(dir.path(), &token, "unknown").is_none());
        assert!(restart_handoff_path(dir.path(), "../escape", "prepared").is_none());
        assert!(restart_handoff_path(dir.path(), &token.to_uppercase(), "prepared").is_none());
        assert!(restart_handoff_path(dir.path(), &token, "prepared")
            .unwrap()
            .ends_with(format!(".restart-prepared-{token}")));
    }

    #[test]
    fn markers_are_exclusive_and_cleanup_skips_abort_when_asked() {
        let dir = temp_dir();
        let token = new_restart_token();
        assert!(write_restart_marker(dir.path(), &token, "prepared", 42));
        assert!(!write_restart_marker(dir.path(), &token, "prepared", 43));
        assert_eq!(
            read_restart_marker(dir.path(), &token, "prepared"),
            Some(42)
        );
        assert!(!write_restart_marker(dir.path(), &token, "prepared", 0));
        assert_eq!(read_restart_marker(dir.path(), &token, "ready"), None);

        assert!(write_restart_marker(dir.path(), &token, "abort", 7));
        cleanup_restart_handoff(dir.path(), &token, true);
        assert!(
            restart_handoff_path(dir.path(), &token, "prepared")
                .unwrap()
                .exists()
                == false
        );
        assert!(restart_handoff_path(dir.path(), &token, "abort")
            .unwrap()
            .exists());
        cleanup_restart_handoff(dir.path(), &token, false);
        assert!(!restart_handoff_path(dir.path(), &token, "abort")
            .unwrap()
            .exists());
    }

    #[test]
    fn child_joins_after_release_and_publishes_ready() {
        let dir = temp_dir();
        let token = new_restart_token();
        let parent_pid = std::process::id();
        let child_dir = dir.path().to_path_buf();
        let child_token = token.clone();
        let child = thread::spawn(move || {
            join_restart_handoff(&child_dir, &child_token, parent_pid, Duration::from_secs(5))
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while read_restart_marker(dir.path(), &token, "prepared").is_none()
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            read_restart_marker(dir.path(), &token, "prepared"),
            Some(std::process::id())
        );
        assert!(write_restart_marker(
            dir.path(),
            &token,
            "release",
            parent_pid
        ));
        assert!(child.join().expect("child"));
        assert!(publish_restart_handoff(dir.path(), &token));
        assert_eq!(
            read_restart_marker(dir.path(), &token, "ready"),
            Some(std::process::id())
        );
    }

    #[test]
    fn parent_completes_the_three_phase_handoff() {
        let dir = temp_dir();
        let token = new_restart_token();
        let parent_pid = std::process::id();
        let child_dir = dir.path().to_path_buf();
        let child_token = token.clone();
        let child = thread::spawn(move || {
            if !write_restart_marker(&child_dir, &child_token, "prepared", std::process::id()) {
                return false;
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if read_restart_marker(&child_dir, &child_token, "release") == Some(parent_pid) {
                    let release = restart_handoff_path(&child_dir, &child_token, "release");
                    if let Some(path) = release {
                        let _ = fs::remove_file(path);
                    }
                    return publish_restart_handoff(&child_dir, &child_token);
                }
                thread::sleep(Duration::from_millis(10));
            }
            false
        });

        let mut ownership = NoOwnership;
        let result = run_restart_handoff_parent(dir.path(), &token, &mut ownership, || true, || {});
        assert_eq!(result, Ok(()));
        assert!(child.join().expect("child"));
        assert!(RESTART_HANDOFF_PHASES.iter().all(|phase| {
            restart_handoff_path(dir.path(), &token, phase)
                .map(|path| !path.exists())
                .unwrap_or(true)
        }));
    }

    #[test]
    fn parent_aborts_and_restores_ownership_when_ready_never_arrives() {
        let dir = temp_dir();
        let token = new_restart_token();
        let child_dir = dir.path().to_path_buf();
        let child_token = token.clone();
        let child = thread::spawn(move || {
            let _ = write_restart_marker(&child_dir, &child_token, "prepared", std::process::id());
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if read_restart_marker(&child_dir, &child_token, "abort").is_some() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        #[derive(Default)]
        struct Ownership {
            suspended: bool,
            resumed: bool,
        }
        impl HandoffOwnership for Ownership {
            fn suspend(&mut self) -> bool {
                self.suspended = true;
                true
            }
            fn resume(&mut self) -> bool {
                self.resumed = true;
                true
            }
        }

        let mut ownership = Ownership::default();
        let error = run_restart_handoff_parent_with_timeouts(
            dir.path(),
            &token,
            &mut ownership,
            || true,
            || {},
            Duration::from_millis(400),
            Duration::from_millis(150),
        )
        .unwrap_err();
        assert!(matches!(error, RestartHandoffError::OwnershipUncertain(_)));
        assert!(ownership.suspended);
        assert!(
            !ownership.resumed,
            "ownership stays with a possibly-live replacement"
        );
        child.join().expect("child");
    }

    #[test]
    fn stale_handoff_arguments_are_stripped() {
        let args = vec![
            "--no-dashboard".to_owned(),
            "--restart-handoff-token".to_owned(),
            "abc".to_owned(),
            "--restart-handoff-parent-pid=7".to_owned(),
            "--kill-others".to_owned(),
        ];
        assert_eq!(
            strip_restart_handoff_args(&args),
            vec!["--no-dashboard".to_owned(), "--kill-others".to_owned()]
        );
    }
}
