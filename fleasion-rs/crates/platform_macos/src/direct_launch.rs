//! Direct `RobloxPlayer` launch for the dashboard and menu bar.
//!
//! Unlike the Env Proxy relaunch path, this deliberately does **not** use
//! `open` or LaunchServices: a direct `std::process::Command` keeps the proxy
//! environment on the Player even when macOS would otherwise hand the launch to
//! an already-running Roblox process.
//!
//! Every launch first asks the Player, menu-bar helper and crash handler to
//! exit with SIGTERM, waits, then sends SIGKILL to anything left. A `roblox:` or
//! `roblox-player:` link is parsed with [`RobloxLaunchUri`] and passed to the
//! binary as its single launch argument, which is the same shape Roblox's
//! protocol handler receives. Auth tickets are redacted from log output.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fleasion_core::flog;

use crate::discovery;
use crate::env_proxy::{
    default_env_proxy_url, proxy_environment, proxy_socket, wait_for_local_proxy,
};
use crate::links::RobloxLaunchUri;
use crate::{commands, roblox_status};

/// The Player executable used by the direct launch path.
pub const ROBLOX_PLAYER_BINARY: &str = "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer";

/// Every Roblox helper process a launch must clear first.
pub const ROBLOX_PROCESS_NAMES: [&str; 3] = ["RobloxPlayer", "RobloxMenuBar", "RobloxCrashHandler"];

/// How long processes get to honour SIGTERM before SIGKILL.
const GRACEFUL_EXIT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long SIGKILL gets to take effect.
const KILL_TIMEOUT: Duration = Duration::from_secs(2);
/// How long to keep clearing replacement/background processes.
const REPLACEMENT_SWEEP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a direct launch waits for the Env Proxy listener.
const PROXY_READY_TIMEOUT: Duration = Duration::from_secs(2);

/// One Roblox process observed during cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RobloxProcess {
    /// Exact process name (`RobloxPlayer`, `RobloxMenuBar`, `RobloxCrashHandler`).
    pub name: &'static str,
    /// Numeric process id.
    pub pid: u32,
}

impl fmt::Display for RobloxProcess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} (pid {})", self.name, self.pid)
    }
}

/// What the pre-launch process cleanup did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessCleanup {
    /// Processes that were asked to quit with SIGTERM.
    pub graceful: Vec<RobloxProcess>,
    /// Processes that needed SIGKILL, including late replacements.
    pub forced: Vec<RobloxProcess>,
    /// Processes still alive after the bounded cleanup.
    pub remaining: Vec<RobloxProcess>,
}

/// The result of a successful direct launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobloxLaunchReport {
    /// PID of the new `RobloxPlayer`.
    pub pid: u32,
    /// Roblox processes cleared before the spawn.
    pub cleanup: ProcessCleanup,
}

/// A direct launch that could not be prepared or started.
#[derive(Debug)]
pub enum LaunchError {
    /// The supplied string was not a Roblox launch URI.
    InvalidLink,
    /// `/Applications/Roblox.app/.../RobloxPlayer` is missing.
    MissingBinary(PathBuf),
    /// Nothing is listening on the Env Proxy address.
    ProxyUnavailable(String),
    /// A Roblox process survived SIGTERM and SIGKILL.
    ProcessesRemain(Vec<RobloxProcess>),
    /// The executable could not be spawned.
    Spawn(io::Error),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLink => {
                write!(formatter, "expected a roblox: or roblox-player: link")
            }
            Self::MissingBinary(path) => {
                write!(formatter, "RobloxPlayer is missing at {}", path.display())
            }
            Self::ProxyUnavailable(url) => write!(
                formatter,
                "Env Proxy is not listening at {url}; start the proxy before launching Roblox"
            ),
            Self::ProcessesRemain(processes) => {
                let names = processes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(formatter, "Roblox processes could not be stopped: {names}")
            }
            Self::Spawn(error) => write!(formatter, "could not start RobloxPlayer: {error}"),
        }
    }
}

impl std::error::Error for LaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(error) => Some(error),
            _ => None,
        }
    }
}

/// A prepared direct launch: binary, launch argument and optional proxy
/// environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobloxLaunchRequest {
    binary: PathBuf,
    arguments: Vec<String>,
    environment: Vec<(String, String)>,
    proxy_url: Option<String>,
}

impl RobloxLaunchRequest {
    /// Prepare an Env Proxy launch with the ROUTING.md proxy address.
    pub fn for_link(link: Option<&str>) -> Result<Self, LaunchError> {
        Self::with_proxy(link, &default_env_proxy_url())
    }

    /// Prepare a System Proxy launch.
    ///
    /// Roblox picks up macOS's network-service proxy automatically, so the
    /// Player is started without Fleasion's nine proxy variables.
    pub fn for_link_without_proxy(link: Option<&str>) -> Result<Self, LaunchError> {
        Self::build(PathBuf::from(ROBLOX_PLAYER_BINARY), link, None)
    }

    /// Prepare an Env Proxy launch against an explicit proxy URL (tests and
    /// future dynamic-port support).
    pub fn with_proxy(link: Option<&str>, proxy_url: &str) -> Result<Self, LaunchError> {
        Self::build(
            PathBuf::from(ROBLOX_PLAYER_BINARY),
            link,
            Some(proxy_url.to_owned()),
        )
    }

    fn build(
        binary: PathBuf,
        link: Option<&str>,
        proxy_url: Option<String>,
    ) -> Result<Self, LaunchError> {
        let arguments = match link {
            Some(link) => {
                let parsed = RobloxLaunchUri::parse(link).ok_or(LaunchError::InvalidLink)?;
                vec![parsed.raw().to_owned()]
            }
            None => Vec::new(),
        };
        let environment = proxy_url
            .as_deref()
            .map(proxy_environment)
            .unwrap_or_default();
        Ok(Self {
            binary,
            arguments,
            environment,
            proxy_url,
        })
    }

    /// Binary that will be executed directly.
    #[must_use]
    pub fn binary(&self) -> &std::path::Path {
        &self.binary
    }

    /// Arguments passed to the Player, including the unmodified launch URI.
    #[must_use]
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// Arguments safe to print: auth tickets and access codes are redacted.
    #[must_use]
    pub fn redacted_arguments(&self) -> Vec<String> {
        self.arguments
            .iter()
            .map(|argument| redact_launch_argument(argument))
            .collect()
    }

    /// Every proxy variable set on the Player, in ROUTING.md order.
    #[must_use]
    pub fn environment(&self) -> &[(String, String)] {
        &self.environment
    }

    /// Proxy URL used to build the environment, or `None` for System Proxy.
    #[must_use]
    pub fn proxy_url(&self) -> Option<&str> {
        self.proxy_url.as_deref()
    }

    /// Clear Roblox processes and spawn the binary directly.
    ///
    /// The proxy check happens before any process is stopped, so a stopped
    /// proxy cannot take down a working Roblox session for a launch that is
    /// guaranteed to fail.
    pub fn launch(&self) -> Result<RobloxLaunchReport, LaunchError> {
        if !self.binary.is_file() {
            return Err(LaunchError::MissingBinary(self.binary.clone()));
        }
        if let Some(proxy_url) = &self.proxy_url {
            if !wait_for_local_proxy(proxy_url, PROXY_READY_TIMEOUT) {
                return Err(LaunchError::ProxyUnavailable(proxy_url.clone()));
            }
        }

        flog!(
            info,
            Launch,
            "Direct launch: {}",
            commands::format_command_line(
                &self.binary.display().to_string(),
                &self.redacted_arguments()
            )
        );
        for (name, value) in &self.environment {
            flog!(info, Launch, "Proxy environment {name}={value}");
        }
        if let Some(proxy_url) = &self.proxy_url {
            flog!(info, Launch, "Proxy URL: {proxy_url}");
        } else {
            flog!(
                info,
                Launch,
                "System proxy mode: no proxy environment is set"
            );
        }

        let cleanup = terminate_roblox_processes();
        if !cleanup.remaining.is_empty() {
            let names = cleanup
                .remaining
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            flog!(
                error,
                Launch,
                "Roblox processes survived SIGTERM and SIGKILL: {names}"
            );
            return Err(LaunchError::ProcessesRemain(cleanup.remaining.clone()));
        }
        log_cleanup(&cleanup);

        let mut command = Command::new(&self.binary);
        command
            .args(&self.arguments)
            .envs(self.environment.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(directory) = self.binary.parent() {
            command.current_dir(directory);
        }
        let child = commands::spawn(command).map_err(LaunchError::Spawn)?;
        let pid = child.id();
        flog!(info, Launch, "Roblox Player started with PID {pid}");

        if let Some(port) = self
            .proxy_url
            .as_deref()
            .and_then(proxy_socket)
            .map(|(_, port)| port)
        {
            match roblox_status::process_has_proxy(pid, port) {
                Some(true) => flog!(
                    info,
                    Launch,
                    "PID {pid} has the proxy environment for port {port}"
                ),
                Some(false) => flog!(
                    warn,
                    Launch,
                    "PID {pid} is MISSING the proxy environment for port {port}"
                ),
                None => flog!(
                    warn,
                    Launch,
                    "PID {pid}: ps could not read the launch environment"
                ),
            }
        }

        Ok(RobloxLaunchReport { pid, cleanup })
    }
}

/// Stop every Roblox Player, menu-bar helper and crash handler.
///
/// The first pass is SIGTERM (graceful); anything still alive after the timeout
/// gets SIGKILL. A short sweep catches the replacement/menu-bar processes a
/// macOS Roblox teardown can start.
#[must_use]
pub fn terminate_roblox_processes() -> ProcessCleanup {
    let graceful = running_roblox_processes();
    let mut cleanup = ProcessCleanup {
        graceful: graceful.clone(),
        ..ProcessCleanup::default()
    };
    if graceful.is_empty() {
        return cleanup;
    }

    for process in &graceful {
        signal(process.pid, "-TERM");
    }

    let mut forced = wait_for_exit(&graceful, GRACEFUL_EXIT_TIMEOUT);
    for process in &forced {
        signal(process.pid, "-KILL");
    }
    let _ = wait_for_exit(&forced, KILL_TIMEOUT);

    let mut seen: HashSet<RobloxProcess> = graceful.iter().cloned().collect();
    let deadline = Instant::now() + REPLACEMENT_SWEEP_TIMEOUT;
    loop {
        let replacements: Vec<RobloxProcess> = running_roblox_processes()
            .into_iter()
            .filter(|process| !seen.contains(process))
            .collect();
        if replacements.is_empty() {
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }

        for process in &replacements {
            signal(process.pid, "-TERM");
        }
        seen.extend(replacements.iter().cloned());
        let mut late = wait_for_exit(&replacements, Duration::from_millis(500));
        for process in &late {
            signal(process.pid, "-KILL");
        }
        let _ = wait_for_exit(&late, Duration::from_millis(500));
        push_unique(&mut forced, &mut late);

        if Instant::now() >= deadline {
            break;
        }
    }

    cleanup.remaining = running_roblox_processes();
    push_unique_all(&mut cleanup.forced, forced);
    cleanup
}

fn running_roblox_processes() -> Vec<RobloxProcess> {
    let mut processes = Vec::new();
    for name in ROBLOX_PROCESS_NAMES {
        for pid in discovery::process_ids(name) {
            processes.push(RobloxProcess { name, pid });
        }
    }
    processes
}

fn wait_for_exit(processes: &[RobloxProcess], timeout: Duration) -> Vec<RobloxProcess> {
    let deadline = Instant::now() + timeout;
    let mut alive = processes.to_vec();
    while !alive.is_empty() && Instant::now() < deadline {
        alive.retain(|process| process_is_running(process.pid));
        if !alive.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    alive
}

fn process_is_running(pid: u32) -> bool {
    let mut command = Command::new("kill");
    command
        .arg("-0")
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    commands::poll(&mut command).is_ok_and(|output| output.status.success())
}

fn signal(pid: u32, signal: &str) {
    let mut command = Command::new("kill");
    command
        .arg(signal)
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = commands::status(&mut command);
}

/// Log what the pre-launch cleanup did.
fn log_cleanup(cleanup: &ProcessCleanup) {
    flog!(
        info,
        Launch,
        "Cleared Roblox processes: {} asked to quit, {} forced",
        cleanup.graceful.len(),
        cleanup.forced.len()
    );
    for process in &cleanup.graceful {
        flog!(debug, Launch, "SIGTERM sent to {process}");
    }
    for process in &cleanup.forced {
        flog!(debug, Launch, "SIGKILL sent to {process}");
    }
}

fn push_unique(target: &mut Vec<RobloxProcess>, candidates: &mut Vec<RobloxProcess>) {
    for candidate in candidates.drain(..) {
        if !target.contains(&candidate) {
            target.push(candidate);
        }
    }
}

fn push_unique_all(target: &mut Vec<RobloxProcess>, candidates: Vec<RobloxProcess>) {
    for candidate in candidates {
        if !target.contains(&candidate) {
            target.push(candidate);
        }
    }
}

/// Redact auth-ticket fields from one launch argument for logging.
#[must_use]
pub fn redact_launch_argument(argument: &str) -> String {
    if let Some(rest) = argument.strip_prefix("roblox-player:") {
        let parts: Vec<String> = rest
            .split('+')
            .map(|part| {
                let Some((name, _value)) = part.split_once(':') else {
                    return part.to_owned();
                };
                if is_sensitive_field(name) {
                    format!("{name}:<redacted>")
                } else {
                    part.to_owned()
                }
            })
            .collect();
        return format!("roblox-player:{}", parts.join("+"));
    }

    if let Some(rest) = argument.strip_prefix("roblox:") {
        return redact_query(rest);
    }

    argument.to_owned()
}

fn redact_query(rest: &str) -> String {
    let Some((path, query)) = rest.split_once('?') else {
        return format!("roblox:{rest}");
    };
    let (query, fragment) = match query.split_once('#') {
        Some((query, fragment)) => (query, Some(fragment)),
        None => (query, None),
    };
    let query = query
        .split('&')
        .map(|pair| {
            let Some((name, _value)) = pair.split_once('=') else {
                return pair.to_owned();
            };
            if is_sensitive_field(name) {
                format!("{name}=<redacted>")
            } else {
                pair.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    match fragment {
        Some(fragment) => format!("roblox:{path}?{query}#{fragment}"),
        None => format!("roblox:{path}?{query}"),
    }
}

fn is_sensitive_field(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "gameinfo"
            | "placelauncherurl"
            | "accesscode"
            | "linkcode"
            | "reservedserveraccesscode"
            | "privateserverlinkcode"
            | "ticket"
            | "authenticationticket"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "roblox-player:1+launchmode:play+gameinfo:TICKET123+launchtime:1+placelauncherurl:https%3A%2F%2Fexample%2F%3FaccessCode%3DSECRET+channel:";

    #[test]
    fn direct_launch_uses_the_exact_binary_and_link_argument() {
        let request = RobloxLaunchRequest::build(
            PathBuf::from(ROBLOX_PLAYER_BINARY),
            Some(LINK),
            Some("http://127.0.0.1:58443".to_owned()),
        )
        .expect("request");

        assert_eq!(request.binary(), std::path::Path::new(ROBLOX_PLAYER_BINARY));
        assert_eq!(request.arguments(), [LINK]);
        assert_eq!(
            request.environment(),
            proxy_environment("http://127.0.0.1:58443").as_slice()
        );
        assert_eq!(request.environment().len(), 9);
    }

    #[test]
    fn no_link_means_no_player_arguments() {
        let request = RobloxLaunchRequest::build(
            PathBuf::from(ROBLOX_PLAYER_BINARY),
            None,
            Some("http://127.0.0.1:58443".to_owned()),
        )
        .expect("request");
        assert!(request.arguments().is_empty());
        assert_eq!(request.environment().len(), 9);
    }

    #[test]
    fn system_proxy_launch_has_no_environment() {
        let request = RobloxLaunchRequest::for_link_without_proxy(Some(LINK)).expect("request");
        assert_eq!(request.arguments(), [LINK]);
        assert!(request.environment().is_empty());
        assert_eq!(request.proxy_url(), None);
    }

    #[test]
    fn both_link_schemes_are_accepted_and_bad_links_are_rejected() {
        for link in [
            "roblox:1+launchmode:play",
            "roblox://experiences/start?placeId=1",
            LINK,
        ] {
            let request = RobloxLaunchRequest::build(
                PathBuf::from(ROBLOX_PLAYER_BINARY),
                Some(link),
                Some("http://127.0.0.1:58443".to_owned()),
            )
            .expect("valid link");
            assert_eq!(request.arguments(), [link]);
        }

        let error = RobloxLaunchRequest::build(
            PathBuf::from(ROBLOX_PLAYER_BINARY),
            Some("https://www.roblox.com/games/1"),
            Some("http://127.0.0.1:58443".to_owned()),
        )
        .expect_err("not a Roblox link");
        assert!(matches!(error, LaunchError::InvalidLink));
    }

    #[test]
    fn log_output_hides_tickets_but_the_launch_argument_keeps_them() {
        let request = RobloxLaunchRequest::build(
            PathBuf::from(ROBLOX_PLAYER_BINARY),
            Some(LINK),
            Some("http://127.0.0.1:58443".to_owned()),
        )
        .expect("request");

        assert!(request.arguments()[0].contains("TICKET123"));
        let logged = request.redacted_arguments();
        assert!(!logged[0].contains("TICKET123"));
        assert!(!logged[0].contains("SECRET"));
        assert!(logged[0].contains("launchmode:play"));
        assert!(logged[0].contains("gameinfo:<redacted>"));
        assert!(logged[0].contains("placelauncherurl:<redacted>"));
    }

    #[test]
    fn roblox_query_secrets_are_redacted() {
        let redacted = redact_launch_argument(
            "roblox://experiences/start?placeId=1818&accessCode=SECRET&linkCode=PRIVATE#x",
        );
        assert_eq!(
            redacted,
            "roblox://experiences/start?placeId=1818&accessCode=<redacted>&linkCode=<redacted>#x"
        );
    }

    #[test]
    fn cleanup_process_names_cover_the_player_and_helpers() {
        assert_eq!(
            ROBLOX_PROCESS_NAMES,
            ["RobloxPlayer", "RobloxMenuBar", "RobloxCrashHandler"]
        );
    }
}
