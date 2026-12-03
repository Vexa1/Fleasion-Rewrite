//! Roblox Env Proxy launch plumbing.
//!
//! Env Proxy mode needs no `/etc/hosts` edit, no port 443 and no sudo: the
//! Player is started with the conventional proxy environment variables pointing
//! at Fleasion's loopback proxy, exactly like
//! `platform_macos.relaunch_roblox_with_proxy_env`:
//!
//! ```text
//! open --env ALL_PROXY=http://127.0.0.1:58443 ... -a /Applications/Roblox.app [uri]
//! ```
//!
//! [`EnvProxyBackend`] isolates the process side (pgrep/ps/kill/open) so the
//! launch state machine can be driven by a scripted backend in tests while
//! [`SystemBackend`] performs the real macOS work.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fleasion_core::flog;
use fleasion_proxy::{ENV_PROXY_NO_PROXY, ENV_PROXY_PORT};

use crate::direct_launch::redact_launch_argument;
use crate::roblox_status;
use crate::{commands, discovery};

/// Loopback host the env proxy listens on.
pub const ENV_PROXY_HOST: &str = "127.0.0.1";

/// Marker variable so a relaunched Player is recognisable.
pub const RELAUNCH_MARKER_ENV: &str = "FLEASION_PROXY_RELAUNCHED";

/// One env-proxy relaunch is allowed per launch window (Python's 45 s TTL).
pub const RELAUNCH_TTL: Duration = Duration::from_secs(45);

/// `open` attempts before a LaunchServices launch is declared failed.
pub const LAUNCH_ATTEMPTS: u32 = 3;

/// LaunchServices reports a busy handler with `-600` (`procNotFound`).
pub const LAUNCHSERVICES_BUSY_FRAGMENT: &str = "-600";

/// Every variable handed to `open --env`, in Python's insertion order.
pub const ENV_PROXY_LAUNCH_VARIABLES: [&str; 9] = [
    "ALL_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "all_proxy",
    "https_proxy",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    RELAUNCH_MARKER_ENV,
];

/// Proxy URL handed to Roblox (`ProxyMaster.roblox_env_proxy_url`).
#[must_use]
pub fn env_proxy_url(port: u16) -> String {
    format!("http://{ENV_PROXY_HOST}:{port}")
}

/// Proxy URL on the default env-proxy port.
#[must_use]
pub fn default_env_proxy_url() -> String {
    env_proxy_url(ENV_PROXY_PORT)
}

/// The `KEY=VALUE` pairs added to the Player environment.
///
/// Loopback traffic stays direct (`NO_PROXY`), mirroring Python's
/// `ENV_PROXY_NO_PROXY`.
#[must_use]
pub fn proxy_environment(proxy_url: &str) -> Vec<(String, String)> {
    ENV_PROXY_LAUNCH_VARIABLES
        .iter()
        .map(|name| {
            let value = match *name {
                "NO_PROXY" | "no_proxy" => ENV_PROXY_NO_PROXY,
                RELAUNCH_MARKER_ENV => "1",
                _ => proxy_url,
            };
            ((*name).to_owned(), value.to_owned())
        })
        .collect()
}

/// Full `open` argument list for an env-proxied Player launch.
#[must_use]
pub fn open_arguments(app: &Path, proxy_url: &str, target: Option<&str>) -> Vec<String> {
    let mut arguments = vec!["open".to_owned()];
    for (name, value) in proxy_environment(proxy_url) {
        arguments.push("--env".to_owned());
        arguments.push(format!("{name}={value}"));
    }
    arguments.push("-a".to_owned());
    arguments.push(app.display().to_string());
    if let Some(target) = target {
        arguments.push(target.to_owned());
    }
    arguments
}

/// Split an `http://host:port` proxy URL.
#[must_use]
pub fn proxy_socket(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let (host, port) = authority.rsplit_once(':')?;
    let host = host.trim_matches(|character| character == '[' || character == ']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

/// Wait until the local explicit proxy accepts a TCP connection.
///
/// A non-loopback URL is assumed reachable, matching
/// `platform_macos._wait_for_local_proxy`.
#[must_use]
pub fn wait_for_local_proxy(url: &str, timeout: Duration) -> bool {
    let Some((host, port)) = proxy_socket(url) else {
        return false;
    };
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return true;
    }
    let Ok(mut addresses) = (host.as_str(), port).to_socket_addrs() else {
        return false;
    };
    let Some(address) = addresses.next() else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt = remaining
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(100));
        if TcpStream::connect_timeout(&address, attempt).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

/// Process side of the Env Proxy lifecycle.
pub trait EnvProxyBackend: Send + Sync {
    /// Whether a Roblox Player process is running.
    fn is_player_running(&self) -> bool;
    /// Token identifying the current Player process (`pid:executable`).
    fn player_identity(&self) -> Option<String>;
    /// `.app` bundle of the running Player, or the installed one.
    fn player_app(&self) -> Option<PathBuf>;
    /// Terminate every Player process, escalating to SIGKILL.
    fn terminate_player(&self) -> bool;
    /// Wait until no Player process is left.
    fn wait_for_player_exit(&self, timeout: Duration) -> bool;
    /// Launch the bundle through `open --env` with the proxy environment.
    fn open_player_with_env(&self, app: &Path, proxy_url: &str, target: Option<&str>) -> bool;
    /// Wait until a Player process appears.
    fn wait_for_player_start(&self, timeout: Duration) -> bool;
}

/// Real macOS backend built on `pgrep`, `ps`, `kill` and `open`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemBackend;

impl EnvProxyBackend for SystemBackend {
    fn is_player_running(&self) -> bool {
        discovery::is_roblox_running()
    }

    fn player_identity(&self) -> Option<String> {
        let pid = *discovery::process_ids(crate::ROBLOX_PROCESS).first()?;
        let command = discovery::process_command(pid)?;
        Some(format!("{pid}:{}", command.display()))
    }

    fn player_app(&self) -> Option<PathBuf> {
        if let Some(executable) = discovery::running_player_executable() {
            if let Some(app) = crate::links::app_bundle_for(&executable) {
                return Some(app);
            }
        }
        installed_app_candidates()
            .into_iter()
            .find(|app| player_executable(app).is_file())
    }

    fn terminate_player(&self) -> bool {
        let pids = discovery::process_ids(crate::ROBLOX_PROCESS);
        if pids.is_empty() {
            return false;
        }
        // Python asks the bundle to quit first (`_quit_app_bundle`): Roblox
        // tears its own helpers down, which a bare SIGTERM does not do.
        if let Some(app) = self.player_app() {
            quit_app_bundle(&app);
        }
        // Capture each PID's identity before signalling so a recycled PID can
        // never be escalated to SIGKILL (`_verified_escalation_pids`).
        let identities: Vec<(u32, Option<String>)> = pids
            .iter()
            .map(|pid| (*pid, process_identity(*pid)))
            .collect();
        for pid in &pids {
            signal(*pid, "-TERM");
        }
        let remaining = wait_for_pids_exit(&pids, Duration::from_secs(2));
        let forced = verified_pids(&remaining, &identities);
        if !forced.is_empty() {
            for pid in &forced {
                signal(*pid, "-KILL");
            }
            let _ = wait_for_pids_exit(&forced, Duration::from_secs(3));
        }
        // macOS builds can spawn a replacement process while the app is torn
        // down; treat that as part of the same termination.
        let settle_deadline = Instant::now() + Duration::from_secs(3);
        let mut seen: Vec<u32> = pids;
        while Instant::now() < settle_deadline {
            let replacements: Vec<u32> = discovery::process_ids(crate::ROBLOX_PROCESS)
                .into_iter()
                .filter(|pid| !seen.contains(pid))
                .collect();
            if replacements.is_empty() {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            let identities: Vec<(u32, Option<String>)> = replacements
                .iter()
                .map(|pid| (*pid, process_identity(*pid)))
                .collect();
            for pid in &replacements {
                signal(*pid, "-TERM");
            }
            seen.extend(&replacements);
            let alive = wait_for_pids_exit(&replacements, Duration::from_millis(750));
            for pid in &verified_pids(&alive, &identities) {
                signal(*pid, "-KILL");
            }
            wait_for_pids_exit(&alive, Duration::from_secs(1));
        }
        !discovery::is_roblox_running()
    }

    fn wait_for_player_exit(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if !discovery::is_roblox_running() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn open_player_with_env(&self, app: &Path, proxy_url: &str, target: Option<&str>) -> bool {
        let arguments = open_arguments(app, proxy_url, target);
        flog!(
            info,
            Launch,
            "Launching Roblox through LaunchServices: {}",
            commands::format_command_line("/usr/bin/open", &arguments[1..])
        );
        for (name, value) in proxy_environment(proxy_url) {
            flog!(info, Launch, "Proxy environment {name}={value}");
        }
        if let Some(target) = target {
            flog!(
                info,
                Launch,
                "Launch argument: {}",
                redact_launch_argument(target)
            );
        }

        let mut last_error = String::new();
        let mut launched = false;
        for attempt in 0..LAUNCH_ATTEMPTS {
            let number = attempt + 1;
            flog!(info, Launch, "open attempt {number}/{LAUNCH_ATTEMPTS}");
            let mut command = Command::new("/usr/bin/open");
            command
                .args(&arguments[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let result = commands::output(&mut command);
            match result {
                Ok(output) if output.status.success() => {
                    flog!(
                        info,
                        Launch,
                        "open attempt {number} succeeded ({})",
                        commands::describe_status(&output.status)
                    );
                    launched = true;
                    break;
                }
                Ok(output) => {
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    if env_flag_unsupported(&text) {
                        // This `open` predates `--env`. Fall back to the
                        // per-user launchd environment instead of failing.
                        flog!(
                            warn,
                            Launch,
                            "open does not support --env on this macOS; falling back to launchctl setenv"
                        );
                        launched = open_with_launchctl_env(app, proxy_url, target);
                        break;
                    }
                    last_error = text.trim().to_owned();
                    flog!(
                        warn,
                        Launch,
                        "open attempt {number} failed: {}",
                        commands::truncate_output(&text)
                    );
                }
                Err(error) => {
                    last_error = error.to_string();
                    flog!(
                        warn,
                        Launch,
                        "open attempt {number} could not start: {error}"
                    );
                }
            }
            if !last_error.contains(LAUNCHSERVICES_BUSY_FRAGMENT) || attempt + 1 == LAUNCH_ATTEMPTS
            {
                flog!(warn, Launch, "Not retrying the launch: {last_error}");
                break;
            }
            flog!(
                info,
                Launch,
                "LaunchServices is busy (-600); retrying in 500 ms"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        if !launched {
            flog!(
                error,
                Launch,
                "Roblox launch failed after {LAUNCH_ATTEMPTS} attempt(s): {last_error}"
            );
            return false;
        }
        let started = self.wait_for_player_start(Duration::from_secs(15));
        log_launch_environment(proxy_url, started);
        started
    }

    fn wait_for_player_start(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if discovery::is_roblox_running() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Whether `open` rejected `--env` because this macOS release predates it.
#[must_use]
pub fn env_flag_unsupported(error: &str) -> bool {
    let lowered = error.to_ascii_lowercase();
    lowered.contains("unrecognized option")
        || lowered.contains("invalid option")
        || lowered.contains("usage: open")
}

/// Fallback launch for `open` builds without `--env`.
///
/// `launchctl setenv` is per-user (no administrator rights) and is inherited by
/// the next LaunchServices launch. The variables are removed as soon as `open`
/// returns, so only the Player started in that window sees them.
fn open_with_launchctl_env(app: &Path, proxy_url: &str, target: Option<&str>) -> bool {
    let environment = proxy_environment(proxy_url);
    flog!(
        info,
        Launch,
        "Fallback launch: launchctl setenv for {} variable(s), then open",
        environment.len()
    );
    for (name, value) in &environment {
        let mut command = Command::new("/bin/launchctl");
        command
            .args(["setenv", name, value])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = commands::status(&mut command);
    }
    let mut command = Command::new("/usr/bin/open");
    command.arg("-a").arg(app);
    if let Some(target) = target {
        command.arg(target);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let launched = commands::status(&mut command).is_ok_and(|status| status.success());
    flog!(
        info,
        Launch,
        "launchctl fallback launch succeeded: {launched}"
    );
    for (name, _) in &environment {
        let mut command = Command::new("/bin/launchctl");
        command
            .args(["unsetenv", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = commands::status(&mut command);
    }
    launched
}

/// Log the Player PIDs and whether each one really carries the proxy variables.
fn log_launch_environment(proxy_url: &str, started: bool) {
    let pids = discovery::process_ids(crate::ROBLOX_PROCESS);
    if !started {
        flog!(
            error,
            Launch,
            "No Roblox Player process appeared within 15 s (PIDs seen: {pids:?})"
        );
        return;
    }
    if pids.is_empty() {
        flog!(
            warn,
            Launch,
            "The launch reported success but no Roblox Player PID was found"
        );
        return;
    }
    let Some((_, port)) = proxy_socket(proxy_url) else {
        flog!(warn, Launch, "Could not parse the proxy URL {proxy_url}");
        return;
    };
    flog!(info, Launch, "Roblox Player PID(s): {pids:?}");
    for pid in pids {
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
}

/// Ask a macOS app bundle to quit through AppleScript, like
/// `platform_macos._quit_app_bundle`.
fn quit_app_bundle(app: &Path) {
    let Some(name) = app.file_stem().and_then(|stem| stem.to_str()) else {
        return;
    };
    let mut command = Command::new("osascript");
    command
        .args(["-e", &format!("tell application \"{name}\" to quit")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = commands::status(&mut command);
}

/// `ps` identity that changes when macOS recycles a numeric PID.
fn process_identity(pid: u32) -> Option<String> {
    let mut command = Command::new("ps");
    command.args(["-p", &pid.to_string(), "-o", "lstart=", "-o", "comm="]);
    let output = commands::poll(&mut command).ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Keep only PIDs whose identity still matches the captured one.
fn verified_pids(candidates: &[u32], identities: &[(u32, Option<String>)]) -> Vec<u32> {
    candidates
        .iter()
        .copied()
        .filter(|pid| {
            let expected = identities
                .iter()
                .find(|(known, _)| known == pid)
                .and_then(|(_, value)| value.clone());
            expected.is_some() && process_identity(*pid) == expected
        })
        .collect()
}

/// Known Player app bundles, including launcher-managed installs.
fn installed_app_candidates() -> Vec<PathBuf> {
    let mut candidates = discovery::player_app_candidates();
    if let Some(custom) = discovery::appleblox_custom_app() {
        candidates.push(custom);
    }
    candidates.extend(discovery::froststrap_player_apps());
    candidates
}

fn player_executable(app: &Path) -> PathBuf {
    app.join("Contents")
        .join("MacOS")
        .join(crate::ROBLOX_PROCESS)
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

fn wait_for_pids_exit(pids: &[u32], timeout: Duration) -> Vec<u32> {
    let deadline = Instant::now() + timeout;
    let mut remaining: Vec<u32> = pids.to_vec();
    while !remaining.is_empty() && Instant::now() < deadline {
        remaining.retain(|pid| {
            let mut command = Command::new("kill");
            command.arg("-0").arg(pid.to_string());
            commands::poll(&mut command).is_err()
        });
        if !remaining.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    remaining
}

/// Open the Player bundle with the proxy environment, detached, once.
pub fn open_player(app: &Path, proxy_url: &str, target: Option<&str>) -> io::Result<()> {
    let arguments = open_arguments(app, proxy_url, target);
    let mut command = Command::new(&arguments[0]);
    command
        .args(&arguments[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    commands::spawn(command).map(|_| ())
}

#[cfg(test)]
mod tests {
    use fleasion_proxy::ENV_PROXY_VARIABLES;

    use super::*;

    #[test]
    fn environment_matches_the_python_variable_set_and_order() {
        let pairs = proxy_environment("http://127.0.0.1:58443");
        let names: Vec<&str> = pairs.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ENV_PROXY_LAUNCH_VARIABLES.to_vec());
        for name in ENV_PROXY_VARIABLES {
            assert!(names.contains(&name), "{name} missing from launch env");
        }
        assert_eq!(
            pairs
                .iter()
                .find(|(name, _)| name == "HTTPS_PROXY")
                .map(|(_, value)| value.as_str()),
            Some("http://127.0.0.1:58443")
        );
        assert_eq!(
            pairs
                .iter()
                .find(|(name, _)| name == "NO_PROXY")
                .map(|(_, value)| value.as_str()),
            Some(ENV_PROXY_NO_PROXY)
        );
        assert_eq!(
            pairs
                .iter()
                .find(|(name, _)| name == RELAUNCH_MARKER_ENV)
                .map(|(_, value)| value.as_str()),
            Some("1")
        );
    }

    #[test]
    fn default_url_uses_the_env_proxy_port() {
        assert_eq!(
            default_env_proxy_url(),
            format!("http://127.0.0.1:{ENV_PROXY_PORT}")
        );
    }

    #[test]
    fn open_arguments_match_python_shape() {
        let args = open_arguments(
            Path::new("/Applications/Roblox.app"),
            "http://127.0.0.1:58443",
            Some("roblox-player:1+gameinfo:ABC"),
        );
        assert_eq!(args[0], "open");
        assert_eq!(args[1], "--env");
        assert_eq!(args[2], "ALL_PROXY=http://127.0.0.1:58443");
        let app_flag = args.iter().position(|arg| arg == "-a").expect("-a");
        assert_eq!(args[app_flag + 1], "/Applications/Roblox.app");
        assert_eq!(
            args.last().map(String::as_str),
            Some("roblox-player:1+gameinfo:ABC")
        );
        assert_eq!(args.len(), 1 + ENV_PROXY_LAUNCH_VARIABLES.len() * 2 + 2 + 1);
        let plain = open_arguments(
            Path::new("/Applications/Roblox.app"),
            "http://127.0.0.1:58443",
            None,
        );
        assert_eq!(
            plain.last().map(String::as_str),
            Some("/Applications/Roblox.app")
        );
    }

    #[test]
    fn parses_proxy_sockets() {
        assert_eq!(
            proxy_socket("http://127.0.0.1:58443"),
            Some(("127.0.0.1".to_owned(), 58443))
        );
        assert_eq!(
            proxy_socket("http://[::1]:58443/"),
            Some(("::1".to_owned(), 58443))
        );
        assert_eq!(proxy_socket("http://127.0.0.1"), None);
        assert_eq!(proxy_socket("not a url"), None);
    }

    #[test]
    fn detects_a_listening_loopback_proxy() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let url = format!("http://127.0.0.1:{port}");
        assert!(wait_for_local_proxy(&url, Duration::from_millis(500)));
        drop(listener);
        assert!(!wait_for_local_proxy(&url, Duration::from_millis(150)));
    }
}
