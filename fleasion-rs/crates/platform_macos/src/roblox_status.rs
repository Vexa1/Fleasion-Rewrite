//! Answers whether a running Roblox Player was started with Fleasion's env
//! proxy.
//!
//! macOS exposes another process's launch environment through `ps -Eww`. The
//! parser accepts the conventional upper- and lower-case proxy variables and
//! only counts a loopback URL on the expected listener port.

use std::process::Command;

use crate::commands;
use crate::discovery;
use crate::ROBLOX_PROCESS;

/// Proxy variables Fleasion writes when it launches Roblox.
const PROXY_KEYS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Result of inspecting every running Roblox Player process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RobloxProxyStatus {
    /// Whether at least one Player process is running.
    pub running: bool,
    /// Whether every Player process has the expected loopback proxy in its
    /// launch environment.
    pub using_proxy: bool,
    /// Player process IDs that were inspected.
    pub pids: Vec<u32>,
}

impl RobloxProxyStatus {
    /// A status for when Roblox is not running.
    #[must_use]
    pub fn not_running() -> Self {
        Self::default()
    }
}

/// Inspect the running Roblox Player processes.
#[must_use]
pub fn inspect_roblox_proxy(expected_port: u16) -> RobloxProxyStatus {
    let pids = discovery::process_ids(ROBLOX_PROCESS);
    if pids.is_empty() {
        return RobloxProxyStatus::not_running();
    }
    let using_proxy = pids.iter().all(|pid| {
        process_environment(*pid)
            .is_some_and(|environment| parse_proxy_environment(&environment, expected_port))
    });
    RobloxProxyStatus {
        running: true,
        using_proxy,
        pids,
    }
}

/// Read one process's launch environment with `ps -Eww`.
fn process_environment(pid: u32) -> Option<String> {
    let mut command = Command::new("ps");
    command.args(["-Eww", "-p", &pid.to_string()]);
    let output = commands::output(&mut command).ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether one running process carries the proxy variables for `expected_port`.
///
/// `None` means the environment could not be read, which is different from it
/// being present but wrong.
#[must_use]
pub fn process_has_proxy(pid: u32, expected_port: u16) -> Option<bool> {
    process_environment(pid).map(|environment| parse_proxy_environment(&environment, expected_port))
}

/// Whether `ps -Eww` output contains a Fleasion proxy variable for `port`.
#[must_use]
pub fn parse_proxy_environment(text: &str, expected_port: u16) -> bool {
    text.split_whitespace().any(|token| {
        let Some((key, value)) = token.split_once('=') else {
            return false;
        };
        PROXY_KEYS.contains(&key) && proxy_url_matches(value, expected_port)
    })
}

fn proxy_url_matches(value: &str, expected_port: u16) -> bool {
    let value = value.trim().trim_end_matches('/');
    let expected = [
        format!("http://127.0.0.1:{expected_port}"),
        format!("http://localhost:{expected_port}"),
        format!("http://[::1]:{expected_port}"),
    ];
    expected.iter().any(|candidate| value == candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_the_launch_environment_on_the_expected_port() {
        let text = "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer \
                    FLEASION_PROXY_RELAUNCHED=1 HTTP_PROXY=http://127.0.0.1:58443 \
                    HTTPS_PROXY=http://127.0.0.1:58443 NO_PROXY=localhost,127.0.0.1";
        assert!(parse_proxy_environment(text, 58443));
        assert!(parse_proxy_environment(
            "http_proxy=http://localhost:58443/",
            58443
        ));
        assert!(!parse_proxy_environment(text, 58444));
    }

    #[test]
    fn rejects_missing_or_unrelated_proxy_values() {
        assert!(!parse_proxy_environment(
            "RobloxPlayer FLEASION_PROXY_RELAUNCHED=1",
            58443
        ));
        assert!(!parse_proxy_environment(
            "HTTP_PROXY=http://proxy.example:8080",
            58443
        ));
        assert!(!parse_proxy_environment(
            "SOMETHING_ELSE=http://127.0.0.1:58443",
            58443
        ));
    }

    #[test]
    fn proxy_detection_reads_the_expected_port_only() {
        let text = "RobloxPlayer HTTPS_PROXY=http://127.0.0.1:58443";
        assert!(parse_proxy_environment(text, 58443));
        assert!(!parse_proxy_environment(text, 58444));
    }

    #[test]
    fn status_defaults_to_not_running() {
        assert_eq!(
            RobloxProxyStatus::not_running(),
            RobloxProxyStatus {
                running: false,
                using_proxy: false,
                pids: Vec::new(),
            }
        );
    }
}
