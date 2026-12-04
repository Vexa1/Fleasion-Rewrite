//! Answers whether a running Roblox Player was started with Fleasion's env
//! proxy.
//!
//! macOS exposes another process's launch environment through `ps -Eww`. The
//! parser accepts the conventional upper- and lower-case proxy variables and
//! only counts a loopback URL on the expected listener port.

use std::process::Command;
use std::time::Duration;

use crate::commands;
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
    /// Why the process scan could not answer, when `pgrep` failed.
    ///
    /// A failed scan is not the same as Roblox exiting, so callers that track
    /// process lifetime must not treat it as one.
    pub scan_error: Option<String>,
}

/// What one `pgrep -x RobloxPlayer` scan said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerScan {
    /// These Player processes are running.
    Running(Vec<u32>),
    /// `pgrep` found no match (exit status 1).
    NotRunning,
    /// The scan could not answer; the value says why.
    Unknown(String),
}

impl RobloxProxyStatus {
    /// A status for when Roblox is not running.
    #[must_use]
    pub fn not_running() -> Self {
        Self::default()
    }
}

/// Scan for running Roblox Player processes, keeping "none" apart from
/// "could not tell".
#[must_use]
pub fn scan_player_processes() -> PlayerScan {
    let mut command = Command::new("pgrep");
    command.arg("-x").arg(ROBLOX_PROCESS);
    let output = match commands::poll(&mut command) {
        Ok(output) => output,
        Err(error) => return PlayerScan::Unknown(format!("pgrep could not run: {error}")),
    };
    if output.status.success() {
        let pids: Vec<u32> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect();
        if pids.is_empty() {
            return PlayerScan::Unknown("pgrep exited 0 without printing a PID".to_owned());
        }
        return PlayerScan::Running(pids);
    }
    if output.status.code() == Some(1) {
        return PlayerScan::NotRunning;
    }
    let stderr = commands::truncate_output(&String::from_utf8_lossy(&output.stderr));
    PlayerScan::Unknown(format!(
        "pgrep {}: {stderr}",
        commands::describe_status(&output.status)
    ))
}

/// Inspect the running Roblox Player processes.
#[must_use]
pub fn inspect_roblox_proxy(expected_port: u16) -> RobloxProxyStatus {
    let pids = match scan_player_processes() {
        PlayerScan::Running(pids) => pids,
        PlayerScan::NotRunning => return RobloxProxyStatus::not_running(),
        PlayerScan::Unknown(reason) => {
            return RobloxProxyStatus {
                scan_error: Some(reason),
                ..RobloxProxyStatus::not_running()
            }
        }
    };
    let using_proxy = pids.iter().all(|pid| {
        process_environment(*pid)
            .is_some_and(|environment| parse_proxy_environment(&environment, expected_port))
    });
    RobloxProxyStatus {
        running: true,
        using_proxy,
        pids,
        scan_error: None,
    }
}

/// How long a process has been running, from `ps -p PID -o etime=`.
#[must_use]
pub fn process_elapsed(pid: u32) -> Option<Duration> {
    let output = commands::run("ps", &["-p", &pid.to_string(), "-o", "etime="]).ok()?;
    if !output.status.success() {
        return None;
    }
    parse_elapsed(&String::from_utf8_lossy(&output.stdout))
}

/// Parse `ps`'s elapsed format: `mm:ss`, `hh:mm:ss` or `dd-hh:mm:ss`.
#[must_use]
pub fn parse_elapsed(text: &str) -> Option<Duration> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let (days, clock) = match text.split_once('-') {
        Some((days, clock)) => (days.trim().parse::<u64>().ok()?, clock),
        None => (0, text),
    };
    let fields: Vec<u64> = clock
        .split(':')
        .map(|field| field.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let seconds = match fields.as_slice() {
        [minutes, seconds] => minutes * 60 + seconds,
        [hours, minutes, seconds] => hours * 3_600 + minutes * 60 + seconds,
        _ => return None,
    };
    Some(Duration::from_secs(days * 86_400 + seconds))
}

/// Compact uptime for a log line: `5.4 s`, `1 m 02 s` or `1 h 02 m`.
#[must_use]
pub fn format_uptime(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    if seconds < 60 {
        format!("{:.1} s", elapsed.as_secs_f64())
    } else if seconds < 3_600 {
        format!("{} m {:02} s", seconds / 60, seconds % 60)
    } else {
        format!("{} h {:02} m", seconds / 3_600, (seconds % 3_600) / 60)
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
                scan_error: None,
            }
        );
    }

    #[test]
    fn elapsed_times_are_parsed_from_every_ps_shape() {
        assert_eq!(parse_elapsed("01:23"), Some(Duration::from_secs(83)));
        assert_eq!(parse_elapsed("1:02:03\n"), Some(Duration::from_secs(3_723)));
        assert_eq!(
            parse_elapsed("2-01:02:03"),
            Some(Duration::from_secs(2 * 86_400 + 3_723))
        );
        assert_eq!(parse_elapsed(""), None);
        assert_eq!(parse_elapsed("   "), None);
        assert_eq!(parse_elapsed("garbage"), None);
        assert_eq!(parse_elapsed("1:2:3:4"), None);
    }

    #[test]
    fn uptimes_read_naturally() {
        assert_eq!(format_uptime(Duration::from_millis(5_400)), "5.4 s");
        assert_eq!(format_uptime(Duration::from_secs(59)), "59.0 s");
        assert_eq!(format_uptime(Duration::from_secs(62)), "1 m 02 s");
        assert_eq!(format_uptime(Duration::from_secs(3_725)), "1 h 02 m");
    }
}
