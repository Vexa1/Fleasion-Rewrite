//! Fleasion binary entry point.
//!
//! Argument handling follows `src/fleasion/app/cli.py`: unknown flags are an
//! error, `--help` prints usage, `--version` prints the version. With no flags
//! the eframe dashboard opens; the proxy starts only when the user presses
//! Start Proxy.

use std::path::PathBuf;
use std::process::ExitCode;

use fleasion_core::{APP_NAME, APP_VERSION};

const USAGE: &str = "\
Fleasion - Roblox asset interceptor and replacer

Usage: fleasion [OPTIONS]

Options:
  -h, --help                              Show this help
  -V, --version                           Show the version
      --no-dashboard                      Start in the macOS menu bar without opening the dashboard
      --fleasion-user-localappdata=DIR   Use DIR instead of ~/Library/Application Support
";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    start_hidden: bool,
    local_appdata: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run(Options),
    Help,
    Version,
    /// Internal crash watchdog for System Proxy mode; not shown in `--help`.
    SystemProxyWatchdog(PathBuf),
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut options = Options::default();
    for flag in args {
        match flag.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--no-dashboard" => options.start_hidden = true,
            other if other.starts_with("--fleasion-system-proxy-watchdog=") => {
                let value = other
                    .trim_start_matches("--fleasion-system-proxy-watchdog=")
                    .trim();
                if value.is_empty() {
                    return Err(
                        "--fleasion-system-proxy-watchdog= requires a journal path".to_owned()
                    );
                }
                return Ok(Command::SystemProxyWatchdog(PathBuf::from(value)));
            }
            other => {
                if let Some(value) = other.strip_prefix("--fleasion-user-localappdata=") {
                    let value = value.trim().trim_matches('"');
                    if value.is_empty() {
                        return Err(
                            "--fleasion-user-localappdata= requires a non-empty path".to_owned()
                        );
                    }
                    options.local_appdata = Some(PathBuf::from(value));
                } else {
                    return Err(format!("unrecognized option '{other}'"));
                }
            }
        }
    }
    Ok(Command::Run(options))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let options = match parse_args(&args) {
        Ok(Command::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("{APP_NAME} {APP_VERSION}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::SystemProxyWatchdog(journal)) => {
            #[cfg(target_os = "macos")]
            {
                fleasion_platform_macos::watch_system_proxy(journal);
                return ExitCode::SUCCESS;
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = journal;
                eprintln!("fleasion: the system proxy watchdog is macOS-only");
                return ExitCode::FAILURE;
            }
        }
        Ok(Command::Run(options)) => options,
        Err(error) => {
            eprintln!("fleasion: {error}");
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    if let Some(path) = options.local_appdata {
        if let Err(installed) = fleasion_core::set_local_appdata_override(path) {
            eprintln!(
                "fleasion: --fleasion-user-localappdata was already set to {}",
                installed.display()
            );
            return ExitCode::from(2);
        }
    }

    match fleasion_gui::run_with_options(options.start_hidden) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fleasion: could not open the dashboard: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_args, Command, Options};
    use std::path::PathBuf;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn no_arguments_opens_the_dashboard() {
        assert_eq!(parse_args(&[]), Ok(Command::Run(Options::default())));
    }

    #[test]
    fn hidden_start_and_localappdata_are_parsed() {
        let parsed = parse_args(&args(&[
            "--no-dashboard",
            "--fleasion-user-localappdata=/tmp/profile support",
        ]));
        assert_eq!(
            parsed,
            Ok(Command::Run(Options {
                start_hidden: true,
                local_appdata: Some(PathBuf::from("/tmp/profile support")),
            }))
        );
    }

    #[test]
    fn help_and_version_are_commands() {
        assert_eq!(parse_args(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["-V"])), Ok(Command::Version));
    }

    #[test]
    fn unknown_or_empty_options_are_errors() {
        assert!(parse_args(&args(&["--wat"])).is_err());
        assert!(parse_args(&args(&["--fleasion-user-localappdata="])).is_err());
        assert!(parse_args(&args(&["--fleasion-system-proxy-watchdog="])).is_err());
    }

    #[test]
    fn system_proxy_watchdog_is_an_internal_command() {
        assert_eq!(
            parse_args(&args(&[
                "--fleasion-system-proxy-watchdog=/tmp/fleasion/system_proxy_restore-123.json"
            ])),
            Ok(Command::SystemProxyWatchdog(PathBuf::from(
                "/tmp/fleasion/system_proxy_restore-123.json"
            )))
        );
    }

    #[test]
    fn localappdata_override_is_used_by_config_dir() {
        let root = std::env::temp_dir().join(format!("fleasion-cli-{}", std::process::id()));
        fleasion_core::set_local_appdata_override(&root).expect("first override");
        assert_eq!(fleasion_core::config_dir(), root.join("FleasionNT"));
    }
}
