//! Every external command this crate runs, with its full result logged.
//!
//! A support log is only useful if it shows what the app actually asked macOS
//! to do, so `security`, `networksetup`, `open`, `launchctl`, `osascript`, `ps`,
//! `pgrep` and `kill` all go through here. Each call logs the command line in a
//! form that can be pasted into Terminal, the exit code (or terminating signal)
//! and the first [`OUTPUT_LIMIT`] characters of stdout and stderr.
//!
//! Commands used for polling (`kill -0`, `pgrep` in a wait loop) log at `debug`
//! so a single launch cannot flood the panel.

use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use fleasion_core::flog;

/// Characters of stdout and stderr kept in the log.
pub const OUTPUT_LIMIT: usize = 500;

/// Run a command and log it with its result.
pub fn run(program: &str, args: &[&str]) -> io::Result<Output> {
    let mut command = Command::new(program);
    command.args(args);
    output(&mut command)
}

/// Run an already-built command, logging the command line and its result.
pub fn output(command: &mut Command) -> io::Result<Output> {
    let line = format_command(command);
    flog!(info, Helper, "Running {line}");
    let started = Instant::now();
    let result = command.output();
    match &result {
        Ok(output) => log_output(&line, output, started.elapsed()),
        Err(error) => flog!(error, Helper, "{line} could not start: {error}"),
    }
    result
}

/// Run a command that is polled in a loop, logging only at `debug`.
pub fn poll(command: &mut Command) -> io::Result<Output> {
    let line = format_command(command);
    flog!(debug, Helper, "Running {line}");
    let result = command.output();
    if let Ok(output) = &result {
        flog!(
            debug,
            Helper,
            "{} -> {}",
            line,
            describe_status(&output.status)
        );
    }
    result
}

/// Run a command and return its exit status, logging both.
pub fn status(command: &mut Command) -> io::Result<ExitStatus> {
    let line = format_command(command);
    flog!(info, Helper, "Running {line}");
    let result = command.status();
    match &result {
        Ok(status) => flog!(info, Helper, "{} -> {}", line, describe_status(status)),
        Err(error) => flog!(error, Helper, "{line} could not start: {error}"),
    }
    result
}

/// Spawn a command without waiting for it, logging it and its environment.
pub fn spawn(mut command: Command) -> io::Result<Child> {
    let line = format_command(&command);
    flog!(info, Helper, "Spawning {line}");
    for (name, value) in command.get_envs() {
        let value = value.map_or_else(
            || "<inherited>".to_owned(),
            |value| value.to_string_lossy().into_owned(),
        );
        flog!(info, Helper, "  env {}={value}", name.to_string_lossy());
    }
    command.spawn()
}

/// A command line that can be pasted into Terminal.
#[must_use]
pub fn format_command(command: &Command) -> String {
    let program = command.get_program().to_string_lossy().into_owned();
    let arguments: Vec<String> = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    format_command_line(&program, &arguments)
}

/// A command line built from a program and its arguments.
#[must_use]
pub fn format_command_line(program: &str, arguments: &[String]) -> String {
    let mut line = quote_argument(program);
    for argument in arguments {
        line.push(' ');
        line.push_str(&quote_argument(argument));
    }
    line
}

/// Quote one argument when a shell would otherwise split or expand it.
#[must_use]
pub fn quote_argument(argument: &str) -> String {
    let needs_quotes = argument.is_empty()
        || argument.chars().any(|character| {
            character.is_whitespace() || "\"'`$\\&|;<>()*?![]{}#~".contains(character)
        });
    if !needs_quotes {
        return argument.to_owned();
    }
    let escaped = argument.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// `exit code 0`, `terminated by signal 15 (SIGTERM)`, or the raw status.
#[must_use]
pub fn describe_status(status: &ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit code {code}");
    }
    if let Some(signal) = status.signal() {
        return format!("terminated by signal {signal}{}", signal_name(signal));
    }
    status.to_string()
}

fn signal_name(signal: i32) -> &'static str {
    match signal {
        1 => " (SIGHUP)",
        2 => " (SIGINT)",
        6 => " (SIGABRT)",
        9 => " (SIGKILL)",
        15 => " (SIGTERM)",
        _ => "",
    }
}

/// First [`OUTPUT_LIMIT`] characters of a command's output, on one line.
#[must_use]
pub fn truncate_output(text: &str) -> String {
    let text = text.trim();
    let total = text.chars().count();
    let kept: String = if total > OUTPUT_LIMIT {
        text.chars().take(OUTPUT_LIMIT).collect()
    } else {
        text.to_owned()
    };
    let single_line = kept
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if total > OUTPUT_LIMIT {
        format!("{single_line}… ({total} chars total)")
    } else {
        single_line
    }
}

fn log_output(line: &str, output: &Output, elapsed: Duration) {
    let millis = elapsed.as_millis();
    flog!(
        info,
        Helper,
        "{line} -> {} in {millis} ms",
        describe_status(&output.status)
    );
    let stdout = truncate_output(&String::from_utf8_lossy(&output.stdout));
    if !stdout.is_empty() {
        flog!(info, Helper, "  stdout: {stdout}");
    }
    let stderr = truncate_output(&String::from_utf8_lossy(&output.stderr));
    if !stderr.is_empty() {
        flog!(info, Helper, "  stderr: {stderr}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn plain_arguments_stay_unquoted() {
        assert_eq!(
            format_command_line(
                "/usr/bin/security",
                &[
                    "find-certificate".to_owned(),
                    "-c".to_owned(),
                    "Fleasion Proxy CA".to_owned()
                ]
            ),
            "/usr/bin/security find-certificate -c \"Fleasion Proxy CA\""
        );
    }

    #[test]
    fn awkward_arguments_are_quoted_and_escaped() {
        assert_eq!(quote_argument("plain"), "plain");
        assert_eq!(quote_argument(""), "\"\"");
        assert_eq!(quote_argument("two words"), "\"two words\"");
        assert_eq!(quote_argument("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_argument("$HOME"), "\"$HOME\"");
        assert_eq!(
            quote_argument("open --env ALL_PROXY=http://127.0.0.1:58443"),
            "\"open --env ALL_PROXY=http://127.0.0.1:58443\""
        );
    }

    #[test]
    fn command_lines_include_program_and_arguments() {
        let mut command = Command::new("/bin/launchctl");
        command
            .arg("setenv")
            .arg("HTTPS_PROXY")
            .arg("http://127.0.0.1:58443");
        assert_eq!(
            format_command(&command),
            "/bin/launchctl setenv HTTPS_PROXY http://127.0.0.1:58443"
        );
        assert_eq!(format_command(&Command::new(OsStr::new("pgrep"))), "pgrep");
    }

    #[test]
    fn long_output_is_cut_at_the_limit_with_a_total() {
        let text = "x".repeat(OUTPUT_LIMIT + 25);
        let rendered = truncate_output(&text);
        assert!(rendered.starts_with(&"x".repeat(OUTPUT_LIMIT)));
        assert!(rendered.ends_with(&format!("… ({} chars total)", OUTPUT_LIMIT + 25)));
        assert_eq!(truncate_output("short"), "short");
        assert_eq!(truncate_output("  padded \n"), "padded");
    }

    #[test]
    fn multi_line_output_stays_on_one_line() {
        assert_eq!(truncate_output("one\ntwo\r\nthree"), "one | two | three");
    }

    #[test]
    fn statuses_describe_codes_and_signals() {
        assert_eq!(describe_status(&ExitStatus::from_raw(0)), "exit code 0");
        assert_eq!(
            describe_status(&ExitStatus::from_raw(3 << 8)),
            "exit code 3"
        );
        assert_eq!(
            describe_status(&ExitStatus::from_raw(15)),
            "terminated by signal 15 (SIGTERM)"
        );
        assert_eq!(
            describe_status(&ExitStatus::from_raw(9)),
            "terminated by signal 9 (SIGKILL)"
        );
    }
}
