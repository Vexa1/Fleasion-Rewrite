//! Clipboard writes for the Logs view.
//!
//! `arboard` is used on macOS because it needs nothing but Cocoa; `/usr/bin/pbcopy`
//! is the fallback when the clipboard is busy or arboard cannot open it, which
//! keeps copying logs working on every macOS 10.15 install.

use std::io::Write as _;
use std::process::{Command, Stdio};

/// Which mechanism actually put the text on the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardMethod {
    /// The pure-Rust `arboard` clipboard.
    Arboard,
    /// `/usr/bin/pbcopy`.
    PbCopy,
}

impl ClipboardMethod {
    /// Short label for the confirmation text.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Arboard => "arboard",
            Self::PbCopy => "pbcopy",
        }
    }
}

/// Copy `text` to the clipboard, trying arboard and then pbcopy.
pub fn copy(text: &str) -> Result<ClipboardMethod, String> {
    #[cfg(target_os = "macos")]
    let first_error = match arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.set_text(text.to_owned()))
    {
        Ok(()) => return Ok(ClipboardMethod::Arboard),
        Err(error) => Some(format!("arboard: {error}")),
    };
    #[cfg(not(target_os = "macos"))]
    let first_error: Option<String> = None;

    match copy_with_pbcopy(text) {
        Ok(method) => Ok(method),
        Err(error) => Err(match first_error {
            Some(first) => format!("{first}; {error}"),
            None => error,
        }),
    }
}

/// `/usr/bin/pbcopy` fallback, also the only option on non-macOS builds.
fn copy_with_pbcopy(text: &str) -> Result<ClipboardMethod, String> {
    let program = if std::path::Path::new("/usr/bin/pbcopy").exists() {
        "/usr/bin/pbcopy"
    } else {
        "pbcopy"
    };
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("could not run {program}: {error}"))?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|error| format!("could not write to {program}: {error}"))?;
    }
    drop(child.stdin.take());
    match child.wait() {
        Ok(status) if status.success() => Ok(ClipboardMethod::PbCopy),
        Ok(status) => Err(format!("{program} exited with {status}")),
        Err(error) => Err(format!("{program} could not finish: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_labels_are_short() {
        assert_eq!(ClipboardMethod::Arboard.label(), "arboard");
        assert_eq!(ClipboardMethod::PbCopy.label(), "pbcopy");
    }

    /// The fallback must report a useful error instead of panicking when there
    /// is no clipboard at all (CI runners, headless shells).
    #[test]
    fn pbcopy_failure_is_reported() {
        if std::path::Path::new("/usr/bin/pbcopy").exists() {
            return;
        }
        let error = copy_with_pbcopy("text").expect_err("no pbcopy on this host");
        assert!(error.contains("pbcopy"), "unexpected error: {error}");
    }
}
