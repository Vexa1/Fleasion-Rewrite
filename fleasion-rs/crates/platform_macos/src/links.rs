//! `roblox:` / `roblox-player:` link handling for the Env Proxy backend.
//!
//! Roblox stays the macOS URI handler. Fleasion only needs to recognise a
//! launch URI handed to it (argv, or an intercepted browser launch) so it can
//! relaunch the Player with the proxy environment while the launch ticket is
//! still fresh. Python's rules are ported verbatim:
//!
//! * only strings starting with `roblox:` or `roblox-player:` are links;
//! * a reconstructed `roblox-player:1+...` URI is only complete when it holds
//!   both a `gameinfo:` ticket and a `placelauncherurl:` entry;
//! * a launch URI is single-use, so it is never stored in the launcher state.

use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

/// Longest launch URI Fleasion will replay (Python's `stud_relaunch` cap).
pub const MAX_LAUNCH_URI_LEN: usize = 16_384;

/// URI schemes Roblox uses for launches and teleports.
pub const ROBLOX_URI_SCHEMES: [&str; 2] = ["roblox:", "roblox-player:"];

/// Whether a target string is a Roblox launch URI.
#[must_use]
pub fn is_roblox_uri(target: &str) -> bool {
    let target = target.trim();
    !target.is_empty()
        && ROBLOX_URI_SCHEMES
            .iter()
            .any(|scheme| target.starts_with(scheme))
}

/// First Roblox URI in a process argument list, if any.
///
/// Mirrors `roblox_uri_from_argv`: arguments are trimmed and the first matching
/// one wins; an oversized URI is ignored rather than replayed.
#[must_use]
pub fn roblox_uri_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().find_map(|argument| {
        let candidate = argument.as_ref().trim();
        (is_roblox_uri(candidate) && candidate.len() <= MAX_LAUNCH_URI_LEN)
            .then(|| candidate.to_owned())
    })
}

/// A parsed `roblox-player:1+k=v+...` launch URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobloxLaunchUri {
    raw: String,
    parts: Vec<String>,
}

impl RobloxLaunchUri {
    /// Parse a URI, returning `None` for anything that is not a Roblox URI.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if !is_roblox_uri(raw) || raw.len() > MAX_LAUNCH_URI_LEN {
            return None;
        }
        // `roblox-player:1+launchmode:play+gameinfo:...` -> ["1", "launchmode:play", ...]
        let (_, remainder) = raw.split_once(':')?;
        let parts: Vec<String> = remainder.split('+').map(str::to_owned).collect();
        Some(Self {
            raw: raw.to_owned(),
            parts,
        })
    }

    /// The URI exactly as received.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Field parts after the scheme, e.g. `["1", "launchmode:play", ...]`.
    #[must_use]
    pub fn parts(&self) -> &[String] {
        &self.parts
    }

    /// Value of the `launchmode:` part, if present.
    #[must_use]
    pub fn launch_mode(&self) -> Option<&str> {
        self.part_value("launchmode:")
    }

    /// Whether the URI carries a `gameinfo:` ticket.
    #[must_use]
    pub fn has_game_info(&self) -> bool {
        self.parts.iter().any(|part| part.starts_with("gameinfo:"))
    }

    /// Whether the URI carries a `placelauncherurl:` entry.
    #[must_use]
    pub fn has_place_launcher_url(&self) -> bool {
        self.parts
            .iter()
            .any(|part| part.starts_with("placelauncherurl:"))
    }

    /// Whether this is a complete launch URI by Python's reconstructed-URI rule.
    #[must_use]
    pub fn is_complete_launch(&self) -> bool {
        self.has_game_info() && self.has_place_launcher_url()
    }

    fn part_value(&self, prefix: &str) -> Option<&str> {
        self.parts.iter().find_map(|part| part.strip_prefix(prefix))
    }
}

/// Open a Roblox URI with LaunchServices, detached from Fleasion.
///
/// A subplace teleport arrives here as a fresh `roblox-player:` URI; the caller
/// decides whether the running Player should keep it (see
/// [`EnvProxyLauncher::handle_uri_launch`](crate::EnvProxyLauncher::handle_uri_launch)).
pub fn open_roblox_uri(uri: &str) -> io::Result<()> {
    if !is_roblox_uri(uri) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a roblox launch URI",
        ));
    }
    let mut command = Command::new("open");
    command
        .arg(uri)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::commands::spawn(command).map(|_| ())
}

/// Walk a path's ancestors for the `.app` bundle that contains it.
#[must_use]
pub fn app_bundle_for(path: &Path) -> Option<std::path::PathBuf> {
    for ancestor in path.ancestors() {
        if ancestor
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".app"))
        {
            return ancestor.exists().then(|| ancestor.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_both_launch_schemes() {
        assert!(is_roblox_uri("roblox://placeId=1"));
        assert!(is_roblox_uri("roblox-player:1+launchmode:play"));
        assert!(is_roblox_uri("  roblox:1+launchmode:play  "));
        assert!(!is_roblox_uri("https://www.roblox.com/games/1"));
        assert!(!is_roblox_uri("roblox"));
        assert!(!is_roblox_uri(""));
        assert!(!is_roblox_uri("ROBLOX:1"));
    }

    #[test]
    fn finds_the_uri_in_process_arguments() {
        let args = [
            "/Applications/Fleasion.app/Contents/MacOS/Fleasion",
            "--flag",
            " roblox-player:1+launchmode:play ",
        ];
        assert_eq!(
            roblox_uri_from_args(args).as_deref(),
            Some("roblox-player:1+launchmode:play")
        );
        assert_eq!(roblox_uri_from_args(["--flag", "value"]), None);
    }

    #[test]
    fn ignores_oversized_uris() {
        let long = format!(
            "roblox-player:1+gameinfo:{}",
            "a".repeat(MAX_LAUNCH_URI_LEN)
        );
        assert_eq!(roblox_uri_from_args([long.clone()]), None);
        assert_eq!(RobloxLaunchUri::parse(&long), None);
    }

    #[test]
    fn parses_launch_fields() {
        let uri = RobloxLaunchUri::parse(
            "roblox-player:1+launchmode:play+gameinfo:ABC123+launchtime:1234+placelauncherurl:https%3A%2F%2Fexample",
        )
        .expect("parse");
        assert_eq!(uri.launch_mode(), Some("play"));
        assert!(uri.has_game_info());
        assert!(uri.has_place_launcher_url());
        assert!(uri.is_complete_launch());
        assert_eq!(uri.parts().len(), 5);
        assert_eq!(
            uri.raw(),
            "roblox-player:1+launchmode:play+gameinfo:ABC123+launchtime:1234+placelauncherurl:https%3A%2F%2Fexample"
        );
    }

    #[test]
    fn truncated_launch_is_not_complete() {
        let uri =
            RobloxLaunchUri::parse("roblox-player:1+launchmode:play+gameinfo:ABC").expect("parse");
        assert!(uri.has_game_info());
        assert!(!uri.has_place_launcher_url());
        assert!(!uri.is_complete_launch());

        // A plain `roblox://` link is still a launch URI, it just carries no
        // player-launch fields.
        let deep_link = RobloxLaunchUri::parse("roblox://placeId=1").expect("deep link");
        assert_eq!(deep_link.launch_mode(), None);
        assert!(!deep_link.is_complete_launch());
    }

    #[test]
    fn app_bundle_walk_finds_the_bundle() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Roblox.app");
        let executable = app.join("Contents").join("MacOS").join("RobloxPlayer");
        std::fs::create_dir_all(executable.parent().expect("parent")).expect("mkdir");
        std::fs::write(&executable, b"").expect("write");
        assert_eq!(app_bundle_for(&executable), Some(app));
        assert_eq!(app_bundle_for(&dir.path().join("loose")), None);
    }
}
