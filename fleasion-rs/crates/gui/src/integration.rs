//! macOS startup integrations: login autostart, the managed app bundle and the
//! GitHub release check.
//!
//! Autostart and the app bundle are already implemented in
//! `fleasion-platform-macos`; this module is the thin, testable bridge the
//! dashboard calls, plus the non-blocking update worker that turns a release
//! candidate into an event the UI can show.

use std::path::Path;
use std::process::Command;

use fleasion_core::{APP_NAME, APP_VERSION};

use crate::events::AppEvent;

/// A newer release found by the startup check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateNotice {
    /// Raw GitHub tag.
    pub tag: String,
    /// Tag without its `v` prefix.
    pub version: String,
    /// Release page to open.
    pub url: String,
}

impl UpdateNotice {
    /// One-line message used by the update dialog.
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "A newer version of {APP_NAME} is available: {} (you have {}).",
            self.version, APP_VERSION
        )
    }
}

/// Sync the per-user LaunchAgent with the setting.
///
/// The agent launches this executable with `--no-dashboard` at the next login.
/// Python deliberately does not load it into the current session, so no second
/// Fleasion starts immediately; that behaviour is kept.
pub fn sync_autostart(enabled: bool, proxy_mode: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut info = fleasion_platform_macos::LaunchInfo::current();
        info.proxy_mode = Some(proxy_mode.to_owned());
        if fleasion_platform_macos::sync_autostart(enabled, &fleasion_core::config_dir(), &info) {
            Ok(())
        } else {
            Err(if enabled {
                "Could not write ~/Library/LaunchAgents/com.fleasion.autostart.plist.".to_owned()
            } else {
                "Could not remove the Fleasion LaunchAgent.".to_owned()
            })
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (enabled, proxy_mode);
        Ok(())
    }
}

/// Sync the managed `~/Applications/Fleasion.app` bundle.
pub fn sync_desktop_integration(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let command = fleasion_platform_macos::LauncherCommand::current();
        let icon = fleasion_platform_macos::launcher_app::bundled_icon();
        if fleasion_platform_macos::sync_desktop_integration(
            enabled,
            &command,
            icon.as_deref(),
            APP_VERSION,
        ) {
            Ok(())
        } else {
            Err(if enabled {
                "Could not create ~/Applications/Fleasion.app; another unmanaged app may own it."
                    .to_owned()
            } else {
                "Could not remove ~/Applications/Fleasion.app.".to_owned()
            })
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = enabled;
        Ok(())
    }
}

/// Start the GitHub release check on a background thread.
///
/// Returns `false` only when the worker thread could not be spawned. Network
/// and JSON failures produce no update event, matching Python's
/// `UpdateResolver.check`; [`AppEvent::UpdateChecked`] always follows.
pub fn start_update_check(
    sender: std::sync::mpsc::Sender<AppEvent>,
    ctx: eframe::egui::Context,
) -> bool {
    #[cfg(target_os = "macos")]
    {
        let repository = env!("CARGO_PKG_REPOSITORY");
        std::thread::Builder::new()
            .name("fleasion-update-check".to_owned())
            .spawn(move || {
                let resolver =
                    fleasion_platform_macos::UpdateResolver::new(APP_VERSION, repository);
                if let Some(candidate) = resolver.check() {
                    let notice = UpdateNotice {
                        version: fleasion_platform_macos::UpdateResolver::display_version(
                            &candidate.tag,
                        ),
                        tag: candidate.tag,
                        url: candidate.html_url,
                    };
                    let _ = sender.send(AppEvent::UpdateAvailable(notice));
                }
                let _ = sender.send(AppEvent::UpdateChecked);
                ctx.request_repaint();
            })
            .is_ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (sender, ctx);
        false
    }
}

/// Open a URL with the platform handler.
pub fn open_url(url: &str) -> Result<(), String> {
    let mut command = if cfg!(target_os = "macos") {
        let mut command = Command::new("open");
        command.arg(url);
        command
    } else {
        let mut command = Command::new("xdg-open");
        command.arg(url);
        command
    };
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open {url}: {error}"))
}

/// Open a folder in Finder.
pub fn open_folder(path: &Path) -> Result<(), String> {
    if let Err(error) = std::fs::create_dir_all(path) {
        return Err(format!("Could not create {}: {error}", path.display()));
    }
    let mut command = if cfg!(target_os = "macos") {
        let mut command = Command::new("open");
        command.arg(path);
        command
    } else {
        let mut command = Command::new("xdg-open");
        command.arg(path);
        command
    };
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_message_names_both_versions() {
        let notice = UpdateNotice {
            tag: "v9.9.9".to_owned(),
            version: "9.9.9".to_owned(),
            url: "https://example.invalid".to_owned(),
        };
        let message = notice.message();
        assert!(message.contains("9.9.9"));
        assert!(message.contains(APP_VERSION));
    }
}
