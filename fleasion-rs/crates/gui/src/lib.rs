//! Dashboard for Fleasion, built on eframe/egui with the glow (OpenGL) backend.
//!
//! The Qt dashboard in `src/fleasion/gui/` is the reference: the same seven
//! tabs in the same order. The window hosts the proxy status strip, Start/Stop
//! controls, the session-dismissible proxy gate and a log panel; the proxy runs
//! on a background Tokio runtime and is driven through channels.

use fleasion_core::{APP_NAME, APP_VERSION};

pub mod app;
pub mod audio;
pub mod clipboard;
pub mod events;
pub mod experiments;
pub mod gate;
pub mod hotkeys;
pub mod integration;
pub mod logs;
pub mod misc;
pub mod modifications;
pub mod proxy_worker;
pub mod replacer;
pub mod scraper;
pub mod theme;
pub mod tray;
pub mod viewer3d;

pub use app::{
    run, run_with_options, Component, FleasionApp, LogEntry, LogLevel, ProxyFailure, ProxyStatus,
};
pub use audio::audio_supported;
pub use events::AppEvent;
pub use gate::{ProxyGate, DISABLED_MESSAGE, DISMISS_LABEL};
pub use hotkeys::{HotkeyBinding, HotkeyTarget};
pub use integration::UpdateNotice;
pub use proxy_worker::{ProxyCommand, ProxyEvent, ProxyWorker};
pub use replacer::{detect_mode, ReplacementMode, ReplacerState};
pub use scraper::{AssetRow, Preview, ScraperState};
pub use tray::{TrayAction, TrayUi};
pub use viewer3d::{AnimationClip, ObjMesh, OrbitCamera, Playback, RigKind};

/// A top-level dashboard tab, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardTab {
    Replacer,
    Scraper,
    Proxy,
    Modifications,
    Miscellaneous,
    SubplaceJoiner,
    Settings,
}

impl DashboardTab {
    /// Tab label as shown in the dashboard.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Replacer => "Replacer",
            Self::Scraper => "Scraper",
            Self::Proxy => "Proxy",
            Self::Modifications => "Modifications",
            Self::Miscellaneous => "Miscellaneous",
            Self::SubplaceJoiner => "Subplace Joiner",
            Self::Settings => "Settings",
        }
    }

    /// Tabs in the order the dashboard shows them.
    ///
    /// This is Python's `ReplacerConfigWindow._setup_ui` order: Replacer is
    /// built first and every other page is installed after it, Proxy before
    /// Settings.
    #[must_use]
    pub fn all() -> [Self; 7] {
        [
            Self::Replacer,
            Self::Scraper,
            Self::Modifications,
            Self::SubplaceJoiner,
            Self::Miscellaneous,
            Self::Proxy,
            Self::Settings,
        ]
    }
}

/// Window title including the running version.
#[must_use]
pub fn window_title() -> String {
    format!("{APP_NAME} {APP_VERSION}")
}

/// Shortcut that opens the command palette (`Ctrl+K`, `Ctrl+P` on macOS).
pub const COMMAND_PALETTE_SHORTCUTS: [&str; 2] = ["Ctrl+K", "Ctrl+P"];

#[cfg(test)]
mod tests {
    use super::{window_title, DashboardTab};

    #[test]
    fn tabs_keep_python_order() {
        let labels: Vec<&str> = DashboardTab::all().iter().map(|tab| tab.label()).collect();
        assert_eq!(
            labels,
            [
                "Replacer",
                "Scraper",
                "Modifications",
                "Subplace Joiner",
                "Miscellaneous",
                "Proxy",
                "Settings",
            ]
        );
    }

    #[test]
    fn window_title_is_versioned() {
        assert!(window_title().starts_with("Fleasion "));
    }
}
