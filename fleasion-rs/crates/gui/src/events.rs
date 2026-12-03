//! Events raised by macOS platform integrations on the render thread.
//!
//! Tray/menu/hotkey callbacks and the background update checker cannot touch
//! the dashboard directly, so they send these values over one channel and ask
//! egui for a repaint.

use crate::integration::UpdateNotice;

/// A platform event waiting for the dashboard.
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// Left click on the menu-bar icon: toggle the dashboard.
    TrayLeftClick,
    /// A tray menu item was chosen (the id is a stable string).
    TrayMenu(String),
    /// A registered global hotkey fired (the id maps to a target).
    Hotkey(u32),
    /// The startup GitHub check found a newer release.
    UpdateAvailable(UpdateNotice),
    /// The background release check ended (with or without a release).
    UpdateChecked,
    /// Roblox cache deletion finished; lines are shown in the log.
    CacheCleared {
        /// Per-path progress/failure messages.
        messages: Vec<String>,
    },
}
