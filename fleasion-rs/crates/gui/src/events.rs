//! Events raised by macOS platform integrations on the render thread.
//!
//! Tray/menu/hotkey callbacks and the background update checker cannot touch
//! the dashboard directly, so they send these values over one channel and ask
//! egui for a repaint.

use crate::integration::UpdateNotice;

/// Result of a background direct Roblox launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobloxLaunchOutcome {
    /// PID of the launched Player, when the spawn succeeded.
    pub pid: Option<u32>,
    /// Cleanup and success lines to append to the dashboard log.
    pub messages: Vec<String>,
    /// Failure text, if the launch did not start.
    pub error: Option<String>,
}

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
    /// A direct Roblox launch finished on its worker thread.
    RobloxLaunchFinished(RobloxLaunchOutcome),
    /// The Test proxy action finished.
    ProxyTestFinished {
        /// Whether the HTTPS request completed through the proxy.
        success: bool,
        /// Result line for the dashboard log.
        message: String,
    },
    /// The Roblox CA/TLS self-test finished on its worker thread.
    #[cfg(target_os = "macos")]
    CaSelfTestFinished(Result<Box<fleasion_platform_macos::CaSelfTest>, String>),
    /// A certificate reset finished on its worker thread.
    #[cfg(target_os = "macos")]
    CertificatesResetFinished(Result<Box<fleasion_platform_macos::CertificateReset>, String>),
    /// Restore everything finished on its worker thread.
    RestoreEverythingFinished {
        /// Completed steps to append to the dashboard log.
        messages: Vec<String>,
        /// Failure text when a step could not finish.
        error: Option<String>,
    },
}
