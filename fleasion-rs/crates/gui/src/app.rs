//! The eframe dashboard window.
//!
//! Layout follows the Qt dashboard: one window with the seven top-level tabs in
//! Python's order, a proxy status strip, Start/Stop controls and a persistent
//! log panel. The proxy itself runs on [`ProxyWorker`]'s background Tokio
//! runtime; the UI only exchanges channel messages with it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use std::sync::{Arc, Mutex};

use eframe::egui::{self, Color32, RichText};
use fleasion_core::paths::{proxy_ca_dir, settings_file};
use fleasion_core::{cache_dir, config_dir, Settings};
#[cfg(target_os = "macos")]
use fleasion_platform_macos::{ApplyOutcome, RobloxPatcher, SystemProxySession, Watcher};
#[cfg(target_os = "macos")]
use fleasion_proxy::ca::CertificateAuthority;
use fleasion_proxy::InterceptTlsVersion;

use crate::clipboard;
use crate::events::AppEvent;
use crate::experiments::{self, Experiments};
use crate::gate::ProxyGate;
use crate::hotkeys::{self, HotkeyBinding, HotkeyController, HotkeyTarget};
use crate::integration::{self, UpdateNotice};
use crate::logs;
use crate::misc::{MiscState, SubplaceState, TabAction};
use crate::modifications::{ModificationsAction, ModificationsState};
use crate::proxy_worker::{ProxyEvent, ProxyWorker};
use crate::replacer::ReplacerState;
use crate::scraper::ScraperState;
use crate::theme;
use crate::tray::{self, TrayAction, TrayUi};
use crate::DashboardTab;

/// How many log rows the panel keeps.
pub const LOG_LIMIT: usize = 2000;

/// How often the Roblox CA/flag patch is re-checked while the proxy runs.
#[cfg(target_os = "macos")]
const ROBLOX_CA_REAPPLY_INTERVAL: Duration = Duration::from_secs(10);

/// Proxy listener lifecycle as shown in the status strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyStatus {
    /// Nothing is listening.
    Stopped,
    /// A start command is in flight.
    Starting,
    /// The listener is up on this address.
    Running {
        /// Bound loopback address.
        addr: SocketAddr,
    },
    /// A stop command is in flight.
    Stopping,
    /// The last start or stop failed; details live beside the status.
    Failed,
}

impl ProxyStatus {
    /// Short status text.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Stopped => "Stopped".to_owned(),
            Self::Starting => "Starting…".to_owned(),
            Self::Running { addr } => format!("Running on {addr}"),
            Self::Stopping => "Stopping…".to_owned(),
            Self::Failed => "Startup failed".to_owned(),
        }
    }

    /// Status dot colour.
    #[must_use]
    pub fn color(self) -> Color32 {
        match self {
            Self::Stopped => theme::MUTED,
            Self::Starting | Self::Stopping => theme::WARNING,
            Self::Running { .. } => theme::SUCCESS,
            Self::Failed => theme::ERROR,
        }
    }

    /// Whether Start can be pressed.
    #[must_use]
    pub fn can_start(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }

    /// Whether Stop can be pressed.
    #[must_use]
    pub fn can_stop(self) -> bool {
        matches!(self, Self::Starting | Self::Running { .. })
    }

    /// Whether the listener is up or changing state.
    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Running { .. } | Self::Starting | Self::Stopping)
    }
}

/// Human-readable label for a saved routing mode.
#[must_use]
/// One boolean setting exposed by Python's Convenience, Scraper or Scraped Games groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToggleSetting {
    OpenDashboard,
    AutoClearCache,
    ClearCacheOnLaunch,
    LockRobloxFiles,
    CloseEnvRoblox,
    CloseScrapedGames,
    CloseToTray,
    AlwaysOnTop,
    ShowNames,
    ShowCreatorId,
    ShowReplacerNotifications,
    CloseViewerOnReplace,
}

impl ToggleSetting {
    fn read(self, settings: &Settings) -> bool {
        match self {
            Self::OpenDashboard => settings.open_dashboard_on_launch(),
            Self::AutoClearCache => settings.auto_delete_cache_on_exit(),
            Self::ClearCacheOnLaunch => settings.clear_cache_on_launch(),
            Self::LockRobloxFiles => settings.lock_roblox_files_read_only(),
            Self::CloseEnvRoblox => settings.close_env_proxy_roblox_on_exit(),
            Self::CloseScrapedGames => settings.close_scraped_games_on_open(),
            Self::CloseToTray => settings.close_to_tray(),
            Self::AlwaysOnTop => settings.always_on_top(),
            Self::ShowNames => settings.show_names(),
            Self::ShowCreatorId => settings.show_creator_id(),
            Self::ShowReplacerNotifications => settings.show_replacer_notifications(),
            Self::CloseViewerOnReplace => settings.close_viewer_on_replace(),
        }
    }

    fn write(self, settings: &mut Settings, value: bool) -> Result<(), String> {
        let result = match self {
            Self::OpenDashboard => settings.set_open_dashboard_on_launch(value),
            Self::AutoClearCache => settings.set_auto_delete_cache_on_exit(value),
            Self::ClearCacheOnLaunch => settings.set_clear_cache_on_launch(value),
            Self::LockRobloxFiles => settings.set_lock_roblox_files_read_only(value),
            Self::CloseEnvRoblox => settings.set_close_env_proxy_roblox_on_exit(value),
            Self::CloseScrapedGames => settings.set_close_scraped_games_on_open(value),
            Self::CloseToTray => settings.set_close_to_tray(value),
            Self::AlwaysOnTop => settings.set_always_on_top(value),
            Self::ShowNames => settings.set_show_names(value),
            Self::ShowCreatorId => settings.set_show_creator_id(value),
            Self::ShowReplacerNotifications => settings.set_show_replacer_notifications(value),
            Self::CloseViewerOnReplace => settings.set_close_viewer_on_replace(value),
        };
        result.map_err(|error| error.to_string())
    }
}

fn proxy_mode_label(mode: &str) -> &'static str {
    match mode {
        "system_proxy" => "System Proxy",
        _ => "Env Proxy",
    }
}

/// Cached Roblox process state for the Proxy tab status lines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RobloxStatus {
    /// Whether a Player process was found.
    running: bool,
    /// Whether its launch environment points at the Fleasion listener.
    using_proxy: bool,
}

/// How often the Roblox process environment is re-read.
#[cfg(target_os = "macos")]
const ROBLOX_STATUS_INTERVAL: Duration = Duration::from_secs(2);

/// One Roblox Player process the status poll has seen.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy)]
struct TrackedPlayer {
    /// Process id from `pgrep -x RobloxPlayer`.
    pid: u32,
    /// When the process started, from `ps -o etime` at its first sighting.
    started: Instant,
}

/// A startup/stop failure kept visible until the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyFailure {
    /// One-line reason shown everywhere.
    pub summary: String,
    /// Underlying error for the details row.
    pub detail: String,
}

/// Severity used for log colouring
pub use fleasion_core::logging::Level as LogLevel;

/// Component tag shown in every log line
pub use fleasion_core::logging::Component;

/// One row in the log panel
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// `HH:MM:SS.mmm` in UTC.
    pub clock: String,
    /// Row severity.
    pub level: LogLevel,
    /// Which part of the app produced it.
    pub component: Component,
    /// Redacted message text.
    pub message: String,
}

impl LogEntry {
    fn new(level: LogLevel, message: impl Into<String>) -> Self {
        Self::tagged(Component::App, level, message)
    }

    fn tagged(component: Component, level: LogLevel, message: impl Into<String>) -> Self {
        let record = fleasion_core::logging::Record::new(level, component, message);
        Self {
            clock: record.timestamp_ms(),
            level: record.level,
            component: record.component,
            message: record.message,
        }
    }

    fn from_record(record: &fleasion_core::logging::Record) -> Self {
        Self {
            clock: record.timestamp_ms(),
            level: record.level,
            component: record.component,
            message: record.message.clone(),
        }
    }

    /// Panel rendering: `HH:MM:SS.mmm LEVEL [component] message`
    #[cfg(test)]
    fn line(&self) -> String {
        format!(
            "{} {:<5} [{}] {}",
            self.clock,
            self.level.label(),
            self.component.label(),
            self.message
        )
    }
}

/// Height of one virtualized log row.
const LOG_ROW_HEIGHT: f32 = 16.0;

/// Height of the top bar.
const TOP_BAR_HEIGHT: f32 = 48.0;
/// Height of the tab strip.
#[allow(dead_code)]
const TAB_BAR_HEIGHT: f32 = 36.0;
/// Side margin of the tab strip, in points.
const TAB_BAR_SIDE_MARGIN: f32 = 20.0;
/// Height of one tab button.
const TAB_BUTTON_HEIGHT: f32 = 24.0;
/// Horizontal padding inside a tab button.
const TAB_BUTTON_PADDING_X: f32 = 10.0;
/// Height of the expanded log panel before anyone drags the divider.
const LOG_DEFAULT_HEIGHT: f32 = 220.0;
/// Smallest height the expanded log panel may be dragged to.
const LOG_MIN_HEIGHT: f32 = 120.0;
/// Height of the collapsed log panel: its one header row.
const LOG_COLLAPSED_HEIGHT: f32 = 32.0;
/// Vertical space the tab page keeps whatever the log panel is set to.
const CONTENT_MIN_HEIGHT: f32 = 140.0;

/// Tooltip for a control the Python UI has and this build does not.
const NOT_AVAILABLE: &str = "Not available in this build";

/// Tallest the log panel may become, given the height the top bars left.
///
/// The log never takes the room the tab page needs, even when the divider was
/// dragged up in a taller window and the window was then made shorter; the
/// page therefore keeps [`CONTENT_MIN_HEIGHT`] at 860x560 and above.
fn log_max_height(available_height: f32) -> f32 {
    (available_height - CONTENT_MIN_HEIGHT).max(LOG_MIN_HEIGHT)
}

/// Which severities the log view shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevelFilter {
    /// Every level the view is allowed to show.
    All,
    /// INFO, WARN and ERROR.
    InfoAndAbove,
    /// WARN and ERROR only.
    WarningsAndErrors,
}

impl LogLevelFilter {
    fn all() -> [Self; 3] {
        [Self::All, Self::InfoAndAbove, Self::WarningsAndErrors]
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "All levels",
            Self::InfoAndAbove => "Info and above",
            Self::WarningsAndErrors => "Warnings and errors",
        }
    }

    /// Whether `level` passes this threshold. DEBUG is only ever shown when
    /// [`FleasionApp::log_show_debug`] is on and the threshold is `All`.
    fn allows(self, level: LogLevel, show_debug: bool) -> bool {
        match level {
            LogLevel::Debug => show_debug && self == Self::All,
            LogLevel::Info => self != Self::WarningsAndErrors,
            LogLevel::Warn | LogLevel::Error => true,
        }
    }
}

/// Colour of a level label in the log view.
fn level_color(level: LogLevel) -> Color32 {
    match level {
        LogLevel::Debug => theme::DEBUG_TEXT,
        LogLevel::Info => theme::MUTED,
        LogLevel::Warn => theme::WARNING,
        LogLevel::Error => theme::ERROR,
    }
}

/// Index of a tag in [`Component::all`].
fn component_index(component: Component) -> usize {
    Component::all()
        .iter()
        .position(|candidate| *candidate == component)
        .unwrap_or(0)
}

/// Whether a line comes from the periodic `pgrep`/`ps` Roblox polling.
///
/// Those lines stay in the session file and in every copy, but they are not
/// shown in the panel, where they would bury everything else.
fn is_polling_line(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("pgrep") || lower.contains("ps -o") || lower.contains("ps -ax")
}

/// ASCII-case-insensitive substring test without allocating.
fn mentions(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Run the macOS CA and keychain audit
///
/// The platform layer logs every line itself, so this only makes sure the pass
/// happens at start-up and whenever the listener comes up
#[cfg(target_os = "macos")]
fn log_ca_audit() {
    let lines = fleasion_platform_macos::diagnostics::ca_audit();
    fleasion_core::flog!(debug, Cert, "CA audit returned {} line(s)", lines.len());
}

#[cfg(not(target_os = "macos"))]
fn log_ca_audit() {
    fleasion_core::flog!(debug, Cert, "CA audit is macOS-only");
}

/// Roblox's own logs, for the diagnostic report
#[cfg(target_os = "macos")]
fn roblox_log_lines() -> Vec<String> {
    fleasion_platform_macos::diagnostics::roblox_log_lines()
}

#[cfg(not(target_os = "macos"))]
fn roblox_log_lines() -> Vec<String> {
    vec!["Roblox logs are only read on macOS.".to_owned()]
}

/// Start the background certificate scan of the installed Player
///
/// Called once, after the first frame, so the window is already drawn. The scan
/// runs on its own thread and logs its duration, the file size and whether the
/// cached result was used.
#[cfg(target_os = "macos")]
fn start_roblox_security_scan(
    service: &fleasion_core::modifications::security_scan::SecurityScanService,
) {
    match fleasion_platform_macos::diagnostics::roblox_security_target() {
        Some(target) => {
            service.start(target);
        }
        None => service.mark_unavailable(format!(
            "no Roblox Player was found at {}",
            fleasion_platform_macos::ROBLOX_PLAYER_BINARY
        )),
    }
}

#[cfg(not(target_os = "macos"))]
fn start_roblox_security_scan(
    service: &fleasion_core::modifications::security_scan::SecurityScanService,
) {
    service.mark_unavailable("the Roblox binary scan is only available in the macOS build");
}

/// Path of the small file that remembers the layout between runs.
fn ui_state_path() -> PathBuf {
    config_dir().join("ui_state.json")
}

fn load_ui_state() -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(ui_state_path()).ok()?;
    serde_json::from_str(&text).ok()
}

/// Whether the log panel was collapsed when the app last exited.
fn load_log_collapsed() -> bool {
    load_ui_state()
        .and_then(|state| {
            state
                .get("log_collapsed")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false)
}

/// Last saved window geometry: outer x, outer y, inner width, inner height.
fn load_window_rect() -> Option<[f32; 4]> {
    let values = load_ui_state()?.get("window")?.as_array()?.clone();
    if values.len() != 4 {
        return None;
    }
    let mut rect = [0.0_f32; 4];
    for (slot, value) in rect.iter_mut().zip(values) {
        *slot = value.as_f64()? as f32;
    }
    Some(rect)
}

fn save_ui_state(log_collapsed: bool, window: Option<[f32; 4]>) {
    let state = serde_json::json!({ "log_collapsed": log_collapsed, "window": window });
    if let Err(error) = std::fs::create_dir_all(config_dir())
        .and_then(|()| std::fs::write(ui_state_path(), state.to_string()))
    {
        fleasion_core::flog!(warn, App, "Could not save the window layout: {error}");
    }
}

/// Outer position and inner size of the window, when the platform reports them.
fn viewport_geometry(ctx: &egui::Context) -> Option<[f32; 4]> {
    ctx.input(|input| {
        let outer = input.viewport().outer_rect?;
        let inner = input.viewport().inner_rect?;
        Some([outer.min.x, outer.min.y, inner.width(), inner.height()])
    })
}

/// System facts for the diagnostic report
#[cfg(target_os = "macos")]
fn system_report_lines() -> Vec<String> {
    fleasion_platform_macos::diagnostics::system_report()
}

#[cfg(not(target_os = "macos"))]
fn system_report_lines() -> Vec<String> {
    vec![format!(
        "OS: {} {} (the full system report is only available in the macOS build)",
        std::env::consts::OS,
        std::env::consts::ARCH
    )]
}

/// Everything a diagnostic report is assembled from.
#[derive(Clone, Copy)]
struct DiagnosticInputs<'a> {
    system_lines: &'a [String],
    roblox_lines: &'a [String],
    security_lines: &'a [String],
    experiment_lines: &'a [String],
    proxy_line: &'a str,
    routing: &'a str,
    settings_json: &'a str,
    log_text: &'a str,
}

/// One block a person can read without anything else attached.
fn diagnostic_report(input: &DiagnosticInputs<'_>) -> String {
    let DiagnosticInputs {
        system_lines,
        roblox_lines,
        security_lines,
        experiment_lines,
        proxy_line,
        routing,
        settings_json,
        log_text,
    } = *input;
    let generated = fleasion_core::logging::utc_parts(std::time::SystemTime::now()).format_ms();
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let mut report = String::new();
    report.push_str("Fleasion diagnostic report\n");
    report.push_str("==========================\n");
    report.push_str(&format!("Generated: {generated} UTC\n"));
    report.push_str("\nFleasion\n");
    report.push_str(&format!("  Version: {}\n", fleasion_core::APP_VERSION));
    report.push_str(&format!(
        "  Build: {profile} ({} {})\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    report.push_str(&format!("  Package: {}\n", env!("CARGO_PKG_NAME")));
    report.push_str("\nSystem\n");
    for line in system_lines {
        report.push_str(&format!("  {line}\n"));
    }
    report.push_str("\nProxy\n");
    report.push_str(&format!("  Listen address: {proxy_line}\n"));
    report.push_str(&format!("  Routing mode: {routing}\n"));
    report.push_str("\nRoblox Player log\n");
    if roblox_lines.is_empty() {
        report.push_str("  (no Roblox log was found)\n");
    }
    for line in roblox_lines {
        report.push_str(&format!("  {line}\n"));
    }
    report.push_str("\nRoblox certificate flags\n");
    for line in security_lines {
        report.push_str(&format!("  {line}\n"));
    }
    report.push_str("\nTLS experiments\n");
    for line in experiment_lines {
        report.push_str(&format!("  {line}\n"));
    }
    report.push_str("\nSettings (redacted)\n");
    report.push_str(settings_json);
    if !settings_json.ends_with('\n') {
        report.push('\n');
    }
    report.push_str("\nRecent log (last 300 lines)\n");
    report.push_str(&logs::last_lines(log_text, 300));
    report
}

/// Live patch watcher started with the proxy.
#[cfg(target_os = "macos")]
struct RobloxCaWatcher {
    patcher: Arc<RobloxPatcher>,
    watcher: Watcher,
    last_outcome: Option<ApplyOutcome>,
}

/// Translate one env-proxy launch result into dashboard messages.
#[cfg(target_os = "macos")]
fn env_proxy_launch_outcome(
    outcome: &fleasion_platform_macos::LaunchOutcome,
) -> crate::events::RobloxLaunchOutcome {
    use fleasion_platform_macos::{LaunchOutcome, LaunchSkip};
    let mut messages = Vec::new();
    match outcome {
        LaunchOutcome::Launched {
            app,
            repairs,
            had_target,
        } => {
            messages.push(format!(
                "Launched Roblox through the Fleasion env proxy: {}",
                app.display()
            ));
            if *had_target {
                messages.push("The launch URI was handed to the new Player.".to_owned());
            }
            if *repairs > 0 {
                messages.push(format!(
                    "The Roblox CA bundle was repaired {repairs} time(s) after launch."
                ));
            }
            crate::events::RobloxLaunchOutcome {
                pid: None,
                messages,
                error: None,
            }
        }
        LaunchOutcome::AlreadyHandled => crate::events::RobloxLaunchOutcome {
            pid: None,
            messages: vec!["A Roblox launch was already handled for this window.".to_owned()],
            error: None,
        },
        LaunchOutcome::Adopted { app } => crate::events::RobloxLaunchOutcome {
            pid: None,
            messages: vec![format!(
                "Adopted the running Roblox Player at {} without relaunching it.",
                app.display()
            )],
            error: None,
        },
        LaunchOutcome::Skipped(skip) => crate::events::RobloxLaunchOutcome {
            pid: None,
            messages: Vec::new(),
            error: Some(match skip {
                LaunchSkip::ProxyNotReady => {
                    "The local proxy was not accepting connections at 127.0.0.1:58443.".to_owned()
                }
                LaunchSkip::NoPlayerApp => {
                    "No Roblox Player app bundle was found. Install Roblox or set its path."
                        .to_owned()
                }
                LaunchSkip::ExistingPlayerStillRunning => {
                    "The running Roblox Player did not exit, so it was not relaunched. Quit Roblox and try again."
                        .to_owned()
                }
                LaunchSkip::LaunchFailed => {
                    "open did not start RobloxPlayer. Check the log for the LaunchServices error."
                        .to_owned()
                }
                LaunchSkip::Cancelled => "The launch was cancelled.".to_owned(),
            }),
        },
    }
}

/// Translate one Roblox URI handoff into dashboard messages.
#[cfg(target_os = "macos")]
fn uri_launch_outcome(
    outcome: &fleasion_platform_macos::UriLaunchOutcome,
) -> crate::events::RobloxLaunchOutcome {
    match outcome {
        fleasion_platform_macos::UriLaunchOutcome::OwnedPlayerKept => {
            crate::events::RobloxLaunchOutcome {
                pid: None,
                messages: vec![
                    "Roblox is already running with the proxy environment; the link was left to it."
                        .to_owned(),
                ],
                error: None,
            }
        }
        fleasion_platform_macos::UriLaunchOutcome::Relaunched(inner) => {
            env_proxy_launch_outcome(inner)
        }
    }
}

/// The dashboard application state.
pub struct FleasionApp {
    tab: DashboardTab,
    worker: ProxyWorker,
    status: ProxyStatus,
    failure: Option<ProxyFailure>,
    proxy_features_enabled: bool,
    asset_traffic_seen: bool,
    roblox_status: RobloxStatus,
    #[cfg(target_os = "macos")]
    last_roblox_status_check: Option<Instant>,
    /// Player processes seen by the status poll, so exits can be logged.
    #[cfg(target_os = "macos")]
    roblox_processes: Vec<TrackedPlayer>,
    proxy_testing: bool,
    confirm_restore_everything: bool,
    restoring_everything: bool,
    launching_roblox: bool,
    launch_link: String,
    /// Why the last CA self-test failed, which blocks Launch Roblox.
    #[cfg(target_os = "macos")]
    ca_self_test_failure: Option<String>,
    /// Last per-host verification result, shown on the Proxy tab.
    #[cfg(target_os = "macos")]
    ca_self_test: Option<fleasion_platform_macos::CaSelfTest>,
    /// A certificate reset is running on its worker thread.
    #[cfg(target_os = "macos")]
    certificates_resetting: bool,
    /// The automatic certificate reset already ran in this session.
    #[cfg(target_os = "macos")]
    certificates_reset_this_run: bool,
    /// Repairs startup settings a bootstrapper rewrites during a launch.
    #[cfg(target_os = "macos")]
    launch_settings_guard: Option<fleasion_platform_macos::LaunchSettingsGuard>,
    /// Egui context, so background work can wake the UI.
    #[cfg(target_os = "macos")]
    app_ctx: egui::Context,
    #[cfg(target_os = "macos")]
    roblox_ca_watcher: Option<RobloxCaWatcher>,
    #[cfg(target_os = "macos")]
    system_proxy_session: Option<SystemProxySession>,
    misc_gate: ProxyGate,
    subplace_gate: ProxyGate,
    replacer_gate: ProxyGate,
    replacer: Option<ReplacerState>,
    replacer_error: Option<String>,
    scraper: Option<ScraperState>,
    scraper_error: Option<String>,
    modifications: Option<ModificationsState>,
    modifications_error: Option<String>,
    misc: MiscState,
    subplace: SubplaceState,
    settings: Settings,
    last_tab: DashboardTab,
    logs: VecDeque<LogEntry>,
    /// Records the background log thread queued, drained every frame.
    log_buffer: Arc<Mutex<VecDeque<LogEntry>>>,
    /// Session log file the background thread appends to.
    log_path: Option<PathBuf>,
    /// Why the session log file could not be opened.
    log_error: Option<String>,
    /// Short "Copied" / "Saved to …" confirmation under the Log header.
    log_notice: Option<(std::time::Instant, String)>,
    /// Level threshold shown in the log view.
    log_level_filter: LogLevelFilter,
    /// Which component tags are shown; one flag per [`Component::all`].
    log_tags: [bool; 9],
    /// Case-insensitive search over the visible rows.
    log_search: String,
    /// Whether DEBUG lines are shown.
    log_show_debug: bool,
    /// Whether the view stops following the newest line.
    log_pause_autoscroll: bool,
    /// Indices into `logs` that pass the filters.
    log_view: Vec<usize>,
    /// Bumped whenever an entry is appended or the view is cleared.
    log_revision: u64,
    /// Revision `log_view` was built from.
    log_view_revision: u64,
    /// Whether the filters changed since `log_view` was built.
    log_filter_dirty: bool,
    /// Entry opened by clicking a row.
    log_detail: Option<LogEntry>,
    tray: Option<TrayUi>,
    tray_error: Option<String>,
    startup_done: bool,
    /// Background certificate-flag scan of the installed Player binary.
    security_scan: fleasion_core::modifications::security_scan::SecurityScanService,
    /// Whether that scan was started after the first frame.
    security_scan_started: bool,
    /// The Experiments card on the Proxy tab.
    experiments: Experiments,
    /// Cached trial plan, keyed by the allowlist toggle and the scan's flag count.
    experiments_plan: Option<((bool, usize), experiments::Plan)>,
    /// One line about the cached plan, shown on the card.
    experiments_note: Option<String>,
    /// Proxy tab: Python's filter, intercept-match and highlight fields.
    traffic_filter: String,
    traffic_intercept: String,
    traffic_highlight: String,
    /// Proxy tab: Python's `Enable` (intercept beyond our hosts) checkbox.
    traffic_enable: bool,
    /// Proxy tab: Python's `Preserve` (keep rows across restarts) checkbox.
    traffic_preserve: bool,
    /// Whether the certificate-check detail window is open.
    ca_checks_open: bool,
    /// Whether the log panel is collapsed to its header bar.
    log_collapsed: bool,
    /// Last window geometry (outer x, outer y, inner width, inner height).
    window_rect: Option<[f32; 4]>,
    start_hidden: bool,
    window_visible: bool,
    quitting: bool,
    events_tx: Sender<AppEvent>,
    events_rx: Receiver<AppEvent>,
    hotkeys: HotkeyController,
    capturing_hotkey: Option<HotkeyTarget>,
    update: Option<UpdateNotice>,
    update_checking: bool,
    show_about: bool,
    confirm_clear_cache: bool,
    cache_clearing: bool,
    integration_error: Option<(String, String)>,
    show_dashboard_now: bool,
}

impl FleasionApp {
    /// Build the dashboard, load settings and spawn the proxy worker.
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, start_hidden: bool) -> Self {
        Self::with_context(&cc.egui_ctx, start_hidden)
    }

    /// Build the dashboard around an existing egui context.
    ///
    /// [`Self::new`] needs eframe's creation context only for its `egui_ctx`;
    /// taking the context directly lets the headless layout tests in this file
    /// drive the real dashboard without a window, a GPU or a display.
    #[must_use]
    pub fn with_context(ctx: &egui::Context, start_hidden: bool) -> Self {
        theme::install(ctx);
        let mut logs = VecDeque::new();
        let log_sink = logs::LogSink::open(&fleasion_core::paths::session_logs_dir());
        let log_path = log_sink.path().map(std::path::Path::to_path_buf);
        let log_error = log_sink.error().map(str::to_owned);
        if let Some(error) = &log_error {
            logs.push_back(LogEntry::tagged(
                Component::App,
                LogLevel::Warn,
                error.clone(),
            ));
        }
        // Install the process-wide logger before anything else can log, and
        // hand the file writer to its background thread so neither the proxy
        // nor the UI ever waits on a disk write
        let log_buffer: Arc<Mutex<VecDeque<LogEntry>>> = Arc::new(Mutex::new(VecDeque::new()));
        let logger = {
            let buffer = Arc::clone(&log_buffer);
            let repaint = ctx.clone();
            let mut sink = log_sink;
            fleasion_core::logging::spawn_consumer(true, move |record| {
                sink.write_record(&record);
                let mut buffer = match buffer.lock() {
                    Ok(buffer) => buffer,
                    Err(poisoned) => poisoned.into_inner(),
                };
                buffer.push_back(LogEntry::from_record(&record));
                while buffer.len() > LOG_LIMIT {
                    buffer.pop_front();
                }
                drop(buffer);
                repaint.request_repaint();
            })
        };
        fleasion_core::logging::install(logger);
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        tray::install_handlers(events_tx.clone(), ctx.clone());
        hotkeys::install_handler(events_tx.clone(), ctx.clone());
        let settings = match Settings::open(settings_file()) {
            Ok(loaded) => loaded.settings,
            Err(error) => {
                logs.push_back(LogEntry::new(
                    LogLevel::Error,
                    format!("Could not load settings: {error}"),
                ));
                Settings::defaults_at(settings_file())
            }
        };
        let proxy_features_enabled = settings.proxy_features_enabled();
        fleasion_core::logging::set_verbose(settings.verbose_logging());
        #[cfg(target_os = "macos")]
        match fleasion_platform_macos::recover_pending() {
            Ok(Some(report)) => {
                logs.push_back(LogEntry::new(
                    LogLevel::Warn,
                    format!(
                        "Restored system proxy settings left by an earlier crash for {} network service(s): {}.",
                        report.services.len(),
                        report.services.join(", ")
                    ),
                ));
                for warning in report.warnings {
                    logs.push_back(LogEntry::new(LogLevel::Warn, warning));
                }
            }
            Ok(None) => {}
            Err(error) => logs.push_back(LogEntry::new(
                LogLevel::Error,
                format!("Could not restore stale system proxy settings: {error}"),
            )),
        }
        #[cfg(target_os = "macos")]
        if let Ok(content) = std::fs::read_to_string("/etc/hosts") {
            let leftovers = fleasion_platform_macos::hosts_leftover_count(&content);
            if leftovers > 0 {
                logs.push_back(LogEntry::new(
                    LogLevel::Warn,
                    format!(
                        "Found {leftovers} Fleasion leftover line(s) in /etc/hosts; use Restore everything to remove them."
                    ),
                ));
            }
        }
        logs.push_back(LogEntry::new(
            LogLevel::Info,
            format!(
                "{} {} dashboard started.",
                fleasion_core::APP_NAME,
                fleasion_core::APP_VERSION
            ),
        ));
        logs.push_back(LogEntry::new(
            LogLevel::Info,
            format!(
                "Proxy features are {}.",
                if proxy_features_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            ),
        ));
        let (replacer, replacer_error) = match ReplacerState::open() {
            Ok(replacer) => (Some(replacer), None),
            Err(error) => {
                logs.push_back(LogEntry::new(
                    LogLevel::Error,
                    format!("Could not open the Replacer configs: {error}"),
                ));
                (None, Some(error))
            }
        };
        let (scraper, scraper_error) = match ScraperState::open() {
            Ok(scraper) => (Some(scraper), None),
            Err(error) => {
                logs.push_back(LogEntry::new(
                    LogLevel::Error,
                    format!("Could not open the asset cache: {error}"),
                ));
                (None, Some(error))
            }
        };
        let (modifications, modifications_error) = match ModificationsState::open() {
            Ok(state) => (Some(state), None),
            Err(error) => {
                logs.push_back(LogEntry::new(
                    LogLevel::Error,
                    format!("Could not open the modifications store: {error}"),
                ));
                (None, Some(error))
            }
        };

        // The panel starts empty: start-up lines are replayed into the logger
        // so the file and the panel receive them in order, with timestamps,
        // levels and component tags
        for entry in &logs {
            fleasion_core::logging::logger().record(
                entry.level,
                entry.component,
                entry.message.clone(),
            );
        }
        logs.clear();
        if let Some(path) = &log_path {
            fleasion_core::logging::logger().info(
                Component::App,
                format!("Session log file: {}.", path.display()),
            );
        }

        Self {
            tab: DashboardTab::Proxy,
            worker: ProxyWorker::spawn(),
            status: ProxyStatus::Stopped,
            failure: None,
            proxy_features_enabled,
            asset_traffic_seen: false,
            roblox_status: RobloxStatus::default(),
            #[cfg(target_os = "macos")]
            last_roblox_status_check: None,
            #[cfg(target_os = "macos")]
            roblox_processes: Vec::new(),
            proxy_testing: false,
            confirm_restore_everything: false,
            restoring_everything: false,
            launching_roblox: false,
            launch_link: String::new(),
            #[cfg(target_os = "macos")]
            ca_self_test_failure: None,
            #[cfg(target_os = "macos")]
            ca_self_test: None,
            #[cfg(target_os = "macos")]
            certificates_resetting: false,
            #[cfg(target_os = "macos")]
            certificates_reset_this_run: false,
            #[cfg(target_os = "macos")]
            launch_settings_guard: None,
            #[cfg(target_os = "macos")]
            app_ctx: ctx.clone(),
            #[cfg(target_os = "macos")]
            roblox_ca_watcher: None,
            #[cfg(target_os = "macos")]
            system_proxy_session: None,
            misc_gate: ProxyGate::new(),
            subplace_gate: ProxyGate::new(),
            replacer_gate: ProxyGate::new(),
            replacer,
            replacer_error,
            scraper,
            scraper_error,
            modifications,
            modifications_error,
            misc: MiscState::new(&settings),
            subplace: SubplaceState::default(),
            settings,
            last_tab: DashboardTab::Proxy,
            logs,
            log_buffer,
            log_path,
            log_error,
            log_notice: None,
            log_level_filter: LogLevelFilter::InfoAndAbove,
            log_tags: [true; 9],
            log_search: String::new(),
            log_show_debug: false,
            log_pause_autoscroll: false,
            log_view: Vec::new(),
            log_revision: 0,
            log_view_revision: u64::MAX,
            log_filter_dirty: true,
            log_detail: None,
            tray: None,
            tray_error: None,
            startup_done: false,
            security_scan: fleasion_core::modifications::security_scan::SecurityScanService::new(),
            security_scan_started: false,
            experiments: Experiments::new(),
            experiments_plan: None,
            experiments_note: None,
            traffic_filter: String::new(),
            traffic_intercept: String::new(),
            traffic_highlight: String::new(),
            traffic_enable: false,
            traffic_preserve: false,
            ca_checks_open: false,
            log_collapsed: load_log_collapsed(),
            window_rect: None,
            start_hidden,
            window_visible: true,
            quitting: false,
            events_tx,
            events_rx,
            hotkeys: HotkeyController::new(),
            capturing_hotkey: None,
            update: None,
            update_checking: false,
            show_about: false,
            confirm_clear_cache: false,
            cache_clearing: false,
            integration_error: None,
            show_dashboard_now: false,
        }
    }

    fn push_log(&mut self, level: LogLevel, message: impl Into<String>) {
        fleasion_core::logging::logger().record(level, Component::App, message);
    }

    /// Log a line with an explicit component tag
    fn push_log_tagged(
        &mut self,
        component: Component,
        level: LogLevel,
        message: impl Into<String>,
    ) {
        fleasion_core::logging::logger().record(level, component, message);
    }

    /// Move records queued by the background log thread into the panel
    fn drain_logs(&mut self) {
        let drained: Vec<LogEntry> = {
            let mut buffer = match self.log_buffer.lock() {
                Ok(buffer) => buffer,
                Err(poisoned) => poisoned.into_inner(),
            };
            buffer.drain(..).collect()
        };
        if !drained.is_empty() {
            self.log_revision = self.log_revision.wrapping_add(1);
        }
        for entry in drained {
            self.logs.push_back(entry);
        }
        while self.logs.len() > LOG_LIMIT {
            self.logs.pop_front();
        }
    }

    /// Whole session text: the log file when it can be read, else the panel
    fn full_log_text(&self) -> String {
        if let Some(path) = &self.log_path {
            if let Ok(text) = std::fs::read_to_string(path) {
                return text;
            }
        }
        logs::collect_text(self.logs.iter())
    }

    fn copy_logs(&mut self, all: bool) {
        let text = self.full_log_text();
        let text = if all {
            text
        } else {
            logs::last_lines(&text, 200)
        };
        let lines = text.lines().count();
        match clipboard::copy(&text) {
            Ok(method) => {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Copied {lines} log line(s) to the clipboard ({})",
                        method.label()
                    ),
                );
                self.log_notice =
                    Some((std::time::Instant::now(), format!("Copied {lines} line(s)")));
            }
            Err(error) => {
                self.push_log(LogLevel::Error, format!("Could not copy the log: {error}"));
                self.log_notice = Some((std::time::Instant::now(), "Copy failed".to_owned()));
            }
        }
    }

    fn save_logs(&mut self) {
        let dir = fleasion_core::paths::session_logs_dir();
        let text = self.full_log_text();
        let lines = text.lines().count();
        match logs::save_text(&dir, &text) {
            Ok(path) => {
                self.push_log(
                    LogLevel::Info,
                    format!("Saved {lines} log line(s) to {}.", path.display()),
                );
                self.log_notice = Some((
                    std::time::Instant::now(),
                    format!("Saved to {}", path.display()),
                ));
            }
            Err(error) => {
                self.push_log(
                    LogLevel::Error,
                    format!("Could not save the log to {}: {error}", dir.display()),
                );
                self.log_notice = Some((std::time::Instant::now(), "Save failed".to_owned()));
            }
        }
    }

    /// Copy one self-contained block someone else can diagnose from
    fn copy_diagnostic_report(&mut self) {
        let proxy_line = match self.status {
            ProxyStatus::Running { addr } => format!("running on {addr}"),
            status => status.label(),
        };
        let routing = format!(
            "{} ({})",
            proxy_mode_label(self.settings.proxy_mode()),
            self.settings.proxy_mode()
        );
        let settings_json = match serde_json::to_string_pretty(&serde_json::Value::Object(
            self.settings.values().clone(),
        )) {
            Ok(text) => fleasion_core::logging::redact(&text),
            Err(error) => format!("Could not serialise the settings: {error}"),
        };
        let system_lines = system_report_lines();
        let roblox_lines = roblox_log_lines();
        // Never waits for the scan: it is the cached or partial result
        let security_lines = self.security_scan.report_lines();
        let experiment_lines = self.experiments.report_lines();
        let log_text = self.full_log_text();
        let report = diagnostic_report(&DiagnosticInputs {
            system_lines: &system_lines,
            roblox_lines: &roblox_lines,
            security_lines: &security_lines,
            experiment_lines: &experiment_lines,
            proxy_line: &proxy_line,
            routing: &routing,
            settings_json: &settings_json,
            log_text: &log_text,
        });
        let lines = report.lines().count();
        match clipboard::copy(&report) {
            Ok(method) => {
                self.push_log_tagged(
                    Component::App,
                    LogLevel::Info,
                    format!(
                        "Copied a diagnostic report ({lines} lines) with {}.",
                        method.label()
                    ),
                );
                self.log_notice = Some((
                    std::time::Instant::now(),
                    format!("Copied diagnostic report ({lines} lines)"),
                ));
            }
            Err(error) => {
                self.push_log_tagged(
                    Component::App,
                    LogLevel::Error,
                    format!("Could not copy the diagnostic report: {error}"),
                );
                self.log_notice = Some((std::time::Instant::now(), "Copy failed".to_owned()));
            }
        }
    }

    /// Show the last copy/save confirmation for a few seconds.
    fn log_notice_ui(&mut self, ui: &mut egui::Ui) {
        const NOTICE_TTL: Duration = Duration::from_secs(2);
        let Some((shown_at, text)) = self.log_notice.clone() else {
            return;
        };
        if shown_at.elapsed() >= NOTICE_TTL {
            self.log_notice = None;
            return;
        }
        ui.label(RichText::new(text).color(theme::SUCCESS));
        ui.ctx().request_repaint_after(Duration::from_millis(250));
    }

    /// The custom-FastFlag modifier shared by the response rewriter and the
    /// proxy's ClientSettings snapshot cache.
    ///
    /// Python's `CustomFflagModifier` always merges (its `is_enabled()` is
    /// always true), so it is created on every start; it reloads the saved
    /// flags whenever `settings.json` changes, and always adds
    /// `DFIntSecondsBetweenDynamicVariableReloading=0`.
    fn client_settings_modifier(
        &self,
    ) -> Arc<fleasion_proxy::addons::custom_fflags::CustomFflagModifier> {
        use fleasion_proxy::addons::custom_fflags::{CustomFflagConfig, CustomFflagModifier};
        let config = CustomFflagConfig::from_settings(&self.settings);
        Arc::new(CustomFflagModifier::with_settings_path(
            config,
            fleasion_core::paths::settings_file(),
        ))
    }

    /// Response rewriter that merges custom FastFlags into ClientSettings.
    fn client_settings_interceptor(
        modifier: Arc<fleasion_proxy::addons::custom_fflags::CustomFflagModifier>,
    ) -> Option<Arc<dyn fleasion_proxy::ResponseInterceptor>> {
        use fleasion_proxy::addons::custom_fflags::CustomFflagModifier;
        Some(Arc::new(
            move |context: &fleasion_proxy::ResponseContext<'_>, body: Vec<u8>| {
                if !CustomFflagModifier::handles_path(context.path) {
                    return None;
                }
                let merge = modifier.merge_response(context.path, body.clone());
                merge.modified(&body).then_some(merge.body)
            },
        ))
    }

    /// Trust the proxy CA in the login keychain before Roblox is launched.
    ///
    /// Python aborts macOS proxy startup when `security add-trusted-cert`
    /// fails, because Roblox validates against the system store whenever
    /// `DFFlagHttpUseEmbeddedCaCerts` is false and every bootstrapper's HTTP
    /// client always does. The listener is already bound at this point, so the
    /// same failure stops it and reports the exact `security` text.
    #[cfg(target_os = "macos")]
    fn ensure_login_keychain_trust(&mut self) {
        let ca = match CertificateAuthority::ensure_default() {
            Ok(ca) => ca,
            Err(error) => {
                self.push_log(
                    LogLevel::Error,
                    format!("Login keychain CA trust skipped: {error}"),
                );
                return;
            }
        };
        let leaf = Self::trust_audit_leaf(&ca);
        let report = fleasion_platform_macos::install_trust(
            &ca.certificate_path(),
            ca.certificate_pem(),
            leaf.as_deref(),
        );
        if report.trusted {
            self.log_trust_report(&report);
            fleasion_platform_macos::log_trust_chain(&ca);
            return;
        }
        let detail = report
            .error
            .unwrap_or_else(|| "the login keychain refused the certificate".to_owned());
        self.push_log(
            LogLevel::Error,
            format!("Could not trust the Fleasion CA in the login keychain: {detail}"),
        );
        self.failure = Some(ProxyFailure {
            summary: "The Fleasion CA could not be trusted in your login keychain.".to_owned(),
            detail: format!(
                "{detail} Unlock login.keychain if macOS asked, then start the proxy again."
            ),
        });
        self.status = ProxyStatus::Failed;
        self.proxy_features_enabled = false;
        self.stop_roblox_ca_watcher();
        self.worker.stop();
    }

    #[cfg(not(target_os = "macos"))]
    fn ensure_login_keychain_trust(&mut self) {}

    /// The leaf `security verify-cert` also checks during a trust pass.
    ///
    /// `clientsettingscdn.roblox.com` is the host whose fetch the Player log
    /// reports as `TlsVerificationFail`, so a broken chain for that leaf shows
    /// up here before a launch.
    #[cfg(target_os = "macos")]
    fn trust_audit_leaf(ca: &CertificateAuthority) -> Option<std::path::PathBuf> {
        ca.leaf_for_host("clientsettingscdn.roblox.com")
            .ok()
            .map(|leaf| leaf.certificate_path().to_path_buf())
    }

    /// Log one keychain trust pass, including the CA fingerprint and whether
    /// `security verify-cert` accepted it for the SSL policy.
    #[cfg(target_os = "macos")]
    fn log_trust_report(&mut self, report: &fleasion_platform_macos::keychain::TrustReport) {
        self.push_log(
            LogLevel::Info,
            if report.changed {
                format!(
                    "Trusted the Fleasion CA in the login keychain ({}) .",
                    report.keychain.display()
                )
            } else {
                "The Fleasion CA is already trusted in the login keychain.".to_owned()
            },
        );
        if let Some(fingerprint) = &report.fingerprint {
            self.push_log(
                LogLevel::Info,
                format!("Keychain CA SHA-256 fingerprint: {fingerprint}."),
            );
        }
        if report.removed_stale > 0 {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Removed {} stale Fleasion CA(s) from the login keychain.",
                    report.removed_stale
                ),
            );
        }
        if report.removed_duplicates > 0 {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Removed {} duplicate copy(ies) of the Fleasion CA from the login keychain.",
                    report.removed_duplicates
                ),
            );
        }
        if let Some(audit) = &report.audit {
            match &audit.user_settings.error {
                Some(error) => self.push_log(
                    LogLevel::Warn,
                    format!("security dump-trust-settings (user domain) failed: {error}"),
                ),
                None => self.push_log(
                    LogLevel::Info,
                    format!(
                        "User trust settings: {} line(s), {} mentioning the Fleasion CA.",
                        audit.user_settings.lines.len(),
                        audit.user_settings.fleasion_entries
                    ),
                ),
            }
            if let Some((_, verdict)) = &audit.leaf {
                match verdict {
                    Ok(()) => self.push_log(
                        LogLevel::Info,
                        "security verify-cert accepted the clientsettingscdn.roblox.com leaf for the SSL policy."
                            .to_owned(),
                    ),
                    Err(error) => self.push_log(
                        LogLevel::Warn,
                        format!(
                            "security verify-cert did not accept the clientsettingscdn.roblox.com leaf: {error}"
                        ),
                    ),
                }
            }
        }
        if report.verified {
            self.push_log(
                LogLevel::Info,
                "security verify-cert accepted the Fleasion CA for the SSL policy.".to_owned(),
            );
        } else if let Some(error) = &report.verify_error {
            self.push_log(
                LogLevel::Warn,
                format!("security verify-cert did not confirm the CA trust: {error}"),
            );
        }
    }

    /// Prepare the proxy CA before the listener starts.
    ///
    /// A valid CA on disk is reused untouched. Only when none exists (or the
    /// stored one is stale) is a new one minted, and then the Roblox bundles
    /// and the login keychain are re-pointed at it immediately so the CA in
    /// `cacert.pem` is never a different certificate from the one the proxy
    /// signs with.
    #[cfg(target_os = "macos")]
    fn ensure_proxy_ca_installed(&mut self) {
        let ca = match CertificateAuthority::ensure_default() {
            Ok(ca) => ca,
            Err(error) => {
                self.push_log(
                    LogLevel::Error,
                    format!("The proxy CA could not be prepared: {error}"),
                );
                return;
            }
        };
        if !ca.was_generated() {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Using the existing Fleasion CA (SHA-256 {}).",
                    ca.fingerprint_sha256()
                ),
            );
            return;
        }

        self.push_log(
            LogLevel::Warn,
            format!(
                "Generated a new Fleasion CA (SHA-256 {}); re-installing it into Roblox and the login keychain.",
                ca.fingerprint_sha256()
            ),
        );
        let patcher = RobloxPatcher::new(ca.certificate_pem().to_owned());
        self.log_ca_patch(&patcher.apply());
        let leaf = Self::trust_audit_leaf(&ca);
        let report = fleasion_platform_macos::install_trust(
            &ca.certificate_path(),
            ca.certificate_pem(),
            leaf.as_deref(),
        );
        self.log_trust_report(&report);
    }

    #[cfg(not(target_os = "macos"))]
    #[allow(dead_code)]
    fn ensure_proxy_ca_installed(&mut self) {}

    /// Run the CA self-test: patch the bundles, then verify every intercepted
    /// host with rustls, `openssl` and `curl`.
    ///
    /// The patch is re-applied first, so a Roblox update that replaced
    /// `cacert.pem` is repaired before the certificates are checked.
    #[cfg(target_os = "macos")]
    fn ca_self_test_report(
        &mut self,
        addr: std::net::SocketAddr,
    ) -> Result<fleasion_platform_macos::CaSelfTest, String> {
        let ca = CertificateAuthority::ensure_default()
            .map_err(|error| format!("the proxy CA is unavailable: {error}"))?;
        let patcher = RobloxPatcher::new(ca.certificate_pem().to_owned());
        Ok(fleasion_platform_macos::run_ca_self_test(
            &patcher,
            addr,
            Some(&ca),
        ))
    }

    /// Log one self-test result and decide whether a launch may proceed.
    ///
    /// A launch is blocked only when `clientsettings.roblox.com` or
    /// `clientsettingscdn.roblox.com` fails, and the user can always override
    /// that from the banner.
    #[cfg(target_os = "macos")]
    fn apply_ca_self_test(&mut self, report: fleasion_platform_macos::CaSelfTest) -> bool {
        let blocked = report.blocks_launch();
        let level = if blocked {
            LogLevel::Error
        } else {
            LogLevel::Info
        };
        for line in &report.lines {
            self.push_log(level, format!("Roblox CA self-test: {line}"));
        }
        for line in report.host_lines() {
            self.push_log(level, format!("Roblox TLS verification: {line}"));
        }
        self.push_log(
            LogLevel::Info,
            format!(
                "Roblox CA self-test fingerprints: proxy CA {}; matched bundles {} of {}.",
                report.ca_fingerprint.as_deref().unwrap_or("unreadable"),
                report.matched,
                report.matched + report.mismatched
            ),
        );
        self.ca_self_test = Some(report.clone());

        if !blocked {
            self.ca_self_test_failure = None;
            self.push_log(
                LogLevel::Info,
                format!("Roblox TLS verification passed: {}.", report.summary()),
            );
            return true;
        }

        let reason = report.summary();
        self.ca_self_test_failure = Some(reason.clone());
        self.report_integration_failure(
            "Roblox CA self-test failed",
            format!(
                "{reason}. This is the check Roblox's own TLS client makes against its ssl/cacert.pem, so launching now would fail with TlsVerificationFail. Fix the failure above, or use Launch anyway (likely TlsVerificationFail)."
            ),
        );
        false
    }

    /// Run the self-test and wait for it; used right before a launch.
    #[cfg(target_os = "macos")]
    fn run_ca_self_test(&mut self, addr: std::net::SocketAddr) -> bool {
        match self.ca_self_test_report(addr) {
            Ok(report) => self.apply_ca_self_test(report),
            Err(reason) => {
                self.ca_self_test_failure = Some(reason.clone());
                self.report_integration_failure("Roblox CA self-test failed", reason);
                false
            }
        }
    }

    /// Run the self-test in the background when the listener comes up.
    ///
    /// The sweep runs `openssl` and `curl` for several hosts, so it must never
    /// hold the render thread; the result arrives as
    /// [`AppEvent::CaSelfTestFinished`].
    #[cfg(target_os = "macos")]
    fn start_ca_self_test(&mut self, addr: std::net::SocketAddr) {
        let sender = self.events_tx.clone();
        let repaint = self.app_ctx.clone();
        self.push_log(
            LogLevel::Info,
            "Checking every intercepted host with rustls, openssl and curl…".to_owned(),
        );
        let spawned = std::thread::Builder::new()
            .name("fleasion-ca-self-test".to_owned())
            .spawn(move || {
                let outcome = match CertificateAuthority::ensure_default() {
                    Ok(ca) => {
                        let patcher = RobloxPatcher::new(ca.certificate_pem().to_owned());
                        Ok(Box::new(fleasion_platform_macos::run_ca_self_test(
                            &patcher,
                            addr,
                            Some(&ca),
                        )))
                    }
                    Err(error) => Err(format!("the proxy CA is unavailable: {error}")),
                };
                let _ = sender.send(AppEvent::CaSelfTestFinished(outcome));
                repaint.request_repaint();
            });
        if let Err(error) = spawned {
            self.push_log(
                LogLevel::Error,
                format!("The Roblox CA self-test could not be started: {error}"),
            );
        }
    }

    /// Apply a self-test that finished on its worker thread.
    #[cfg(target_os = "macos")]
    fn handle_ca_self_test_finished(
        &mut self,
        result: Result<Box<fleasion_platform_macos::CaSelfTest>, String>,
    ) {
        match result {
            Ok(report) => {
                // Only a real rejection counts: a skipped check (a missing
                // tool) says nothing about the certificate.
                let failed = report.any_failed();
                self.apply_ca_self_test(*report);
                // A self-test that fails once right after the listener comes up
                // resets the certificates automatically, exactly once per
                // session, and the reset finishes by re-running every check.
                if failed && !self.certificates_reset_this_run {
                    self.certificates_reset_this_run = true;
                    self.push_log(
                        LogLevel::Warn,
                        "A Roblox CA self-test failed; resetting the certificates automatically (once per run) and re-running all checks."
                            .to_owned(),
                    );
                    self.reset_certificates();
                }
            }
            Err(reason) => {
                self.ca_self_test_failure = Some(reason.clone());
                self.report_integration_failure("Roblox CA self-test failed", reason);
            }
        }
    }

    /// Remove every installed certificate and install a freshly generated CA.
    ///
    /// Runs on a worker thread because it spawns `security` and rewrites every
    /// bundle; the result arrives as [`AppEvent::CertificatesResetFinished`],
    /// which then re-runs the self-test.
    #[cfg(target_os = "macos")]
    fn reset_certificates(&mut self) {
        if self.certificates_resetting {
            return;
        }
        self.certificates_resetting = true;
        self.push_log(
            LogLevel::Warn,
            "Resetting the certificates: removing the CA from the login keychain and every cacert.pem, deleting the cached leaves, then minting a fresh CA."
                .to_owned(),
        );
        let sender = self.events_tx.clone();
        let repaint = self.app_ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("fleasion-cert-reset".to_owned())
            .spawn(move || {
                let outcome = fleasion_platform_macos::reset_certificates();
                let result = match outcome.error.clone() {
                    Some(error) => Err(error),
                    None => Ok(Box::new(outcome)),
                };
                let _ = sender.send(AppEvent::CertificatesResetFinished(result));
                repaint.request_repaint();
            });
        if let Err(error) = spawned {
            self.certificates_resetting = false;
            self.report_integration_failure("Certificate reset failed", error.to_string());
        }
    }

    /// Apply a certificate reset that finished on its worker thread.
    #[cfg(target_os = "macos")]
    fn handle_certificates_reset_finished(
        &mut self,
        result: Result<Box<fleasion_platform_macos::CertificateReset>, String>,
    ) {
        self.certificates_resetting = false;
        match result {
            Ok(report) => {
                for message in &report.messages {
                    self.push_log(LogLevel::Info, message.clone());
                }
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Certificate reset complete: new CA {}.",
                        report.new_fingerprint.as_deref().unwrap_or("unreadable")
                    ),
                );
                // The listener loaded its CA at start: without this the old key
                // keeps signing while every bundle trusts the new certificate.
                self.worker.reload_ca();
                if let ProxyStatus::Running { addr } = self.status {
                    self.push_log(
                        LogLevel::Info,
                        "Re-running every self-test check against the new CA.".to_owned(),
                    );
                    self.start_ca_self_test(addr);
                }
            }
            Err(error) => {
                self.report_integration_failure("Certificate reset failed", error);
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn start_ca_self_test(&mut self, _addr: std::net::SocketAddr) {}

    fn start_proxy(&mut self) {
        if !self.status.can_start() {
            return;
        }
        #[cfg(target_os = "macos")]
        if self.system_proxy_session.is_some() {
            // A failed stop leaves the listener alive but the saved snapshot
            // pending. Put the original settings back before binding a new
            // port, otherwise system traffic can point at the old listener.
            if let Err(error) = self.restore_system_proxy("restart") {
                self.status = ProxyStatus::Failed;
                self.failure = Some(ProxyFailure {
                    summary: "System Proxy settings could not be restored before restarting."
                        .to_owned(),
                    detail: error,
                });
                return;
            }
        }
        if self.settings.proxy_mode() == "system_proxy" && !cfg!(target_os = "macos") {
            self.failure = Some(ProxyFailure {
                summary: "System Proxy mode is available in the macOS build.".to_owned(),
                detail: "Network service proxy settings are managed with networksetup.".to_owned(),
            });
            self.status = ProxyStatus::Failed;
            return;
        }
        self.failure = None;
        self.asset_traffic_seen = false;
        #[cfg(target_os = "macos")]
        self.ensure_proxy_ca_installed();
        self.status = ProxyStatus::Starting;
        self.push_log(
            LogLevel::Info,
            format!(
                "Requested a proxy start in {} mode.",
                proxy_mode_label(self.settings.proxy_mode())
            ),
        );
        let custom_fflags = self.client_settings_modifier();
        let interceptor = Self::client_settings_interceptor(Arc::clone(&custom_fflags));
        let intercept_tls_version =
            InterceptTlsVersion::from_key(self.settings.intercept_tls_version());
        self.push_log(
            LogLevel::Info,
            format!(
                "Intercepted connections use {}.",
                intercept_tls_version.label()
            ),
        );
        if !self
            .worker
            .start(interceptor, Some(custom_fflags), intercept_tls_version)
        {
            self.status = ProxyStatus::Failed;
            self.failure = Some(ProxyFailure {
                summary: "The background proxy runtime is not available.".to_owned(),
                detail: "Its command channel closed unexpectedly.".to_owned(),
            });
            self.proxy_features_enabled = false;
        }
    }

    fn stop_proxy(&mut self) {
        if !self.status.can_stop() {
            return;
        }
        let previous = self.status;
        if let Err(error) = self.restore_system_proxy("stop") {
            // Keep the listener alive when the system settings could not be
            // put back, so traffic does not point at a dead port.
            self.status = previous;
            self.proxy_features_enabled = true;
            self.failure = Some(ProxyFailure {
                summary: "System Proxy settings could not be restored.".to_owned(),
                detail: error,
            });
            return;
        }
        self.status = ProxyStatus::Stopping;
        self.push_log(LogLevel::Info, "Requested a proxy stop.");
        if !self.worker.stop() {
            self.status = ProxyStatus::Failed;
            self.failure = Some(ProxyFailure {
                summary: "The background proxy runtime is not available.".to_owned(),
                detail: "Its command channel closed unexpectedly.".to_owned(),
            });
            self.proxy_features_enabled = false;
        }
    }

    fn test_proxy(&mut self, ctx: &egui::Context) {
        if self.proxy_testing {
            return;
        }
        let ProxyStatus::Running { addr } = self.status else {
            self.push_log(LogLevel::Warn, "Start the proxy before testing it.");
            return;
        };
        let ca_path = match fleasion_proxy::ca::CertificateAuthority::ensure_default() {
            Ok(ca) => ca.certificate_path(),
            Err(error) => {
                self.report_integration_failure(
                    "Proxy test failed",
                    format!("Could not load the proxy CA: {error}"),
                );
                return;
            }
        };

        self.proxy_testing = true;
        self.push_log(
            LogLevel::Info,
            format!("Testing the proxy through {addr} with an HTTPS Roblox API request."),
        );
        let sender = self.events_tx.clone();
        let repaint = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("fleasion-proxy-test".to_owned())
            .spawn(move || {
                let proxy = format!("http://{addr}");
                let args = vec![
                    "--proxy".to_owned(),
                    proxy,
                    "--noproxy".to_owned(),
                    String::new(),
                    "--cacert".to_owned(),
                    ca_path.display().to_string(),
                    "--connect-timeout".to_owned(),
                    "10".to_owned(),
                    "--max-time".to_owned(),
                    "20".to_owned(),
                    "--silent".to_owned(),
                    "--show-error".to_owned(),
                    "--output".to_owned(),
                    "/dev/null".to_owned(),
                    "--write-out".to_owned(),
                    "%{http_code}".to_owned(),
                    "https://apis.roblox.com/".to_owned(),
                ];
                let result = Command::new("curl").args(&args).output();
                let (success, message) = match result {
                    Ok(output) if output.status.success() => {
                        let code = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                        if code.is_empty() {
                            (
                                false,
                                "Proxy test failed: curl returned no HTTP status.".to_owned(),
                            )
                        } else {
                            (
                                true,
                                format!(
                                    "Proxy test passed: HTTPS through {addr} returned HTTP {code}."
                                ),
                            )
                        }
                    }
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                        let status = output
                            .status
                            .code()
                            .map_or_else(|| "terminated".to_owned(), |code| code.to_string());
                        (
                            false,
                            format!(
                                "Proxy test failed (curl exit {status}): {}",
                                if stderr.is_empty() {
                                    "no error output"
                                } else {
                                    stderr.as_str()
                                }
                            ),
                        )
                    }
                    Err(error) => (
                        false,
                        format!("Proxy test failed: could not run curl: {error}"),
                    ),
                };
                let _ = sender.send(AppEvent::ProxyTestFinished { success, message });
                repaint.request_repaint();
            });
        if let Err(error) = spawned {
            self.proxy_testing = false;
            self.report_integration_failure("Proxy test failed", error.to_string());
        }
    }

    fn restore_everything(&mut self, ctx: &egui::Context) {
        if self.restoring_everything {
            return;
        }
        self.confirm_restore_everything = false;

        #[cfg(target_os = "macos")]
        {
            self.stop_roblox_ca_watcher();
            if let Err(error) = self.restore_system_proxy("restore everything") {
                // The listener is still up, so keep its Roblox patch watcher
                // alive when the system settings could not be restored.
                self.start_roblox_ca_watcher();
                self.report_integration_failure("Restore everything failed", error);
                return;
            }
            self.stop_proxy();

            let ca_pem = fleasion_proxy::ca::CertificateAuthority::ensure_default()
                .map(|ca| ca.certificate_pem().to_owned())
                .unwrap_or_default();
            self.restoring_everything = true;
            let sender = self.events_tx.clone();
            let repaint = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("fleasion-restore-everything".to_owned())
                .spawn(move || {
                    let patcher = RobloxPatcher::new(ca_pem);
                    let restored = patcher.restore_detailed();
                    let mut messages = Vec::new();
                    if restored.touched == 0 {
                        messages.push(
                            "No Roblox install needed CA or FastFlag restoration.".to_owned(),
                        );
                    } else {
                        messages.push(format!(
                            "Restored the CA and FastFlag files for {} Roblox install(s).",
                            restored.touched
                        ));
                    }
                    let mut errors = restored.errors;
                    let trust = fleasion_platform_macos::strip_trust();
                    if trust.changed {
                        messages.push(format!(
                            "Removed {} Fleasion CA(s) from the login keychain.",
                            trust.removed_stale
                        ));
                    }
                    if let Some(error) = trust.error {
                        errors.push(format!("login keychain cleanup failed: {error}"));
                    }
                    let hosts_error = match fleasion_platform_macos::clean_hosts_leftovers() {
                        Ok(0) => {
                            messages.push("No Fleasion leftovers in /etc/hosts.".to_owned());
                            None
                        }
                        Ok(removed) => {
                            messages.push(format!(
                                "Removed {removed} Fleasion leftover line(s) from /etc/hosts."
                            ));
                            None
                        }
                        Err(error) => Some(format!("/etc/hosts cleanup failed: {error}")),
                    };
                    if let Some(error) = hosts_error {
                        errors.push(error);
                    }
                    let error = (!errors.is_empty()).then(|| errors.join("; "));
                    let _ = sender.send(AppEvent::RestoreEverythingFinished { messages, error });
                    repaint.request_repaint();
                });
            if let Err(error) = spawned {
                self.restoring_everything = false;
                self.report_integration_failure("Restore everything failed", error.to_string());
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ctx;
            self.push_log(
                LogLevel::Warn,
                "Restore everything is available in the macOS build.",
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn poll_roblox_status(&mut self) {
        if self
            .last_roblox_status_check
            .is_some_and(|last| last.elapsed() < ROBLOX_STATUS_INTERVAL)
        {
            return;
        }
        self.last_roblox_status_check = Some(Instant::now());
        let port = match self.status {
            ProxyStatus::Running { addr } => addr.port(),
            _ => fleasion_proxy::ENV_PROXY_PORT,
        };
        let status = fleasion_platform_macos::inspect_roblox_proxy(port);
        self.roblox_status = RobloxStatus {
            running: status.running,
            using_proxy: status.using_proxy,
        };
        if let Some(error) = &status.scan_error {
            // A failed pgrep is not an exit, so tracked processes are kept
            fleasion_core::flog!(debug, Launch, "Roblox process scan failed: {error}");
        } else {
            self.track_roblox_processes(&status.pids);
        }
    }

    /// Log Player processes as they appear and exit.
    ///
    /// The poll runs every [`ROBLOX_STATUS_INTERVAL`], so an exit is noticed up
    /// to two seconds late; the line says so rather than pretending to know the
    /// exact instant.
    #[cfg(target_os = "macos")]
    fn track_roblox_processes(&mut self, pids: &[u32]) {
        use fleasion_platform_macos::roblox_status::{format_uptime, process_elapsed};

        let mut gone = Vec::new();
        self.roblox_processes.retain(|tracked| {
            let alive = pids.contains(&tracked.pid);
            if !alive {
                gone.push(*tracked);
            }
            alive
        });
        for tracked in gone {
            let at = fleasion_core::logging::utc_parts(std::time::SystemTime::now()).format_ms();
            fleasion_core::flog!(
                info,
                Launch,
                "Roblox Player process {} exited; uptime about {}; exit seen at {at} UTC (the status poll runs every 2 s, so the exit itself was up to 2 s earlier)",
                tracked.pid,
                format_uptime(tracked.started.elapsed()),
            );
        }
        for pid in pids {
            if self
                .roblox_processes
                .iter()
                .any(|tracked| tracked.pid == *pid)
            {
                continue;
            }
            let started = match process_elapsed(*pid) {
                Some(elapsed) => {
                    fleasion_core::flog!(
                        info,
                        Launch,
                        "Roblox Player process {pid} is running; it had been up for {} when the status poll first saw it (ps -p {pid} -o etime)",
                        format_uptime(elapsed)
                    );
                    Instant::now()
                        .checked_sub(elapsed)
                        .unwrap_or_else(Instant::now)
                }
                None => {
                    fleasion_core::flog!(
                        warn,
                        Launch,
                        "Roblox Player process {pid} is running, but ps could not say for how long; its uptime is measured from this poll"
                    );
                    Instant::now()
                }
            };
            self.roblox_processes
                .push(TrackedPlayer { pid: *pid, started });
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn poll_roblox_status(&mut self) {}

    #[cfg(target_os = "macos")]
    fn system_proxy_active(&self) -> bool {
        self.system_proxy_session.is_some()
    }

    #[cfg(not(target_os = "macos"))]
    fn system_proxy_active(&self) -> bool {
        false
    }

    fn roblox_is_using_proxy(&self) -> bool {
        matches!(self.status, ProxyStatus::Running { .. })
            && self.roblox_status.running
            && (self.roblox_status.using_proxy || self.system_proxy_active())
    }

    #[cfg(target_os = "macos")]
    fn apply_system_proxy(&mut self, port: u16) {
        if self.settings.proxy_mode() != "system_proxy" || self.system_proxy_session.is_some() {
            return;
        }
        match SystemProxySession::apply(port) {
            Ok(session) => {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "System Proxy enabled for {} network service(s): {}.",
                        session.services().len(),
                        session.services().join(", ")
                    ),
                );
                for warning in session.warnings() {
                    self.push_log(LogLevel::Warn, warning.clone());
                }
                self.system_proxy_session = Some(session);
            }
            Err(error) => {
                self.proxy_features_enabled = false;
                self.failure = Some(ProxyFailure {
                    summary: "System Proxy mode could not be enabled.".to_owned(),
                    detail: error.to_string(),
                });
                self.push_log(
                    LogLevel::Error,
                    format!("System Proxy setup failed: {error}"),
                );
                self.status = ProxyStatus::Stopping;
                self.stop_roblox_ca_watcher();
                if !self.worker.stop() {
                    self.status = ProxyStatus::Failed;
                }
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn apply_system_proxy(&mut self, _port: u16) {}

    #[cfg(target_os = "macos")]
    fn restore_system_proxy(&mut self, reason: &str) -> Result<(), String> {
        let Some(mut session) = self.system_proxy_session.take() else {
            return Ok(());
        };
        match session.restore() {
            Ok(report) => {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Restored original system proxy settings for {} network service(s) ({}).",
                        report.services.len(),
                        reason
                    ),
                );
                for warning in report.warnings {
                    self.push_log(LogLevel::Warn, warning);
                }
                Ok(())
            }
            Err(error) => {
                self.system_proxy_session = Some(session);
                Err(error.to_string())
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn restore_system_proxy(&mut self, _reason: &str) -> Result<(), String> {
        Ok(())
    }

    fn set_proxy_mode(&mut self, mode: &str) {
        let system_proxy_pending = {
            #[cfg(target_os = "macos")]
            {
                self.system_proxy_session.is_some()
            }
            #[cfg(not(target_os = "macos"))]
            {
                false
            }
        };
        if self.status.is_active() || system_proxy_pending {
            self.push_log(
                LogLevel::Warn,
                "Stop the proxy and restore System Proxy settings before changing the routing mode.",
            );
            return;
        }
        let previous = self.settings.proxy_mode();
        if previous == mode {
            return;
        }
        match self.settings.set_proxy_mode(mode) {
            Ok(()) => {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Routing mode set to {}.",
                        proxy_mode_label(self.settings.proxy_mode())
                    ),
                );
                if self.settings.run_on_boot() {
                    if let Err(error) =
                        integration::sync_autostart(true, self.settings.proxy_mode())
                    {
                        self.push_log(
                            LogLevel::Warn,
                            format!("Run-on-boot proxy mode was not updated: {error}"),
                        );
                    }
                }
                self.sync_tray_settings();
            }
            Err(error) => {
                self.report_integration_failure("Routing mode not saved", error.to_string())
            }
        }
    }

    fn take_launch_link(&mut self) -> Option<String> {
        let link = self.launch_link.trim().to_owned();
        if link.is_empty() {
            None
        } else {
            self.launch_link.clear();
            Some(link)
        }
    }

    #[cfg(target_os = "macos")]
    fn start_roblox_ca_watcher(&mut self) {
        if self.roblox_ca_watcher.is_some() {
            return;
        }
        let ca = match CertificateAuthority::ensure_default() {
            Ok(ca) => ca,
            Err(error) => {
                self.push_log(
                    LogLevel::Error,
                    format!("Roblox CA patch could not load the proxy CA: {error}"),
                );
                return;
            }
        };
        let patcher = Arc::new(RobloxPatcher::new(ca.certificate_pem().to_owned()));
        let watcher = patcher.start_watcher(ROBLOX_CA_REAPPLY_INTERVAL);
        let last_outcome = patcher.last_outcome();
        if let Some(outcome) = &last_outcome {
            self.log_ca_patch(outcome);
        }
        self.roblox_ca_watcher = Some(RobloxCaWatcher {
            patcher,
            watcher,
            last_outcome,
        });
        self.push_log(
            LogLevel::Info,
            format!(
                "Roblox CA/flag re-apply watcher active (every {} seconds).",
                ROBLOX_CA_REAPPLY_INTERVAL.as_secs()
            ),
        );
    }

    #[cfg(not(target_os = "macos"))]
    fn start_roblox_ca_watcher(&mut self) {}

    #[cfg(target_os = "macos")]
    fn stop_roblox_ca_watcher(&mut self) {
        if let Some(mut guard) = self.launch_settings_guard.take() {
            guard.stop();
        }
        if let Some(mut state) = self.roblox_ca_watcher.take() {
            state.watcher.stop();
            self.push_log(
                LogLevel::Info,
                "Roblox CA/flag watcher stopped; the patched files stay in place.",
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn stop_roblox_ca_watcher(&mut self) {}

    #[cfg(target_os = "macos")]
    fn poll_roblox_ca_watcher(&mut self) {
        let Some(state) = self.roblox_ca_watcher.as_ref() else {
            return;
        };
        let Some(outcome) = state.patcher.last_outcome() else {
            return;
        };
        if state.last_outcome.as_ref() == Some(&outcome) {
            return;
        }
        if let Some(state) = self.roblox_ca_watcher.as_mut() {
            state.last_outcome = Some(outcome.clone());
        }
        self.log_ca_patch(&outcome);
    }

    #[cfg(not(target_os = "macos"))]
    fn poll_roblox_ca_watcher(&mut self) {}

    #[cfg(target_os = "macos")]
    fn log_ca_patch(&mut self, outcome: &ApplyOutcome) {
        for line in fleasion_platform_macos::outcome_lines(outcome) {
            let level = match line.level {
                fleasion_platform_macos::PatchLogLevel::Info => LogLevel::Info,
                fleasion_platform_macos::PatchLogLevel::Warn => LogLevel::Warn,
                fleasion_platform_macos::PatchLogLevel::Error => LogLevel::Error,
            };
            self.push_log(level, format!("{}.", line.text));
        }
    }

    /// Record the trust state Roblox will see, before it starts.
    ///
    /// Every startup settings file the patch pass wrote is re-read for
    /// `DFFlagHttpUseEmbeddedCaCerts`, and every `ssl/cacert.pem` the Player
    /// might read is checked for the proxy CA fingerprint, so the next launch
    /// log shows whether trust was in place before the first settings fetch
    #[cfg(target_os = "macos")]
    fn log_launch_trust_record(&mut self) {
        let patcher = match self.launch_trust_patcher() {
            Ok(patcher) => patcher,
            Err(error) => {
                self.push_log(
                    LogLevel::Warn,
                    format!("Pre-launch trust record unavailable, {error}"),
                );
                return;
            }
        };
        let record = fleasion_platform_macos::launch_diagnostics::record(&patcher);
        let level = if record.complete() {
            LogLevel::Info
        } else {
            LogLevel::Warn
        };
        for line in record.lines() {
            self.push_log(level, line);
        }
    }

    /// Patcher for the pre-launch checks: the watcher's, or a fresh one
    #[cfg(target_os = "macos")]
    fn launch_trust_patcher(&self) -> Result<Arc<RobloxPatcher>, String> {
        if let Some(state) = self.roblox_ca_watcher.as_ref() {
            return Ok(Arc::clone(&state.patcher));
        }
        CertificateAuthority::ensure_default()
            .map(|ca| Arc::new(RobloxPatcher::new(ca.certificate_pem().to_owned())))
            .map_err(|error| format!("the proxy CA is unavailable: {error}"))
    }

    /// Watch the startup settings while this launch starts.
    ///
    /// AppleBlox deletes and recreates `Contents/MacOS/ClientSettings` just
    /// before it starts Roblox, so the flag file the launch pass wrote can be
    /// gone by the time the Player reads it. Python's `MacBootstrapperBridge`
    /// polls for 25 ms changes during the launch window; this is that guard.
    #[cfg(target_os = "macos")]
    fn start_launch_settings_guard(&mut self) {
        let patcher = match self.launch_trust_patcher() {
            Ok(patcher) => patcher,
            Err(error) => {
                self.push_log(
                    LogLevel::Warn,
                    format!("The launch settings guard could not load the proxy CA, {error}"),
                );
                return;
            }
        };
        self.launch_settings_guard =
            Some(fleasion_platform_macos::LaunchSettingsGuard::start(patcher));
    }

    /// Launch the Player through the Env Proxy (`open --env … -a <bundle>`).
    ///
    /// Python never execs `Contents/MacOS/RobloxPlayer` itself: LaunchServices
    /// delivers a `roblox-player:` URI as an `application:openURLs:` Apple
    /// Event, and `open --env` carries the nine proxy variables into that
    /// normal bundle launch. `EnvProxyLauncher` also patches the bundle's CA,
    /// terminates the old Player, claims the 45 s relaunch window, waits for
    /// the process and repairs an unhealthy `cacert.pem` up to twice.
    #[cfg(target_os = "macos")]
    fn launch_roblox_via_env_proxy(
        &mut self,
        ctx: &egui::Context,
        link: Option<&str>,
        override_self_test: bool,
    ) {
        if !self.proxy_features_enabled {
            self.report_integration_failure(
                "Launch Roblox failed",
                "Start the proxy before launching Roblox.".to_owned(),
            );
            return;
        }
        let ProxyStatus::Running { addr } = self.status else {
            self.report_integration_failure(
                "Launch Roblox failed",
                "The proxy is not listening yet; start it before launching Roblox.".to_owned(),
            );
            return;
        };
        if override_self_test {
            let reason = self
                .ca_self_test_failure
                .clone()
                .unwrap_or_else(|| "the CA self-test did not pass".to_owned());
            self.push_log(
                LogLevel::Warn,
                format!(
                    "User overrode the failed Roblox CA self-test ({reason}); launching Roblox anyway."
                ),
            );
            self.ca_self_test_failure = None;
        } else if !self.run_ca_self_test(addr) {
            return;
        }
        self.start_launch_settings_guard();
        let ca = match CertificateAuthority::ensure_default() {
            Ok(ca) => ca,
            Err(error) => {
                self.report_integration_failure(
                    "Launch Roblox failed",
                    format!("The proxy CA is unavailable: {error}"),
                );
                return;
            }
        };
        let launcher = Arc::new(fleasion_platform_macos::EnvProxyLauncher::new(
            Arc::new(fleasion_platform_macos::SystemBackend),
            Arc::new(RobloxPatcher::new(ca.certificate_pem().to_owned())),
            fleasion_platform_macos::default_env_proxy_url(),
        ));
        self.push_log(
            LogLevel::Info,
            format!(
                "Launch Roblox: open --env … -a <Roblox.app>{}",
                if link.is_some() { " <uri>" } else { "" }
            ),
        );
        self.launching_roblox = true;
        let sender = self.events_tx.clone();
        let repaint = ctx.clone();
        let target = link.map(str::to_owned);
        let spawned = std::thread::Builder::new()
            .name("fleasion-roblox-launch".to_owned())
            .spawn(move || {
                let outcome = match target.as_deref() {
                    Some(uri) => launcher
                        .handle_uri_launch(uri)
                        .map(|outcome| uri_launch_outcome(&outcome)),
                    None => launcher
                        .launch(None)
                        .map(|outcome| env_proxy_launch_outcome(&outcome)),
                };
                let outcome = outcome.unwrap_or_else(|error| crate::events::RobloxLaunchOutcome {
                    pid: None,
                    messages: Vec::new(),
                    error: Some(error.to_string()),
                });
                let _ = sender.send(AppEvent::RobloxLaunchFinished(outcome));
                repaint.request_repaint();
            });
        if let Err(error) = spawned {
            self.launching_roblox = false;
            self.report_integration_failure(
                "Launch Roblox failed",
                format!("The launch worker could not start: {error}"),
            );
        }
    }

    fn launch_roblox(&mut self, ctx: &egui::Context, link: Option<&str>) {
        self.launch_roblox_with(ctx, link, false);
    }

    /// Launch even though the CA self-test failed: the user's override
    #[cfg(target_os = "macos")]
    fn launch_roblox_anyway(&mut self, ctx: &egui::Context, link: Option<&str>) {
        self.launch_roblox_with(ctx, link, true);
    }

    fn launch_roblox_with(
        &mut self,
        ctx: &egui::Context,
        link: Option<&str>,
        override_self_test: bool,
    ) {
        if self.launching_roblox {
            self.push_log(LogLevel::Info, "A Roblox launch is already in progress.");
            return;
        }

        #[cfg(target_os = "macos")]
        {
            self.log_launch_trust_record();
            let system_proxy = self.settings.proxy_mode() == "system_proxy";
            if system_proxy && self.system_proxy_session.is_none() {
                self.report_integration_failure(
                    "Launch Roblox failed",
                    "System Proxy is not active. Start the proxy before launching Roblox."
                        .to_owned(),
                );
                return;
            }
            if !system_proxy {
                self.launch_roblox_via_env_proxy(ctx, link, override_self_test);
                return;
            }
            // System Proxy needs no environment: macOS already points Roblox at
            // the listener, so the bundle is opened without the nine variables.
            let request =
                match fleasion_platform_macos::RobloxLaunchRequest::for_link_without_proxy(link) {
                    Ok(request) => request,
                    Err(error) => {
                        self.report_integration_failure("Launch Roblox failed", error.to_string());
                        return;
                    }
                };

            self.push_log(
                LogLevel::Info,
                format!("Launch Roblox binary: {}", request.binary().display()),
            );
            let arguments = request.redacted_arguments();
            self.push_log(
                LogLevel::Info,
                if arguments.is_empty() {
                    "Launch Roblox arguments: (none)".to_owned()
                } else {
                    format!("Launch Roblox arguments: {}", arguments.join(" "))
                },
            );
            if request.environment().is_empty() {
                self.push_log(LogLevel::Info, "Launch Roblox environment: (none)");
            } else {
                for (name, value) in request.environment() {
                    self.push_log(
                        LogLevel::Info,
                        format!("Launch Roblox environment: {name}={value}"),
                    );
                }
            }

            self.launching_roblox = true;
            let sender = self.events_tx.clone();
            let repaint = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("fleasion-roblox-launch".to_owned())
                .spawn(move || {
                    let outcome = match request.launch() {
                        Ok(report) => {
                            let mut messages = Vec::new();
                            if report.cleanup.graceful.is_empty() {
                                messages.push(
                                    "No running RobloxPlayer, RobloxMenuBar or RobloxCrashHandler process was found."
                                        .to_owned(),
                                );
                            } else {
                                for process in &report.cleanup.graceful {
                                    messages.push(format!(
                                        "Asked {process} to quit with SIGTERM."
                                    ));
                                }
                                for process in &report.cleanup.forced {
                                    messages.push(format!(
                                        "Killed {process} with SIGKILL after it did not exit."
                                    ));
                                }
                            }
                            messages.push(format!(
                                "Launched RobloxPlayer directly (pid {}).",
                                report.pid
                            ));
                            crate::events::RobloxLaunchOutcome {
                                pid: Some(report.pid),
                                messages,
                                error: None,
                            }
                        }
                        Err(error) => crate::events::RobloxLaunchOutcome {
                            pid: None,
                            messages: Vec::new(),
                            error: Some(error.to_string()),
                        },
                    };
                    let _ = sender.send(AppEvent::RobloxLaunchFinished(outcome));
                    repaint.request_repaint();
                });
            if let Err(error) = spawned {
                self.launching_roblox = false;
                self.report_integration_failure(
                    "Could not start the Roblox launcher",
                    error.to_string(),
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (ctx, link, override_self_test);
            self.push_log(
                LogLevel::Warn,
                "Direct Roblox launch is available in the macOS build.",
            );
        }
    }

    fn startup(&mut self, ctx: &egui::Context) {
        log_ca_audit();
        let configs = self
            .replacer
            .as_mut()
            .map(ReplacerState::config_states)
            .unwrap_or_default();
        match TrayUi::new(&self.settings, &configs) {
            Ok(mut tray) => {
                tray.sync_settings(&self.settings);
                tray.set_proxy_running(self.status.is_active());
                self.tray = Some(tray);
                self.push_log(LogLevel::Info, "Menu-bar icon ready.");
            }
            Err(error) => {
                self.push_log(
                    LogLevel::Error,
                    format!("Could not create the menu-bar icon: {error}"),
                );
                self.tray_error = Some(error);
            }
        }
        self.hotkeys.sync(&self.settings);
        self.log_hotkey_problems();

        if self.settings.run_on_boot() {
            if let Err(error) = integration::sync_autostart(true, self.settings.proxy_mode()) {
                self.report_integration_failure("Run on boot failed", error);
            } else {
                self.push_log(LogLevel::Info, "Run-on-boot LaunchAgent is in sync.");
            }
        }
        if self.settings.desktop_integration() {
            if let Err(error) = integration::sync_desktop_integration(true) {
                self.report_integration_failure("Desktop integration failed", error);
            }
        }
        self.apply_always_on_top(ctx);
        self.start_update_check(ctx);

        if self.start_hidden || !self.settings.open_dashboard_on_launch() {
            if self.tray.is_some() {
                self.hide_dashboard(ctx);
                self.push_log(
                    LogLevel::Info,
                    "Started without opening the dashboard; use the menu-bar icon to show it.",
                );
            } else {
                self.push_log(
                    LogLevel::Warn,
                    "Dashboard left visible because the menu-bar icon is unavailable.",
                );
            }
        }
    }

    fn is_active(&self) -> bool {
        self.status.is_active()
    }

    fn show_dashboard(&mut self, ctx: &egui::Context) {
        if !self.window_visible {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.window_visible = true;
    }

    fn hide_dashboard(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.window_visible = false;
    }

    fn toggle_dashboard(&mut self, ctx: &egui::Context) {
        if self.window_visible {
            self.hide_dashboard(ctx);
        } else {
            self.show_dashboard(ctx);
        }
    }

    fn apply_always_on_top(&self, ctx: &egui::Context) {
        let level = if self.settings.always_on_top() {
            egui::WindowLevel::AlwaysOnTop
        } else {
            egui::WindowLevel::Normal
        };
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(level));
    }

    fn sync_tray_settings(&self) {
        if let Some(tray) = &self.tray {
            tray.sync_settings(&self.settings);
        }
    }

    fn sync_tray_configs(&mut self) {
        let configs = self
            .replacer
            .as_mut()
            .map(ReplacerState::config_states)
            .unwrap_or_default();
        if let Some(tray) = &self.tray {
            tray.sync_configs(&configs);
        }
    }

    fn report_integration_failure(&mut self, title: &str, detail: String) {
        self.push_log(LogLevel::Error, format!("{title}: {detail}"));
        self.integration_error = Some((title.to_owned(), detail));
        self.show_dashboard_now = true;
    }

    fn start_update_check(&mut self, ctx: &egui::Context) {
        if self.update_checking {
            self.push_log(LogLevel::Info, "An update check is already running.");
            return;
        }
        self.update_checking = true;
        if integration::start_update_check(self.events_tx.clone(), ctx.clone()) {
            self.push_log(LogLevel::Info, "Checking GitHub for a newer release.");
        } else {
            self.update_checking = false;
            self.push_log(LogLevel::Warn, "The update check could not be started.");
        }
    }

    fn log_hotkey_problems(&mut self) {
        let conflicts = self.hotkeys.conflicts().to_vec();
        for conflict in conflicts {
            self.push_log(LogLevel::Warn, format!("Hotkey conflict: {conflict}."));
        }
        if let Some(error) = self.hotkeys.last_error() {
            let error = error.to_owned();
            self.push_log(LogLevel::Error, format!("Global hotkeys: {error}"));
        }
    }

    fn poll_hotkey_capture(&mut self, ctx: &egui::Context) {
        let Some(target) = self.capturing_hotkey.clone() else {
            return;
        };
        let mut captured = None;
        ctx.input(|input| {
            for event in &input.events {
                if let egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } = event
                {
                    if *key == egui::Key::Escape {
                        captured = Some(None);
                        break;
                    }
                    if let Some(code) = hotkeys::egui_key_code(*key) {
                        let mask = hotkeys::modifiers_mask(modifiers);
                        captured = Some(HotkeyBinding::new(code, mask));
                        break;
                    }
                }
            }
        });
        let Some(captured) = captured else {
            return;
        };
        self.capturing_hotkey = None;
        match captured {
            Some(binding) => {
                match hotkeys::set_binding(&mut self.settings, &target, Some(&binding)) {
                    Ok(()) => self.push_log(
                        LogLevel::Info,
                        format!(
                            "Bound {} {} to {}.",
                            target.kind(),
                            target.name(),
                            binding.label()
                        ),
                    ),
                    Err(error) => self.report_integration_failure("Hotkey not saved", error),
                }
            }
            None => self.push_log(LogLevel::Info, "Hotkey capture cancelled."),
        }
        self.hotkeys.sync(&self.settings);
        self.log_hotkey_problems();
    }

    fn handle_app_event(&mut self, ctx: &egui::Context, event: AppEvent) {
        match event {
            AppEvent::TrayLeftClick => self.toggle_dashboard(ctx),
            AppEvent::TrayMenu(id) => {
                let Some(action) = self.tray.as_ref().and_then(|tray| tray.action_for(&id)) else {
                    return;
                };
                self.handle_tray_action(ctx, action);
            }
            AppEvent::Hotkey(id) => {
                let Some(target) = self.hotkeys.target(id).cloned() else {
                    return;
                };
                match hotkeys::apply_target(&mut self.settings, &target) {
                    Ok(message) => self.push_log(LogLevel::Info, message),
                    Err(error) => {
                        self.push_log(LogLevel::Warn, format!("Hotkey {}: {error}", target.key()))
                    }
                }
            }
            AppEvent::UpdateAvailable(notice) => {
                self.update = Some(notice);
                self.show_dashboard_now = true;
            }
            AppEvent::UpdateChecked => {
                self.update_checking = false;
            }
            AppEvent::CacheCleared { messages } => {
                self.cache_clearing = false;
                for message in messages {
                    let level = if message.starts_with("Failed")
                        || message.contains("aborted")
                        || message.contains("timed out")
                    {
                        LogLevel::Warn
                    } else {
                        LogLevel::Info
                    };
                    self.push_log(level, message);
                }
            }
            AppEvent::RobloxLaunchFinished(outcome) => {
                self.launching_roblox = false;
                for message in outcome.messages {
                    self.push_log(LogLevel::Info, message);
                }
                if let Some(error) = outcome.error {
                    self.report_integration_failure("Launch Roblox failed", error);
                }
            }
            AppEvent::ProxyTestFinished { success, message } => {
                self.proxy_testing = false;
                self.push_log(
                    if success {
                        LogLevel::Info
                    } else {
                        LogLevel::Error
                    },
                    message,
                );
            }
            #[cfg(target_os = "macos")]
            AppEvent::CaSelfTestFinished(result) => self.handle_ca_self_test_finished(result),
            #[cfg(target_os = "macos")]
            AppEvent::CertificatesResetFinished(result) => {
                self.handle_certificates_reset_finished(result);
            }
            AppEvent::RestoreEverythingFinished { messages, error } => {
                self.restoring_everything = false;
                for message in messages {
                    self.push_log(LogLevel::Info, message);
                }
                self.roblox_status = RobloxStatus::default();
                self.asset_traffic_seen = false;
                if let Some(error) = error {
                    self.report_integration_failure("Restore everything failed", error);
                }
            }
        }
    }

    fn clear_roblox_cache(&mut self, ctx: &egui::Context) {
        if self.cache_clearing {
            self.push_log(LogLevel::Info, "Cache deletion is already running.");
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.cache_clearing = true;
            let sender = self.events_tx.clone();
            let repaint = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("fleasion-cache-clear".to_owned())
                .spawn(move || {
                    let messages = fleasion_platform_macos::delete_cache();
                    let _ = sender.send(AppEvent::CacheCleared { messages });
                    repaint.request_repaint();
                });
            if let Err(error) = spawned {
                self.cache_clearing = false;
                self.report_integration_failure(
                    "Could not start cache deletion",
                    error.to_string(),
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ctx;
            self.push_log(
                LogLevel::Warn,
                "Roblox cache deletion is available in the macOS build.",
            );
        }
    }

    fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction) {
        match action {
            TrayAction::ToggleDashboard => self.toggle_dashboard(ctx),
            TrayAction::LaunchRoblox => {
                let link = self.take_launch_link();
                self.launch_roblox(ctx, link.as_deref());
            }
            TrayAction::OpenConfigsFolder => {
                if let Err(error) = integration::open_folder(&fleasion_core::paths::configs_dir()) {
                    self.report_integration_failure("Could not open the configs folder", error);
                }
            }
            TrayAction::ToggleConfig(name) => {
                let result = self
                    .replacer
                    .as_mut()
                    .map(|replacer| replacer.toggle_config(&name));
                match result {
                    Some(Ok(enabled)) => {
                        self.push_log(
                            LogLevel::Info,
                            format!(
                                "Config {name} {}.",
                                if enabled { "enabled" } else { "disabled" }
                            ),
                        );
                        self.sync_tray_configs();
                    }
                    Some(Err(error)) => self.push_log(
                        LogLevel::Error,
                        format!("Could not toggle config {name}: {error}"),
                    ),
                    None => {}
                }
            }
            TrayAction::ConfirmClearCache => {
                self.confirm_clear_cache = true;
                self.show_dashboard(ctx);
            }
            TrayAction::ShowLogs => self.show_dashboard(ctx),
            TrayAction::OpenLogsFolder => {
                if let Err(error) = integration::open_folder(&fleasion_core::paths::logs_dir()) {
                    self.report_integration_failure("Could not open the log folder", error);
                }
            }
            TrayAction::About => {
                self.show_about = true;
                self.show_dashboard(ctx);
            }
            TrayAction::CheckUpdates => self.start_update_check(ctx),
            TrayAction::CopyDiscord => {
                ctx.copy_text(tray::DISCORD_INVITE.to_owned());
                self.push_log(
                    LogLevel::Info,
                    format!("Copied {} to the clipboard.", tray::DISCORD_INVITE),
                );
            }
            TrayAction::Donate => {
                if let Err(error) = integration::open_url(tray::DONATE_URL) {
                    self.report_integration_failure("Could not open the donation page", error);
                }
            }
            TrayAction::OpenSettings => {
                self.tab = DashboardTab::Settings;
                self.show_dashboard(ctx);
            }
            TrayAction::SetRunOnBoot(enabled) => self.set_run_on_boot(enabled),
            TrayAction::SetDesktopIntegration(enabled) => self.set_desktop_integration(enabled),
            TrayAction::SetCloseToTray(enabled) => match self.settings.set_close_to_tray(enabled) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        format!(
                            "Close to tray {}.",
                            if enabled { "enabled" } else { "disabled" }
                        ),
                    );
                    self.sync_tray_settings();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            },
            TrayAction::SetAlwaysOnTop(enabled) => match self.settings.set_always_on_top(enabled) {
                Ok(()) => {
                    self.apply_always_on_top(ctx);
                    self.sync_tray_settings();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            },
            TrayAction::SetOpenDashboardOnLaunch(enabled) => {
                match self.settings.set_open_dashboard_on_launch(enabled) {
                    Ok(()) => self.sync_tray_settings(),
                    Err(error) => {
                        self.report_integration_failure("Settings not saved", error.to_string())
                    }
                }
            }
            TrayAction::Exit => {
                self.quitting = true;
                if let Err(error) = self.restore_system_proxy("exit") {
                    self.push_log(
                        LogLevel::Error,
                        format!("System Proxy settings could not be restored: {error}"),
                    );
                }
                if let Some(tray) = &self.tray {
                    tray.hide();
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn set_run_on_boot(&mut self, enabled: bool) {
        match integration::sync_autostart(enabled, self.settings.proxy_mode()) {
            Ok(()) => match self.settings.set_run_on_boot(enabled) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        format!(
                            "Run on boot {}.",
                            if enabled { "enabled" } else { "disabled" }
                        ),
                    );
                    self.sync_tray_settings();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            },
            Err(error) => self.report_integration_failure("Run on boot failed", error),
        }
    }

    fn set_desktop_integration(&mut self, enabled: bool) {
        match integration::sync_desktop_integration(enabled) {
            Ok(()) => match self.settings.set_desktop_integration(enabled) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        format!(
                            "Desktop integration {}.",
                            if enabled { "enabled" } else { "disabled" }
                        ),
                    );
                    self.sync_tray_settings();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            },
            Err(error) => self.report_integration_failure("Desktop integration failed", error),
        }
    }

    fn handle_event(&mut self, event: ProxyEvent) {
        let level = match &event {
            ProxyEvent::Failed { .. } | ProxyEvent::Traffic { error: true, .. } => LogLevel::Error,
            _ => LogLevel::Info,
        };
        self.push_log(level, event.log_message());
        match event {
            ProxyEvent::Starting { .. } => {
                self.status = ProxyStatus::Starting;
                self.proxy_features_enabled = true;
                self.asset_traffic_seen = false;
            }
            ProxyEvent::Running { addr } => {
                let was_stopping = self.status == ProxyStatus::Stopping;
                self.status = ProxyStatus::Running { addr };
                self.failure = None;
                self.proxy_features_enabled = true;
                fleasion_core::flog!(info, Proxy, "Listener is up on {addr}");
                log_ca_audit();
                self.start_roblox_ca_watcher();
                self.ensure_login_keychain_trust();
                if matches!(self.status, ProxyStatus::Running { .. }) {
                    self.start_ca_self_test(addr);
                }
                if !was_stopping {
                    self.apply_system_proxy(addr.port());
                }
            }
            ProxyEvent::Stopping => {
                self.status = ProxyStatus::Stopping;
                self.stop_roblox_ca_watcher();
            }
            ProxyEvent::Stopped => {
                self.status = if self.failure.is_some() {
                    ProxyStatus::Failed
                } else {
                    ProxyStatus::Stopped
                };
                self.proxy_features_enabled = false;
                self.asset_traffic_seen = false;
                self.stop_roblox_ca_watcher();
            }
            ProxyEvent::Traffic { .. } => {}
            ProxyEvent::AssetTraffic => {
                self.asset_traffic_seen = true;
            }
            ProxyEvent::Failed { summary, detail } => {
                if let Err(error) = self.restore_system_proxy("proxy failure") {
                    self.push_log(
                        LogLevel::Error,
                        format!("System Proxy settings could not be restored: {error}"),
                    );
                }
                self.status = ProxyStatus::Failed;
                self.proxy_features_enabled = false;
                self.asset_traffic_seen = false;
                self.failure = Some(ProxyFailure { summary, detail });
                self.stop_roblox_ca_watcher();
            }
        }
    }

    /// Fixed top bar: name on the left; status pill, Launch, Start/Stop and the
    /// settings gear on the right.
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            ui.label(
                RichText::new(crate::window_title())
                    .strong()
                    .size(theme::TITLE_SIZE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if ui
                    .add(egui::Button::new(RichText::new("⚙").size(15.0)).frame(false))
                    .on_hover_text("Open the Settings tab")
                    .clicked()
                {
                    self.tab = DashboardTab::Settings;
                }
                let stopping = self.status.can_stop();
                let (label, fill) = if stopping {
                    ("Stop", theme::DANGER_FILL)
                } else {
                    ("Start", theme::START_FILL)
                };
                let toggle = egui::Button::new(RichText::new(label).color(Color32::WHITE))
                    .fill(fill)
                    .min_size(egui::vec2(78.0, 28.0))
                    .corner_radius(6);
                if ui
                    .add_enabled(self.status.can_start() || stopping, toggle)
                    .on_hover_text(if stopping {
                        "Stop the proxy and restore the system settings"
                    } else {
                        "Start the local proxy"
                    })
                    .clicked()
                {
                    if stopping {
                        self.stop_proxy();
                    } else {
                        self.start_proxy();
                    }
                }
                let launch_label = if self.launching_roblox {
                    "Launching…"
                } else {
                    "Launch Roblox"
                };
                let launch = theme::primary_button(launch_label).min_size(egui::vec2(126.0, 28.0));
                if ui
                    .add_enabled(!self.launching_roblox, launch)
                    .on_hover_text("Launch Roblox through the Fleasion proxy")
                    .clicked()
                {
                    let link = self.take_launch_link();
                    self.launch_roblox(ui.ctx(), link.as_deref());
                }
                let (text, fill, text_color) = self.status_pill();
                theme::pill(ui, fill, |ui| {
                    ui.label(RichText::new(text).strong().color(text_color));
                });
            });
        });
    }

    /// Text and colours of the top-bar status pill.
    fn status_pill(&self) -> (String, Color32, Color32) {
        match self.status {
            ProxyStatus::Stopped => ("Stopped".to_owned(), theme::MUTED_BG, theme::MUTED_TEXT),
            ProxyStatus::Starting => (
                "Starting".to_owned(),
                theme::WARNING_BG,
                theme::WARNING_TEXT,
            ),
            ProxyStatus::Stopping => (
                "Stopping".to_owned(),
                theme::WARNING_BG,
                theme::WARNING_TEXT,
            ),
            ProxyStatus::Running { .. } => {
                ("Running".to_owned(), theme::SUCCESS_BG, theme::SUCCESS_TEXT)
            }
            ProxyStatus::Failed => ("Error".to_owned(), theme::ERROR_BG, theme::ERROR_TEXT),
        }
    }

    /// Tab strip with one flat button per tab and the compact certificate-check
    /// summary on the right.
    ///
    /// The summary drops to its own line when the strip plus the summary would not
    /// fit the window, so nothing is cut off at the 860pt minimum width; the panel
    /// sizes itself to whichever of the two layouts it drew.
    /// The strip row: the tabs, then the certificate summary.
    ///
    /// It wraps rather than measures ahead of time: at the 860 px minimum the
    /// summary moves onto a second line and the panel grows to hold it, instead
    /// of the summary being placed past the right edge and clipped. Measuring
    /// the labels before the panel existed got that wrong at 1024 px, where the
    /// estimate said one line fitted but the drawn row did not.
    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.set_min_height(TAB_BUTTON_HEIGHT);
            self.tab_buttons(ui);
            #[cfg(target_os = "macos")]
            {
                ui.add_space(16.0);
                self.certificate_checks(ui);
            }
        });
    }

    /// The tab buttons themselves: Fusion's flat plates, with the accent marking
    /// the open tab along its bottom edge.
    fn tab_buttons(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().button_padding = egui::vec2(TAB_BUTTON_PADDING_X, 4.0);
        for tab in DashboardTab::all() {
            let selected = self.tab == tab;
            let text =
                RichText::new(tab.label()).color(if selected { theme::TEXT } else { theme::MUTED });
            let stroke = if selected {
                egui::Stroke::new(2.0_f32, theme::ACCENT)
            } else {
                egui::Stroke::NONE
            };
            let button = egui::Button::new(text)
                .fill(if selected {
                    theme::BUTTON_FILL
                } else {
                    egui::Color32::TRANSPARENT
                })
                .stroke(stroke)
                .corner_radius(egui::CornerRadius {
                    nw: theme::BUTTON_RADIUS,
                    ne: theme::BUTTON_RADIUS,
                    sw: 0,
                    se: 0,
                })
                .min_size(egui::vec2(0.0, TAB_BUTTON_HEIGHT));
            if ui.add(button).clicked() {
                self.tab = tab;
            }
        }
    }

    /// Compact certificate-check line: `8/8 hosts OK` or `2 failed`.
    ///
    /// Clicking it opens the full host table; nothing here runs a check. The
    /// summary only exists on macOS, where the checks run, so the whole line is
    /// compiled only there.
    #[cfg(target_os = "macos")]
    fn certificate_checks(&mut self, ui: &mut egui::Ui) {
        let Some(report) = self.ca_self_test.as_ref() else {
            ui.label(RichText::new("Certificate checks: not run").weak());
            return;
        };
        let total = report.hosts.len();
        let failed = report.hosts.iter().filter(|check| check.failed()).count();
        let (text, fill, text_color) = if report.error.is_some() {
            (
                "Certificate checks: unavailable".to_owned(),
                theme::MUTED_BG,
                theme::MUTED_TEXT,
            )
        } else if failed == 0 {
            (
                format!("Certificate checks: {total}/{total} hosts OK"),
                theme::SUCCESS_BG,
                theme::SUCCESS_TEXT,
            )
        } else {
            (
                format!("Certificate checks: {failed} failed"),
                theme::ERROR_BG,
                theme::ERROR_TEXT,
            )
        };
        let response = theme::pill(ui, fill, |ui| {
            ui.label(RichText::new(text).color(text_color).strong());
        })
        .response
        .interact(egui::Sense::click());
        if response
            .on_hover_text("Open the full per-host certificate table")
            .clicked()
        {
            self.ca_checks_open = !self.ca_checks_open;
        }
    }

    /// The full certificate table, in its own window while open.
    fn ca_checks_window(&mut self, ctx: &egui::Context) {
        if !self.ca_checks_open {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let Some(report) = self.ca_self_test.clone() else {
                self.ca_checks_open = false;
                return;
            };
            let mut open = self.ca_checks_open;
            egui::Window::new("Certificate checks")
                .open(&mut open)
                .default_size([660.0, 400.0])
                .resizable(true)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| Self::ca_checks_table(ui, &report));
                });
            self.ca_checks_open = open;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ctx;
            self.ca_checks_open = false;
        }
    }

    fn failure_banner(&mut self, ui: &mut egui::Ui) {
        let Some(failure) = self.failure.clone() else {
            return;
        };
        egui::Frame::new()
            .fill(theme::ERROR_BG)
            .stroke(egui::Stroke::new(1.0_f32, theme::ERROR))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .corner_radius(6)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Proxy error: {}", failure.summary))
                            .strong()
                            .color(theme::ERROR_TEXT),
                    );
                });
                ui.label(
                    RichText::new(&failure.detail)
                        .monospace()
                        .color(theme::ERROR_TEXT),
                );
                if ui.button("Retry").clicked() {
                    if self.status.can_stop() {
                        self.stop_proxy();
                    } else {
                        self.start_proxy();
                    }
                }
            });
        ui.add_space(4.0);
    }

    /// Full per-host certificate table for the detail window.
    ///
    /// Every host keeps its per-client verdict and the client's own error text.
    #[cfg(target_os = "macos")]
    fn ca_checks_table(ui: &mut egui::Ui, report: &fleasion_platform_macos::CaSelfTest) {
        let pass_color = theme::SUCCESS;
        let fail_color = theme::ERROR;
        let skip_color = theme::MUTED;

        ui.horizontal(|ui| {
            let fingerprint = report
                .ca_fingerprint
                .as_deref()
                .map(|value| format!("{}…", &value[..value.len().min(16)]))
                .unwrap_or_else(|| "unreadable".to_owned());
            ui.label(RichText::new("Proxy CA").strong());
            ui.label(RichText::new(fingerprint).monospace().weak());
        });
        ui.label(
            RichText::new(format!(
                "{} of {} ssl/cacert.pem bundle(s) hold the proxy CA. Every intercepted host is \
                 checked with rustls, /usr/bin/openssl and /usr/bin/curl through the proxy.",
                report.matched,
                report.matched + report.mismatched
            ))
            .weak(),
        );
        egui::ScrollArea::horizontal()
            .id_salt("ca_self_test_scroll")
            .show(ui, |ui| {
                let widths = theme::table_header(
                    ui,
                    "ca_self_test_grid",
                    &["Host", "rustls", "openssl", "curl"],
                    &[220.0, 170.0, 170.0, 170.0],
                );
                for (position, check) in report.hosts.iter().enumerate() {
                    theme::table_row(ui, &widths, position % 2 == 1, false, |ui, widths| {
                        theme::cell(ui, widths[0], |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&check.host).monospace()).truncate(),
                            );
                        });
                        for (index, result) in [&check.rustls, &check.openssl, &check.curl]
                            .into_iter()
                            .enumerate()
                        {
                            let color = if result.passed() {
                                pass_color
                            } else if result.failed() {
                                fail_color
                            } else {
                                skip_color
                            };
                            // The client's own error text is shown under its
                            // verdict, not only on hover: it is what says which
                            // certificate was rejected and why.
                            theme::cell_wrapped(ui, widths[index + 1], |ui| {
                                ui.label(RichText::new(result.label()).monospace().color(color));
                                if let Some(detail) = result.detail() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(detail).small().color(color),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                        }
                    });
                }
            });
        ui.label(
            RichText::new(
                "Every host is checked by all three clients. Only clientsettings.roblox.com \
                 and clientsettingscdn.roblox.com block a launch; SKIP means the tool for that \
                 check is unavailable.",
            )
            .weak(),
        );
    }

    /// Failure card for a failed CA self-test, with the override button.
    ///
    /// A self-test that is wrong must never be able to stop Roblox from
    /// starting, so the user can always launch past it; the override is logged.
    #[cfg(target_os = "macos")]
    fn ca_failure_banner(&mut self, ui: &mut egui::Ui) {
        let Some(reason) = self.ca_self_test_failure.clone() else {
            return;
        };
        let mut launch_anyway = false;
        egui::Frame::new()
            .fill(theme::WARNING_BG)
            .stroke(egui::Stroke::new(1.0_f32, theme::WARNING))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .corner_radius(6)
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Roblox CA self-test failed")
                        .strong()
                        .color(theme::WARNING_TEXT),
                );
                ui.label(
                    RichText::new(&reason)
                        .monospace()
                        .color(theme::WARNING_TEXT),
                );
                ui.label(
                    RichText::new(
                        "Roblox would reject the proxy certificate on a settings host, so it would not \
                         start. The full openssl and curl output is in the log.",
                    )
                    .weak(),
                );
                if ui
                    .button("Launch anyway (likely TlsVerificationFail)")
                    .on_hover_text(
                        "Launch Roblox even though a settings host failed verification; Roblox is \
                         very likely to fail with TlsVerificationFail",
                    )
                    .clicked()
                {
                    launch_anyway = true;
                }
            });
        ui.add_space(4.0);
        if launch_anyway {
            let link = self.take_launch_link();
            self.launch_roblox_anyway(ui.ctx(), link.as_deref());
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn ca_failure_banner(&mut self, _ui: &mut egui::Ui) {}

    fn routing_mode_ui(&mut self, ui: &mut egui::Ui) {
        let running = self.status.is_active();
        #[cfg(target_os = "macos")]
        let running = running || self.system_proxy_session.is_some();
        let current = self.settings.proxy_mode();
        let mut selected = current.to_owned();
        ui.add_enabled_ui(!running, |ui| {
            ui.radio_value(&mut selected, "env".to_owned(), "Env Proxy (default)");
            ui.label(
                RichText::new(
                    "Changes no system network settings; only the Roblox launch gets the proxy variables.",
                )
                .weak(),
            );
            #[cfg(target_os = "macos")]
            ui.radio_value(&mut selected, "system_proxy".to_owned(), "System Proxy");
            #[cfg(target_os = "macos")]
            ui.label(
                RichText::new(
                    "Points every macOS network service at the listener and restores the saved settings on stop.",
                )
                .weak(),
            );
            #[cfg(not(target_os = "macos"))]
            ui.add_enabled(
                false,
                egui::RadioButton::new(false, "System Proxy (macOS only)"),
            );
        });
        if selected != current {
            self.set_proxy_mode(&selected);
        }
        if running {
            ui.label(RichText::new("Stop the proxy to change the routing mode.").weak());
        } else if self.settings.proxy_mode() == "system_proxy" {
            ui.label(
                RichText::new(
                    "System Proxy uses networksetup and is system-wide while active. macOS may \
                     require an administrator account, but never sudo. The original HTTP, HTTPS, \
                     SOCKS, PAC, discovery and bypass settings are saved and restored on stop, \
                     exit, crash, SIGINT and SIGTERM. Other apps that honor the system proxy will \
                     also use Fleasion's listener while it runs.",
                )
                .weak(),
            );
        } else {
            ui.label(
                RichText::new(
                    "Env Proxy changes no system network settings. Roblox is launched with the \
                     matching HTTP and HTTPS proxy environment variables.",
                )
                .weak(),
            );
        }
    }

    fn intercept_tls_version_ui(&mut self, ui: &mut egui::Ui) {
        let running = self.status.is_active();
        #[cfg(target_os = "macos")]
        let running = running || self.system_proxy_session.is_some();
        let current = self.settings.intercept_tls_version();
        let mut selected = current.to_owned();
        ui.add_enabled_ui(!running, |ui| {
            for (policy, hint) in [
                (
                    InterceptTlsVersion::Auto,
                    "Follows the version the client offers (TLS 1.2 or 1.3).",
                ),
                (
                    InterceptTlsVersion::Tls12Only,
                    "Caps the local handshake at TLS 1.2, like the Python proxy.",
                ),
                (InterceptTlsVersion::Tls13Only, "Offers TLS 1.3 only."),
            ] {
                ui.radio_value(&mut selected, policy.key().to_owned(), policy.label());
                ui.label(RichText::new(hint).weak());
            }
        });
        if selected != current {
            if let Err(error) = self.settings.set_intercept_tls_version(&selected) {
                self.push_log(
                    LogLevel::Warn,
                    format!("Could not save the intercept TLS version: {error}"),
                );
            }
        }
        if running {
            ui.label(RichText::new("Stop the proxy to change the TLS version.").weak());
        } else {
            ui.label(
                RichText::new(
                    "TLS 1.2 only matches the Python proxy, which caps the local handshake at \
                     1.2. ALPN is always http/1.1 and no session tickets are issued. A host that \
                     closes twice right after the handshake without sending a request is served \
                     with the other version from then on.",
                )
                .weak(),
            );
        }
    }

    fn starts_and_stops(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.status.can_start(),
                    theme::secondary_button("Start Proxy").min_size(egui::vec2(120.0, 28.0)),
                )
                .clicked()
            {
                self.start_proxy();
            }
            if ui
                .add_enabled(
                    self.status.can_stop(),
                    theme::secondary_button("Stop Proxy").min_size(egui::vec2(120.0, 28.0)),
                )
                .clicked()
            {
                self.stop_proxy();
            }
            ui.label(
                RichText::new(self.status.label())
                    .color(self.status.color())
                    .strong(),
            );
        });
    }

    /// The Proxy tab, in Python's order: routing, status, traffic, then the
    /// Rust-only groups, with the diagnostics last under "Troubleshooting".
    fn proxy_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading(DashboardTab::Proxy.label());
        ui.label(RichText::new("Everything Roblox sends through the Fleasion Env Proxy.").weak());
        // Measured from the pinned runtime archive: `bin/rosemary` is
        // LC_VERSION_MIN_MACOSX 10.12, but its bundled libMoltenVK is
        // LC_BUILD_VERSION minos 12.0, so the managed path needs 12.0.
        ui.label(
            RichText::new("Roblox interception through Rosemary requires macOS 12.0 or later.")
                .weak(),
        );
        theme::section(ui, "Routing", |ui| {
            self.routing_mode_ui(ui);
        });
        self.proxy_status_ui(ui);
        self.traffic_ui(ui);
        theme::section(ui, "Roblox", |ui| {
            self.roblox_card_ui(ui);
        });
        theme::section(ui, "Experiments", |ui| {
            self.experiments_ui(ui);
        });
        self.proxy_advanced_ui(ui);
        self.troubleshooting_ui(ui);
    }

    /// Python's status strip as a card: listener, routing, Roblox and hosts.
    fn proxy_status_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Proxy status", |ui| {
            egui::Grid::new("proxy_status_grid")
                .num_columns(2)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Status");
                    ui.label(self.status.label());
                    ui.end_row();

                    ui.label("Listener");
                    ui.label(match self.status {
                        ProxyStatus::Running { addr } => addr.to_string(),
                        _ => format!("127.0.0.1:{}", fleasion_proxy::ENV_PROXY_PORT),
                    });
                    ui.end_row();

                    ui.label("Routing mode");
                    ui.label(proxy_mode_label(self.settings.proxy_mode()));
                    ui.end_row();

                    ui.label("Roblox is using the proxy:");
                    ui.label(if self.roblox_is_using_proxy() {
                        "yes"
                    } else {
                        "no"
                    });
                    ui.end_row();

                    ui.label("Asset traffic reached proxy:");
                    ui.label(if self.asset_traffic_seen { "yes" } else { "no" });
                    ui.end_row();

                    ui.label("CA directory");
                    theme::path_label(ui, &proxy_ca_dir().display().to_string());
                    ui.end_row();

                    ui.label("Proxy features");
                    ui.label(if self.proxy_features_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    });
                    ui.end_row();
                });
            if self.roblox_status.running && !self.roblox_is_using_proxy() {
                ui.add_space(6.0);
                ui.colored_label(
                    theme::WARNING,
                    "Quit Roblox and use Launch Roblox in Fleasion.",
                );
            }
            ui.add_space(theme::SPACE);
            ui.label(RichText::new("Intercepted hosts").strong());
            ui.horizontal_wrapped(|ui| {
                for host in fleasion_proxy::INTERCEPTED_HOSTS {
                    ui.monospace(host);
                }
            });
        });
    }

    /// Python's traffic view: filter row, action row, table and previews.
    ///
    /// The proxy crate has the request log, but the listener does not feed it
    /// yet, so every control that needs live rows is drawn disabled with the
    /// reason rather than left out.
    fn traffic_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Traffic", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.traffic_filter)
                        .hint_text("Filter (APIs, method, status, etc.)")
                        .desired_width(210.0),
                )
                .on_hover_text("Filters the rows below by host, path, method or status");
                ui.add(
                    egui::TextEdit::singleline(&mut self.traffic_intercept)
                        .hint_text("Auto-intercept by API URL")
                        .desired_width(210.0),
                )
                .on_hover_text("Holds a matching request or response until Forward or Drop");
                ui.add(
                    egui::TextEdit::singleline(&mut self.traffic_highlight)
                        .hint_text("Highlight stuff")
                        .desired_width(180.0),
                )
                .on_hover_text("Tints rows whose host or path contains this text");
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled(
                    false,
                    egui::Checkbox::new(&mut self.traffic_enable, "Enable"),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(
                    false,
                    egui::Checkbox::new(&mut self.traffic_preserve, "Preserve"),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_space(theme::SPACE);
                ui.add_enabled(false, egui::Button::new("Clear"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(false, egui::Button::new("Auto replace"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(false, egui::Button::new("Forward \u{25BE}"))
                    .on_disabled_hover_text(
                        "Forward selected / Forward all: not available in this build",
                    );
                ui.add_enabled(false, egui::Button::new("Drop \u{25BE}"))
                    .on_disabled_hover_text(
                        "Drop selected / Drop all: not available in this build",
                    );
            });
            ui.add_space(theme::SPACE);
            egui::ScrollArea::horizontal()
                .id_salt("traffic_columns")
                .show(ui, |ui| {
                    theme::table_header(
                        ui,
                        "traffic_grid",
                        &[
                            "#", "Time", "Method", "Host", "Path", "Status", "Size", "ms",
                        ],
                        &[56.0, 96.0, 78.0, 200.0, 280.0, 72.0, 84.0, 72.0],
                    );
                });
            theme::empty_state(
                ui,
                "No traffic captured yet: the listener does not feed the request log in this build.",
            );
            ui.add_space(theme::SPACE);
            ui.columns(2, |columns| {
                Self::traffic_preview(
                    &mut columns[0],
                    "Request",
                    "Select a row to read the request that was sent.",
                );
                Self::traffic_preview(
                    &mut columns[1],
                    "Response",
                    "Select a row to read the response that came back.",
                );
            });
            ui.add_space(theme::SPACE);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(
                        "This tab may expose your Roblox session traffic. Only use it on your own account.",
                    )
                    .color(theme::WARNING),
                );
                if ui
                    .button("Clear Cache\u{2026}")
                    .on_hover_text(
                        "Close Roblox and delete its storage and Fleasion's converted-object cache",
                    )
                    .clicked()
                {
                    self.confirm_clear_cache = true;
                }
            });
        });
    }

    /// One read-only preview pane in the traffic card.
    fn traffic_preview(ui: &mut egui::Ui, title: &str, hint: &str) {
        ui.label(RichText::new(title).strong());
        egui::Frame::new()
            .fill(theme::TABLE_HEADER)
            .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
            .corner_radius(theme::RADIUS)
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.set_min_height(96.0);
                ui.add(egui::Label::new(RichText::new(hint).monospace().weak()).wrap());
            });
    }

    /// Rust-only controls that change Roblox's trust store or our certificates.
    fn troubleshooting_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Troubleshooting", |ui| {
            ui.label(RichText::new("Intercept TLS version").strong());
            self.intercept_tls_version_ui(ui);
            ui.separator();
            self.certificates_ui(ui);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button("Open certificate checks")
                    .on_hover_text("The same per-host table the top-bar badge opens")
                    .clicked()
                {
                    self.ca_checks_open = true;
                }
                ui.label(
                    RichText::new(
                        "These actions change Roblox's trust store and Fleasion's certificates; normal proxying does not need them.",
                    )
                    .weak(),
                );
            });
        });
    }

    /// Start/Stop, the launch link and the last failure detail.
    fn proxy_advanced_ui(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Advanced")
            .default_open(false)
            .show(ui, |ui| {
                theme::card(ui, |ui| {
                    self.starts_and_stops(ui);
                    ui.add_space(theme::SPACE);
                    ui.horizontal(|ui| {
                        ui.label("Roblox link");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.launch_link)
                                .hint_text("roblox:… or roblox-player:… (optional)")
                                .desired_width(460.0),
                        );
                    });
                    ui.label(
                        RichText::new(
                            "Launch Roblox uses this link when present; the field is cleared after a launch.",
                        )
                        .weak(),
                    );
                    if let Some(failure) = &self.failure {
                        ui.add_space(theme::SPACE);
                        egui::Frame::new()
                            .fill(theme::ERROR_BG)
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .corner_radius(theme::RADIUS)
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&failure.summary)
                                        .strong()
                                        .color(theme::ERROR_TEXT),
                                );
                                ui.label(RichText::new(&failure.detail).monospace());
                            });
                    }
                });
            });
    }

    /// Certificate actions and the short proxy/certificate status line.
    fn certificates_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            #[cfg(target_os = "macos")]
            {
                if ui
                    .add_enabled(
                        !self.certificates_resetting,
                        theme::secondary_button(if self.certificates_resetting {
                            "Resetting certificates…"
                        } else {
                            "Reset certificates"
                        }),
                    )
                    .on_hover_text(
                        "Removes every Fleasion CA from the login keychain and every cacert.pem, \
                         deletes the cached leaf certificates, then mints a fresh CA, re-installs \
                         it everywhere and re-runs the self-tests.",
                    )
                    .clicked()
                {
                    self.reset_certificates();
                }
            }
            if ui
                .add_enabled(
                    !self.restoring_everything,
                    theme::danger_button(if self.restoring_everything {
                        "Restoring…"
                    } else {
                        "Restore everything"
                    }),
                )
                .on_hover_text(
                    "Puts every Roblox file and setting Fleasion changed back the way it was.",
                )
                .clicked()
            {
                self.confirm_restore_everything = true;
            }
            let can_test =
                matches!(self.status, ProxyStatus::Running { .. }) && !self.proxy_testing;
            if ui
                .add_enabled(
                    can_test,
                    theme::primary_button(if self.proxy_testing {
                        "Testing…"
                    } else {
                        "Test proxy"
                    }),
                )
                .on_hover_text(
                    "Fetches the intercepted hosts through the local listener and reports each result.",
                )
                .clicked()
            {
                self.test_proxy(ui.ctx());
            }
        });
        ui.add_space(theme::SPACE);
        ui.label(
            RichText::new(self.status.label())
                .color(self.status.color())
                .strong(),
        );
        let certificate_state = self.certificate_state();
        ui.label(RichText::new(certificate_state).weak());
    }

    /// One line about the last certificate self-test.
    fn certificate_state(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            match self.ca_self_test.as_ref() {
                Some(report) if report.error.is_some() => "Certificate checks: unavailable",
                Some(report) if report.any_failed() => {
                    "Certificate checks: a host rejected the proxy certificate"
                }
                Some(_) => "Certificate checks: every intercepted host passed",
                None => "Certificate checks: not run yet",
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            "Certificate checks are available in the macOS build."
        }
    }

    /// Install path, version and the launch button.
    fn roblox_card_ui(&mut self, ui: &mut egui::Ui) {
        #[cfg(target_os = "macos")]
        {
            match fleasion_platform_macos::diagnostics::roblox_player_executable() {
                Some(path) => {
                    ui.label(RichText::new("Install").strong());
                    ui.label(RichText::new(path.display().to_string()).monospace());
                    let version = path
                        .ancestors()
                        .nth(3)
                        .and_then(fleasion_platform_macos::diagnostics::installed_app_version)
                        .unwrap_or_else(|| "unknown".to_owned());
                    ui.label(RichText::new(format!("Version {version}")).weak());
                }
                None => {
                    ui.colored_label(
                        theme::WARNING,
                        format!(
                            "No Roblox Player was found at {}.",
                            fleasion_platform_macos::ROBLOX_PLAYER_BINARY
                        ),
                    );
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            ui.label("Roblox install detection is available in the macOS build.");
        }
        ui.add_space(theme::SPACE);
        let launch_label = if self.launching_roblox {
            "Launching…"
        } else {
            "Launch Roblox"
        };
        if ui
            .add_enabled(
                !self.launching_roblox,
                theme::primary_button(launch_label).min_size(egui::vec2(126.0, 28.0)),
            )
            .clicked()
        {
            let link = self.take_launch_link();
            self.launch_roblox(ui.ctx(), link.as_deref());
        }
        ui.label(RichText::new("Uses the Roblox link from Advanced when one is set.").weak());
    }

    /// The Experiments card: the ban warning, the plan and the results table.
    fn experiments_ui(&mut self, ui: &mut egui::Ui) {
        self.refresh_experiments_plan();
        let can_start = matches!(self.status, ProxyStatus::Running { .. });
        let plan_note = self.experiments_note.as_deref();
        let action = self.experiments.ui(ui, plan_note, can_start);
        match action {
            experiments::Action::Start => self.start_tls_experiments(ui.ctx()),
            experiments::Action::CopyReport => self.copy_diagnostic_report(),
            experiments::Action::None => {}
        }
    }

    /// Rebuild the trial plan only when the scan or the allowlist toggle moved.
    fn refresh_experiments_plan(&mut self) {
        let key = (
            self.experiments.allowlisted_only,
            self.security_scan.flag_count(),
        );
        if self
            .experiments_plan
            .as_ref()
            .is_some_and(|(cached, _plan)| *cached == key)
        {
            return;
        }
        if key.1 == 0 {
            self.experiments_plan = None;
            self.experiments_note = None;
            return;
        }
        let plan =
            fleasion_core::modifications::experiments::plan(&self.security_scan.flags(), key.0);
        self.experiments_note = Some(plan.note());
        self.experiments_plan = Some((key, plan));
    }

    /// Start the trials with the cached plan, if the scan produced one.
    #[cfg(target_os = "macos")]
    fn start_tls_experiments(&mut self, ctx: &egui::Context) {
        let Some((_key, plan)) = self.experiments_plan.as_ref() else {
            self.push_log(
                LogLevel::Warn,
                "The certificate scan has not produced any candidate flag yet.",
            );
            return;
        };
        let trials = plan.trials.clone();
        let plan_note = plan.note();
        let settings_paths = fleasion_platform_macos::diagnostics::roblox_settings_paths();
        if settings_paths.is_empty() {
            self.push_log(
                LogLevel::Error,
                "No Roblox ClientSettings folder was found, so no experiment can be written.",
            );
            return;
        }
        let player = fleasion_platform_macos::diagnostics::roblox_player_executable()
            .map_or_else(|| "unknown".to_owned(), |path| path.display().to_string());
        self.push_log(
            LogLevel::Warn,
            format!(
                "Starting {} TLS experiment(s); Roblox is quit before every run and the settings \
                 files are restored afterwards.",
                trials.len()
            ),
        );
        self.experiments.start(experiments::ExperimentRequest {
            trials,
            allowlisted_only: self.experiments.allowlisted_only,
            plan_note,
            settings_paths,
            player,
            log_path: self.log_path.clone(),
            proxy_url: fleasion_platform_macos::default_env_proxy_url(),
        });
        ctx.request_repaint();
    }

    #[cfg(not(target_os = "macos"))]
    fn start_tls_experiments(&mut self, _ctx: &egui::Context) {
        self.push_log(
            LogLevel::Warn,
            "TLS experiments launch Roblox and read its logs; they need the macOS build.",
        );
    }

    fn other_tab(&mut self, ui: &mut egui::Ui, tab: DashboardTab) {
        match tab {
            DashboardTab::Replacer => {
                if let Some(error) = &self.replacer_error {
                    ui.heading(tab.label());
                    ui.colored_label(
                        theme::ERROR,
                        format!("Could not open the Replacer configs: {error}"),
                    );
                    return;
                }
                let enabled = self.proxy_features_enabled;
                let gate = &mut self.replacer_gate;
                let replacer = self.replacer.as_mut();
                let mut clear_cache = false;
                gate.show(ui, enabled, |ui| {
                    if let Some(replacer) = replacer {
                        clear_cache =
                            replacer.ui(ui) == crate::replacer::ReplacerAction::ClearCache;
                    }
                });
                if clear_cache {
                    self.confirm_clear_cache = true;
                }
            }
            DashboardTab::Scraper => {
                if let Some(error) = &self.scraper_error {
                    ui.heading(tab.label());
                    ui.colored_label(
                        theme::ERROR,
                        format!("Could not open the asset cache: {error}"),
                    );
                    return;
                }
                let mut clear_cache = false;
                if let Some(scraper) = self.scraper.as_mut() {
                    clear_cache = scraper.ui(ui) == crate::scraper::ScraperAction::ClearCache;
                }
                if clear_cache {
                    self.confirm_clear_cache = true;
                }
            }
            DashboardTab::Modifications => {
                if let Some(error) = &self.modifications_error {
                    ui.heading(tab.label());
                    ui.colored_label(
                        theme::ERROR,
                        format!("Could not open the modifications store: {error}"),
                    );
                    return;
                }
                let mut action = ModificationsAction::None;
                if let Some(view) = self.modifications.as_mut() {
                    action = view.ui(ui, &mut self.settings);
                }
                if action == ModificationsAction::ClearCache {
                    self.confirm_clear_cache = true;
                }
            }
            DashboardTab::Miscellaneous => {
                let enabled = self.proxy_features_enabled;
                self.misc.ui(ui, &mut self.misc_gate, enabled);
            }
            DashboardTab::SubplaceJoiner => {
                let enabled = self.proxy_features_enabled;
                let action = self.subplace.ui(ui, &mut self.subplace_gate, enabled);
                if action == TabAction::ClearCache {
                    self.confirm_clear_cache = true;
                }
            }
            DashboardTab::Settings => self.settings_ui(ui),
            DashboardTab::Proxy => self.proxy_tab(ui),
        }
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading(DashboardTab::Settings.label());
        egui::ScrollArea::vertical()
            .id_salt("settings_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.language_settings(ui);
                self.appearance_settings(ui);
                self.proxy_settings(ui);
                self.convenience_settings(ui);
                self.roblox_login_settings(ui);
                self.scraper_settings(ui);
                self.scraped_games_settings(ui);
                self.export_naming_settings(ui);
                self.troubleshooting_settings(ui);
            });
    }

    /// Python's `Language` section. This build ships one language only.
    fn language_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Language", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Language");
                egui::ComboBox::from_id_salt("settings_language")
                    .selected_text("English")
                    .show_ui(ui, |ui| {
                        ui.label("English");
                    })
                    .response
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
            ui.label(
                RichText::new(
                    "English is used automatically if the saved language is invalid or \
                     unavailable. The Qt build's translations are not available in this build.",
                )
                .weak(),
            );
        });
    }

    /// Python's `Appearance` section.
    fn appearance_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Appearance", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Style");
                let style = self.settings.appearance_style();
                for option in ["Fusion", "Glass"] {
                    ui.add_enabled(false, egui::RadioButton::new(style == option, option))
                        .on_disabled_hover_text(NOT_AVAILABLE);
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Theme");
                egui::ComboBox::from_id_salt("settings_theme")
                    .selected_text(self.settings.color_mode())
                    .show_ui(ui, |ui| {
                        ui.label("Dark");
                    })
                    .response
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Accent color");
                ui.add_enabled(false, egui::Button::new(self.settings.accent_color()))
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
            ui.label(
                RichText::new(
                    "The Qt build's style, theme, accent and glass options are not available in \
                     this build: the dashboard uses one dark theme.",
                )
                .weak(),
            );
        });
    }

    /// Python's `Proxy` section.
    fn proxy_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Proxy", |ui| {
            let mut features = self.settings.proxy_features_enabled();
            if ui
                .checkbox(&mut features, "⚠ Enable Proxy Features")
                .changed()
            {
                match self.settings.set_proxy_features_enabled(features) {
                    Ok(()) => self.push_log_tagged(
                        Component::App,
                        LogLevel::Info,
                        format!(
                            "Proxy features {}; restart Fleasion for it to take effect.",
                            if features { "enabled" } else { "disabled" }
                        ),
                    ),
                    Err(error) => {
                        self.report_integration_failure("Settings not saved", error.to_string())
                    }
                }
            }
            ui.colored_label(
                theme::WARNING,
                RichText::new("DO NOT TOUCH UNLESS YOU KNOW WHAT YOU ARE DOING").strong(),
            );

            ui.horizontal_wrapped(|ui| {
                ui.label("Upstream Transport");
                let current = self.settings.upstream_transport_mode();
                let choices = [
                    ("Auto", "auto"),
                    ("Direct IP", "direct_ip"),
                    ("System Proxy", "system_proxy"),
                    ("Manual HTTP CONNECT", "http_connect"),
                    ("Manual SOCKS5", "socks5"),
                ];
                let label = choices
                    .iter()
                    .find(|(_label, value)| *value == current)
                    .map_or(current, |(label, _value)| *label);
                egui::ComboBox::from_id_salt("settings_upstream")
                    .selected_text(label)
                    .show_ui(ui, |ui| {
                        for (label, value) in choices {
                            if ui.selectable_label(value == current, label).clicked() {
                                if let Err(error) = self.settings.set_upstream_transport_mode(value)
                                {
                                    self.report_integration_failure(
                                        "Settings not saved",
                                        error.to_string(),
                                    );
                                }
                            }
                        }
                    });
            });

            ui.horizontal_wrapped(|ui| {
                ui.label("Proxy Mode");
                let current = self.settings.proxy_mode();
                let label = match current {
                    "hosts" => "Hosts File",
                    "env" => "Roblox Env Proxy",
                    other => other,
                };
                egui::ComboBox::from_id_salt("settings_proxy_mode")
                    .selected_text(label)
                    .show_ui(ui, |ui| {
                        for (label, value) in [("Hosts File", "hosts"), ("Roblox Env Proxy", "env")]
                        {
                            if ui.selectable_label(value == current, label).clicked() {
                                if let Err(error) = self.settings.set_proxy_mode(value) {
                                    self.report_integration_failure(
                                        "Settings not saved",
                                        error.to_string(),
                                    );
                                }
                            }
                        }
                    });
            });

            let mut wire = self.settings.wire_preserving_passthrough();
            if ui
                .checkbox(
                    &mut wire,
                    "Enable Wire-Preserving Passthrough (Advanced compatibility mode)",
                )
                .changed()
            {
                match self.settings.set_wire_preserving_passthrough(wire) {
                    Ok(()) => {}
                    Err(error) => {
                        self.report_integration_failure("Settings not saved", error.to_string())
                    }
                }
            }

            egui::Grid::new("settings_proxy_grid")
                .num_columns(3)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("HTTP CONNECT");
                    let mut host = self.settings.upstream_http_connect_host();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut host)
                            .hint_text("Host")
                            .desired_width(200.0),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    let mut port = self.settings.upstream_http_connect_port();
                    ui.add_enabled(
                        false,
                        egui::DragValue::new(&mut port)
                            .range(0..=65535)
                            .prefix("Port "),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.end_row();

                    ui.label("SOCKS5");
                    let mut host = self.settings.upstream_socks5_host();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut host)
                            .hint_text("Host")
                            .desired_width(200.0),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    let mut port = self.settings.upstream_socks5_port();
                    ui.add_enabled(
                        false,
                        egui::DragValue::new(&mut port)
                            .range(0..=65535)
                            .prefix("Port "),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.end_row();

                    ui.label("Proxy Auth");
                    let mut user = self.settings.upstream_http_connect_username();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut user)
                            .hint_text("HTTP user")
                            .desired_width(200.0),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    let mut password = self.settings.upstream_http_connect_password();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut password)
                            .hint_text("HTTP password")
                            .desired_width(200.0)
                            .password(true),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.end_row();

                    ui.label("");
                    let mut socks_user = self.settings.upstream_socks5_username();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut socks_user)
                            .hint_text("SOCKS user")
                            .desired_width(200.0),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    let mut socks_password = self.settings.upstream_socks5_password();
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut socks_password)
                            .hint_text("SOCKS password")
                            .desired_width(200.0)
                            .password(true),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.end_row();

                    ui.label("VPN Connection Limits");
                    let mut asset = self.settings.vpn_compat_max_assetdelivery_connections();
                    ui.add_enabled(
                        false,
                        egui::DragValue::new(&mut asset)
                            .range(1..=128)
                            .prefix("Asset "),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    let mut cdn = self.settings.vpn_compat_max_cdn_connections();
                    ui.add_enabled(
                        false,
                        egui::DragValue::new(&mut cdn).range(1..=256).prefix("CDN "),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "HTTP CONNECT, SOCKS5, proxy auth and the VPN connection limits are read from \
                     settings.json; this build has no editor for them.",
                )
                .weak(),
            );
        });
    }

    /// Python's `Convenience` section.
    fn convenience_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Convenience", |ui| {
            self.toggle_setting(
                ui,
                "Open Dashboard on Start",
                ToggleSetting::OpenDashboard,
                None,
            );
            self.toggle_setting(
                ui,
                "Auto-Clear Cache on Exit",
                ToggleSetting::AutoClearCache,
                None,
            );
            self.toggle_setting(
                ui,
                "Clear Cache on Launch",
                ToggleSetting::ClearCacheOnLaunch,
                None,
            );
            self.toggle_setting(
                ui,
                "Lock Roblox Files to Read-Only",
                ToggleSetting::LockRobloxFiles,
                Some("Stops Roblox from overwriting an active Fleasion modification"),
            );
            self.toggle_setting(
                ui,
                "Close Env-Proxied Roblox Player on Exit",
                ToggleSetting::CloseEnvRoblox,
                Some(
                    "Roblox Player and supported Linux clients depend on this to release the proxy",
                ),
            );
            let mut run_on_boot = self.settings.run_on_boot();
            if ui.checkbox(&mut run_on_boot, "Run on Boot").changed() {
                self.set_run_on_boot(run_on_boot);
            }
            let mut desktop = self.settings.desktop_integration();
            if ui
                .checkbox(
                    &mut desktop,
                    "Create desktop/start menu integration on boot",
                )
                .changed()
            {
                self.set_desktop_integration(desktop);
            }
            self.toggle_setting(
                ui,
                "Close Roblox on Open",
                ToggleSetting::CloseScrapedGames,
                None,
            );
            self.toggle_setting(ui, "Close to Tray", ToggleSetting::CloseToTray, None);
            self.toggle_setting(ui, "Always on Top", ToggleSetting::AlwaysOnTop, None);
        });
    }

    /// Python's macOS `Roblox Login` section.
    fn roblox_login_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Roblox Login", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Roblox is signed in through");
                let current = self.settings.macos_auth_source();
                egui::ComboBox::from_id_salt("settings_auth_source")
                    .selected_text(current.clone())
                    .show_ui(ui, |ui| {
                        ui.label(&current);
                    })
                    .response
                    .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(false, egui::Button::new("Import Token"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
            ui.label(
                RichText::new(
                    "This build reads Roblox's own session; the cookie-source picker and manual \
                     token import are not available.",
                )
                .weak(),
            );
        });
    }

    /// Python's `Scraper` section.
    fn scraper_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Scraper", |ui| {
            let mut scraper = true;
            ui.add_enabled(
                false,
                egui::Checkbox::new(&mut scraper, "Enable Cache Scraper"),
            )
            .on_disabled_hover_text(
                "Capture follows the proxy master switch in this build; stop the proxy to \
                     stop scraping.",
            );
            self.toggle_setting(ui, "Show Names", ToggleSetting::ShowNames, None);
            self.toggle_setting(ui, "Show User ID", ToggleSetting::ShowCreatorId, None);
        });
    }

    /// Python's `Scraped Games` section.
    fn scraped_games_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Scraped Games", |ui| {
            self.toggle_setting(
                ui,
                "Show Replacer Notifications",
                ToggleSetting::ShowReplacerNotifications,
                None,
            );
            self.toggle_setting(
                ui,
                "Close Viewer on Replace",
                ToggleSetting::CloseViewerOnReplace,
                None,
            );
        });
    }

    /// Python's `Export Naming` section.
    fn export_naming_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Export Naming", |ui| {
            ui.horizontal_wrapped(|ui| {
                for (option, label) in [("name", "Name"), ("id", "ID"), ("hash", "Hash")] {
                    let mut enabled = self.settings.is_export_naming_enabled(option);
                    if ui.checkbox(&mut enabled, label).changed() {
                        if let Err(error) = self.settings.toggle_export_naming(option) {
                            self.report_integration_failure(
                                "Settings not saved",
                                error.to_string(),
                            );
                        }
                    }
                }
            });
            ui.label(
                RichText::new("Exported files are named from the parts that are ticked.").weak(),
            );
        });
    }

    /// Rust-only settings group: logging, TLS interception, paths and updates.
    fn troubleshooting_settings(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Troubleshooting", |ui| {
            let mut verbose = self.settings.verbose_logging();
            if ui
                .checkbox(&mut verbose, "Verbose logging (DEBUG details)")
                .on_hover_text(
                    "Adds DEBUG lines from the proxy, TLS and macOS layers; copies and the log \
                     file always keep every level",
                )
                .changed()
            {
                match self.settings.set_verbose_logging(verbose) {
                    Ok(()) => {
                        fleasion_core::logging::set_verbose(verbose);
                        self.push_log_tagged(
                            Component::App,
                            LogLevel::Info,
                            format!(
                                "Verbose logging {}.",
                                if verbose { "enabled" } else { "disabled" }
                            ),
                        );
                    }
                    Err(error) => {
                        self.report_integration_failure("Settings not saved", error.to_string())
                    }
                }
            }
            ui.label(
                RichText::new(
                    "Every line carries a timestamp with milliseconds, a level and a component \
                     tag; cookies, tickets and tokens are redacted.",
                )
                .weak(),
            );
            ui.add_space(theme::SPACE);
            ui.label(RichText::new("Intercept TLS version").strong());
            self.intercept_tls_version_ui(ui);
            ui.add_space(theme::SPACE);
            egui::Grid::new("settings_paths_grid")
                .num_columns(2)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Settings file");
                    theme::path_label(ui, &settings_file().display().to_string());
                    ui.end_row();
                    ui.label("Config directory");
                    theme::path_label(ui, &config_dir().display().to_string());
                    ui.end_row();
                    ui.label("Cache directory");
                    theme::path_label(ui, &cache_dir(&config_dir()).display().to_string());
                    ui.end_row();
                });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Open configs folder").clicked() {
                    if let Err(error) =
                        integration::open_folder(&fleasion_core::paths::configs_dir())
                    {
                        self.report_integration_failure("Could not open the configs folder", error);
                    }
                }
                if ui.button("Open log folder").clicked() {
                    if let Err(error) = integration::open_folder(&fleasion_core::paths::logs_dir())
                    {
                        self.report_integration_failure("Could not open the log folder", error);
                    }
                }
                if ui.button("Check for updates").clicked() {
                    self.start_update_check(ui.ctx());
                }
                if ui.button("Clear cache…").clicked() {
                    self.confirm_clear_cache = true;
                }
            });
            if let Some(error) = &self.tray_error {
                ui.colored_label(theme::ERROR, format!("Menu-bar icon: {error}"));
            }
            if let Some((title, detail)) = &self.integration_error {
                ui.colored_label(theme::ERROR, format!("{title}: {detail}"));
            }
        });

        self.hotkeys_ui(ui);
    }

    fn toggle_setting(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        setting: ToggleSetting,
        tooltip: Option<&str>,
    ) {
        let mut value = setting.read(&self.settings);
        let mut response = ui.checkbox(&mut value, label);
        if let Some(tooltip) = tooltip {
            response = response.on_hover_text(tooltip);
        }
        if !response.changed() {
            return;
        }
        if let Err(error) = setting.write(&mut self.settings, value) {
            self.report_integration_failure("Settings not saved", error.to_string());
            return;
        }
        match setting {
            ToggleSetting::CloseToTray | ToggleSetting::OpenDashboard => self.sync_tray_settings(),
            ToggleSetting::AlwaysOnTop => {
                self.apply_always_on_top(ui.ctx());
                self.sync_tray_settings();
            }
            _ => {}
        }
    }

    fn hotkeys_ui(&mut self, ui: &mut egui::Ui) {
        theme::heading(ui, "Global hotkeys");
        ui.label(
            RichText::new(
                "macOS registers these with Carbon while Fleasion runs. They only work while custom FastFlags are enabled.",
            )
            .weak(),
        );
        let mut enabled = self.settings.custom_fflags_enabled();
        if ui
            .checkbox(&mut enabled, "Enable custom FastFlags and hotkeys")
            .changed()
        {
            match self.settings.set_custom_fflags_enabled(enabled) {
                Ok(()) => {
                    self.hotkeys.sync(&self.settings);
                    self.log_hotkey_problems();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            }
        }
        if let Some(error) = self.hotkeys.last_error() {
            ui.colored_label(theme::ERROR, format!("Hotkeys: {error}"));
        }
        for conflict in self.hotkeys.conflicts() {
            ui.colored_label(theme::WARNING, format!("Hotkey conflict: {conflict}."));
        }
        if let Some(target) = &self.capturing_hotkey {
            ui.colored_label(
                theme::WARNING,
                format!(
                    "Press a key combination for {} {} (Esc cancels).",
                    target.kind(),
                    target.name()
                ),
            );
        }

        let targets = hotkeys::targets(&self.settings);
        if targets.is_empty() {
            ui.label(
                "No custom FastFlags, folders or actions exist yet; add them to settings.json to bind them.",
            );
            return;
        }
        egui::Grid::new("hotkeys_grid")
            .num_columns(4)
            .spacing([12.0, 5.0])
            .striped(true)
            .show(ui, |ui| {
                ui.label(RichText::new("Target").strong());
                ui.label(RichText::new("Kind").strong());
                ui.label(RichText::new("Hotkey").strong());
                ui.label("");
                ui.end_row();
                for target in targets {
                    ui.label(target.name());
                    ui.label(target.kind());
                    let binding = hotkeys::binding_for(&self.settings, &target);
                    if self.capturing_hotkey.as_ref() == Some(&target) {
                        ui.label("Press keys…");
                        if ui.button("Cancel").clicked() {
                            self.capturing_hotkey = None;
                            self.hotkeys.sync(&self.settings);
                        }
                    } else {
                        ui.label(
                            binding
                                .as_ref()
                                .map_or_else(|| "Unbound".to_owned(), HotkeyBinding::label),
                        );
                        ui.horizontal(|ui| {
                            if ui.button("Bind").clicked() {
                                self.capturing_hotkey = Some(target.clone());
                                self.hotkeys.suspend();
                            }
                            if binding.is_some() && ui.button("Clear").clicked() {
                                match hotkeys::set_binding(&mut self.settings, &target, None) {
                                    Ok(()) => {
                                        self.hotkeys.sync(&self.settings);
                                        self.log_hotkey_problems();
                                    }
                                    Err(error) => {
                                        self.report_integration_failure("Hotkey not saved", error)
                                    }
                                }
                            }
                        });
                    }
                    ui.end_row();
                }
            });
    }

    fn modals(&mut self, ctx: &egui::Context) {
        if let Some(notice) = self.update.clone() {
            let mut open_release = false;
            let mut dismiss = false;
            egui::Window::new("Update available")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(notice.message());
                    ui.horizontal(|ui| {
                        if ui.button("Open release page").clicked() {
                            open_release = true;
                        }
                        if ui.button("Later").clicked() {
                            dismiss = true;
                        }
                    });
                });
            if open_release {
                if let Err(error) = integration::open_url(&notice.url) {
                    self.report_integration_failure("Could not open the release page", error);
                }
                self.update = None;
            } else if dismiss {
                self.update = None;
            }
        }

        if self.show_about {
            let mut close = false;
            egui::Window::new("About")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.set_width(320.0);
                        ui.label(RichText::new(fleasion_core::APP_NAME).strong().size(16.0));
                        ui.label(
                            RichText::new(format!("Version {}", fleasion_core::APP_VERSION))
                                .weak()
                                .size(9.0),
                        );
                        ui.add_space(14.0);
                        ui.separator();
                        ui.add_space(10.0);
                        ui.label("By: @8ar__, @dis_spencer, @1_v, @yeha.");
                        ui.label("Logic: @blockce, @0100152000022000, @emk530");
                        ui.label("Concept: @cro.p");
                        ui.label(RichText::new("(Discord handles)").weak().size(8.0));
                        ui.add_space(10.0);
                        ui.label("Distributed at:");
                        ui.hyperlink(env!("CARGO_PKG_REPOSITORY"));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Close").clicked() {
                                close = true;
                            }
                            if ui
                                .add(theme::secondary_button("Donate"))
                                .on_hover_text("Rust-only: opens the project's donation page")
                                .clicked()
                            {
                                if let Err(error) = integration::open_url(tray::DONATE_URL) {
                                    self.report_integration_failure(
                                        "Could not open the donation page",
                                        error,
                                    );
                                }
                            }
                        });
                    });
                });
            if close {
                self.show_about = false;
            }
        }

        if self.confirm_restore_everything {
            let mut restore = false;
            let mut cancel = false;
            egui::Window::new("Restore everything")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        "Stop the proxy, restore the original Roblox CA bundle and FastFlag files, undo System Proxy settings, and remove any Fleasion entries from /etc/hosts?",
                    );
                    ui.label(
                        RichText::new(
                            "macOS may ask for an administrator password if /etc/hosts needs cleanup.",
                        )
                        .weak(),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Restore everything").clicked() {
                            restore = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if restore {
                self.restore_everything(ctx);
            } else if cancel {
                self.confirm_restore_everything = false;
            }
        }

        if self.confirm_clear_cache {
            let mut clear = false;
            let mut cancel = false;
            egui::Window::new("Clear Cache")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        "Close Roblox and delete its storage database, storage folder and Fleasion's converted-object cache? The FastFlag catalog and predownloaded replacements are kept.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Delete cache").clicked() {
                            clear = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if clear {
                self.confirm_clear_cache = false;
                self.clear_roblox_cache(ctx);
            } else if cancel {
                self.confirm_clear_cache = false;
            }
        }

        if self.cache_clearing {
            egui::Window::new("Clearing cache")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Closing Roblox and deleting its cache…");
                    });
                });
        }

        if let Some((title, detail)) = self.integration_error.clone() {
            let mut close = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(true)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(detail);
                    if ui.button("OK").clicked() {
                        close = true;
                    }
                });
            if close {
                self.integration_error = None;
            }
        }
    }

    /// Collapsible log header: chevron, title, live entry count and filters.
    fn log_header(&mut self, ui: &mut egui::Ui) {
        self.drain_logs();
        // One wrapped row: at the 860 px minimum width the filter, the search
        // box and the checkboxes move to the next line instead of clipping.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let arrow = if self.log_collapsed { "▸" } else { "▾" };
            if ui
                .add(egui::Button::new(arrow).frame(false))
                .on_hover_text(if self.log_collapsed {
                    "Expand the log"
                } else {
                    "Collapse the log"
                })
                .clicked()
            {
                self.log_collapsed = !self.log_collapsed;
                save_ui_state(self.log_collapsed, self.window_rect);
            }
            ui.label(RichText::new("Log").strong());
            ui.label(RichText::new(format!("{} entries", self.logs.len())).weak());
            if self.log_collapsed {
                return;
            }
            ui.separator();
            egui::ComboBox::from_id_salt("log_level_filter")
                .selected_text(self.log_level_filter.label())
                .width(150.0)
                .show_ui(ui, |ui| {
                    for filter in LogLevelFilter::all() {
                        if ui
                            .selectable_value(&mut self.log_level_filter, filter, filter.label())
                            .changed()
                        {
                            self.log_filter_dirty = true;
                        }
                    }
                });
            let selected = self.log_tags.iter().filter(|enabled| **enabled).count();
            ui.menu_button(format!("Tags {selected}/{}", self.log_tags.len()), |ui| {
                for (index, component) in Component::all().iter().enumerate() {
                    if ui
                        .checkbox(&mut self.log_tags[index], component.label())
                        .changed()
                    {
                        self.log_filter_dirty = true;
                    }
                }
                ui.separator();
                if ui.button("Select all").clicked() {
                    self.log_tags = [true; 9];
                    self.log_filter_dirty = true;
                }
                if ui.button("Hide all").clicked() {
                    self.log_tags = [false; 9];
                    self.log_filter_dirty = true;
                }
            });
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.log_search)
                        .hint_text("Search")
                        .desired_width(150.0),
                )
                .changed()
            {
                self.log_filter_dirty = true;
            }
            if ui
                .checkbox(&mut self.log_show_debug, "Show debug")
                .changed()
            {
                self.log_filter_dirty = true;
            }
            ui.checkbox(&mut self.log_pause_autoscroll, "Pause auto-scroll");
        });
        if !self.log_collapsed {
            ui.separator();
        }
    }

    /// Copy and save row under the header.
    ///
    /// It wraps instead of clipping, so every button stays reachable at the
    /// 860x560 minimum window size.
    fn log_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if ui
                .button("Copy all logs")
                .on_hover_text("Copy the whole session log to the clipboard")
                .clicked()
            {
                self.copy_logs(true);
            }
            if ui
                .button("Copy last 200 lines")
                .on_hover_text("Copy the newest 200 lines")
                .clicked()
            {
                self.copy_logs(false);
            }
            if ui
                .add(theme::primary_button("Copy diagnostic report"))
                .on_hover_text(
                    "Copy versions, macOS and Roblox details, proxy state, settings and the last 300 lines",
                )
                .clicked()
            {
                self.copy_diagnostic_report();
            }
            if ui
                .button("Save to file")
                .on_hover_text("Write the session log into your Application Support logs folder")
                .clicked()
            {
                self.save_logs();
            }
            if ui
                .button("Clear view")
                .on_hover_text("Hide the entries shown here; the session log file keeps everything")
                .clicked()
            {
                self.logs.clear();
                self.log_revision = self.log_revision.wrapping_add(1);
                self.log_filter_dirty = true;
            }
            self.log_notice_ui(ui);
        });
    }

    /// Provenance line, then the virtualized rows filling the rest of the panel.
    fn log_body(&mut self, ui: &mut egui::Ui) {
        let scan_status = self.security_scan.status_line();
        let origin = match &self.log_path {
            Some(path) => format!(
                "Writing every line to {} (newest {} files kept)",
                path.display(),
                logs::KEEP_FILES
            ),
            None => self
                .log_error
                .clone()
                .unwrap_or_else(|| "No session log file is open".to_owned()),
        };
        ui.horizontal(|ui| {
            if self.security_scan.is_running() {
                ui.spinner();
            }
            // One muted line, truncated rather than wrapped, so the rows keep
            // the height; the full text is on hover.
            ui.add(egui::Label::new(RichText::new(&origin).small().weak()).truncate())
                .on_hover_text(&origin);
            if !scan_status.is_empty() {
                ui.add(egui::Label::new(RichText::new(&scan_status).small().weak()).truncate())
                    .on_hover_text(&scan_status);
            }
        });
        ui.separator();
        if self.log_filter_dirty || self.log_view_revision != self.log_revision {
            self.rebuild_log_view();
        }
        let rows = self.log_view.len();
        if rows == 0 {
            ui.label(RichText::new("No entries match the filters.").weak());
            self.log_detail_window(ui.ctx());
            return;
        }
        let mut clicked = None;
        {
            let logs = &self.logs;
            let view = &self.log_view;
            egui::ScrollArea::vertical()
                .id_salt("log_rows")
                .auto_shrink([false, false])
                .stick_to_bottom(!self.log_pause_autoscroll)
                .show_rows(ui, LOG_ROW_HEIGHT, rows, |ui, range| {
                    for row in range {
                        let Some(index) = view.get(row).copied() else {
                            continue;
                        };
                        let Some(entry) = logs.get(index) else {
                            continue;
                        };
                        if Self::log_row(ui, entry) {
                            clicked = Some(index);
                        }
                    }
                });
        }
        if let Some(index) = clicked {
            self.log_detail = self.logs.get(index).cloned();
        }
        self.log_detail_window(ui.ctx());
    }

    /// One virtualized row: muted timestamp, coloured level and tag, message.
    fn log_row(ui: &mut egui::Ui, entry: &LogEntry) -> bool {
        let response = ui
            .allocate_ui_with_layout(
                egui::vec2(ui.available_width(), LOG_ROW_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.add(
                        egui::Label::new(
                            RichText::new(&entry.clock).monospace().color(theme::MUTED),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{:<5}", entry.level.label()))
                                .monospace()
                                .color(level_color(entry.level)),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("[{}]", entry.component.label()))
                                .monospace()
                                .color(theme::component_color(entry.component)),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(&entry.message).monospace().color(theme::TEXT),
                        )
                        .truncate(),
                    );
                },
            )
            .response;
        response
            .interact(egui::Sense::click())
            .on_hover_text("Click to open the full line")
            .clicked()
    }

    /// Recompute the indices that pass the current filters.
    fn rebuild_log_view(&mut self) {
        let search = self.log_search.trim().to_ascii_lowercase();
        let needle = search.as_str();
        let tags = self.log_tags;
        let filter = self.log_level_filter;
        let show_debug = self.log_show_debug;
        self.log_view.clear();
        for (index, entry) in self.logs.iter().enumerate() {
            if !filter.allows(entry.level, show_debug) || is_polling_line(&entry.message) {
                continue;
            }
            if !tags[component_index(entry.component)] {
                continue;
            }
            if !needle.is_empty()
                && !mentions(&entry.message, needle)
                && !mentions(entry.component.label(), needle)
                && !mentions(entry.level.label(), needle)
            {
                continue;
            }
            self.log_view.push(index);
        }
        self.log_view_revision = self.log_revision;
        self.log_filter_dirty = false;
    }

    /// Full text of the row clicked in the log view.
    fn log_detail_window(&mut self, ctx: &egui::Context) {
        let Some(entry) = self.log_detail.clone() else {
            return;
        };
        let mut open = true;
        egui::Window::new("Log entry")
            .open(&mut open)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&entry.clock).monospace().color(theme::MUTED));
                    ui.label(
                        RichText::new(entry.level.label())
                            .monospace()
                            .color(level_color(entry.level))
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!("[{}]", entry.component.label()))
                            .monospace()
                            .color(theme::component_color(entry.component)),
                    );
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(&entry.message).monospace()).wrap());
                    });
                if ui.button("Copy line").clicked() {
                    ctx.copy_text(logs::format_entry(&entry));
                }
            });
        if !open {
            self.log_detail = None;
        }
    }
}

impl Drop for FleasionApp {
    fn drop(&mut self) {
        save_ui_state(self.log_collapsed, self.window_rect);
        // Restore before the proxy worker is dropped so the listener is still
        // alive while the system settings are put back.
        if let Err(error) = self.restore_system_proxy("application exit") {
            self.push_log(
                LogLevel::Error,
                format!("System Proxy settings could not be restored: {error}"),
            );
        }
    }
}

impl eframe::App for FleasionApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        save_ui_state(self.log_collapsed, self.window_rect);
        self.security_scan.cancel();
        if let Err(error) = self.restore_system_proxy("application exit") {
            self.push_log(
                LogLevel::Error,
                format!("System Proxy settings could not be restored: {error}"),
            );
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        self.draw(ctx);
    }
}

impl FleasionApp {
    /// Everything that happens before a frame is drawn: drain the worker and
    /// the log, run the deferred start-up work and remember the window.
    fn poll(&mut self, ctx: &egui::Context) {
        self.drain_logs();
        for event in self.worker.poll() {
            self.handle_event(event);
        }
        self.poll_roblox_status();
        self.poll_roblox_ca_watcher();
        self.poll_hotkey_capture(ctx);
        loop {
            let event = self.events_rx.try_recv();
            match event {
                Ok(event) => self.handle_app_event(ctx, event),
                Err(_) => break,
            }
        }
        if !self.startup_done {
            self.startup_done = true;
            self.startup(ctx);
        }
        if !self.security_scan_started {
            self.security_scan_started = true;
            start_roblox_security_scan(&self.security_scan);
        }
        if self.security_scan.is_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        let imported_config = self
            .replacer
            .as_mut()
            .is_some_and(ReplacerState::poll_external_changes);
        if imported_config {
            self.sync_tray_configs();
        }
        if self.show_dashboard_now {
            self.show_dashboard_now = false;
            self.show_dashboard(ctx);
        }
        if ctx.input(|input| input.viewport().close_requested())
            && !self.quitting
            && self.settings.close_to_tray()
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.window_visible {
                self.hide_dashboard(ctx);
                self.push_log(
                    LogLevel::Info,
                    "Dashboard hidden to the menu bar; use Exit in its menu to quit.",
                );
            }
        }
        let proxy_active = self.is_active();
        if let Some(tray) = self.tray.as_mut() {
            tray.set_proxy_running(proxy_active);
        }
        if self.tab != self.last_tab {
            self.last_tab = self.tab;
            if self.tab == DashboardTab::Scraper {
                if let Some(scraper) = self.scraper.as_mut() {
                    // Pick up assets captured while another tab was open.
                    scraper.refresh();
                }
            }
            if self.tab == DashboardTab::Replacer {
                self.sync_tray_configs();
            }
        }
        // The worker reports from another thread; poll often enough that the
        // status strip and log feel live even when the UI is idle.
        ctx.request_repaint_after(Duration::from_millis(200));

        // Remembered for the next start; only a real move or resize updates it.
        if let Some(geometry) = viewport_geometry(ctx) {
            let moved = self.window_rect.is_none_or(|old| {
                (old[0] - geometry[0]).abs() > 0.5
                    || (old[1] - geometry[1]).abs() > 0.5
                    || (old[2] - geometry[2]).abs() > 0.5
                    || (old[3] - geometry[3]).abs() > 0.5
            });
            if moved {
                self.window_rect = Some(geometry);
            }
        }
    }

    /// Draw the whole dashboard for one frame: the two top bars, the log at the
    /// bottom and the tab page in whatever room is left.
    ///
    /// Split out of [`eframe::App::update`] so a test can draw a frame on a
    /// headless [`egui::Context`] without an `eframe::Frame`.
    fn draw(&mut self, ctx: &egui::Context) {
        // Panel order is what keeps the log out of the page: the two top bars,
        // then the log at the bottom, then the page filling whatever is left.
        // The log is never a SidePanel, and the CentralPanel is always last.
        egui::TopBottomPanel::top("top_bar")
            .exact_height(TOP_BAR_HEIGHT)
            .show(ctx, |ui| self.top_bar(ui));

        egui::TopBottomPanel::top("tab_bar")
            .min_height(TAB_BAR_HEIGHT)
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(TAB_BAR_SIDE_MARGIN as i8, 4)),
            )
            .show(ctx, |ui| self.tab_bar(ui));

        // The log may be dragged taller, but never so tall that the page has no
        // room left; at the minimum window height it keeps CONTENT_MIN_HEIGHT.
        // Measured from what the two top bars actually left, because the tab
        // strip grows a row when its labels and the summary do not fit one.
        let log_max = log_max_height(ctx.available_rect().height());
        if self.log_collapsed {
            egui::TopBottomPanel::bottom("dashboard_log")
                .exact_height(LOG_COLLAPSED_HEIGHT)
                .show(ctx, |ui| self.log_header(ui));
        } else {
            egui::TopBottomPanel::bottom("dashboard_log")
                .resizable(true)
                .default_height(LOG_DEFAULT_HEIGHT)
                .min_height(LOG_MIN_HEIGHT)
                .max_height(log_max)
                .show(ctx, |ui| {
                    self.log_header(ui);
                    self.log_toolbar(ui);
                    self.log_body(ui);
                });
        }

        // Last, so it gets exactly the room the panels above left: the page can
        // never draw under the log, and the log can never float over it.
        egui::CentralPanel::default().show(ctx, |ui| {
            self.failure_banner(ui);
            self.ca_failure_banner(ui);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    self.other_tab(ui, self.tab);
                    ui.add_space(12.0);
                });
        });
        self.ca_checks_window(ctx);
        self.modals(ctx);
    }
}

/// Run the dashboard. Call from the binary's main thread.
pub fn run() -> eframe::Result<()> {
    run_with_options(false)
}

/// Run the dashboard, optionally starting hidden in the menu bar.
pub fn run_with_options(start_hidden: bool) -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(crate::window_title())
        .with_inner_size([1100.0, 720.0])
        .with_min_inner_size([860.0, 560.0]);
    if let Some([x, y, width, height]) = load_window_rect() {
        viewport = viewport
            .with_inner_size([width.max(860.0), height.max(560.0)])
            .with_position([x, y]);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..eframe::NativeOptions::default()
    };
    eframe::run_native(
        &crate::window_title(),
        options,
        Box::new(move |cc| Ok(Box::new(FleasionApp::new(cc, start_hidden)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_permissions_and_labels() {
        assert!(ProxyStatus::Stopped.can_start());
        assert!(!ProxyStatus::Stopped.can_stop());
        assert!(ProxyStatus::Failed.can_start());
        assert!(ProxyStatus::Starting.can_stop());
        assert!(ProxyStatus::Running {
            addr: "127.0.0.1:58443".parse().unwrap()
        }
        .can_stop());
        assert!(ProxyStatus::Running {
            addr: "127.0.0.1:58443".parse().unwrap()
        }
        .label()
        .contains("127.0.0.1:58443"));
    }

    #[test]
    fn panels_keep_a_usable_size_at_every_window_height() {
        for window in [560.0_f32, 720.0, 800.0, 1280.0] {
            // The strip is one row of tabs, or two when the certificate summary
            // wraps below them; both have to leave the page its room.
            for strip in [
                TAB_BAR_HEIGHT,
                TAB_BAR_HEIGHT + TAB_BUTTON_HEIGHT + 6.0 + 16.0,
            ] {
                let available = window - TOP_BAR_HEIGHT - strip;
                let log = log_max_height(available);
                assert!(log >= LOG_MIN_HEIGHT, "{window}/{strip}: log {log}");
                let page = available - log;
                assert!(
                    page >= CONTENT_MIN_HEIGHT - 0.5,
                    "{window}/{strip}: the page keeps only {page} px"
                );
            }
            // The defaults fit at every size as well: the 220 px panel and the
            // 32 px collapsed header both leave the page its room.
            let default_page = window - TOP_BAR_HEIGHT - TAB_BAR_HEIGHT - LOG_DEFAULT_HEIGHT;
            assert!(
                default_page >= CONTENT_MIN_HEIGHT,
                "{window}: the default log height leaves {default_page} px"
            );
            let collapsed_page = window - TOP_BAR_HEIGHT - TAB_BAR_HEIGHT - LOG_COLLAPSED_HEIGHT;
            assert!(collapsed_page >= CONTENT_MIN_HEIGHT);
        }
        assert_eq!(
            log_max_height(560.0 - TOP_BAR_HEIGHT - TAB_BAR_HEIGHT),
            336.0
        );
    }

    #[test]
    fn log_entries_are_bounded() {
        let mut app_logs: VecDeque<LogEntry> = VecDeque::new();
        for index in 0..(LOG_LIMIT + 5) {
            app_logs.push_back(LogEntry::new(LogLevel::Info, format!("line {index}")));
            while app_logs.len() > LOG_LIMIT {
                app_logs.pop_front();
            }
        }
        assert_eq!(app_logs.len(), LOG_LIMIT);
        assert_eq!(
            app_logs.front().map(|entry| entry.message.as_str()),
            Some("line 5")
        );
    }

    #[test]
    fn log_entries_carry_timestamp_level_and_component() {
        let entry = LogEntry::tagged(Component::Proxy, LogLevel::Warn, "careful");
        assert_eq!(entry.clock.len(), 12, "HH:MM:SS.mmm");
        assert_eq!(entry.clock.as_bytes()[8], b'.');
        assert_eq!(entry.clock.as_bytes()[2], b':');
        assert_eq!(
            entry.line(),
            format!("{} WARN  [proxy] careful", entry.clock)
        );
        let default = LogEntry::new(LogLevel::Debug, "plain");
        assert_eq!(default.component, Component::App);
        assert_eq!(default.level, LogLevel::Debug);
    }

    #[test]
    fn diagnostic_report_has_every_section_in_order() {
        let system = vec![
            "macOS: 15.2 (24C101)".to_owned(),
            "CPU: arm64".to_owned(),
            "Roblox version: version-abc123".to_owned(),
        ];
        let log_text: String = (0..400).map(|index| format!("line {index}\n")).collect();
        let roblox_log = vec![
            "Folder: /Users/me/Library/Logs/Roblox".to_owned(),
            "Error fetch flag exception: HttpError: TlsVerificationFail".to_owned(),
        ];
        let security = vec![
            "Player: /Applications/Roblox.app/Contents/MacOS/RobloxPlayer".to_owned(),
            "  DFFlagHttpUseEmbeddedCaCerts: present in this binary".to_owned(),
        ];
        let experiments = vec![
            "1. DFFlagHttpUseEmbeddedCaCerts=True -> TLS verification failed: no request"
                .to_owned(),
        ];
        let report = diagnostic_report(&DiagnosticInputs {
            system_lines: &system,
            roblox_lines: &roblox_log,
            security_lines: &security,
            experiment_lines: &experiments,
            proxy_line: "running on 127.0.0.1:51234",
            routing: "Env Proxy (env)",
            settings_json: "{\n  \"proxy_mode\": \"env\"\n}",
            log_text: &log_text,
        });

        let headers = [
            "Fleasion diagnostic report",
            "Fleasion\n",
            "System\n",
            "Proxy\n",
            "Roblox Player log\n",
            "Roblox certificate flags\n",
            "TLS experiments\n",
            "Settings (redacted)",
            "Recent log (last 300 lines)",
        ];
        let mut last = 0;
        for header in headers {
            let at = report
                .find(header)
                .unwrap_or_else(|| panic!("missing header {header:?}"));
            assert!(at >= last, "header {header:?} is out of order");
            last = at;
        }
        assert!(report.contains(fleasion_core::APP_VERSION));
        assert!(report.contains("  macOS: 15.2 (24C101)"));
        assert!(report.contains("  Roblox version: version-abc123"));
        assert!(report.contains("  Listen address: running on 127.0.0.1:51234"));
        assert!(report.contains("  Routing mode: Env Proxy (env)"));
        assert!(
            report.contains("  Folder: /Users/me/Library/Logs/Roblox"),
            "the Roblox log block is included"
        );
        assert!(report.contains("TlsVerificationFail"));
        assert!(report.contains("\nTLS experiments\n"));
        assert!(report.contains("1. DFFlagHttpUseEmbeddedCaCerts=True -> TLS verification failed"));
        assert!(report.contains("\"proxy_mode\": \"env\""));
        assert!(report.contains("line 399"), "newest line is included");
        assert!(
            !report.contains("line 99\n"),
            "only the last 300 lines are copied"
        );
        assert_eq!(
            report
                .lines()
                .filter(|line| line.starts_with("line "))
                .count(),
            300
        );
    }

    #[test]
    fn verbose_logging_defaults_on_and_persists() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("settings.json");
        let mut settings = Settings::defaults_at(path.clone());
        assert!(settings.verbose_logging(), "verbose is on by default");
        settings.set_verbose_logging(false).expect("save");
        let reloaded = Settings::open(path).expect("reload").settings;
        assert!(!reloaded.verbose_logging());
        assert_eq!(
            reloaded.get("verbose_logging"),
            Some(&serde_json::json!(false))
        );
    }
}

/// Headless layout tests: the real dashboard, drawn on a bare `egui::Context`.
///
/// The build VM has no display and no GPU, so this is how the frame itself is
/// checked: egui runs the dashboard without a window, and the shapes it emits
/// are measured instead of looked at. They cover the two layout failures seen
/// on a real Mac — the log panel drawing as a narrow strip down the left edge
/// instead of a bar across the bottom, and a tab drawing nothing at all — plus
/// the 860x560 minimum the WebView-free window is designed around.
#[cfg(test)]
mod headless_ui {
    use super::*;

    /// The tests share the process-wide logger and env, so they take turns.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        match SERIAL.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// A dashboard on a headless context, at whatever size a frame asks for.
    struct Headless {
        app: Box<FleasionApp>,
        ctx: egui::Context,
    }

    impl Headless {
        /// Build one dashboard with its settings, configs and cache in a
        /// throw-away home directory, so a test run never touches a profile.
        fn new(name: &str) -> Self {
            let home = std::env::temp_dir().join(format!(
                "fleasion-headless-ui-{}-{name}/a-deep-install-location-with-a-long-name",
                std::process::id()
            ));
            std::fs::create_dir_all(&home).expect("headless home");
            std::env::set_var(fleasion_core::USER_HOME_ENV, &home);
            let ctx = egui::Context::default();
            let mut app = Box::new(FleasionApp::with_context(&ctx, false));
            // A running dashboard always has rows in the log, and the panel sizes
            // to its content, so seed the same rows here: the frame being measured
            // must not depend on which test installed the process-wide logger
            // first (only that one keeps the live buffer).
            for index in 0..40 {
                app.logs.push_back(LogEntry::new(
                    LogLevel::Info,
                    format!("headless log line {index}"),
                ));
            }
            app.log_revision = 1;
            Self { app, ctx }
        }

        /// Draw exactly one frame at this window size.
        fn frame(&mut self, width: f32, height: f32) -> egui::FullOutput {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, height),
                )),
                ..Default::default()
            };
            let app = &mut self.app;
            self.ctx.run(input, |ctx| app.draw(ctx))
        }
    }

    /// Painted rectangles that use exactly this fill, as panel backgrounds do.
    fn filled_rects(output: &egui::FullOutput, fill: Color32) -> Vec<egui::Rect> {
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Rect(rect) if rect.fill == fill => Some(rect.rect),
                _ => None,
            })
            .collect()
    }

    /// One drawn text run: where it landed, what clipped it and what it says.
    struct TextRun {
        rect: egui::Rect,
        clip: egui::Rect,
        text: String,
    }

    fn text_runs(output: &egui::FullOutput) -> Vec<TextRun> {
        output
            .shapes
            .iter()
            .filter_map(|clipped| {
                let egui::Shape::Text(text) = &clipped.shape else {
                    return None;
                };
                Some(TextRun {
                    rect: egui::Rect::from_min_size(text.pos, text.galley.size()),
                    clip: clipped.clip_rect,
                    text: text.galley.text().to_owned(),
                })
            })
            .collect()
    }

    fn tallest(mut rects: Vec<egui::Rect>) -> Option<egui::Rect> {
        rects.sort_by(|a, b| b.height().total_cmp(&a.height()));
        rects.into_iter().next()
    }

    #[test]
    fn log_panel_is_a_full_width_bar_at_the_bottom() {
        let _guard = serial();
        let mut headless = Headless::new("log");
        for (width, height) in [
            (860.0_f32, 560.0_f32),
            (1024.0, 640.0),
            (1100.0, 720.0),
            (1440.0, 900.0),
        ] {
            let output = headless.frame(width, height);
            let panels = filled_rects(&output, theme::BACKGROUND);
            assert!(
                panels.len() >= 3,
                "{width}x{height}: only {} panel(s) were painted; {} shapes, panel_fill {:?}, rects {:?}",
                panels.len(),
                output.shapes.len(),
                headless.ctx.style().visuals.panel_fill,
                filled_rects(&output, headless.ctx.style().visuals.panel_fill)
            );
            // A panel is never narrower than the window: the log is a bottom
            // bar, so a strip down the left edge cannot be one of these.
            for rect in &panels {
                assert!(
                    (rect.width() - width).abs() <= 1.0,
                    "{width}x{height}: a panel is {} px wide, not the whole window ({rect:?})",
                    rect.width()
                );
            }
            let log = panels
                .iter()
                .copied()
                .find(|rect| (rect.bottom() - height).abs() <= 1.0 && rect.height() > 1.0)
                .unwrap_or_else(|| {
                    panic!("{width}x{height}: nothing is painted against the bottom edge")
                });
            // With rows in it the bar keeps its designed height, and never more
            // than the room the page can spare.
            assert!(
                (log.height() - LOG_DEFAULT_HEIGHT).abs() <= 1.0,
                "{width}x{height}: the log bar is {} px tall, not {LOG_DEFAULT_HEIGHT}",
                log.height()
            );
            assert!(
                log.height() <= log_max_height(height) + 1.0,
                "{width}x{height}: the log takes {} px and leaves the page nothing",
                log.height()
            );
            // The page is the tallest panel above the log, and it keeps its room.
            let page = tallest(
                panels
                    .iter()
                    .copied()
                    .filter(|rect| {
                        rect.top() > TOP_BAR_HEIGHT
                            && rect.height() > 1.0
                            && rect.bottom() <= log.top() + 1.0
                    })
                    .collect(),
            )
            .unwrap_or_else(|| panic!("{width}x{height}: no page between the bars and the log"));
            assert!(
                page.height() >= CONTENT_MIN_HEIGHT - 1.0,
                "{width}x{height}: the page keeps only {} px above the log",
                page.height()
            );
            // The log bar draws its header, so it is not an empty strip either.
            let runs = text_runs(&output);
            assert!(
                runs.iter().any(|run| run.text == "Log"),
                "{width}x{height}: the log bar has no header"
            );
        }
    }

    #[test]
    fn every_tab_draws_its_content_at_the_minimum_size() {
        let _guard = serial();
        let mut headless = Headless::new("tabs");
        for tab in DashboardTab::all() {
            headless.app.tab = tab;
            let output = headless.frame(860.0, 560.0);
            let runs = text_runs(&output);
            // The page is what sits between the tab strip and the log bar. Rows
            // of it that fall below the fold are culled by egui, so this counts
            // what is on screen: a tab that draws nothing there is the blank
            // Miscellaneous tab this test exists for.
            let mut bars: Vec<egui::Rect> = filled_rects(&output, theme::BACKGROUND)
                .into_iter()
                .filter(|rect| rect.top() < 200.0)
                .collect();
            bars.sort_by(|a, b| a.top().total_cmp(&b.top()));
            let strip_bottom = bars.get(1).map_or(84.0, |rect| rect.bottom());
            let log_top = filled_rects(&output, theme::BACKGROUND)
                .into_iter()
                .filter(|rect| rect.top() > strip_bottom + 1.0)
                .map(|rect| rect.top())
                .fold(560.0_f32, f32::min);
            let page: Vec<&TextRun> = runs
                .iter()
                .filter(|run| run.rect.top() >= strip_bottom && run.rect.bottom() <= log_top)
                .collect();
            assert!(
                runs.len() >= 8,
                "{} drew only {} text run(s) at 860x560; the tab is blank",
                tab.label(),
                runs.len()
            );
            // Even the emptiest page draws eight labels here, so four is well
            // clear of a working tab and far above a blank or stubbed one.
            assert!(
                page.len() >= 4,
                "{} drew {} text run(s) in the page (strip ends {strip_bottom}, log starts \
                 {log_top}); it drew {:?}",
                tab.label(),
                page.len(),
                runs.iter().map(|run| &run.text).collect::<Vec<_>>()
            );
            // No tab may widen the page past the window: a long path or a row
            // that cannot wrap has to truncate or wrap instead of pushing the
            // right of the page out of sight at the 860 px minimum.
            for rect in filled_rects(&output, theme::BACKGROUND) {
                assert!(
                    rect.width() <= 861.0,
                    "{} widens the page to {} px in an 860 px window",
                    tab.label(),
                    rect.width()
                );
            }
        }
    }

    #[test]
    fn the_top_bars_never_clip_their_text() {
        let _guard = serial();
        let mut headless = Headless::new("bars");
        for width in [860.0_f32, 1024.0, 1280.0] {
            let output = headless.frame(width, 560.0);
            // The two top bars, in the order they were painted; the strip may be
            // one row or two, so its bottom comes from the frame itself.
            let mut bars: Vec<egui::Rect> = filled_rects(&output, theme::BACKGROUND)
                .into_iter()
                .filter(|rect| rect.top() < 200.0)
                .collect();
            bars.sort_by(|a, b| a.top().total_cmp(&b.top()));
            let bar_bottom = bars.get(1).map_or(120.0, |rect| rect.bottom());
            let mut checked = 0;
            for run in text_runs(&output) {
                if run.rect.top() < 0.5 || run.rect.bottom() > bar_bottom + 0.5 {
                    continue;
                }
                checked += 1;
                assert!(
                    run.clip.contains_rect(run.rect.expand(0.5)),
                    "{width}x560: {:?} at {:?} is clipped to {:?}",
                    run.text,
                    run.rect,
                    run.clip
                );
            }
            assert!(
                checked >= 8,
                "{width}x560: only {checked} text run(s) in the top bars"
            );
        }
    }

    /// Not an assertion: prints everything the shape-based tests look at, so a
    /// platform that disagrees with them can be diagnosed from one run.
    #[test]
    fn raw_frame_dump() {
        let _guard = serial();
        let mut headless = Headless::new("dump");
        let output = headless.frame(860.0, 560.0);
        let ctx = headless.ctx.clone();
        eprintln!(
            "context: ppp {:?} (output {:?}), zoom {:?}, screen {:?}, available {:?}, \
             preferred theme {:?}, theme {:?}, fallback {:?}, panel_fill {:?}, window_fill {:?}",
            ctx.pixels_per_point(),
            output.pixels_per_point,
            ctx.zoom_factor(),
            ctx.screen_rect(),
            ctx.available_rect(),
            ctx.options(|options| options.theme_preference),
            ctx.options(|options| options.fallback_theme),
            ctx.theme(),
            ctx.style().visuals.panel_fill,
            ctx.style().visuals.window_fill,
        );
        let mut kinds: std::collections::BTreeMap<&'static str, usize> = Default::default();
        let mut fills: std::collections::BTreeMap<String, (usize, egui::Rect)> = Default::default();
        for clipped in &output.shapes {
            let kind = match &clipped.shape {
                egui::Shape::Rect(_) => "rect",
                egui::Shape::Text(_) => "text",
                egui::Shape::LineSegment { .. } => "line",
                egui::Shape::Circle(_) => "circle",
                egui::Shape::Mesh(_) => "mesh",
                egui::Shape::Vec(_) => "vec",
                _ => "other",
            };
            *kinds.entry(kind).or_default() += 1;
            if let egui::Shape::Rect(rect) = &clipped.shape {
                let entry = fills
                    .entry(format!("{:?}", rect.fill))
                    .or_insert((0, rect.rect));
                entry.0 += 1;
            }
        }
        eprintln!("{} shapes: {kinds:?}", output.shapes.len());
        for (fill, (count, first)) in fills {
            eprintln!("  fill {fill} x{count}, first {first:?}");
        }
        for run in text_runs(&output).iter().take(40) {
            eprintln!(
                "  text {:?} at {:?} clip {:?}",
                run.text, run.rect, run.clip
            );
        }
    }

    /// Not an assertion: prints the measured frame so a run can be read.
    #[test]
    fn report_frame_measurements() {
        let _guard = serial();
        let mut headless = Headless::new("report");
        for (width, height) in [(860.0_f32, 560.0_f32), (1100.0, 720.0)] {
            let output = headless.frame(width, height);
            let panels: Vec<String> = filled_rects(&output, theme::BACKGROUND)
                .iter()
                .map(|rect| {
                    format!(
                        "({:.0},{:.0})-({:.0},{:.0})",
                        rect.left(),
                        rect.top(),
                        rect.right(),
                        rect.bottom()
                    )
                })
                .collect();
            let runs = text_runs(&output);
            let clipped = runs
                .iter()
                .filter(|run| !run.clip.contains_rect(run.rect.expand(0.5)))
                .count();
            eprintln!(
                "{width}x{height}: panels {panels:?}; {} text runs, {clipped} clipped",
                runs.len()
            );
        }
        for tab in DashboardTab::all() {
            headless.app.tab = tab;
            let output = headless.frame(860.0, 560.0);
            let runs = text_runs(&output);
            let page_bottom = filled_rects(&output, theme::BACKGROUND)
                .iter()
                .copied()
                .filter(|rect| rect.bottom() < 560.0)
                .map(|rect| rect.bottom())
                .fold(0.0_f32, f32::max);
            let in_page = runs
                .iter()
                .filter(|run| run.rect.top() >= page_bottom)
                .count();
            eprintln!(
                "{:<16} {} text runs ({} below the bars)",
                tab.label(),
                runs.len(),
                in_page
            );
        }
    }
}
