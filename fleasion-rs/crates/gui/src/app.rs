//! The eframe dashboard window.
//!
//! Layout follows the Qt dashboard: one window with the seven top-level tabs in
//! Python's order, a proxy status strip, Start/Stop controls and a persistent
//! log panel. The proxy itself runs on [`ProxyWorker`]'s background Tokio
//! runtime; the UI only exchanges channel messages with it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText};
use fleasion_core::paths::{proxy_ca_dir, settings_file};
use fleasion_core::{cache_dir, config_dir, Settings};

use crate::events::AppEvent;
use crate::gate::ProxyGate;
use crate::hotkeys::{self, HotkeyBinding, HotkeyController, HotkeyTarget};
use crate::integration::{self, UpdateNotice};
use crate::proxy_worker::{ProxyEvent, ProxyWorker};
use crate::replacer::ReplacerState;
use crate::scraper::ScraperState;
use crate::tray::{self, TrayAction, TrayUi};
use crate::DashboardTab;

/// How many log rows the panel keeps.
pub const LOG_LIMIT: usize = 2000;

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
            Self::Stopped => Color32::from_rgb(150, 150, 158),
            Self::Starting | Self::Stopping => Color32::from_rgb(226, 178, 79),
            Self::Running { .. } => Color32::from_rgb(104, 199, 122),
            Self::Failed => Color32::from_rgb(226, 100, 100),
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

/// A startup/stop failure kept visible until the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyFailure {
    /// One-line reason shown everywhere.
    pub summary: String,
    /// Underlying error for the details row.
    pub detail: String,
}

/// Severity used for log colouring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Normal lifecycle messages.
    Info,
    /// Import/settings warnings.
    Warn,
    /// Proxy or settings errors.
    Error,
}

/// One row in the log panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// `HH:MM:SS` in UTC.
    pub clock: String,
    /// Row severity.
    pub level: LogLevel,
    /// Message text.
    pub message: String,
}

impl LogEntry {
    fn new(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            clock: clock_now(),
            level,
            message: message.into(),
        }
    }
}

fn clock_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let seconds_of_day = seconds % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        seconds_of_day / 3_600,
        (seconds_of_day % 3_600) / 60,
        seconds_of_day % 60
    )
}

/// The dashboard application state.
pub struct FleasionApp {
    tab: DashboardTab,
    worker: ProxyWorker,
    status: ProxyStatus,
    failure: Option<ProxyFailure>,
    proxy_features_enabled: bool,
    misc_gate: ProxyGate,
    subplace_gate: ProxyGate,
    replacer_gate: ProxyGate,
    replacer: Option<ReplacerState>,
    replacer_error: Option<String>,
    scraper: Option<ScraperState>,
    scraper_error: Option<String>,
    settings: Settings,
    last_tab: DashboardTab,
    logs: VecDeque<LogEntry>,
    tray: Option<TrayUi>,
    tray_error: Option<String>,
    startup_done: bool,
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
        let mut logs = VecDeque::new();
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        tray::install_handlers(events_tx.clone(), cc.egui_ctx.clone());
        hotkeys::install_handler(events_tx.clone(), cc.egui_ctx.clone());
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

        Self {
            tab: DashboardTab::Proxy,
            worker: ProxyWorker::spawn(),
            status: ProxyStatus::Stopped,
            failure: None,
            proxy_features_enabled,
            misc_gate: ProxyGate::new(),
            subplace_gate: ProxyGate::new(),
            replacer_gate: ProxyGate::new(),
            replacer,
            replacer_error,
            scraper,
            scraper_error,
            settings,
            last_tab: DashboardTab::Proxy,
            logs,
            tray: None,
            tray_error: None,
            startup_done: false,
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
        self.logs.push_back(LogEntry::new(level, message));
        while self.logs.len() > LOG_LIMIT {
            self.logs.pop_front();
        }
    }

    fn start_proxy(&mut self) {
        if !self.status.can_start() {
            return;
        }
        self.failure = None;
        self.status = ProxyStatus::Starting;
        self.push_log(LogLevel::Info, "Requested a proxy start.");
        if !self.worker.start() {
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

    fn startup(&mut self, ctx: &egui::Context) {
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
            ProxyEvent::Failed { .. } => LogLevel::Error,
            _ => LogLevel::Info,
        };
        self.push_log(level, event.log_message());
        match event {
            ProxyEvent::Starting { .. } => {
                self.status = ProxyStatus::Starting;
                self.proxy_features_enabled = true;
            }
            ProxyEvent::Running { addr } => {
                self.status = ProxyStatus::Running { addr };
                self.failure = None;
                self.proxy_features_enabled = true;
            }
            ProxyEvent::Stopping => self.status = ProxyStatus::Stopping,
            ProxyEvent::Stopped => {
                self.status = ProxyStatus::Stopped;
                self.proxy_features_enabled = false;
            }
            ProxyEvent::Failed { summary, detail } => {
                self.status = ProxyStatus::Failed;
                self.proxy_features_enabled = false;
                self.failure = Some(ProxyFailure { summary, detail });
            }
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let color = self.status.color();
            let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 4.0, color);
            ui.label(RichText::new(self.status.label()).strong().color(color));
            if ui
                .add_enabled(
                    self.status.can_start(),
                    egui::Button::new("Start").min_size(egui::vec2(64.0, 22.0)),
                )
                .clicked()
            {
                self.start_proxy();
            }
            if ui
                .add_enabled(
                    self.status.can_stop(),
                    egui::Button::new("Stop").min_size(egui::vec2(64.0, 22.0)),
                )
                .clicked()
            {
                self.stop_proxy();
            }
        });
    }

    fn failure_banner(&mut self, ui: &mut egui::Ui) {
        let Some(failure) = self.failure.clone() else {
            return;
        };
        egui::Frame::new()
            .fill(Color32::from_rgb(64, 28, 28))
            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(160, 70, 70)))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .corner_radius(6)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Proxy startup failed: {}", failure.summary))
                            .strong()
                            .color(Color32::from_rgb(255, 210, 210)),
                    );
                });
                ui.label(
                    RichText::new(&failure.detail)
                        .monospace()
                        .color(Color32::from_rgb(240, 190, 190)),
                );
                if ui.button("Retry").clicked() {
                    self.start_proxy();
                }
            });
        ui.add_space(4.0);
    }

    fn starts_and_stops(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.status.can_start(),
                    egui::Button::new("Start Proxy").min_size(egui::vec2(120.0, 28.0)),
                )
                .clicked()
            {
                self.start_proxy();
            }
            if ui
                .add_enabled(
                    self.status.can_stop(),
                    egui::Button::new("Stop Proxy").min_size(egui::vec2(120.0, 28.0)),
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

    fn proxy_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Proxy");
        ui.label(
            "Env Proxy intercepts the Roblox hosts on a loopback port; Roblox is relaunched with the \
             matching proxy environment.",
        );
        ui.add_space(8.0);
        self.starts_and_stops(ui);
        if let Some(failure) = &self.failure {
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(52, 26, 26))
                .inner_margin(egui::Margin::symmetric(10, 8))
                .corner_radius(6)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(&failure.summary)
                            .strong()
                            .color(Color32::from_rgb(255, 205, 205)),
                    );
                    ui.label(RichText::new(&failure.detail).monospace());
                });
        }
        ui.add_space(10.0);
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

                ui.label("Proxy mode");
                ui.label(self.settings.proxy_mode());
                ui.end_row();

                ui.label("CA directory");
                ui.label(proxy_ca_dir().display().to_string());
                ui.end_row();

                ui.label("Proxy features");
                ui.label(if self.proxy_features_enabled {
                    "enabled"
                } else {
                    "disabled"
                });
                ui.end_row();
            });
        ui.add_space(10.0);
        ui.label(RichText::new("Intercepted hosts").strong());
        for host in fleasion_proxy::INTERCEPTED_HOSTS {
            ui.monospace(host);
        }
    }

    fn other_tab(&mut self, ui: &mut egui::Ui, tab: DashboardTab) {
        match tab {
            DashboardTab::Replacer => {
                if let Some(error) = &self.replacer_error {
                    ui.heading(tab.label());
                    ui.colored_label(
                        Color32::from_rgb(235, 120, 120),
                        format!("Could not open the Replacer configs: {error}"),
                    );
                    return;
                }
                let enabled = self.proxy_features_enabled;
                let gate = &mut self.replacer_gate;
                let replacer = self.replacer.as_mut();
                gate.show(ui, enabled, |ui| {
                    if let Some(replacer) = replacer {
                        replacer.ui(ui);
                    }
                });
            }
            DashboardTab::Scraper => {
                if let Some(error) = &self.scraper_error {
                    ui.heading(tab.label());
                    ui.colored_label(
                        Color32::from_rgb(235, 120, 120),
                        format!("Could not open the asset cache: {error}"),
                    );
                    return;
                }
                if let Some(scraper) = self.scraper.as_mut() {
                    scraper.ui(ui);
                }
            }
            DashboardTab::Modifications => {
                ui.heading(tab.label());
                ui.label(format!(
                    "FastFlags and file modifications are configured in {}.",
                    settings_file().display()
                ));
                ui.label("The modification editor arrives with the Modifications tab port.");
            }
            DashboardTab::Miscellaneous => {
                ui.heading(tab.label());
                let enabled = self.proxy_features_enabled;
                self.misc_gate.show(ui, enabled, |ui| {
                    ui.add_space(4.0);
                    ui.label(RichText::new("Rejoin").strong());
                    ui.label("Reserved-server and last-server rejoin.");
                    ui.separator();
                    ui.label(RichText::new("Subplace blacklist").strong());
                    ui.label("Block or stall subplace teleports.");
                    ui.separator();
                    ui.label(RichText::new("Username spoofer").strong());
                    ui.label("Rewrite display names and creator fields on gamejoin traffic.");
                });
            }
            DashboardTab::SubplaceJoiner => {
                ui.heading(tab.label());
                let enabled = self.proxy_features_enabled;
                self.subplace_gate.show(ui, enabled, |ui| {
                    ui.label("Search places, list their subplaces and join one.");
                });
            }
            DashboardTab::Settings => self.settings_ui(ui),
            DashboardTab::Proxy => self.proxy_tab(ui),
        }
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading(DashboardTab::Settings.label());
        egui::Grid::new("settings_paths_grid")
            .num_columns(2)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.label("Settings file");
                ui.label(settings_file().display().to_string());
                ui.end_row();
                ui.label("Config directory");
                ui.label(config_dir().display().to_string());
                ui.end_row();
                ui.label("Cache directory");
                ui.label(cache_dir(&config_dir()).display().to_string());
                ui.end_row();
                ui.label("Version");
                ui.label(format!(
                    "{} {}",
                    fleasion_core::APP_NAME,
                    fleasion_core::APP_VERSION
                ));
                ui.end_row();
            });
        if let Some(error) = &self.tray_error {
            ui.colored_label(
                Color32::from_rgb(235, 120, 120),
                format!("Menu-bar icon: {error}"),
            );
        }
        if let Some((title, detail)) = &self.integration_error {
            ui.colored_label(
                Color32::from_rgb(235, 120, 120),
                format!("{title}: {detail}"),
            );
        }

        ui.separator();
        ui.label(RichText::new("Startup and integrations").strong());
        let mut run_on_boot = self.settings.run_on_boot();
        if ui
            .checkbox(&mut run_on_boot, "Run on boot (macOS LaunchAgent)")
            .changed()
        {
            self.set_run_on_boot(run_on_boot);
        }
        ui.label(
            RichText::new(
                "The LaunchAgent starts Fleasion at login with no dashboard; the menu-bar icon opens it.",
            )
            .weak(),
        );
        let mut desktop = self.settings.desktop_integration();
        if ui
            .checkbox(
                &mut desktop,
                "Desktop integration (~/Applications/Fleasion.app)",
            )
            .changed()
        {
            self.set_desktop_integration(desktop);
        }
        let mut close_to_tray = self.settings.close_to_tray();
        if ui
            .checkbox(&mut close_to_tray, "Close button hides to the tray")
            .changed()
        {
            match self.settings.set_close_to_tray(close_to_tray) {
                Ok(()) => self.sync_tray_settings(),
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            }
        }
        let mut always_on_top = self.settings.always_on_top();
        if ui.checkbox(&mut always_on_top, "Always on top").changed() {
            match self.settings.set_always_on_top(always_on_top) {
                Ok(()) => {
                    self.apply_always_on_top(ui.ctx());
                    self.sync_tray_settings();
                }
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            }
        }
        let mut open_on_launch = self.settings.open_dashboard_on_launch();
        if ui
            .checkbox(&mut open_on_launch, "Open dashboard on launch")
            .changed()
        {
            match self.settings.set_open_dashboard_on_launch(open_on_launch) {
                Ok(()) => self.sync_tray_settings(),
                Err(error) => {
                    self.report_integration_failure("Settings not saved", error.to_string())
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button("Open configs folder").clicked() {
                if let Err(error) = integration::open_folder(&fleasion_core::paths::configs_dir()) {
                    self.report_integration_failure("Could not open the configs folder", error);
                }
            }
            if ui.button("Open log folder").clicked() {
                if let Err(error) = integration::open_folder(&fleasion_core::paths::logs_dir()) {
                    self.report_integration_failure("Could not open the log folder", error);
                }
            }
            if ui.button("Check for updates").clicked() {
                self.start_update_check(ui.ctx());
            }
        });

        ui.separator();
        self.hotkeys_ui(ui);
    }

    fn hotkeys_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Global hotkeys").strong());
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
            ui.colored_label(
                Color32::from_rgb(235, 120, 120),
                format!("Hotkeys: {error}"),
            );
        }
        for conflict in self.hotkeys.conflicts() {
            ui.colored_label(
                Color32::from_rgb(226, 178, 79),
                format!("Hotkey conflict: {conflict}."),
            );
        }
        if let Some(target) = &self.capturing_hotkey {
            ui.colored_label(
                Color32::from_rgb(226, 178, 79),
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
            egui::Window::new("About Fleasion")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.heading(format!(
                        "{} {}",
                        fleasion_core::APP_NAME,
                        fleasion_core::APP_VERSION
                    ));
                    ui.label("Roblox asset interceptor and replacer.");
                    ui.label(env!("CARGO_PKG_REPOSITORY"));
                    ui.label(format!("Discord: {}", tray::DISCORD_INVITE));
                    ui.horizontal(|ui| {
                        if ui.button("Open repository").clicked() {
                            if let Err(error) = integration::open_url(env!("CARGO_PKG_REPOSITORY"))
                            {
                                self.report_integration_failure(
                                    "Could not open the repository",
                                    error,
                                );
                            }
                        }
                        if ui.button("Copy Discord invite").clicked() {
                            ui.ctx().copy_text(tray::DISCORD_INVITE.to_owned());
                        }
                        if ui.button("Donate").clicked() {
                            if let Err(error) = integration::open_url(tray::DONATE_URL) {
                                self.report_integration_failure(
                                    "Could not open the donation page",
                                    error,
                                );
                            }
                        }
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                    });
                });
            if close {
                self.show_about = false;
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

    fn log_panel(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Log").strong());
            ui.label(RichText::new(format!("{} entries", self.logs.len())).weak());
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for entry in &self.logs {
                    let color = match entry.level {
                        LogLevel::Info => Color32::from_rgb(210, 210, 216),
                        LogLevel::Warn => Color32::from_rgb(226, 178, 79),
                        LogLevel::Error => Color32::from_rgb(235, 120, 120),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(RichText::new(&entry.clock).weak());
                        ui.monospace(RichText::new(&entry.message).color(color));
                    });
                }
            });
    }
}

impl eframe::App for FleasionApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        for event in self.worker.poll() {
            self.handle_event(event);
        }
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

        egui::TopBottomPanel::top("dashboard_header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(crate::window_title());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    self.status_bar(ui);
                });
            });
            ui.add_space(4.0);
            self.failure_banner(ui);
            ui.horizontal_wrapped(|ui| {
                for tab in DashboardTab::all() {
                    if ui.selectable_label(self.tab == tab, tab.label()).clicked() {
                        self.tab = tab;
                    }
                }
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("dashboard_log")
            .resizable(true)
            .default_height(190.0)
            .min_height(90.0)
            .show(ctx, |ui| self.log_panel(ui));

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    self.other_tab(ui, self.tab);
                    ui.add_space(12.0);
                });
        });
        self.modals(ctx);
    }
}

/// Run the dashboard. Call from the binary's main thread.
pub fn run() -> eframe::Result<()> {
    run_with_options(false)
}

/// Run the dashboard, optionally starting hidden in the menu bar.
pub fn run_with_options(start_hidden: bool) -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(crate::window_title())
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([760.0, 480.0]),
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
    fn clock_is_hh_mm_ss() {
        let clock = clock_now();
        assert_eq!(clock.len(), 8);
        assert_eq!(clock.as_bytes()[2], b':');
        assert_eq!(clock.as_bytes()[5], b':');
    }
}
