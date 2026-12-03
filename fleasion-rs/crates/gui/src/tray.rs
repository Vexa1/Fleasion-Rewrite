//! macOS menu-bar icon and its menu.
//!
//! `tray-icon` owns the NSStatusItem. Left clicks toggle the dashboard while the
//! right-click menu mirrors Python's tray: config toggles, cache/log actions,
//! About, links, convenience settings and Exit. Callbacks arrive on the app's
//! event channel (see [`install_handlers`]) and are handled on the render
//! thread.

use std::sync::mpsc::Sender;

use eframe::egui;
use fleasion_core::Settings;

use crate::events::AppEvent;

/// Disabled title item.
pub const MENU_TITLE: &str = "fleasion.title";
/// Dashboard action.
pub const MENU_DASHBOARD: &str = "fleasion.dashboard";
/// Launch Roblox through the direct env-proxy launcher.
pub const MENU_LAUNCH_ROBLOX: &str = "fleasion.launch_roblox";
/// Configs submenu.
pub const MENU_CONFIGS: &str = "fleasion.configs";
/// Open the configs folder.
pub const MENU_CONFIGS_OPEN: &str = "fleasion.configs.open";
/// Clear the scraper cache (asks first).
pub const MENU_CLEAR_CACHE: &str = "fleasion.cache.clear";
/// Show the dashboard log panel.
pub const MENU_LOGS: &str = "fleasion.logs";
/// Open the log folder.
pub const MENU_OPEN_LOGS: &str = "fleasion.logs.open";
/// About dialog.
pub const MENU_ABOUT: &str = "fleasion.about";
/// Run a release check now.
pub const MENU_CHECK_UPDATES: &str = "fleasion.updates.check";
/// Copy the Discord invite.
pub const MENU_DISCORD: &str = "fleasion.discord";
/// Open the donation page.
pub const MENU_DONATE: &str = "fleasion.donate";
/// Settings submenu.
pub const MENU_SETTINGS: &str = "fleasion.settings";
/// Open the dashboard's Settings tab.
pub const MENU_SETTINGS_OPEN: &str = "fleasion.settings.open";
/// Run-on-boot toggle.
pub const MENU_RUN_ON_BOOT: &str = "fleasion.settings.run_on_boot";
/// Desktop integration toggle.
pub const MENU_DESKTOP_INTEGRATION: &str = "fleasion.settings.desktop_integration";
/// Close-to-tray toggle.
pub const MENU_CLOSE_TO_TRAY: &str = "fleasion.settings.close_to_tray";
/// Always-on-top toggle.
pub const MENU_ALWAYS_ON_TOP: &str = "fleasion.settings.always_on_top";
/// Open-dashboard-on-launch toggle.
pub const MENU_OPEN_ON_LAUNCH: &str = "fleasion.settings.open_on_launch";
/// Quit Fleasion.
pub const MENU_EXIT: &str = "fleasion.exit";
/// Prefix for a config enable/disable item (`config:<name>`).
pub const MENU_CONFIG_PREFIX: &str = "config:";

/// Discord invite copied by the tray item.
pub const DISCORD_INVITE: &str = "discord.gg/hXyhKehEZF";
/// Donation page.
pub const DONATE_URL: &str = "https://ko-fi.com/fleasion";

/// A user choice made in the tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    /// Show or hide the dashboard.
    ToggleDashboard,
    /// Launch Roblox directly with the Env Proxy environment.
    LaunchRoblox,
    /// Open the configs folder.
    OpenConfigsFolder,
    /// Enable or disable one replacement profile.
    ToggleConfig(String),
    /// Ask before clearing the cache.
    ConfirmClearCache,
    /// Bring the dashboard log into view.
    ShowLogs,
    /// Open the log folder.
    OpenLogsFolder,
    /// Show the About dialog.
    About,
    /// Run the GitHub release check.
    CheckUpdates,
    /// Copy the Discord invite.
    CopyDiscord,
    /// Open the donation page.
    Donate,
    /// Open the Settings tab.
    OpenSettings,
    /// Persist a settings toggle chosen from the menu.
    SetRunOnBoot(bool),
    /// Persist the desktop-integration toggle.
    SetDesktopIntegration(bool),
    /// Persist close-to-tray.
    SetCloseToTray(bool),
    /// Apply always-on-top.
    SetAlwaysOnTop(bool),
    /// Persist open-dashboard-on-launch.
    SetOpenDashboardOnLaunch(bool),
    /// Quit the process.
    Exit,
}

/// The menu-bar icon, or a no-op on other platforms.
pub struct TrayUi {
    #[cfg(target_os = "macos")]
    inner: macos::TrayInner,
}

impl TrayUi {
    /// Create the icon and menu. Must run on the main thread after the event
    /// loop has started (called from the first `update`).
    pub fn new(settings: &Settings, configs: &[(String, bool)]) -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        {
            return macos::TrayInner::new(settings, configs).map(|inner| Self { inner });
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (settings, configs);
            Err("The menu-bar icon is available in the macOS build.".to_owned())
        }
    }

    /// Resolve a menu id into an action, using the live checked state.
    #[must_use]
    pub fn action_for(&self, id: &str) -> Option<TrayAction> {
        #[cfg(target_os = "macos")]
        {
            return self.inner.action_for(id);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = id;
            None
        }
    }

    /// Mirror the current settings into the check marks.
    pub fn sync_settings(&self, settings: &Settings) {
        #[cfg(target_os = "macos")]
        self.inner.sync_settings(settings);
        #[cfg(not(target_os = "macos"))]
        let _ = settings;
    }

    /// Rebuild the configs submenu after a profile toggle or edit.
    pub fn sync_configs(&self, configs: &[(String, bool)]) {
        #[cfg(target_os = "macos")]
        self.inner.sync_configs(configs);
        #[cfg(not(target_os = "macos"))]
        let _ = configs;
    }

    /// Update the tooltip from the proxy state.
    pub fn set_proxy_running(&mut self, running: bool) {
        #[cfg(target_os = "macos")]
        self.inner.set_proxy_running(running);
        #[cfg(not(target_os = "macos"))]
        let _ = running;
    }

    /// Hide the menu-bar item (used before a clean exit).
    pub fn hide(&self) {
        #[cfg(target_os = "macos")]
        self.inner.hide();
    }
}

/// Install the tray click and menu callbacks once, at startup.
pub fn install_handlers(sender: Sender<AppEvent>, ctx: egui::Context) {
    #[cfg(target_os = "macos")]
    macos::install_handlers(sender, ctx);
    #[cfg(not(target_os = "macos"))]
    let _ = (sender, ctx);
}

#[cfg(target_os = "macos")]
mod macos {
    use std::sync::mpsc::Sender;

    use eframe::egui;
    use fleasion_core::{Settings, APP_NAME, APP_VERSION};
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::{
        TrayAction, MENU_ABOUT, MENU_ALWAYS_ON_TOP, MENU_CHECK_UPDATES, MENU_CLEAR_CACHE,
        MENU_CLOSE_TO_TRAY, MENU_CONFIGS, MENU_CONFIGS_OPEN, MENU_CONFIG_PREFIX, MENU_DASHBOARD,
        MENU_DESKTOP_INTEGRATION, MENU_DISCORD, MENU_DONATE, MENU_EXIT, MENU_LAUNCH_ROBLOX,
        MENU_LOGS, MENU_OPEN_LOGS, MENU_OPEN_ON_LAUNCH, MENU_RUN_ON_BOOT, MENU_SETTINGS,
        MENU_SETTINGS_OPEN, MENU_TITLE,
    };
    use crate::events::AppEvent;

    pub struct TrayInner {
        _tray: TrayIcon,
        configs: Submenu,
        config_folder_item: MenuItem,
        run_on_boot: CheckMenuItem,
        desktop_integration: CheckMenuItem,
        close_to_tray: CheckMenuItem,
        always_on_top: CheckMenuItem,
        open_on_launch: CheckMenuItem,
        tooltip_running: bool,
    }

    fn icon() -> Result<Icon, String> {
        let image = image::load_from_memory(include_bytes!("../assets/tray.png"))
            .map_err(|error| format!("Could not decode the tray icon: {error}"))?
            .into_rgba8();
        let (width, height) = image.dimensions();
        Icon::from_rgba(image.into_raw(), width, height)
            .map_err(|error| format!("Could not create the tray icon: {error}"))
    }

    impl TrayInner {
        pub fn new(settings: &Settings, configs: &[(String, bool)]) -> Result<Self, String> {
            let menu = Menu::new();
            menu.append(&MenuItem::with_id(
                MENU_TITLE,
                format!("{APP_NAME} {APP_VERSION}"),
                false,
                None,
            ))
            .map_err(|error| error.to_string())?;
            menu.append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            menu.append(&MenuItem::with_id(MENU_DASHBOARD, "Dashboard", true, None))
                .map_err(|error| error.to_string())?;
            menu.append(&MenuItem::with_id(
                MENU_LAUNCH_ROBLOX,
                "Launch Roblox",
                true,
                None,
            ))
            .map_err(|error| error.to_string())?;

            let configs_menu = Submenu::with_id(MENU_CONFIGS, "Configs", true);
            let config_folder_item =
                MenuItem::with_id(MENU_CONFIGS_OPEN, "Open configs folder", true, None);
            configs_menu
                .append(&config_folder_item)
                .map_err(|error| error.to_string())?;
            menu.append(&configs_menu)
                .map_err(|error| error.to_string())?;

            menu.append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            for (id, text) in [
                (MENU_CLEAR_CACHE, "Clear Cache…"),
                (MENU_LOGS, "Logs"),
                (MENU_OPEN_LOGS, "Open Logs Folder"),
                (MENU_ABOUT, "About"),
                (MENU_CHECK_UPDATES, "Check for Updates…"),
            ] {
                menu.append(&MenuItem::with_id(id, text, true, None))
                    .map_err(|error| error.to_string())?;
            }

            menu.append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            menu.append(&MenuItem::with_id(MENU_DISCORD, "Discord", true, None))
                .map_err(|error| error.to_string())?;
            menu.append(&MenuItem::with_id(MENU_DONATE, "Donate", true, None))
                .map_err(|error| error.to_string())?;

            menu.append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            let settings_menu = Submenu::with_id(MENU_SETTINGS, "Settings", true);
            settings_menu
                .append(&MenuItem::with_id(
                    MENU_SETTINGS_OPEN,
                    "Open Settings…",
                    true,
                    None,
                ))
                .map_err(|error| error.to_string())?;
            settings_menu
                .append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            let run_on_boot = CheckMenuItem::with_id(
                MENU_RUN_ON_BOOT,
                "Run on boot",
                true,
                settings.run_on_boot(),
                None,
            );
            let desktop_integration = CheckMenuItem::with_id(
                MENU_DESKTOP_INTEGRATION,
                "Desktop integration",
                true,
                settings.desktop_integration(),
                None,
            );
            let close_to_tray = CheckMenuItem::with_id(
                MENU_CLOSE_TO_TRAY,
                "Close to tray",
                true,
                settings.close_to_tray(),
                None,
            );
            let always_on_top = CheckMenuItem::with_id(
                MENU_ALWAYS_ON_TOP,
                "Always on top",
                true,
                settings.always_on_top(),
                None,
            );
            let open_on_launch = CheckMenuItem::with_id(
                MENU_OPEN_ON_LAUNCH,
                "Open dashboard on launch",
                true,
                settings.open_dashboard_on_launch(),
                None,
            );
            for item in [
                &run_on_boot as &dyn tray_icon::menu::IsMenuItem,
                &desktop_integration,
                &close_to_tray,
                &always_on_top,
                &open_on_launch,
            ] {
                settings_menu
                    .append(item)
                    .map_err(|error| error.to_string())?;
            }
            menu.append(&settings_menu)
                .map_err(|error| error.to_string())?;

            menu.append(&PredefinedMenuItem::separator())
                .map_err(|error| error.to_string())?;
            menu.append(&MenuItem::with_id(MENU_EXIT, "Exit", true, None))
                .map_err(|error| error.to_string())?;

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip(format!("{APP_NAME} — stopped"))
                .with_icon(icon()?)
                .with_icon_as_template(false)
                .build()
                .map_err(|error| format!("Could not create the menu-bar icon: {error}"))?;

            let inner = Self {
                _tray: tray,
                configs: configs_menu,
                config_folder_item,
                run_on_boot,
                desktop_integration,
                close_to_tray,
                always_on_top,
                open_on_launch,
                tooltip_running: false,
            };
            inner.sync_configs(configs);
            Ok(inner)
        }

        pub fn sync_configs(&self, configs: &[(String, bool)]) {
            while self.configs.remove_at(0).is_some() {}
            let _ = self.configs.append(&self.config_folder_item);
            if !configs.is_empty() {
                let _ = self.configs.append(&PredefinedMenuItem::separator());
            }
            for (name, enabled) in configs {
                let item = CheckMenuItem::with_id(
                    format!("{MENU_CONFIG_PREFIX}{name}"),
                    name,
                    true,
                    *enabled,
                    None,
                );
                let _ = self.configs.append(&item);
            }
        }

        pub fn sync_settings(&self, settings: &Settings) {
            self.run_on_boot.set_checked(settings.run_on_boot());
            self.desktop_integration
                .set_checked(settings.desktop_integration());
            self.close_to_tray.set_checked(settings.close_to_tray());
            self.always_on_top.set_checked(settings.always_on_top());
            self.open_on_launch
                .set_checked(settings.open_dashboard_on_launch());
        }

        pub fn set_proxy_running(&mut self, running: bool) {
            if self.tooltip_running == running {
                return;
            }
            self.tooltip_running = running;
            let status = if running { "running" } else { "stopped" };
            let _ = self
                ._tray
                .set_tooltip(Some(format!("{APP_NAME} — {status}")));
        }

        pub fn hide(&self) {
            let _ = self._tray.set_visible(false);
        }

        pub fn action_for(&self, id: &str) -> Option<TrayAction> {
            if let Some(name) = id.strip_prefix(MENU_CONFIG_PREFIX) {
                return Some(TrayAction::ToggleConfig(name.to_owned()));
            }
            Some(match id {
                MENU_DASHBOARD => TrayAction::ToggleDashboard,
                MENU_LAUNCH_ROBLOX => TrayAction::LaunchRoblox,
                MENU_CONFIGS_OPEN => TrayAction::OpenConfigsFolder,
                MENU_CLEAR_CACHE => TrayAction::ConfirmClearCache,
                MENU_LOGS => TrayAction::ShowLogs,
                MENU_OPEN_LOGS => TrayAction::OpenLogsFolder,
                MENU_ABOUT => TrayAction::About,
                MENU_CHECK_UPDATES => TrayAction::CheckUpdates,
                MENU_DISCORD => TrayAction::CopyDiscord,
                MENU_DONATE => TrayAction::Donate,
                MENU_SETTINGS_OPEN => TrayAction::OpenSettings,
                MENU_RUN_ON_BOOT => TrayAction::SetRunOnBoot(self.run_on_boot.is_checked()),
                MENU_DESKTOP_INTEGRATION => {
                    TrayAction::SetDesktopIntegration(self.desktop_integration.is_checked())
                }
                MENU_CLOSE_TO_TRAY => TrayAction::SetCloseToTray(self.close_to_tray.is_checked()),
                MENU_ALWAYS_ON_TOP => TrayAction::SetAlwaysOnTop(self.always_on_top.is_checked()),
                MENU_OPEN_ON_LAUNCH => {
                    TrayAction::SetOpenDashboardOnLaunch(self.open_on_launch.is_checked())
                }
                MENU_EXIT => TrayAction::Exit,
                _ => return None,
            })
        }
    }

    pub fn install_handlers(sender: Sender<AppEvent>, ctx: egui::Context) {
        let tray_sender = sender.clone();
        let tray_ctx = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = tray_sender.send(AppEvent::TrayLeftClick);
                tray_ctx.request_repaint();
            }
        }));
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let _ = sender.send(AppEvent::TrayMenu(event.id.0));
            ctx.request_repaint();
        }));
    }
}
