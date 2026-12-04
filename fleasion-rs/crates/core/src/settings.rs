//! `settings.json`, ported from `config/manager.py`.
//!
//! The file format is unchanged: one flat JSON object, pretty-printed with two
//! spaces, unknown keys preserved, defaults merged in. Reading applies the same
//! migrations and validation the Python application applies, so an existing
//! `settings.json` loads with identical meaning.
//!
//! Unreadable settings never crash the port: [`Settings::open_recovering`]
//! copies the bad file to `settings.json.invalid-<unix>.bak` and continues with
//! defaults, and [`SettingsLoadError`] is what a GUI uses to offer that reset.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::appearance::{self, DEFAULT_ACCENT, DEFAULT_COLOR_MODE, DEFAULT_OPACITY};
use crate::storage::{
    backup_invalid_file, bool_value, flag_string, int_value, parse_int, read_json_file, str_value,
    string_list, write_json, JsonObject, StorageError,
};

/// Keys the Python application ships, in the order `DEFAULT_SETTINGS` lists them.
///
/// Keeping the order matters: Python merges loaded settings over the defaults,
/// so a rewritten file lists known keys first and unknown keys afterwards.
#[must_use]
pub fn default_settings() -> JsonObject {
    let mut map = Map::new();
    map.insert("strip_textures".into(), Value::Bool(false));
    map.insert("enabled_configs".into(), json!([]));
    map.insert("last_config".into(), json!("Default"));
    map.insert("appearance_style".into(), json!("Glass"));
    map.insert("color_mode".into(), json!(DEFAULT_COLOR_MODE));
    map.insert("accent_color".into(), json!(DEFAULT_ACCENT));
    map.insert("glass_opacity".into(), json!(DEFAULT_OPACITY));
    map.insert(
        "custom_accent_color".into(),
        json!(appearance::DEFAULT_CUSTOM_ACCENT),
    );
    map.insert("language".into(), json!("en"));
    map.insert("audio_volume".into(), json!(70));
    map.insert("always_on_top".into(), Value::Bool(false));
    map.insert("open_dashboard_on_launch".into(), Value::Bool(true));
    map.insert("first_time_setup_complete".into(), Value::Bool(false));
    map.insert("auto_delete_cache_on_exit".into(), Value::Bool(true));
    map.insert("clear_cache_on_launch".into(), Value::Bool(true));
    map.insert("proxy_features_enabled".into(), Value::Bool(true));
    map.insert("verbose_logging".into(), Value::Bool(true));
    map.insert("proxy_mode".into(), json!("env"));
    map.insert("linux_client".into(), json!("auto"));
    map.insert("rosemary_app_path".into(), json!(""));
    map.insert("rosemary_binary_path".into(), json!(""));
    map.insert("rosemary_prefix_path".into(), json!(""));
    map.insert("env_proxy_migration_v1_complete".into(), Value::Bool(false));
    map.insert("lock_roblox_files_read_only".into(), Value::Bool(false));
    map.insert(
        "read_only_lock_migration_v1_complete".into(),
        Value::Bool(false),
    );
    map.insert("close_env_proxy_roblox_on_exit".into(), Value::Bool(true));
    map.insert("fflag_browser_source".into(), json!("public"));
    map.insert("custom_fflags_enabled".into(), Value::Bool(false));
    map.insert("custom_fflags_warning_accepted".into(), Value::Bool(false));
    map.insert("custom_fflags".into(), json!({}));
    map.insert("custom_fflag_disabled".into(), json!([]));
    map.insert("custom_fflag_keybinds".into(), json!({}));
    map.insert("custom_fflag_folders".into(), json!({}));
    map.insert("custom_fflag_disabled_folders".into(), json!([]));
    map.insert("custom_fflag_folder_keybinds".into(), json!({}));
    map.insert("custom_fflag_actions".into(), json!({}));
    map.insert(
        "linux_fflag_keybind_setup_prompted".into(),
        Value::Bool(false),
    );
    map.insert("macos_auth_source".into(), json!(""));
    map.insert("upstream_transport_mode".into(), json!("auto"));
    map.insert("upstream_http_connect_host".into(), json!(""));
    map.insert("upstream_http_connect_port".into(), json!(0));
    map.insert("upstream_http_connect_username".into(), json!(""));
    map.insert("upstream_http_connect_password".into(), json!(""));
    map.insert("upstream_socks5_host".into(), json!(""));
    map.insert("upstream_socks5_port".into(), json!(0));
    map.insert("upstream_socks5_username".into(), json!(""));
    map.insert("upstream_socks5_password".into(), json!(""));
    map.insert("wire_preserving_passthrough".into(), Value::Bool(false));
    map.insert("vpn_compat_max_assetdelivery_connections".into(), json!(16));
    map.insert("vpn_compat_max_cdn_connections".into(), json!(32));
    map.insert("run_on_boot".into(), Value::Bool(true));
    map.insert("desktop_integration".into(), Value::Bool(true));
    map.insert("close_to_tray".into(), Value::Bool(true));
    map.insert("close_scraped_games_menu_on_open".into(), Value::Bool(true));
    map.insert("close_viewer_on_replace".into(), Value::Bool(true));
    map.insert("show_replacer_notifications".into(), Value::Bool(true));
    map.insert("multi_instance_launching".into(), Value::Bool(false));
    map.insert("export_naming".into(), json!(["name", "id"]));
    map.insert(
        "scraper_column_visibility".into(),
        json!({
            "hash_name": true,
            "creator": false,
            "asset_id": true,
            "type": true,
            "size": true,
            "cached_at": true,
            "url": false
        }),
    );
    map.insert("scraper_column_widths".into(), json!({}));
    map.insert("proxy_traffic_column_widths".into(), json!({}));
    map.insert("proxy_traffic_preserve".into(), Value::Bool(false));
    map.insert("auto_replace_rules".into(), json!([]));
    map.insert("auto_replace_rules_column_widths".into(), json!({}));
    map.insert("time_wasted_seconds".into(), json!(0));
    map.insert("auto_convert_anim_rig".into(), Value::Bool(false));
    map.insert("skip_non_player_anim_replace".into(), Value::Bool(false));
    map.insert("scraper_blacklist".into(), json!([]));
    map.insert("subplace_blacklist".into(), json!([]));
    map.insert("subplace_blacklist_mode".into(), json!("block"));
    map.insert("profile_picture_entries".into(), json!([]));
    map.insert(
        "username_spoofer".into(),
        json!({
            "save_settings": false,
            "others_name": "",
            "others_apply_ingame": false,
            "others_verified": false,
            "self_name": "",
            "self_apply_ingame": false,
            "self_verified": false,
            "self_game_creator": false
        }),
    );
    map
}

/// An unreadable or structurally wrong `settings.json`.
#[derive(Debug, Clone)]
pub struct SettingsLoadError {
    /// File that could not be used.
    pub path: PathBuf,
    /// Human-readable reason, shown by the reset dialog.
    pub reason: String,
}

impl std::fmt::Display for SettingsLoadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.reason, self.path.display())
    }
}

impl std::error::Error for SettingsLoadError {}

/// A replacement config recovered from the pre-`configs/` settings layout.
#[derive(Debug)]
pub struct LegacyConfig {
    /// Config name, used as the JSON file stem.
    pub name: String,
    /// Raw config data.
    pub data: Value,
}

/// Loaded settings plus anything that has to be migrated to separate files.
#[derive(Debug)]
pub struct LoadedSettings {
    /// The settings themselves.
    pub settings: Settings,
    /// Configs that used to live inside `settings.json`.
    pub legacy_configs: Vec<LegacyConfig>,
}

/// Settings recovered after an unreadable file was copied aside.
#[derive(Debug)]
pub struct RecoveredSettings {
    /// Default settings, ready to save if the user agrees.
    pub settings: Settings,
    /// Where the unreadable file was copied, when it existed.
    pub backup: Option<PathBuf>,
}

/// In-memory settings backed by one JSON file.
#[derive(Debug, Clone)]
pub struct Settings {
    path: PathBuf,
    values: JsonObject,
}

impl Settings {
    /// Defaults for a file path, without touching the disk.
    #[must_use]
    pub fn defaults_at(path: PathBuf) -> Self {
        Self {
            path,
            values: default_settings(),
        }
    }

    /// Load settings, migrating old layouts and refusing a corrupt file.
    pub fn open(path: PathBuf) -> Result<LoadedSettings, SettingsLoadError> {
        if !path.exists() {
            return Ok(LoadedSettings {
                settings: Self::defaults_at(path),
                legacy_configs: Vec::new(),
            });
        }

        let value = read_json_file(&path).map_err(|error| SettingsLoadError {
            path: path.clone(),
            reason: format!("Could not read existing Fleasion settings ({error})"),
        })?;
        let loaded = value.as_object().ok_or_else(|| SettingsLoadError {
            path: path.clone(),
            reason: "Existing Fleasion settings are not a JSON object".to_owned(),
        })?;

        Ok(Self::from_loaded(path, loaded))
    }

    /// Load settings, copying an unreadable file aside instead of failing.
    ///
    /// Returns defaults when the file cannot be parsed. A missing file is not an
    /// error and produces no backup.
    pub fn open_recovering(path: PathBuf) -> Result<RecoveredSettings, StorageError> {
        match Self::open(path.clone()) {
            Ok(loaded) => Ok(RecoveredSettings {
                settings: loaded.settings,
                backup: None,
            }),
            Err(_) => {
                let backup = if path.exists() {
                    Some(backup_invalid_file(&path)?)
                } else {
                    None
                };
                Ok(RecoveredSettings {
                    settings: Self::defaults_at(path),
                    backup,
                })
            }
        }
    }

    /// Apply the Python migrations to a parsed object.
    #[must_use]
    pub fn from_loaded(path: PathBuf, loaded: &JsonObject) -> LoadedSettings {
        let mut legacy = Vec::new();

        if loaded.contains_key("configs") {
            if let Some(configs) = loaded.get("configs").and_then(Value::as_object) {
                for (name, data) in configs {
                    legacy.push(LegacyConfig {
                        name: name.clone(),
                        data: data.clone(),
                    });
                }
            }
            let mut values = default_settings();
            values.insert(
                "strip_textures".into(),
                loaded
                    .get("strip_textures")
                    .cloned()
                    .unwrap_or(Value::Bool(false)),
            );
            values.insert("enabled_configs".into(), json!([]));
            values.insert(
                "last_config".into(),
                loaded
                    .get("active_config")
                    .cloned()
                    .unwrap_or_else(|| json!("Default")),
            );
            return LoadedSettings {
                settings: Self { path, values },
                legacy_configs: legacy,
            };
        }

        let mut loaded = loaded.clone();
        if let Some(active) = loaded.remove("active_config") {
            if !loaded.contains_key("enabled_configs") {
                loaded.insert("enabled_configs".into(), json!([active]));
                loaded.insert("last_config".into(), active);
            }
        }

        let legacy_theme = loaded.remove("theme");
        let glass = legacy_theme.as_ref().and_then(Value::as_str) == Some("Glass");
        if !loaded.contains_key("appearance_style") {
            loaded.insert(
                "appearance_style".into(),
                json!(if glass { "Glass" } else { "Fusion" }),
            );
        }
        if !loaded.contains_key("color_mode") {
            let mode = if glass {
                "Dark".to_owned()
            } else {
                appearance::color_mode(legacy_theme.as_ref()).to_owned()
            };
            loaded.insert("color_mode".into(), json!(mode));
        }
        if !loaded.contains_key("accent_color") {
            let legacy_accent = loaded.remove("glass_accent");
            let accent = appearance::accent_name(legacy_accent.as_ref());
            loaded.insert("accent_color".into(), json!(accent));
        }

        let mut values = default_settings();
        for (key, value) in loaded {
            values.insert(key, value);
        }

        LoadedSettings {
            settings: Self { path, values },
            legacy_configs: legacy,
        }
    }

    /// File this settings object persists to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The raw settings object.
    #[must_use]
    pub fn values(&self) -> &JsonObject {
        &self.values
    }

    /// Look up one raw value.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    /// Insert one raw value without saving.
    pub fn set_raw(&mut self, key: &str, value: Value) {
        self.values.insert(key.to_owned(), value);
    }

    /// Write the settings atomically.
    pub fn save(&self) -> Result<(), SettingsSaveError> {
        write_json(&self.path, &Value::Object(self.values.clone())).map_err(SettingsSaveError::new)
    }

    /// Replace the file with defaults after an explicit reset decision.
    pub fn reset(path: &Path) -> Result<(), SettingsSaveError> {
        write_json(path, &Value::Object(default_settings())).map_err(SettingsSaveError::new)
    }

    fn set_and_save(&mut self, key: &str, value: Value) -> Result<(), SettingsSaveError> {
        self.values.insert(key.to_owned(), value);
        self.save()
    }

    /// Compatibility view of the former combined theme setting.
    #[must_use]
    pub fn theme(&self) -> String {
        if self.appearance_style() == "Glass" {
            "Glass".to_owned()
        } else {
            self.color_mode().to_owned()
        }
    }

    /// Set the combined theme the way the old setting did.
    pub fn set_theme(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let glass = value == "Glass";
        self.values.insert(
            "appearance_style".into(),
            json!(if glass { "Glass" } else { "Fusion" }),
        );
        let mode = if glass {
            "Dark".to_owned()
        } else {
            let reference = Value::String(value.to_owned());
            appearance::color_mode(Some(&reference)).to_owned()
        };
        self.values.insert("color_mode".into(), json!(mode));
        self.save()
    }

    /// Widget style (`Fusion` or `Glass`).
    #[must_use]
    pub fn appearance_style(&self) -> &'static str {
        appearance::appearance_style(self.get("appearance_style"))
    }

    /// Persist the widget style.
    pub fn set_appearance_style(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = appearance::appearance_style(Some(&Value::String(value.to_owned())));
        self.set_and_save("appearance_style", json!(normalised))
    }

    /// Colour theme.
    #[must_use]
    pub fn color_mode(&self) -> &'static str {
        appearance::color_mode(self.get("color_mode"))
    }

    /// Persist the colour theme.
    pub fn set_color_mode(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = appearance::color_mode(Some(&Value::String(value.to_owned())));
        self.set_and_save("color_mode", json!(normalised))
    }

    /// Accent selection (a name or `#rrggbb`).
    #[must_use]
    pub fn accent_color(&self) -> String {
        appearance::accent_name(self.get("accent_color"))
    }

    /// Persist the accent selection.
    pub fn set_accent_color(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = appearance::accent_name(Some(&Value::String(value.to_owned())));
        self.set_and_save("accent_color", json!(normalised))
    }

    /// Custom accent colour, kept for the accent picker.
    #[must_use]
    pub fn custom_accent_color(&self) -> String {
        str_value(
            self.get("custom_accent_color"),
            appearance::DEFAULT_CUSTOM_ACCENT,
        )
        .to_owned()
    }

    /// Persist the custom accent colour.
    pub fn set_custom_accent_color(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        self.set_and_save("custom_accent_color", json!(value))
    }

    /// Glass tint opacity, clamped to `0.2..=1.0`.
    #[must_use]
    pub fn glass_opacity(&self) -> f64 {
        match self.get("glass_opacity") {
            Some(Value::Number(number)) => {
                appearance::clamp_opacity(number.as_f64().unwrap_or(DEFAULT_OPACITY))
            }
            _ => DEFAULT_OPACITY,
        }
    }

    /// Persist glass opacity, rounded to two decimals like the Python setter.
    pub fn set_glass_opacity(&mut self, value: f64) -> Result<(), SettingsSaveError> {
        let rounded = (appearance::clamp_opacity(value) * 100.0).round() / 100.0;
        self.set_and_save("glass_opacity", json!(rounded))
    }

    /// Glass backdrop.
    #[must_use]
    pub fn glass_backdrop(&self) -> &'static str {
        appearance::backdrop(self.get("glass_backdrop"))
    }

    /// Persist the glass backdrop.
    pub fn set_glass_backdrop(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = appearance::backdrop(Some(&Value::String(value.to_owned())));
        self.set_and_save("glass_backdrop", json!(normalised))
    }

    /// Language code.
    #[must_use]
    pub fn language(&self) -> String {
        appearance::normalize_language(&str_value(self.get("language"), "en"))
    }

    /// Persist a language code.
    pub fn set_language(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        self.set_and_save("language", json!(appearance::normalize_language(value)))
    }

    /// Audio preview volume, `0..=100`.
    #[must_use]
    pub fn audio_volume(&self) -> i64 {
        int_value(self.get("audio_volume"), 70)
    }

    /// Persist the audio volume, clamped to `0..=100`.
    pub fn set_audio_volume(&mut self, value: i64) -> Result<(), SettingsSaveError> {
        self.set_and_save("audio_volume", json!(value.clamp(0, 100)))
    }

    /// How Roblox traffic reaches the local proxy.
    ///
    /// The Rust dashboard supports the no-sudo Env Proxy and System Proxy
    /// modes. Python's legacy `hosts` mode needs the privileged helper and is
    /// migrated to `env`, which is also the default.
    #[must_use]
    pub fn proxy_mode(&self) -> &'static str {
        match str_value(self.get("proxy_mode"), "env")
            .to_lowercase()
            .as_str()
        {
            "system_proxy" => "system_proxy",
            _ => "env",
        }
    }

    /// Persist the proxy mode.
    pub fn set_proxy_mode(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = match value.to_lowercase().as_str() {
            "system_proxy" => "system_proxy",
            _ => "env",
        };
        self.set_and_save("proxy_mode", json!(normalised))
    }

    /// Client-facing TLS version for intercepted connections.
    ///
    /// `"auto"` offers TLS 1.2 and 1.3, `"tls12"` pins 1.2 (the default,
    /// Python's `PROXY_TLS_MAX_VERSION`) and `"tls13"` pins 1.3.
    #[must_use]
    pub fn intercept_tls_version(&self) -> &'static str {
        match str_value(self.get("intercept_tls_version"), "tls12")
            .to_lowercase()
            .as_str()
        {
            "auto" => "auto",
            "tls13" => "tls13",
            _ => "tls12",
        }
    }

    /// Persist the client-facing TLS version.
    pub fn set_intercept_tls_version(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = match value.to_lowercase().as_str() {
            "auto" => "auto",
            "tls13" => "tls13",
            _ => "tls12",
        };
        self.set_and_save("intercept_tls_version", json!(normalised))
    }

    /// Whether the proxy features are enabled.
    ///
    /// macOS only allows them together with the managed Rosemary launch path,
    /// exactly as `ConfigManager.proxy_features_enabled` does.
    #[must_use]
    pub fn proxy_features_enabled(&self) -> bool {
        if cfg!(target_os = "macos") && !self.macos_rosemary_enabled() {
            return false;
        }
        bool_value(self.get("proxy_features_enabled"), true)
    }

    /// Persist the proxy feature toggle, refusing to enable it on macOS
    /// without the managed launch path.
    pub fn set_proxy_features_enabled(&mut self, value: bool) -> Result<(), SettingsSaveError> {
        let allowed = value && (!cfg!(target_os = "macos") || self.macos_rosemary_enabled());
        self.set_and_save("proxy_features_enabled", Value::Bool(allowed))
    }

    /// Whether the user opted into the managed Rosemary launch on macOS.
    #[must_use]
    pub fn macos_rosemary_enabled(&self) -> bool {
        bool_value(self.get("macos_rosemary_enabled"), false)
    }

    /// Persist the managed Rosemary opt-in.
    pub fn set_macos_rosemary_enabled(&mut self, value: bool) -> Result<(), SettingsSaveError> {
        self.set_and_save("macos_rosemary_enabled", Value::Bool(value))
    }

    /// Upstream transport selection.
    #[must_use]
    pub fn upstream_transport_mode(&self) -> &'static str {
        match str_value(self.get("upstream_transport_mode"), "auto")
            .to_lowercase()
            .as_str()
        {
            "direct_ip" => "direct_ip",
            "system_proxy" => "system_proxy",
            "http_connect" => "http_connect",
            "socks5" => "socks5",
            _ => "auto",
        }
    }

    /// Persist the upstream transport selection.
    pub fn set_upstream_transport_mode(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = match value.to_lowercase().as_str() {
            "direct_ip" => "direct_ip",
            "system_proxy" => "system_proxy",
            "http_connect" => "http_connect",
            "socks5" => "socks5",
            _ => "auto",
        };
        self.set_and_save("upstream_transport_mode", json!(normalised))
    }

    /// Wire-preserving passthrough, including the legacy string spellings.
    #[must_use]
    pub fn wire_preserving_passthrough(&self) -> bool {
        match self.get("wire_preserving_passthrough") {
            Some(Value::String(text)) => {
                matches!(
                    text.trim().to_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            }
            Some(Value::Bool(flag)) => *flag,
            _ => false,
        }
    }

    /// Persist wire-preserving passthrough.
    pub fn set_wire_preserving_passthrough(
        &mut self,
        value: bool,
    ) -> Result<(), SettingsSaveError> {
        self.set_and_save("wire_preserving_passthrough", Value::Bool(value))
    }

    /// Roblox login source on macOS (a browser name, `manual`, or empty).
    #[must_use]
    pub fn macos_auth_source(&self) -> String {
        const VALID: [&str; 10] = [
            "", "manual", "Chrome", "Safari", "Firefox", "Brave", "Edge", "Chromium", "Opera",
            "Vivaldi",
        ];
        let value = str_value(self.get("macos_auth_source"), "").to_owned();
        if VALID.contains(&value.as_str()) {
            value
        } else {
            String::new()
        }
    }

    /// Persist the macOS Roblox login source.
    pub fn set_macos_auth_source(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        const VALID: [&str; 10] = [
            "", "manual", "Chrome", "Safari", "Firefox", "Brave", "Edge", "Chromium", "Opera",
            "Vivaldi",
        ];
        let normalised = if VALID.contains(&value) { value } else { "" };
        self.set_and_save("macos_auth_source", json!(normalised))
    }

    /// Last FastFlag browser source.
    #[must_use]
    pub fn fflag_browser_source(&self) -> &'static str {
        if str_value(self.get("fflag_browser_source"), "public") == "client" {
            "client"
        } else {
            "public"
        }
    }

    /// Persist the FastFlag browser source.
    pub fn set_fflag_browser_source(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = if value == "client" {
            "client"
        } else {
            "public"
        };
        self.set_and_save("fflag_browser_source", json!(normalised))
    }

    /// Subplace blacklist action.
    #[must_use]
    pub fn subplace_blacklist_mode(&self) -> &'static str {
        match self.get("subplace_blacklist_mode").and_then(Value::as_str) {
            Some("stall") => "stall",
            _ => "block",
        }
    }

    /// Persist the subplace blacklist action.
    pub fn set_subplace_blacklist_mode(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        let normalised = if value == "stall" { "stall" } else { "block" };
        self.set_and_save("subplace_blacklist_mode", json!(normalised))
    }

    /// Upstream HTTP CONNECT credentials and port.
    #[must_use]
    pub fn upstream_http_connect_host(&self) -> String {
        str_value(self.get("upstream_http_connect_host"), "").to_owned()
    }

    #[must_use]
    pub fn upstream_http_connect_port(&self) -> i64 {
        parse_int(self.get("upstream_http_connect_port"), 0).clamp(0, 65535)
    }

    #[must_use]
    pub fn upstream_http_connect_username(&self) -> String {
        str_value(self.get("upstream_http_connect_username"), "").to_owned()
    }

    #[must_use]
    pub fn upstream_http_connect_password(&self) -> String {
        str_value(self.get("upstream_http_connect_password"), "").to_owned()
    }

    /// Upstream SOCKS5 settings.
    #[must_use]
    pub fn upstream_socks5_host(&self) -> String {
        str_value(self.get("upstream_socks5_host"), "").to_owned()
    }

    #[must_use]
    pub fn upstream_socks5_port(&self) -> i64 {
        parse_int(self.get("upstream_socks5_port"), 0).clamp(0, 65535)
    }

    #[must_use]
    pub fn upstream_socks5_username(&self) -> String {
        str_value(self.get("upstream_socks5_username"), "").to_owned()
    }

    #[must_use]
    pub fn upstream_socks5_password(&self) -> String {
        str_value(self.get("upstream_socks5_password"), "").to_owned()
    }

    /// VPN connection caps.
    #[must_use]
    pub fn vpn_compat_max_assetdelivery_connections(&self) -> i64 {
        parse_int(self.get("vpn_compat_max_assetdelivery_connections"), 16).clamp(1, 128)
    }

    #[must_use]
    pub fn vpn_compat_max_cdn_connections(&self) -> i64 {
        parse_int(self.get("vpn_compat_max_cdn_connections"), 32).clamp(1, 256)
    }

    /// Total seconds wasted clearing caches, never negative.
    #[must_use]
    pub fn time_wasted_seconds(&self) -> i64 {
        int_value(self.get("time_wasted_seconds"), 0)
    }

    /// Persist the time-wasted counter.
    pub fn set_time_wasted_seconds(&mut self, value: i64) -> Result<(), SettingsSaveError> {
        self.set_and_save("time_wasted_seconds", json!(value.max(0)))
    }

    /// Export filename order (`name`, `id`, `hash`).
    #[must_use]
    pub fn export_naming(&self) -> Vec<String> {
        string_list(self.get("export_naming"), &["name", "id"])
    }

    /// Persist the export filename order.
    pub fn set_export_naming(&mut self, values: &[String]) -> Result<(), SettingsSaveError> {
        self.set_and_save("export_naming", json!(values))
    }

    /// Whether one export naming option is enabled.
    #[must_use]
    pub fn is_export_naming_enabled(&self, option: &str) -> bool {
        self.export_naming().iter().any(|item| item == option)
    }

    /// Toggle one export naming option, returning its new state.
    pub fn toggle_export_naming(&mut self, option: &str) -> Result<bool, SettingsSaveError> {
        let mut options = self.export_naming();
        let enabled = if let Some(index) = options.iter().position(|item| item == option) {
            options.remove(index);
            false
        } else {
            options.push(option.to_owned());
            true
        };
        self.set_export_naming(&options)?;
        Ok(enabled)
    }

    /// Scraper and subplace blacklists.
    #[must_use]
    pub fn scraper_blacklist(&self) -> Vec<String> {
        string_list(self.get("scraper_blacklist"), &[])
    }

    #[must_use]
    pub fn subplace_blacklist(&self) -> Vec<String> {
        string_list(self.get("subplace_blacklist"), &[])
    }

    /// Persist the scraper blacklist.
    pub fn set_scraper_blacklist(&mut self, values: &[String]) -> Result<(), SettingsSaveError> {
        self.set_and_save("scraper_blacklist", json!(values))
    }

    /// Persist the subplace blacklist.
    pub fn set_subplace_blacklist(&mut self, values: &[String]) -> Result<(), SettingsSaveError> {
        self.set_and_save("subplace_blacklist", json!(values))
    }

    /// Custom accent swatch entries for the profile-picture spoofer.
    #[must_use]
    pub fn profile_picture_entries(&self) -> Vec<Value> {
        self.get("profile_picture_entries")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter(|item| item.is_object())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Persist the profile-picture entries.
    pub fn set_profile_picture_entries(
        &mut self,
        values: &[Value],
    ) -> Result<(), SettingsSaveError> {
        self.set_and_save("profile_picture_entries", json!(values))
    }

    /// Raw custom FastFlags (`name` → string value).
    #[must_use]
    pub fn custom_fflags(&self) -> JsonObject {
        normalize_custom_fflags(self.get("custom_fflags"))
    }

    /// Persist normalised custom FastFlags.
    pub fn set_custom_fflags(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        self.set_and_save(
            "custom_fflags",
            Value::Object(normalize_custom_fflags(Some(value))),
        )
    }

    /// Names of temporarily disabled custom FastFlags.
    #[must_use]
    pub fn custom_fflag_disabled(&self) -> Vec<String> {
        normalize_name_list(self.get("custom_fflag_disabled"))
    }

    /// Persist the disabled flag names.
    pub fn set_custom_fflag_disabled(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        let names = normalize_name_list(Some(value));
        self.set_and_save("custom_fflag_disabled", json!(names))
    }

    /// FastFlag folders (`folder` → member names).
    #[must_use]
    pub fn custom_fflag_folders(&self) -> JsonObject {
        normalize_folders(self.get("custom_fflag_folders"))
    }

    /// Persist FastFlag folders.
    pub fn set_custom_fflag_folders(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        let folders = normalize_folders(Some(value));
        self.set_and_save("custom_fflag_folders", Value::Object(folders))
    }

    /// FastFlag folders whose members are temporarily disabled.
    #[must_use]
    pub fn custom_fflag_disabled_folders(&self) -> Vec<String> {
        normalize_name_list(self.get("custom_fflag_disabled_folders"))
    }

    /// Persist disabled FastFlag folders.
    pub fn set_custom_fflag_disabled_folders(
        &mut self,
        value: &Value,
    ) -> Result<(), SettingsSaveError> {
        let names = normalize_name_list(Some(value));
        self.set_and_save("custom_fflag_disabled_folders", json!(names))
    }

    /// Global hotkeys per custom FastFlag.
    #[must_use]
    pub fn custom_fflag_keybinds(&self) -> JsonObject {
        normalize_keybinds(self.get("custom_fflag_keybinds"))
    }

    /// Persist per-flag hotkeys.
    pub fn set_custom_fflag_keybinds(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        let binds = normalize_keybinds(Some(value));
        self.set_and_save("custom_fflag_keybinds", Value::Object(binds))
    }

    /// Global hotkeys per FastFlag folder.
    #[must_use]
    pub fn custom_fflag_folder_keybinds(&self) -> JsonObject {
        normalize_keybinds(self.get("custom_fflag_folder_keybinds"))
    }

    /// Persist per-folder hotkeys.
    pub fn set_custom_fflag_folder_keybinds(
        &mut self,
        value: &Value,
    ) -> Result<(), SettingsSaveError> {
        let binds = normalize_keybinds(Some(value));
        self.set_and_save("custom_fflag_folder_keybinds", Value::Object(binds))
    }

    /// Named FastFlag actions with optional hotkeys.
    #[must_use]
    pub fn custom_fflag_actions(&self) -> JsonObject {
        normalize_actions(self.get("custom_fflag_actions"))
    }

    /// Persist named FastFlag actions.
    pub fn set_custom_fflag_actions(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        let actions = normalize_actions(Some(value));
        self.set_and_save("custom_fflag_actions", Value::Object(actions))
    }

    /// Username spoofer state, merged over the defaults.
    #[must_use]
    pub fn username_spoofer(&self) -> JsonObject {
        let mut base = default_settings()
            .get("username_spoofer")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(saved) = self.get("username_spoofer").and_then(Value::as_object) {
            for (key, value) in saved {
                base.insert(key.clone(), value.clone());
            }
        }
        base
    }

    /// Persist the username spoofer state with the same field coercion as Python.
    pub fn set_username_spoofer(&mut self, value: &Value) -> Result<(), SettingsSaveError> {
        let base_defaults = default_settings()
            .get("username_spoofer")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut base = base_defaults.clone();
        if let Some(saved) = value.as_object() {
            let truthy = |key: &str| {
                saved
                    .get(key)
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| bool_value(base_defaults.get(key), false))
            };
            let text = |key: &str| {
                saved
                    .get(key)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| str_value(base_defaults.get(key), "").to_owned())
            };
            base.insert("save_settings".into(), Value::Bool(truthy("save_settings")));
            base.insert("others_name".into(), json!(text("others_name")));
            base.insert(
                "others_apply_ingame".into(),
                Value::Bool(truthy("others_apply_ingame")),
            );
            base.insert(
                "others_verified".into(),
                Value::Bool(truthy("others_verified")),
            );
            base.insert("self_name".into(), json!(text("self_name")));
            base.insert(
                "self_apply_ingame".into(),
                Value::Bool(truthy("self_apply_ingame")),
            );
            base.insert("self_verified".into(), Value::Bool(truthy("self_verified")));
            base.insert(
                "self_game_creator".into(),
                Value::Bool(truthy("self_game_creator")),
            );
        }
        self.set_and_save("username_spoofer", Value::Object(base))
    }

    /// Whether the `strip_textures` toggle is on.
    #[must_use]
    pub fn strip_textures(&self) -> bool {
        bool_value(self.get("strip_textures"), false)
    }

    /// Persist `strip_textures`.
    pub fn set_strip_textures(&mut self, value: bool) -> Result<(), SettingsSaveError> {
        self.set_and_save("strip_textures", Value::Bool(value))
    }

    /// Saved window geometry string.
    #[must_use]
    pub fn window_geometry(&self) -> String {
        str_value(self.get("window_geometry"), "").to_owned()
    }

    /// Persist window geometry.
    pub fn set_window_geometry(&mut self, value: &str) -> Result<(), SettingsSaveError> {
        self.set_and_save("window_geometry", json!(value))
    }
}

macro_rules! bool_accessors {
    ($(($get:ident, $set:ident, $key:literal, $default:expr)),+ $(,)?) => {
        impl Settings {
            $(
                #[must_use]
                pub fn $get(&self) -> bool {
                    bool_value(self.get($key), $default)
                }

                /// Persist this toggle.
                pub fn $set(&mut self, value: bool) -> Result<(), SettingsSaveError> {
                    self.set_and_save($key, Value::Bool(value))
                }
            )+
        }
    };
}

bool_accessors!(
    (
        verbose_logging,
        set_verbose_logging,
        "verbose_logging",
        true
    ),
    (always_on_top, set_always_on_top, "always_on_top", false),
    (
        open_dashboard_on_launch,
        set_open_dashboard_on_launch,
        "open_dashboard_on_launch",
        true
    ),
    (
        first_time_setup_complete,
        set_first_time_setup_complete,
        "first_time_setup_complete",
        false
    ),
    (
        auto_delete_cache_on_exit,
        set_auto_delete_cache_on_exit,
        "auto_delete_cache_on_exit",
        true
    ),
    (
        clear_cache_on_launch,
        set_clear_cache_on_launch,
        "clear_cache_on_launch",
        true
    ),
    (
        env_proxy_migration_v1_complete,
        set_env_proxy_migration_v1_complete,
        "env_proxy_migration_v1_complete",
        false
    ),
    (
        lock_roblox_files_read_only,
        set_lock_roblox_files_read_only,
        "lock_roblox_files_read_only",
        false
    ),
    (
        read_only_lock_migration_v1_complete,
        set_read_only_lock_migration_v1_complete,
        "read_only_lock_migration_v1_complete",
        false
    ),
    (
        close_env_proxy_roblox_on_exit,
        set_close_env_proxy_roblox_on_exit,
        "close_env_proxy_roblox_on_exit",
        true
    ),
    (
        custom_fflags_enabled,
        set_custom_fflags_enabled,
        "custom_fflags_enabled",
        false
    ),
    (
        custom_fflags_warning_accepted,
        set_custom_fflags_warning_accepted,
        "custom_fflags_warning_accepted",
        false
    ),
    (
        linux_fflag_keybind_setup_prompted,
        set_linux_fflag_keybind_setup_prompted,
        "linux_fflag_keybind_setup_prompted",
        false
    ),
    (run_on_boot, set_run_on_boot, "run_on_boot", true),
    (
        desktop_integration,
        set_desktop_integration,
        "desktop_integration",
        true
    ),
    (close_to_tray, set_close_to_tray, "close_to_tray", true),
    (
        close_scraped_games_menu_on_open,
        set_close_scraped_games_menu_on_open,
        "close_scraped_games_menu_on_open",
        true
    ),
    (
        close_scraped_games_on_open,
        set_close_scraped_games_on_open,
        "close_scraped_games_on_open",
        true
    ),
    (
        close_viewer_on_replace,
        set_close_viewer_on_replace,
        "close_viewer_on_replace",
        true
    ),
    (
        show_replacer_notifications,
        set_show_replacer_notifications,
        "show_replacer_notifications",
        true
    ),
    (
        multi_instance_launching,
        set_multi_instance_launching,
        "multi_instance_launching",
        false
    ),
    (
        auto_convert_anim_rig,
        set_auto_convert_anim_rig,
        "auto_convert_anim_rig",
        false
    ),
    (
        skip_non_player_anim_replace,
        set_skip_non_player_anim_replace,
        "skip_non_player_anim_replace",
        false
    ),
    (show_names, set_show_names, "show_names", true),
    (
        show_creator_id,
        set_show_creator_id,
        "show_creator_id",
        false
    ),
    (
        proxy_traffic_preserve,
        set_proxy_traffic_preserve,
        "proxy_traffic_preserve",
        false
    ),
);

/// Normalise a custom FastFlag mapping to string values.
#[must_use]
pub fn normalize_custom_fflags(value: Option<&Value>) -> JsonObject {
    let mut normalised = JsonObject::new();
    let Some(source) = value.and_then(Value::as_object) else {
        return normalised;
    };
    for (raw_name, raw_value) in source {
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        if let Some(text) = flag_string(raw_value) {
            normalised.insert(name.to_owned(), Value::String(text));
        }
    }
    normalised
}

fn normalize_name_list(value: Option<&Value>) -> Vec<String> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut names: Vec<String> = items
        .iter()
        .filter_map(Value::as_str)
        .map(|item| item.trim().to_owned())
        .filter(|item| !item.is_empty())
        .collect();
    names.sort_by_key(|name| name.to_lowercase());
    names.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    names
}

fn normalize_folders(value: Option<&Value>) -> JsonObject {
    let mut normalised = JsonObject::new();
    let Some(source) = value.and_then(Value::as_object) else {
        return normalised;
    };
    let mut assigned: Vec<String> = Vec::new();
    for (raw_folder, raw_names) in source {
        let folder = raw_folder.trim();
        let Some(items) = raw_names.as_array() else {
            continue;
        };
        if folder.is_empty() {
            continue;
        }
        let mut names: Vec<String> = Vec::new();
        for raw_name in items {
            let Some(raw_name) = raw_name.as_str() else {
                continue;
            };
            let name = raw_name.trim().to_owned();
            if name.is_empty() || assigned.iter().any(|seen| *seen == name) {
                continue;
            }
            assigned.push(name.clone());
            names.push(name);
        }
        names.sort_by_key(|name| name.to_lowercase());
        names.dedup();
        normalised.insert(folder.to_owned(), json!(names));
    }
    normalised
}

const LINUX_MAX_SCAN_CODE: i64 = 0x2FF;
const WINDOWS_MAX_SCAN_CODE: i64 = 0xFF;
const LINUX_MOUSE_BUTTON_CODES: [i64; 5] = [0x110, 0x111, 0x112, 0x113, 0x114];
const WINDOWS_MOUSE_BUTTON_CODES: [i64; 5] = [1, 2, 4, 5, 6];

fn normalize_keybinds(value: Option<&Value>) -> JsonObject {
    let mut normalised = JsonObject::new();
    let Some(source) = value.and_then(Value::as_object) else {
        return normalised;
    };
    for (raw_name, raw_binding) in source {
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        let Some(binding) = raw_binding.as_object() else {
            continue;
        };
        if let Some(cleaned) = normalize_keybind(binding) {
            normalised.insert(name.to_owned(), Value::Object(cleaned));
        }
    }
    normalised
}

fn normalize_keybind(binding: &JsonObject) -> Option<JsonObject> {
    let modifiers = match binding.get("modifiers") {
        None => 0,
        Some(value) => value.as_i64().filter(|number| number & !0x0F == 0)?,
    };
    let platform = binding.get("platform").and_then(Value::as_str);
    let kind = binding
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("key")
        .to_owned();

    if kind == "mouse_wheel" {
        let platform = platform.filter(|value| *value == "linux_evdev" || *value == "windows")?;
        let direction = binding.get("direction").and_then(Value::as_str)?;
        if direction != "up" && direction != "down" {
            return None;
        }
        let mut cleaned = JsonObject::new();
        cleaned.insert("platform".into(), json!(platform));
        cleaned.insert("kind".into(), json!("mouse_wheel"));
        cleaned.insert("direction".into(), json!(direction));
        cleaned.insert("modifiers".into(), json!(modifiers));
        return Some(cleaned);
    }
    if kind != "key" && kind != "mouse_button" {
        return None;
    }

    if platform == Some("macos") {
        if kind != "key" {
            return None;
        }
        let code = binding.get("code").and_then(Value::as_str)?;
        if code.is_empty()
            || code.len() > 32
            || !code
                .chars()
                .all(|character| character.is_ascii_alphanumeric())
        {
            return None;
        }
        let mut cleaned = JsonObject::new();
        cleaned.insert("platform".into(), json!("macos"));
        cleaned.insert("code".into(), json!(code));
        cleaned.insert("modifiers".into(), json!(modifiers));
        return Some(cleaned);
    }

    let scan_code = binding.get("scan_code").and_then(Value::as_i64)?;
    let extended = binding.get("extended").and_then(Value::as_bool);

    match platform {
        Some("linux_evdev") => {
            if scan_code <= 0 || scan_code > LINUX_MAX_SCAN_CODE {
                return None;
            }
            if kind == "mouse_button" && !LINUX_MOUSE_BUTTON_CODES.contains(&scan_code) {
                return None;
            }
            let mut cleaned = JsonObject::new();
            cleaned.insert("platform".into(), json!("linux_evdev"));
            if kind == "mouse_button" {
                cleaned.insert("kind".into(), json!("mouse_button"));
            }
            cleaned.insert("scan_code".into(), json!(scan_code));
            cleaned.insert("modifiers".into(), json!(modifiers));
            Some(cleaned)
        }
        Some("windows") | None => {
            if scan_code <= 0 || scan_code > WINDOWS_MAX_SCAN_CODE {
                return None;
            }
            if kind == "mouse_button" && !WINDOWS_MOUSE_BUTTON_CODES.contains(&scan_code) {
                return None;
            }
            let mut cleaned = JsonObject::new();
            if platform == Some("windows") {
                cleaned.insert("platform".into(), json!("windows"));
            }
            if kind == "mouse_button" {
                cleaned.insert("kind".into(), json!("mouse_button"));
            }
            cleaned.insert("scan_code".into(), json!(scan_code));
            cleaned.insert("extended".into(), Value::Bool(extended.unwrap_or(false)));
            cleaned.insert("modifiers".into(), json!(modifiers));
            Some(cleaned)
        }
        Some(_) => None,
    }
}

fn normalize_actions(value: Option<&Value>) -> JsonObject {
    let mut normalised = JsonObject::new();
    let Some(source) = value.and_then(Value::as_object) else {
        return normalised;
    };
    for (raw_name, raw_action) in source {
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        let Some(action) = raw_action.as_object() else {
            continue;
        };
        let flags = normalize_custom_fflags(action.get("flags"));
        if flags.is_empty() {
            continue;
        }
        let mut cleaned = JsonObject::new();
        cleaned.insert("flags".into(), Value::Object(flags));

        let mut wrapper = JsonObject::new();
        wrapper.insert(
            name.to_owned(),
            action.get("keybind").cloned().unwrap_or(Value::Null),
        );
        if let Some(binding) = normalize_keybinds(Some(&Value::Object(wrapper))).get(name) {
            cleaned.insert("keybind".into(), binding.clone());
        }
        normalised.insert(name.to_owned(), Value::Object(cleaned));
    }
    normalised
}

/// Error returned when a settings write fails.
#[derive(Debug)]
pub struct SettingsSaveError {
    source: StorageError,
}

impl SettingsSaveError {
    fn new(source: StorageError) -> Self {
        Self { source }
    }
}

impl std::fmt::Display for SettingsSaveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "could not save settings: {}", self.source)
    }
}

impl std::error::Error for SettingsSaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        default_settings, normalize_custom_fflags, normalize_keybinds, Settings, SettingsLoadError,
    };
    use crate::storage::tempdir::TempDir;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn sample(path: PathBuf, body: &str) -> PathBuf {
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, body).expect("write fixture");
        path
    }

    #[test]
    fn intercept_tls_version_defaults_to_tls12_and_normalises() {
        // The key is written on the first change instead of shipping in
        // DEFAULT_SETTINGS, which stays byte-for-byte equal to Python's.
        let dir = TempDir::new("intercept-tls");
        let mut settings = Settings::defaults_at(dir.path().join("settings.json"));
        assert_eq!(settings.intercept_tls_version(), "tls12");
        settings.set_intercept_tls_version("TLS13").expect("save");
        assert_eq!(settings.intercept_tls_version(), "tls13");
        settings
            .set_intercept_tls_version("nonsense")
            .expect("save");
        assert_eq!(settings.intercept_tls_version(), "tls12");
    }

    #[test]
    fn defaults_are_a_flat_json_object_matching_python_keys() {
        let defaults = default_settings();
        assert_eq!(defaults.len(), 72, "same key count as DEFAULT_SETTINGS");
        assert_eq!(
            defaults.get("proxy_mode").and_then(|v| v.as_str()),
            Some("env")
        );
        assert_eq!(
            defaults
                .get("export_naming")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );
        assert!(defaults
            .get("username_spoofer")
            .expect("spoofer")
            .is_object());
    }

    #[test]
    fn existing_settings_merge_defaults_and_keep_unknown_keys() {
        let dir = TempDir::new("merge");
        let path = sample(
            dir.path().join("settings.json"),
            r#"{"proxy_mode":"system_proxy","custom_key":42,"language":"fr"}"#,
        );

        let loaded = Settings::open(path).expect("load").settings;
        assert_eq!(loaded.proxy_mode(), "system_proxy");
        assert_eq!(loaded.language(), "fr");
        assert_eq!(loaded.get("custom_key"), Some(&json!(42)));
        assert!(loaded.run_on_boot(), "missing keys come from defaults");
    }

    #[test]
    fn legacy_theme_and_active_config_are_migrated() {
        let dir = TempDir::new("legacy");
        let path = sample(
            dir.path().join("settings.json"),
            r#"{"theme":"Glass","glass_accent":"Violet","active_config":"PvP"}"#,
        );

        let loaded = Settings::open(path).expect("load").settings;
        assert_eq!(loaded.appearance_style(), "Glass");
        assert_eq!(loaded.color_mode(), "Dark");
        assert_eq!(loaded.accent_color(), "Violet");
        assert_eq!(loaded.get("theme"), None);
        assert_eq!(
            loaded.get("enabled_configs"),
            Some(&json!(["PvP"])),
            "active_config migrates into enabled_configs"
        );
    }

    #[test]
    fn invalid_settings_are_backed_up_and_defaults_returned() {
        let dir = TempDir::new("invalid");
        let path = sample(dir.path().join("settings.json"), "{ this is not json");

        let recovered = Settings::open_recovering(path.clone()).expect("recover");
        assert_eq!(recovered.settings.proxy_mode(), "env");
        let backup = recovered.backup.expect("backup path");
        assert_eq!(
            fs::read_to_string(&backup).expect("backup"),
            "{ this is not json"
        );
        assert!(path.exists(), "the original file is not removed");
    }

    #[test]
    fn non_object_settings_report_a_load_error() {
        let dir = TempDir::new("array");
        let path = sample(dir.path().join("settings.json"), "[1, 2, 3]");
        let error: SettingsLoadError = Settings::open(path).expect_err("not an object");
        assert!(error.reason.contains("not a JSON object"));
    }

    #[test]
    fn invalid_json_after_reset_is_rewritten_with_defaults() {
        let dir = TempDir::new("reset");
        let path = sample(dir.path().join("settings.json"), "garbage");
        Settings::reset(&path).expect("reset");
        let reloaded = Settings::open(path).expect("reload").settings;
        assert!(reloaded.proxy_features_enabled() == false || cfg!(not(target_os = "macos")));
    }

    #[test]
    fn toggles_and_numbers_are_validated_like_python() {
        let dir = TempDir::new("validate");
        let mut settings = Settings::defaults_at(dir.path().join("settings.json"));
        settings.set_audio_volume(500).expect("volume");
        assert_eq!(settings.audio_volume(), 100);
        settings.set_glass_opacity(4.0).expect("opacity");
        assert!((settings.glass_opacity() - 1.0).abs() < f64::EPSILON);
        settings
            .set_subplace_blacklist_mode("nonsense")
            .expect("mode");
        assert_eq!(settings.subplace_blacklist_mode(), "block");
        settings
            .set_upstream_transport_mode("SOCKS5")
            .expect("transport");
        assert_eq!(settings.upstream_transport_mode(), "socks5");
    }

    #[test]
    fn legacy_hosts_mode_migrates_to_env() {
        let dir = TempDir::new("hosts");
        let path = sample(
            dir.path().join("settings.json"),
            r#"{"proxy_mode":"hosts"}"#,
        );
        let loaded = Settings::open(path).expect("load").settings;
        assert_eq!(loaded.proxy_mode(), "env");
    }

    #[test]
    fn string_trueish_passthrough_is_accepted() {
        let dir = TempDir::new("passthrough");
        let path = sample(
            dir.path().join("settings.json"),
            r#"{"wire_preserving_passthrough":"yes"}"#,
        );
        assert!(Settings::open(path)
            .expect("load")
            .settings
            .wire_preserving_passthrough());
    }

    #[test]
    fn custom_fflags_normalise_values_and_drop_bad_names() {
        let source = json!({
            " FFlagA ": true,
            "FIntB": 3,
            " FStringC": "hello",
            "": "ignored",
            "FFlagD": null
        });
        let flags = normalize_custom_fflags(Some(&source));
        assert_eq!(flags.get("FFlagA"), Some(&json!("True")));
        assert_eq!(flags.get("FIntB"), Some(&json!("3")));
        assert_eq!(flags.get("FStringC"), Some(&json!("hello")));
        assert_eq!(flags.get(""), None);
        assert_eq!(flags.get("FFlagD"), None);
    }

    #[test]
    fn macos_keybinds_store_a_code_instead_of_a_scan_code() {
        let source = json!({
            "FFlagA": {"platform": "macos", "code": "KeyF", "modifiers": 3},
            "bad": {"platform": "macos", "code": "", "modifiers": 0},
            "mouse": {"platform": "macos", "kind": "mouse_button", "code": "KeyA", "modifiers": 0}
        });
        let binds = normalize_keybinds(Some(&source));
        assert_eq!(binds.len(), 1);
        let binding = binds
            .get("FFlagA")
            .and_then(serde_json::Value::as_object)
            .unwrap();
        assert_eq!(binding.get("code"), Some(&json!("KeyF")));
        assert_eq!(binding.get("modifiers"), Some(&json!(3)));
    }

    #[test]
    fn keybinds_only_keep_supported_platforms_and_codes() {
        let source = json!({
            "goodWindows": {"scan_code": 30, "modifiers": 2},
            "taggedWindows": {"platform": "windows", "scan_code": 30, "extended": true, "modifiers": 0},
            "linux": {"platform": "linux_evdev", "scan_code": 30, "modifiers": 1},
            "wheel": {"platform": "windows", "kind": "mouse_wheel", "direction": "up", "modifiers": 0},
            "badScan": {"scan_code": 300},
            "badModifiers": {"scan_code": 30, "modifiers": 16},
            "badPlatform": {"platform": "darwin", "scan_code": 30},
            "badKind": {"scan_code": 30, "kind": "gamepad"}
        });
        let binds = normalize_keybinds(Some(&source));
        assert!(binds.contains_key("goodWindows"));
        assert!(binds.contains_key("taggedWindows"));
        assert!(binds.contains_key("linux"));
        assert!(binds.contains_key("wheel"));
        assert!(!binds.contains_key("badScan"));
        assert!(!binds.contains_key("badModifiers"));
        assert!(!binds.contains_key("badPlatform"));
        assert!(!binds.contains_key("badKind"));
    }

    #[test]
    fn unicode_values_round_trip_through_the_file() {
        let dir = TempDir::new("unicode");
        let path = dir.path().join("settings.json");
        let mut settings = Settings::defaults_at(path.clone());
        settings.set_custom_accent_color("#A1B2C3").expect("save");
        settings.set_window_geometry("Größe-ø").expect("save");

        let moved = Settings::open(path).expect("reload").settings;
        assert_eq!(moved.custom_accent_color(), "#A1B2C3");
        assert_eq!(moved.window_geometry(), "Größe-ø");
    }
}
