//! Custom FastFlag overrides for Roblox ClientSettings traffic.
//!
//! Ports `proxy/addons/custom_fflags.py`. Every Player ClientSettings document
//! (`/settings/application/` and `/settings-compressed/application/`) gets the
//! user's enabled flags merged into `applicationSettings`. The Windows
//! bootstrapper's own document is never touched, so enabling flags cannot delay
//! a launch.
//!
//! Two pieces of behaviour matter beyond the merge:
//!
//! * **Live settings refresh**: when `settings.json` changes on disk, the
//!   enabled state, flags, disabled names and folders are reloaded without a
//!   restart. The signature is checked on every request.
//! * **Fresh-response tracking**: Roblox answers unchanged reloader requests
//!   with `304`, which cannot deliver a newly changed flag set. The modifier
//!   reports [`CustomFflagModifier::requires_fresh_response`] until a response
//!   carrying the active set has actually been delivered, and
//!   [`CustomFflagModifier::prepare_for_player_launch`] bumps the delivery
//!   generation so a late response from the previous Player cannot satisfy the
//!   new one.
//!
//! The built-in silent flags are not persisted: the companion
//! `DFIntSecondsBetweenDynamicVariableReloading=0` is always appended so the
//! next refresh takes effect immediately.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fleasion_core::fflags::{
    expand_unprefixed_fflags, flag_signature, normalize_custom_flags, set_flag, FlagSet,
    DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG, DYNAMIC_VARIABLE_RELOAD_INTERVAL_SECONDS,
};
use fleasion_core::settings::Settings;
use fleasion_core::storage::{clear_read_only, JsonObject};
use serde_json::{json, Value};

/// Path fragment of a Player ClientSettings document.
pub const CLIENT_SETTINGS_APPLICATION_PATH: &str = "/settings/application/";
/// Path fragment of the compressed ClientSettings document.
pub const CLIENT_SETTINGS_COMPRESSED_PATH: &str = "/settings-compressed/application/";
/// Platform marker of the Windows bootstrapper document.
pub const BOOTSTRAPPER_CLIENT_SETTINGS_PLATFORM: &str = "PCClientBootstrapper";
/// Minimum spacing between repeated failure messages for the same key.
pub const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(30);
/// How long without a delivered response before messages carry a stale note.
pub const STALE_SUCCESS: Duration = Duration::from_secs(15);
/// Client settings path inside a macOS `Resources` directory.
pub const MACOS_CLIENT_SETTINGS_REL: &str = "ClientSettings/ClientAppSettings.json";

/// The custom FastFlag state the modifier reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomFflagConfig {
    /// Whether the user's flags are merged.
    pub enabled: bool,
    /// Saved flag values (string, number or boolean JSON values).
    pub flags: JsonObject,
    /// Individually disabled flag names.
    pub disabled: Vec<String>,
    /// Folder name to member flag names.
    pub folders: JsonObject,
    /// Folder names whose members are disabled.
    pub disabled_folders: Vec<String>,
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl CustomFflagConfig {
    /// Read the custom FastFlag settings out of a loaded settings store.
    #[must_use]
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            enabled: settings.custom_fflags_enabled(),
            flags: settings.custom_fflags(),
            disabled: settings.custom_fflag_disabled(),
            folders: settings.custom_fflag_folders(),
            disabled_folders: settings.custom_fflag_disabled_folders(),
        }
    }

    /// Read the custom FastFlag keys out of a raw `settings.json` object.
    #[must_use]
    pub fn from_object(data: &JsonObject) -> Self {
        let folders = data
            .get("custom_fflag_folders")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        Self {
            enabled: data
                .get("custom_fflags_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            flags: data
                .get("custom_fflags")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            disabled: string_list(data.get("custom_fflag_disabled")),
            folders,
            disabled_folders: string_list(data.get("custom_fflag_disabled_folders")),
        }
    }
}

/// One delivered override set (sorted name/value pairs).
pub type DeliveredSignature = Vec<(String, String)>;

#[derive(Debug, Default)]
struct State {
    signature: Option<(u128, u64)>,
    disk: Option<CustomFflagConfig>,
    generation: u64,
    last_fresh: Option<DeliveredSignature>,
    last_success_at: Option<Instant>,
    first_failure_at: Option<Instant>,
    last_failure_log: BTreeMap<String, Instant>,
    macos_seeded: BTreeSet<String>,
    windows_seeded: BTreeSet<String>,
}

/// Merge custom flags into Player ClientSettings responses.
#[derive(Debug)]
pub struct CustomFflagModifier {
    config: CustomFflagConfig,
    settings_path: Option<PathBuf>,
    macos_resource_dirs: Vec<PathBuf>,
    windows_flag_cache: Option<PathBuf>,
    state: Mutex<State>,
}

/// Result of rewriting one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSettingsMerge {
    /// Body to deliver (the original bytes when nothing changed).
    pub body: Vec<u8>,
    /// The override set the body now carries, if it was a ClientSettings
    /// document that could be processed.
    pub delivered_signature: Option<DeliveredSignature>,
    /// Rate-limited failure text the caller should log, if any.
    pub failure: Option<String>,
}

impl ClientSettingsMerge {
    /// Whether the body differs from the input.
    #[must_use]
    pub fn modified(&self, original: &[u8]) -> bool {
        self.body != original
    }
}

impl CustomFflagModifier {
    /// Build a modifier from a settings snapshot.
    #[must_use]
    pub fn new(config: CustomFflagConfig) -> Self {
        Self {
            config,
            settings_path: None,
            macos_resource_dirs: Vec::new(),
            windows_flag_cache: None,
            state: Mutex::new(State::default()),
        }
    }

    /// Build a modifier that reloads the custom-FastFlag keys from
    /// `settings.json` whenever the file signature changes.
    #[must_use]
    pub fn with_settings_path(config: CustomFflagConfig, settings_path: PathBuf) -> Self {
        let mut modifier = Self::new(config);
        modifier.settings_path = Some(settings_path);
        modifier
    }

    /// Inject the macOS `Resources` directories to seed on startup.
    ///
    /// Discovery lives in the platform crate; the GUI passes its result here.
    #[must_use]
    pub fn with_macos_resource_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.macos_resource_dirs = dirs;
        self
    }

    /// Inject Roblox's uncompressed Windows flag cache path for pre-seeding.
    #[must_use]
    pub fn with_windows_flag_cache(mut self, path: PathBuf) -> Self {
        self.windows_flag_cache = Some(path);
        self
    }

    /// Replace the in-memory configuration (the GUI calls this after edits).
    pub fn update_config(&mut self, config: CustomFflagConfig) {
        self.config = config;
        if let Ok(mut state) = self.state.lock() {
            state.disk = None;
            state.signature = None;
        }
    }

    /// ClientSettings refresh behaviour stays active even with no user flags.
    #[must_use]
    pub fn is_enabled() -> bool {
        true
    }

    /// Whether this path is a Player ClientSettings document to rewrite.
    #[must_use]
    pub fn handles_path(path: &str) -> bool {
        let path_only = path.split('?').next().unwrap_or("");
        (path_only.contains(CLIENT_SETTINGS_APPLICATION_PATH)
            || path_only.contains(CLIENT_SETTINGS_COMPRESSED_PATH))
            && !path_only.contains(BOOTSTRAPPER_CLIENT_SETTINGS_PLATFORM)
    }

    /// Refresh only the custom-flag fields when the saved settings change.
    fn refresh_settings_from_disk(&self) {
        let Some(path) = &self.settings_path else {
            return;
        };
        let Ok(metadata) = fs::metadata(path) else {
            return;
        };
        let signature = metadata.modified().ok().map(|modified| {
            let nanos = modified
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            (nanos, metadata.len())
        });
        {
            let Ok(state) = self.state.lock() else {
                return;
            };
            if state.signature == signature {
                return;
            }
        }
        let Ok(value) = fleasion_core::storage::read_json_file(path) else {
            return;
        };
        let Ok(object) = serde_json::from_value::<JsonObject>(value) else {
            return;
        };
        let disk = CustomFflagConfig::from_object(&object);
        if let Ok(mut state) = self.state.lock() {
            state.signature = signature;
            state.disk = Some(disk);
        }
    }

    /// The active configuration (disk override or in-memory snapshot).
    fn active_config(&self) -> CustomFflagConfig {
        self.refresh_settings_from_disk();
        self.state
            .lock()
            .ok()
            .and_then(|state| state.disk.clone())
            .unwrap_or_else(|| self.config.clone())
    }

    /// Whether the user's toggle is on.
    #[must_use]
    pub fn custom_flags_enabled(&self) -> bool {
        self.active_config().enabled
    }

    /// Return enabled custom flags plus the non-persisted companion flag.
    #[must_use]
    pub fn runtime_flags(&self) -> FlagSet {
        let config = self.active_config();
        let mut flags: FlagSet = if config.enabled {
            normalize_custom_flags(&config.flags)
        } else {
            FlagSet::new()
        };

        let mut disabled: BTreeSet<String> = config
            .disabled
            .iter()
            .map(|name| name.trim().to_owned())
            .collect();
        for folder in &config.disabled_folders {
            if let Some(members) = config.folders.get(folder.trim()).and_then(Value::as_array) {
                for member in members.iter().filter_map(Value::as_str) {
                    disabled.insert(member.trim().to_owned());
                }
            }
        }
        flags.retain(|(name, _)| !disabled.contains(name));

        let mut flags = expand_unprefixed_fflags(&flags, None);
        set_flag(
            &mut flags,
            DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG,
            DYNAMIC_VARIABLE_RELOAD_INTERVAL_SECONDS,
        );
        flags
    }

    /// Whether changed overrides still need a successfully delivered response.
    #[must_use]
    pub fn requires_fresh_response(&self) -> bool {
        let active = flag_signature(&self.runtime_flags());
        self.state
            .lock()
            .map(|state| state.last_fresh.as_ref() != Some(&active))
            .unwrap_or(true)
    }

    /// Current Player delivery generation.
    #[must_use]
    pub fn delivery_generation(&self) -> u64 {
        self.state.lock().map(|state| state.generation).unwrap_or(0)
    }

    /// Record a ClientSettings response that carried our overrides.
    ///
    /// Call this only after the client-facing writer finished delivering the
    /// body; an older generation's late response is ignored.
    pub fn note_response_success(
        &self,
        delivered_signature: Option<&DeliveredSignature>,
        generation: Option<u64>,
    ) -> bool {
        let signature = delivered_signature
            .cloned()
            .unwrap_or_else(|| flag_signature(&self.runtime_flags()));
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if generation.is_some_and(|value| value != state.generation) {
            return false;
        }
        state.last_fresh = Some(signature);
        state.last_success_at = Some(Instant::now());
        state.first_failure_at = None;
        state.last_failure_log.clear();
        true
    }

    /// Rate-limit repeated ClientSettings failures while keeping stalls visible.
    pub fn log_response_failure(&self, key: &str, message: &str) -> Option<String> {
        let now = Instant::now();
        let Ok(mut state) = self.state.lock() else {
            return Some(message.to_owned());
        };
        state.first_failure_at.get_or_insert(now);

        if let Some(last_log) = state.last_failure_log.get(key) {
            if now.duration_since(*last_log) < FAILURE_LOG_INTERVAL {
                return None;
            }
        }
        state.last_failure_log.insert(key.to_owned(), now);

        let reference = state
            .last_success_at
            .or(state.first_failure_at)
            .unwrap_or(now);
        let stale_for = now.duration_since(reference);
        if stale_for >= STALE_SUCCESS {
            Some(format!(
                "{message}; no successfully delivered ClientSettings response for {}s",
                stale_for.as_secs()
            ))
        } else {
            Some(message.to_owned())
        }
    }

    /// Force a fresh response for the next Player instance.
    pub fn prepare_for_player_launch(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.generation += 1;
            state.last_fresh = None;
        }
    }

    /// Whether a final plain body still carries a delivered signature.
    #[must_use]
    pub fn body_carries_signature(body: &[u8], signature: &DeliveredSignature) -> bool {
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return false;
        };
        let Some(settings) = value.get("applicationSettings").and_then(Value::as_object) else {
            return false;
        };
        signature.iter().all(|(name, expected)| {
            settings
                .get(name)
                .and_then(flag_string)
                .is_some_and(|value| value == expected.as_str())
        })
    }

    /// Merge enabled overrides into one ClientSettings response body.
    pub fn merge_response(&self, path: &str, body: Vec<u8>) -> ClientSettingsMerge {
        if !Self::is_enabled() || !Self::handles_path(path) {
            return ClientSettingsMerge {
                body,
                delivered_signature: None,
                failure: None,
            };
        }

        let flags = self.runtime_flags();
        let delivered_signature = flag_signature(&flags);

        let short_path: String = path.chars().take(160).collect();
        let Ok(mut payload) = serde_json::from_slice::<Value>(&body) else {
            let failure = self.log_response_failure(
                "decode",
                &format!(
                    "Could not decode ClientSettings response for {short_path}; response left unchanged"
                ),
            );
            return ClientSettingsMerge {
                body,
                delivered_signature: None,
                failure,
            };
        };
        let Some(payload_object) = payload.as_object_mut() else {
            let failure = self.log_response_failure(
                "invalid-root",
                &format!(
                    "ClientSettings response for {short_path} was not a JSON object; response left unchanged"
                ),
            );
            return ClientSettingsMerge {
                body,
                delivered_signature: None,
                failure,
            };
        };
        let Some(settings) = payload_object
            .get_mut("applicationSettings")
            .and_then(Value::as_object_mut)
        else {
            let failure = self.log_response_failure(
                "missing-application-settings",
                &format!(
                    "ClientSettings response for {short_path} had no applicationSettings object; response left unchanged"
                ),
            );
            return ClientSettingsMerge {
                body,
                delivered_signature: None,
                failure,
            };
        };

        let already_carries = flags.iter().all(|(name, value)| {
            settings
                .get(name)
                .and_then(flag_string)
                .is_some_and(|current| current == value.as_str())
        });
        if already_carries {
            return ClientSettingsMerge {
                body,
                delivered_signature: Some(delivered_signature),
                failure: None,
            };
        }

        for (name, value) in &flags {
            settings.insert(name.clone(), Value::String(value.clone()));
        }
        // Python uses compact separators and leaves non-ASCII unescaped.
        match serde_json::to_vec(&payload) {
            Ok(modified) => ClientSettingsMerge {
                body: modified,
                delivered_signature: Some(delivered_signature),
                failure: None,
            },
            Err(_) => ClientSettingsMerge {
                body,
                delivered_signature: None,
                failure: Some("Could not serialise modified ClientSettings response".to_owned()),
            },
        }
    }

    /// Seed custom flags into Player's local macOS startup settings.
    ///
    /// Only `.app/Contents/Resources` roots are eligible. Returns how many
    /// files were updated.
    pub fn prime_macos_client_settings(&self) -> usize {
        if self.macos_resource_dirs.is_empty() {
            return 0;
        }
        let flags = self.runtime_flags();
        let desired: BTreeSet<String> = flags.iter().map(|(name, _)| name.clone()).collect();

        let saved_names: BTreeSet<String> = if self.custom_flags_enabled() {
            BTreeSet::new()
        } else {
            let config = self.active_config();
            let mut names: BTreeSet<String> = normalize_custom_flags(&config.flags)
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            names.insert(DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG.to_owned());
            names
        };

        let mut stale = self
            .state
            .lock()
            .map(|state| state.macos_seeded.clone())
            .unwrap_or_default();
        stale.extend(saved_names);
        for name in &desired {
            stale.remove(name);
        }

        let mut updated = 0;
        for resources in &self.macos_resource_dirs {
            if !is_app_resources(resources) {
                continue;
            }
            let target = resources.join(MACOS_CLIENT_SETTINGS_REL);
            if seed_client_settings(&target, &flags, &stale) {
                updated += 1;
            }
        }

        if let Ok(mut state) = self.state.lock() {
            state.macos_seeded = desired;
        }
        updated
    }

    /// Seed the platform-specific local flag source used before networking.
    ///
    /// macOS ClientSettings files are seeded from the injected resource
    /// directories; the Windows flag cache is only touched when its path was
    /// injected explicitly.
    pub fn prime_startup_flag_cache(&self) -> usize {
        if !self.macos_resource_dirs.is_empty() || cfg!(target_os = "macos") {
            return self.prime_macos_client_settings();
        }
        usize::from(self.prime_windows_flag_cache())
    }

    /// Synchronise active overrides into Roblox's uncompressed Windows cache.
    pub fn prime_windows_flag_cache(&self) -> bool {
        let Some(path) = &self.windows_flag_cache else {
            return false;
        };
        let Ok(raw) = fs::read(path) else {
            return false;
        };
        let Some((updated, flags, removed)) = self.windows_flag_cache_update(&raw) else {
            return false;
        };
        if updated == raw {
            return false;
        }
        let temporary = path.with_file_name(format!(
            ".{}.{}.tmp",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        ));
        let result = fs::write(&temporary, &updated).and_then(|()| fs::rename(&temporary, path));
        let _ = fs::remove_file(&temporary);
        if result.is_err() {
            return false;
        }
        let _ = (flags, removed);
        true
    }

    fn windows_flag_cache_update(
        &self,
        raw: &[u8],
    ) -> Option<(Vec<u8>, FlagSet, BTreeSet<String>)> {
        if raw.len() < 5 {
            return None;
        }
        let signature_length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let compression_offset = 4 + signature_length;
        let payload_offset = compression_offset + 1;
        if payload_offset >= raw.len() || raw[compression_offset] != 0 {
            return None;
        }
        let payload: Value = serde_json::from_slice(&raw[payload_offset..]).ok()?;
        payload.get("applicationSettings")?.as_object()?;

        let flags = self.runtime_flags();
        let saved_names: BTreeSet<String> = {
            let config = self.active_config();
            normalize_custom_flags(&config.flags)
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        let seeded = self
            .state
            .lock()
            .map(|state| state.windows_seeded.clone())
            .unwrap_or_default();
        let desired: BTreeSet<String> = flags.iter().map(|(name, _)| name.clone()).collect();
        let mut stale = seeded;
        stale.extend(saved_names);
        stale.insert(DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG.to_owned());
        stale.retain(|name| !desired.contains(name));

        let mut payload = payload;
        let settings = payload.get_mut("applicationSettings")?.as_object_mut()?;
        let mut removed = BTreeSet::new();
        for name in &stale {
            if settings.remove(name).is_some() {
                removed.insert(name.clone());
            }
        }
        for (name, value) in &flags {
            settings.insert(name.clone(), Value::String(value.clone()));
        }
        let body = serde_json::to_vec(&payload).ok()?;
        let mut updated = raw[..payload_offset].to_vec();
        updated.extend_from_slice(&body);
        if let Ok(mut state) = self.state.lock() {
            state.windows_seeded = desired;
        }
        Some((updated, flags, removed))
    }
}

fn flag_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(if *flag { "True" } else { "False" }.to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn is_app_resources(resources: &Path) -> bool {
    resources
        .file_name()
        .is_some_and(|name| name == "Resources")
        && resources
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "Contents")
        && resources
            .parent()
            .and_then(Path::parent)
            .and_then(Path::extension)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
}

fn seed_client_settings(target: &Path, flags: &FlagSet, stale: &BTreeSet<String>) -> bool {
    let mut merged = if target.exists() {
        let Ok(bytes) = fs::read(target) else {
            return false;
        };
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(object)) => object,
            Ok(_) => return false,
            Err(_) => return false,
        }
    } else {
        JsonObject::new()
    };
    let before = Value::Object(merged.clone());
    for name in stale {
        merged.remove(name);
    }
    for (name, value) in flags {
        merged.insert(name.clone(), Value::String(value.clone()));
    }
    if Value::Object(merged.clone()) == before {
        return false;
    }

    let mode = fs::metadata(target)
        .ok()
        .map(|metadata| metadata.permissions());
    if let Some(parent) = target.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    let _ = clear_read_only(target);
    let temporary = target.with_file_name(format!(
        ".{}.fleasion-{}.tmp",
        target.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let payload = serde_json::to_vec_pretty(&Value::Object(merged)).unwrap_or_default();
    let result = fs::write(&temporary, payload).and_then(|()| {
        if let Some(permissions) = mode.clone() {
            let _ = fs::set_permissions(&temporary, permissions);
        }
        fs::rename(&temporary, target)
    });
    let _ = fs::remove_file(&temporary);
    result.is_ok()
}

/// Current unix time in seconds (helpers that need a stable "now").
#[must_use]
pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Build the empty ClientSettings document shape (used by tests).
#[must_use]
pub fn settings_document(flags: &[(&str, &str)]) -> Vec<u8> {
    let mut settings = JsonObject::new();
    for (name, value) in flags {
        settings.insert((*name).to_owned(), json!(value));
    }
    serde_json::to_vec(&json!({ "applicationSettings": settings })).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(flags: &[(&str, Value)]) -> CustomFflagConfig {
        let mut map = JsonObject::new();
        for (name, value) in flags {
            map.insert((*name).to_owned(), value.clone());
        }
        CustomFflagConfig {
            enabled: true,
            flags: map,
            ..CustomFflagConfig::default()
        }
    }

    #[test]
    fn handles_only_player_application_documents() {
        assert!(CustomFflagModifier::handles_path(
            "https://clientsettingscdn.roblox.com/v2/settings/application/PCDesktopClient"
        ));
        assert!(CustomFflagModifier::handles_path(
            "/v1/settings-compressed/application/PCDesktopClient?channel=x"
        ));
        assert!(!CustomFflagModifier::handles_path(
            "/v2/settings/application/PCClientBootstrapper"
        ));
        assert!(!CustomFflagModifier::handles_path("/v2/assets/batch"));
    }

    #[test]
    fn runtime_flags_filter_disabled_names_and_expand_with_the_companion() {
        let mut folders = JsonObject::new();
        folders.insert("PvP".to_owned(), json!(["Hidden"]));
        let modifier = CustomFflagModifier::new(CustomFflagConfig {
            enabled: true,
            flags: {
                let mut flags = JsonObject::new();
                flags.insert("Kept".to_owned(), json!(true));
                flags.insert("Removed".to_owned(), json!("1"));
                flags.insert("Hidden".to_owned(), json!("2"));
                flags
            },
            disabled: vec!["Removed".to_owned()],
            folders,
            disabled_folders: vec!["PvP".to_owned()],
        });

        let flags = modifier.runtime_flags();
        let names: Vec<&str> = flags.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"DFFlagKept"));
        assert!(!names.iter().any(|name| name.ends_with("Removed")));
        assert!(!names.iter().any(|name| name.ends_with("Hidden")));
        assert!(names.contains(&DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG));
        assert_eq!(
            flags
                .iter()
                .find(|(name, _)| name == DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG)
                .map(|(_, value)| value.as_str()),
            Some("0")
        );
    }

    #[test]
    fn disabled_custom_flags_still_send_the_refresh_companion() {
        let modifier = CustomFflagModifier::new(CustomFflagConfig {
            enabled: false,
            flags: {
                let mut flags = JsonObject::new();
                flags.insert("FFlagOff".to_owned(), json!(true));
                flags
            },
            ..CustomFflagConfig::default()
        });
        assert_eq!(
            modifier.runtime_flags(),
            vec![(
                DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG.to_owned(),
                "0".to_owned()
            )]
        );
    }

    #[test]
    fn response_merge_only_touches_application_settings() {
        let modifier = CustomFflagModifier::new(config(&[("FFlagA", json!(true))]));
        let body = br#"{"applicationSettings":{"Keep":"x"},"other":1}"#.to_vec();
        let merged = modifier.merge_response("/v2/settings/application/PCDesktopClient", body);
        assert!(merged.failure.is_none());
        let payload: Value = serde_json::from_slice(&merged.body).unwrap();
        assert_eq!(payload["applicationSettings"]["Keep"], "x");
        assert_eq!(payload["applicationSettings"]["FFlagA"], "True");
        assert_eq!(payload["other"], 1);
        assert!(merged.delivered_signature.is_some());
        assert_eq!(
            merged.delivered_signature.as_ref().unwrap().len(),
            2,
            "companion flag included"
        );
    }

    #[test]
    fn unchanged_bodies_are_returned_untouched() {
        let modifier = CustomFflagModifier::new(config(&[("FFlagA", json!(true))]));
        let body = settings_document(&[
            ("FFlagA", "True"),
            (DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG, "0"),
        ]);
        let merged =
            modifier.merge_response("/v2/settings/application/PCDesktopClient", body.clone());
        assert_eq!(merged.body, body);
        assert!(merged.delivered_signature.is_some());
    }

    #[test]
    fn malformed_documents_are_left_unchanged() {
        let modifier = CustomFflagModifier::new(config(&[("FFlagA", json!(true))]));
        let invalid = modifier.merge_response("/v2/settings/application/X", b"not json".to_vec());
        assert_eq!(invalid.body, b"not json");
        assert!(invalid.delivered_signature.is_none());
        assert!(invalid.failure.unwrap().contains("Could not decode"));

        let missing =
            modifier.merge_response("/v2/settings/application/X", br#"{"other":true}"#.to_vec());
        assert!(missing.delivered_signature.is_none());
        assert!(missing.failure.unwrap().contains("no applicationSettings"));
    }

    #[test]
    fn fresh_response_tracking_follows_the_active_set() {
        let modifier = CustomFflagModifier::new(config(&[("FFlagA", json!(true))]));
        assert!(modifier.requires_fresh_response());
        let generation = modifier.delivery_generation();
        assert!(modifier.note_response_success(None, Some(generation)));
        assert!(!modifier.requires_fresh_response());

        modifier.prepare_for_player_launch();
        assert!(modifier.requires_fresh_response());
        assert_eq!(modifier.delivery_generation(), generation + 1);
        assert!(!modifier.note_response_success(None, Some(generation)));
    }

    #[test]
    fn settings_reload_live_when_the_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(
            &path,
            br#"{"custom_fflags_enabled":true,"custom_fflags":{"FFlagA":true}}"#,
        )
        .unwrap();
        let modifier =
            CustomFflagModifier::with_settings_path(CustomFflagConfig::default(), path.clone());
        assert!(modifier.custom_flags_enabled());
        // Make sure the signature changes even on coarse filesystems.
        std::thread::sleep(Duration::from_millis(10));
        fs::write(
            &path,
            br#"{"custom_fflags_enabled":true,"custom_fflags":{"FFlagB":"x"}}"#,
        )
        .unwrap();
        let flags = modifier.runtime_flags();
        assert!(flags.iter().any(|(name, _)| name == "FFlagB"));
        assert!(!flags.iter().any(|(name, _)| name == "FFlagA"));
    }

    #[test]
    fn body_signature_check_requires_every_pair() {
        let body = settings_document(&[("FFlagA", "True"), ("FIntB", "3")]);
        let signature = vec![
            ("FFlagA".to_owned(), "True".to_owned()),
            ("FIntB".to_owned(), "3".to_owned()),
        ];
        assert!(CustomFflagModifier::body_carries_signature(
            &body, &signature
        ));
        assert!(!CustomFflagModifier::body_carries_signature(
            &body,
            &vec![("FFlagA".to_owned(), "False".to_owned())]
        ));
        assert!(!CustomFflagModifier::body_carries_signature(
            b"not json",
            &signature
        ));
    }

    #[test]
    fn macos_client_settings_are_seeded_and_stale_flags_removed() {
        let dir = tempfile::tempdir().unwrap();
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        fs::create_dir_all(resources.join("ClientSettings")).unwrap();
        let target = resources.join(MACOS_CLIENT_SETTINGS_REL);
        fs::write(&target, br#"{"Bootstrapper":"keep","FIntOld":"1"}"#).unwrap();

        let mut flags = JsonObject::new();
        flags.insert("FFlagA".to_owned(), json!(true));
        let modifier = CustomFflagModifier::new(CustomFflagConfig {
            enabled: true,
            flags,
            ..CustomFflagConfig::default()
        })
        .with_macos_resource_dirs(vec![resources.clone()]);

        assert_eq!(modifier.prime_macos_client_settings(), 1);
        let seeded: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(seeded["Bootstrapper"], "keep");
        let flags_object = seeded.as_object().unwrap();
        assert!(flags_object.keys().any(|name| name == "FFlagA"));
        assert!(flags_object
            .keys()
            .any(|name| name == DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG));
        assert_eq!(seeded["FIntOld"], "1", "unrelated flags are preserved");
        assert_eq!(
            modifier.prime_macos_client_settings(),
            0,
            "a second prime writes nothing"
        );
    }

    #[test]
    fn windows_flag_cache_is_updated_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flag_cache.dat");
        let settings = br#"{"applicationSettings":{"Old":"1"},"other":2}"#;
        let mut raw = 3u32.to_le_bytes().to_vec();
        raw.extend_from_slice(b"sig");
        raw.push(0);
        raw.extend_from_slice(settings);
        fs::write(&path, &raw).unwrap();

        let mut flags = JsonObject::new();
        flags.insert("FFlagA".to_owned(), json!(true));
        let modifier = CustomFflagModifier::new(CustomFflagConfig {
            enabled: true,
            flags,
            ..CustomFflagConfig::default()
        })
        .with_windows_flag_cache(path.clone());
        assert!(modifier.prime_windows_flag_cache());

        let updated = fs::read(&path).unwrap();
        assert_eq!(&updated[..8], &raw[..8]);
        let payload: Value = serde_json::from_slice(&updated[8..]).unwrap();
        assert_eq!(payload["other"], 2);
        assert_eq!(payload["applicationSettings"]["Old"], "1");
        assert!(payload["applicationSettings"]["FFlagA"] == "True");
    }

    #[test]
    fn priming_without_resource_dirs_is_a_no_op() {
        let modifier = CustomFflagModifier::new(CustomFflagConfig::default());
        assert_eq!(modifier.prime_macos_client_settings(), 0);
        assert!(!modifier.prime_windows_flag_cache());
    }
}
