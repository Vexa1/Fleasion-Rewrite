//! Replacement configuration profiles, ported from `config/manager.py`.
//!
//! One JSON file per profile under `configs/`, holding
//! `{"replacement_rules": [...]}`. Files written by the Python application load
//! unchanged, and files written here keep the same shape, pretty-printing and
//! unknown keys, so the two implementations can share a config directory.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};

use crate::replacement::{
    apply_replacement_rule, empty_config, filtered_route, flatten_rules, is_rule_enabled,
    local_replacement_path_for_storage, replacement_rules, resolve_local_replacement_path,
    FilteredRoute, ReplacementKey, ReplacementMaps,
};
use crate::settings::{LegacyConfig, Settings, SettingsLoadError, SettingsSaveError};
use crate::storage::{
    clear_read_only, decode_json_bytes, is_probably_binary, read_json_file, write_json, JsonObject,
    StorageError,
};

/// Modification time and size of a file, used to invalidate caches.
pub type FileSignature = Option<(u128, u64)>;

fn file_signature(path: &Path) -> FileSignature {
    let metadata = fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?;
    let nanos = modified.duration_since(UNIX_EPOCH).ok()?.as_nanos();
    Some((nanos, metadata.len()))
}

/// Outcome of inspecting a candidate config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFileStatus {
    /// Parsed JSON with an object or list root.
    Valid,
    /// Text that is not JSON.
    Invalid,
    /// Binary content.
    Binary,
    /// Could not be read.
    Unreadable,
}

/// Result of inspecting a candidate config file.
#[derive(Debug, Clone)]
pub struct ConfigFileInspection {
    /// What the file turned out to be.
    pub status: ConfigFileStatus,
    /// Normalised config data when `status` is [`ConfigFileStatus::Valid`].
    pub data: Option<JsonObject>,
}

/// Why an external config could not be adopted.
#[derive(Debug)]
pub enum ImportError {
    /// A different file already uses the destination name.
    Exists(PathBuf),
    /// The file could not be renamed.
    Io(std::io::Error),
    /// The same file could not be identified.
    Invalid(PathBuf),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exists(path) => {
                write!(formatter, "a config already exists at {}", path.display())
            }
            Self::Io(error) => write!(formatter, "could not import config: {error}"),
            Self::Invalid(path) => write!(formatter, "could not confirm {}", path.display()),
        }
    }
}

impl std::error::Error for ImportError {}

/// Cached replacement resolution for the enabled config files.
#[derive(Debug)]
struct ReplacementsCache {
    signature: Vec<(String, FileSignature)>,
    maps: ReplacementMaps,
    filtered: BTreeMap<ReplacementKey, Vec<FilteredRoute>>,
}

/// Settings plus the replacement profiles stored beside them.
#[derive(Debug)]
pub struct ConfigManager {
    config_dir: PathBuf,
    configs_dir: PathBuf,
    settings: Settings,
    legacy_configs: Vec<LegacyConfig>,
    names_cache: Option<Vec<String>>,
    names_signature: Option<Vec<(String, u128, u64)>>,
    data_cache: HashMap<String, (FileSignature, JsonObject)>,
    replacements_cache: Option<ReplacementsCache>,
    replacements_generation: u64,
}

impl ConfigManager {
    /// Open the application's configuration directory.
    pub fn open() -> Result<Self, SettingsLoadError> {
        Self::open_in(crate::config_dir())
    }

    /// Open a specific configuration directory (used by tests and the helper).
    pub fn open_in(config_dir: PathBuf) -> Result<Self, SettingsLoadError> {
        let settings_path = config_dir.join("settings.json");
        let configs_dir = config_dir.join("configs");
        fs::create_dir_all(&config_dir).map_err(|error| SettingsLoadError {
            path: config_dir.clone(),
            reason: format!("could not create the configuration directory ({error})"),
        })?;
        fs::create_dir_all(&configs_dir).map_err(|error| SettingsLoadError {
            path: configs_dir.clone(),
            reason: format!("could not create the configs directory ({error})"),
        })?;

        let loaded = Settings::open(settings_path)?;
        let mut manager = Self {
            config_dir,
            configs_dir,
            settings: loaded.settings,
            legacy_configs: loaded.legacy_configs,
            names_cache: None,
            names_signature: None,
            data_cache: HashMap::new(),
            replacements_cache: None,
            replacements_generation: 0,
        };
        manager.migrate_legacy_configs();
        manager.reconcile_configs(false);
        Ok(manager)
    }

    /// Configuration directory this manager writes to.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Folder holding the profile JSON files.
    #[must_use]
    pub fn configs_dir(&self) -> &Path {
        &self.configs_dir
    }

    /// Current settings, read-only.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Current settings, editable. Call [`Settings::save`] after changing them.
    pub fn settings_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }

    /// Persist settings.
    pub fn save(&self) -> Result<(), SettingsSaveError> {
        self.settings.save()
    }

    fn migrate_legacy_configs(&mut self) {
        for legacy in std::mem::take(&mut self.legacy_configs) {
            let path = self.config_path(&legacy.name);
            if !path.exists() {
                let _ = write_json(&path, &legacy.data);
            }
        }
    }

    /// Path of a profile by name.
    #[must_use]
    pub fn config_path(&self, name: &str) -> PathBuf {
        self.configs_dir.join(format!("{name}.json"))
    }

    /// Names of the profiles on disk, sorted like Python's scan.
    pub fn config_names(&mut self) -> Vec<String> {
        let (names, signature) = self.scan_config_files();
        if self.names_signature.as_ref() != Some(&signature) {
            let live: Vec<String> = names.clone();
            self.data_cache.retain(|name, _| live.contains(name));
            self.names_cache = Some(names.clone());
            self.names_signature = Some(signature);
            self.mark_replacements_dirty();
        }
        self.names_cache.clone().unwrap_or_default()
    }

    fn scan_config_files(&self) -> (Vec<String>, Vec<(String, u128, u64)>) {
        let _ = fs::create_dir_all(&self.configs_dir);
        let mut names: Vec<String> = Vec::new();
        let mut signature: Vec<(String, u128, u64)> = Vec::new();

        let Ok(entries) = fs::read_dir(&self.configs_dir) else {
            return (names, signature);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            let Some((mtime, size)) = file_signature(&path) else {
                continue;
            };
            names.push(stem.to_owned());
            signature.push((stem.to_owned(), mtime, size));
        }

        names.sort();
        signature.sort_by(|left, right| left.0.cmp(&right.0));
        (names, signature)
    }

    fn mark_replacements_dirty(&mut self) {
        self.replacements_cache = None;
        self.replacements_generation = self.replacements_generation.wrapping_add(1);
    }

    /// Monotonic version used to invalidate in-flight proxy routes.
    #[must_use]
    pub fn replacements_generation(&self) -> u64 {
        self.replacements_generation
    }

    /// Invalidate resolved replacements after an external asset change.
    pub fn invalidate_replacements_cache(&mut self) {
        self.mark_replacements_dirty();
    }

    /// Ensure at least one profile exists.
    pub fn ensure_default_config(&mut self) {
        if self.config_names().is_empty() {
            let _ = self.save_config_data("Default", empty_config());
        }
    }

    /// Load one profile, normalising the JSON shapes Python accepts.
    pub fn load_config(&mut self, name: &str) -> JsonObject {
        let path = self.config_path(name);
        let signature = file_signature(&path);
        if let Some((cached_signature, data)) = self.data_cache.get(name) {
            if *cached_signature == signature {
                return data.clone();
            }
        }

        if path.exists() {
            let _ = clear_read_only(&path);
            if let Ok(value) = read_json_file(&path) {
                let normalised = normalise_config_data(&value);
                self.data_cache
                    .insert(name.to_owned(), (file_signature(&path), normalised.clone()));
                return normalised;
            }
        }

        let empty = empty_config();
        self.data_cache
            .insert(name.to_owned(), (signature, empty.clone()));
        empty
    }

    /// Save one profile atomically and drop derived caches.
    ///
    /// The data is normalised first, so a caller that passes a non-list
    /// `replacement_rules` gets the same empty-list file Python's loader would
    /// have produced.
    pub fn save_config_data(&mut self, name: &str, data: JsonObject) -> Result<(), StorageError> {
        fs::create_dir_all(&self.configs_dir)?;
        let path = self.config_path(name);
        let _ = clear_read_only(&path);
        let data = normalise_config_data(&Value::Object(data));
        write_json(&path, &Value::Object(data.clone()))?;
        self.data_cache
            .insert(name.to_owned(), (file_signature(&path), data));
        self.names_cache = None;
        self.names_signature = None;
        self.mark_replacements_dirty();
        Ok(())
    }

    /// Rules of one profile.
    pub fn get_replacement_rules(&mut self, name: &str) -> Vec<Value> {
        replacement_rules(&self.load_config(name))
    }

    /// Replace the rules of one profile.
    pub fn set_replacement_rules(
        &mut self,
        name: &str,
        rules: Vec<Value>,
    ) -> Result<(), StorageError> {
        let mut config = self.load_config(name);
        config.insert("replacement_rules".into(), Value::Array(rules));
        self.save_config_data(name, config)
    }

    /// Rules of the profile the dashboard last showed.
    pub fn replacement_rules(&mut self) -> Vec<Value> {
        let name = self.last_config();
        self.get_replacement_rules(&name)
    }

    /// Whether a profile is currently enabled.
    pub fn is_config_enabled(&mut self, name: &str) -> bool {
        self.enabled_configs().iter().any(|item| item == name)
    }

    /// Enabled profile names, in enabled order, filtered to existing files.
    pub fn enabled_configs(&mut self) -> Vec<String> {
        let names = self.config_names();
        self.settings
            .get("enabled_configs")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|item| names.iter().any(|name| name == item))
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Persist the enabled profile list.
    pub fn set_enabled_configs(&mut self, names: &[String]) -> Result<(), SettingsSaveError> {
        self.settings.set_raw("enabled_configs", json!(names));
        self.mark_replacements_dirty();
        self.settings.save()
    }

    /// Toggle one profile, returning its new state.
    pub fn toggle_config_enabled(&mut self, name: &str) -> Result<bool, SettingsSaveError> {
        if !self.config_names().iter().any(|item| item == name) {
            self.reconcile_configs(true);
            return Ok(false);
        }
        let mut enabled = self.enabled_configs();
        let now_enabled = if let Some(index) = enabled.iter().position(|item| item == name) {
            enabled.remove(index);
            false
        } else {
            enabled.push(name.to_owned());
            true
        };
        self.set_enabled_configs(&enabled)?;
        Ok(now_enabled)
    }

    /// Enable or disable one profile without toggling.
    pub fn set_config_enabled(
        &mut self,
        name: &str,
        enabled: bool,
    ) -> Result<(), SettingsSaveError> {
        if !self.config_names().iter().any(|item| item == name) {
            self.reconcile_configs(true);
            return Ok(());
        }
        let mut configs = self.enabled_configs();
        if enabled && !configs.iter().any(|item| item == name) {
            configs.push(name.to_owned());
        } else if !enabled {
            configs.retain(|item| item != name);
        }
        self.set_enabled_configs(&configs)
    }

    /// Synchronise settings with the profile files currently on disk.
    pub fn reconcile_configs(&mut self, save: bool) -> bool {
        self.ensure_default_config();
        let current = self.config_names();
        let mut changed = false;

        let enabled: Vec<String> = self
            .settings
            .get("enabled_configs")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let cleaned: Vec<String> = enabled
            .iter()
            .filter(|name| current.contains(name))
            .cloned()
            .collect();
        if cleaned != enabled {
            self.settings.set_raw("enabled_configs", json!(cleaned));
            changed = true;
        }

        let last = self
            .settings
            .get("last_config")
            .and_then(Value::as_str)
            .unwrap_or("Default")
            .to_owned();
        if !current.contains(&last) {
            let replacement = current
                .first()
                .cloned()
                .unwrap_or_else(|| "Default".to_owned());
            self.settings.set_raw("last_config", json!(replacement));
            changed = true;
        }

        if changed && save {
            let _ = self.settings.save();
        }
        changed
    }

    /// Profile shown last by the dashboard.
    pub fn last_config(&mut self) -> String {
        self.reconcile_configs(true);
        self.settings
            .get("last_config")
            .and_then(Value::as_str)
            .unwrap_or("Default")
            .to_owned()
    }

    /// Persist the last shown profile.
    pub fn set_last_config(&mut self, name: &str) -> Result<(), SettingsSaveError> {
        self.settings.set_raw("last_config", json!(name));
        self.reconcile_configs(false);
        self.settings.save()
    }

    /// Whether a name is safe to use as a config file name.
    ///
    /// Mirrors Python: non-empty after trimming and no Windows-reserved characters.
    #[must_use]
    pub fn is_valid_config_name(name: &str) -> bool {
        !name.trim().is_empty()
            && !name
                .chars()
                .any(|character| "\\/:*?\"<>|".contains(character))
    }

    /// Create an empty profile.
    pub fn create_config(&mut self, name: &str) -> bool {
        if name.is_empty()
            || self.config_names().iter().any(|item| item == name)
            || !Self::is_valid_config_name(name)
        {
            return false;
        }
        self.save_config_data(name, empty_config()).is_ok()
    }

    /// Delete a profile, refusing to remove the last one.
    pub fn delete_config(&mut self, name: &str) -> bool {
        let names = self.config_names();
        if !names.iter().any(|item| item == name) || names.len() <= 1 {
            return false;
        }
        if fs::remove_file(self.config_path(name)).is_err() {
            return false;
        }

        self.data_cache.remove(name);
        self.names_cache = None;
        self.names_signature = None;
        self.mark_replacements_dirty();

        if self.enabled_configs().iter().any(|item| item == name) {
            let mut configs = self.enabled_configs();
            configs.retain(|item| item != name);
            let _ = self.set_enabled_configs(&configs);
        }
        if self.settings.get("last_config").and_then(Value::as_str) == Some(name) {
            if let Some(first) = self.config_names().first().cloned() {
                self.settings.set_raw("last_config", json!(first));
                let _ = self.settings.save();
            }
        }
        true
    }

    /// Rename a profile.
    pub fn rename_config(&mut self, old_name: &str, new_name: &str) -> bool {
        let names = self.config_names();
        if new_name.is_empty()
            || !names.iter().any(|item| item == old_name)
            || names.iter().any(|item| item == new_name)
            || !Self::is_valid_config_name(new_name)
        {
            return false;
        }
        if fs::rename(self.config_path(old_name), self.config_path(new_name)).is_err() {
            return false;
        }

        let cached = self.data_cache.remove(old_name);
        if let Some((_, data)) = cached {
            self.data_cache.insert(
                new_name.to_owned(),
                (file_signature(&self.config_path(new_name)), data),
            );
        }
        self.names_cache = None;
        self.names_signature = None;
        self.mark_replacements_dirty();

        if self.enabled_configs().iter().any(|item| item == old_name) {
            let mut configs = self.enabled_configs();
            if let Some(index) = configs.iter().position(|item| item == old_name) {
                configs[index] = new_name.to_owned();
            }
            let _ = self.set_enabled_configs(&configs);
        }
        if self.settings.get("last_config").and_then(Value::as_str) == Some(old_name) {
            self.settings.set_raw("last_config", json!(new_name));
            let _ = self.settings.save();
        }
        true
    }

    /// Duplicate a profile under a new name.
    pub fn duplicate_config(&mut self, name: &str, new_name: &str) -> bool {
        let names = self.config_names();
        if new_name.is_empty()
            || !names.iter().any(|item| item == name)
            || names.iter().any(|item| item == new_name)
            || !Self::is_valid_config_name(new_name)
        {
            return false;
        }
        let data = self.load_config(name);
        self.save_config_data(new_name, data).is_ok()
    }

    /// Enabled profile rules in application order.
    pub fn iter_enabled_rules(&mut self) -> Vec<(String, usize, JsonObject)> {
        let enabled = self.enabled_configs();
        let mut result = Vec::new();
        for (order, name) in enabled.iter().enumerate() {
            let rules = self.get_replacement_rules(name);
            for rule in flatten_rules(&rules) {
                let Some(rule) = rule.as_object() else {
                    continue;
                };
                if !is_rule_enabled(rule) {
                    continue;
                }
                result.push((name.clone(), order, rule.clone()));
            }
        }
        result
    }

    /// Replacement maps for every enabled profile.
    pub fn get_all_replacements(&mut self) -> ReplacementMaps {
        self.resolve_replacements();
        self.replacements_cache
            .as_ref()
            .map(|cache| cache.maps.clone())
            .unwrap_or_default()
    }

    /// Filtered local/CDN rules by asset key, in rule order.
    pub fn get_filtered_replacements(&mut self) -> BTreeMap<ReplacementKey, Vec<FilteredRoute>> {
        self.resolve_replacements();
        self.replacements_cache
            .as_ref()
            .map(|cache| cache.filtered.clone())
            .unwrap_or_default()
    }

    fn resolve_replacements(&mut self) {
        let enabled = self.enabled_configs();
        let signature: Vec<(String, FileSignature)> = enabled
            .iter()
            .map(|name| (name.clone(), file_signature(&self.config_path(name))))
            .collect();
        if self
            .replacements_cache
            .as_ref()
            .is_some_and(|cache| cache.signature == signature)
        {
            return;
        }

        let configs_dir = self.configs_dir.clone();
        let mut maps = ReplacementMaps::default();
        let mut filtered: BTreeMap<ReplacementKey, Vec<FilteredRoute>> = BTreeMap::new();

        for name in &enabled {
            let rules = self.get_replacement_rules(name);
            for rule in flatten_rules(&rules) {
                let Some(rule) = rule.as_object() else {
                    continue;
                };
                if !is_rule_enabled(rule) {
                    continue;
                }
                let (is_filtered, route) = filtered_route(rule, &configs_dir);
                if !is_filtered {
                    apply_replacement_rule(rule, &configs_dir, &mut maps);
                } else if let Some(route) = route {
                    for key in crate::replacement::parse_replacement_keys(
                        rule.get("replace_ids")
                            .and_then(Value::as_array)
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                    ) {
                        filtered.entry(key).or_default().push(route.clone());
                    }
                }
            }
        }

        self.replacements_cache = Some(ReplacementsCache {
            signature,
            maps,
            filtered,
        });
    }

    /// Inspect an external file without changing it.
    #[must_use]
    pub fn inspect_config_file(&self, path: &Path) -> ConfigFileInspection {
        let Ok(raw) = fs::read(path) else {
            return ConfigFileInspection {
                status: ConfigFileStatus::Unreadable,
                data: None,
            };
        };
        match decode_json_bytes(&raw) {
            Ok(decoded) => {
                if !decoded.value.is_object() && !decoded.value.is_array() {
                    return ConfigFileInspection {
                        status: ConfigFileStatus::Invalid,
                        data: None,
                    };
                }
                ConfigFileInspection {
                    status: ConfigFileStatus::Valid,
                    data: Some(normalise_config_data(&decoded.value)),
                }
            }
            Err(_) => ConfigFileInspection {
                status: if is_probably_binary(&raw) {
                    ConfigFileStatus::Binary
                } else {
                    ConfigFileStatus::Invalid
                },
                data: None,
            },
        }
    }

    /// Destination of an imported config: same path with a `.json` extension.
    #[must_use]
    pub fn config_import_destination(path: &Path) -> PathBuf {
        match path.extension() {
            Some(_) => path.with_extension("json"),
            None => {
                let mut name = path.file_name().unwrap_or_default().to_os_string();
                name.push(".json");
                path.with_file_name(name)
            }
        }
    }

    /// Adopt an inspected external config, refusing to overwrite another file.
    pub fn import_config_file(&mut self, path: &Path) -> Result<PathBuf, ImportError> {
        let destination = Self::config_import_destination(path);
        let same_file = if destination.exists() {
            match (fs::canonicalize(path), fs::canonicalize(&destination)) {
                (Ok(source), Ok(target)) => source == target,
                _ => path == destination,
            }
        } else {
            false
        };

        if destination.exists() && !same_file {
            return Err(ImportError::Exists(destination));
        }

        if !same_file && path != destination {
            fs::rename(path, &destination).map_err(ImportError::Io)?;
        }

        self.names_cache = None;
        self.names_signature = None;
        self.mark_replacements_dirty();
        Ok(destination)
    }

    /// Resolve a portable `/Folder/file` path inside this manager's configs.
    #[must_use]
    pub fn resolve_local_replacement_path(&self, value: &str) -> PathBuf {
        resolve_local_replacement_path(value, &self.configs_dir)
    }

    /// Store a path inside `configs/` in portable notation.
    #[must_use]
    pub fn local_replacement_path_for_storage(&self, value: &Path) -> String {
        local_replacement_path_for_storage(value, &self.configs_dir)
    }
}

/// Accept both the current object form and the legacy root-list form.
#[must_use]
pub fn normalise_config_data(data: &Value) -> JsonObject {
    match data {
        Value::Object(map) => {
            let mut map = map.clone();
            if !map.get("replacement_rules").is_some_and(Value::is_array) {
                map.insert("replacement_rules".into(), json!([]));
            }
            map
        }
        Value::Array(items) => {
            let mut map = JsonObject::new();
            map.insert("replacement_rules".into(), Value::Array(items.clone()));
            map
        }
        _ => empty_config(),
    }
}

#[cfg(test)]
mod tests {
    use super::{normalise_config_data, ConfigFileStatus, ConfigManager};
    use crate::replacement::ReplacementKey;
    use crate::storage::tempdir::TempDir;
    use serde_json::{json, Value};
    use std::fs;

    fn manager(label: &str) -> (TempDir, ConfigManager) {
        let dir = TempDir::new(label);
        let manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open manager");
        (dir, manager)
    }

    #[test]
    fn first_open_creates_the_default_profile() {
        let (_dir, mut manager) = manager("default-config");
        assert_eq!(manager.config_names(), vec!["Default".to_owned()]);
        assert_eq!(manager.last_config(), "Default");
        let path = manager.config_path("Default");
        let text = fs::read_to_string(path).expect("default file");
        assert_eq!(text, "{\n  \"replacement_rules\": []\n}");
    }

    #[test]
    fn legacy_json_configs_load_as_rules() {
        let dir = TempDir::new("legacy-json");
        fs::create_dir_all(dir.path().join("configs")).expect("mkdir");
        fs::write(
            dir.path().join("configs/PvP.json"),
            "[\n  {\"type\": \"profile\", \"replace_ids\": [1234], \"mode\": \"remove\"}\n]\n",
        )
        .expect("fixture");

        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");
        assert!(manager.config_names().iter().any(|name| name == "PvP"));
        let rules = manager.get_replacement_rules("PvP");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["mode"], json!("remove"));

        manager.set_config_enabled("PvP", true).expect("enable");
        let maps = manager.get_all_replacements();
        assert!(maps.removals.contains(&ReplacementKey::Id(1234)));
    }

    #[test]
    fn broken_config_bytes_do_not_crash_or_lose_other_configs() {
        let dir = TempDir::new("broken-config");
        fs::create_dir_all(dir.path().join("configs")).expect("mkdir");
        fs::write(
            dir.path().join("configs/Broken.json"),
            [0x00, 0x9F, 0xFF, 0x00],
        )
        .expect("seed");
        fs::write(
            dir.path().join("configs/Good.json"),
            r#"{"replacement_rules": [{"type":"profile","replace_ids":[5000],"mode":"remove"}]}"#,
        )
        .expect("seed");

        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");
        assert!(manager.get_replacement_rules("Broken").is_empty());
        assert_eq!(manager.get_replacement_rules("Good").len(), 1);
        assert_eq!(
            manager
                .inspect_config_file(&dir.path().join("configs/Broken.json"))
                .status,
            ConfigFileStatus::Binary
        );
    }

    #[test]
    fn non_list_rule_field_loads_empty_and_unknown_keys_survive() {
        let dir = TempDir::new("shape");
        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");

        // Written by hand, the way an older or third-party tool might.
        fs::write(
            dir.path().join("configs/Shape.json"),
            r#"{"replacement_rules": "not a list", "custom_metadata": {"author": "user"}}"#,
        )
        .expect("seed");

        let loaded = manager.load_config("Shape");
        assert!(loaded.get("replacement_rules").unwrap().is_array());
        assert_eq!(loaded["custom_metadata"]["author"], json!("user"));

        let mut config = serde_json::Map::new();
        config.insert("replacement_rules".into(), json!("still not a list"));
        manager.save_config_data("Shape2", config).expect("save");
        assert!(manager.load_config("Shape2")["replacement_rules"].is_array());
    }

    #[test]
    fn create_rename_duplicate_and_delete_follow_python_rules() {
        let (_dir, mut manager) = manager("crud");
        assert!(manager.create_config("Second"));
        assert!(!manager.create_config("Second"));
        assert!(!manager.create_config("bad/name"));
        assert!(manager.create_config("Ünïcode ✓"));

        assert!(manager.rename_config("Second", "Third"));
        assert!(!manager.rename_config("Third", "Default"));
        assert!(manager.duplicate_config("Third", "Copy"));
        assert!(manager.delete_config("Copy"));
        assert!(manager.delete_config("Third"));
        assert!(manager.delete_config("Ünïcode ✓"));
        assert_eq!(manager.config_names(), vec!["Default".to_owned()]);
        assert!(
            !manager.delete_config("Default"),
            "last config is protected"
        );
    }

    #[test]
    fn later_enabled_configs_win_like_python_dict_updates() {
        let dir = TempDir::new("precedence");
        fs::create_dir_all(dir.path().join("configs")).expect("mkdir");
        fs::write(
            dir.path().join("configs/A.json"),
            r#"{"replacement_rules":[{"type":"profile","replace_ids":[777],"mode":"id","with_id":100}]}"#,
        )
        .expect("a");
        fs::write(
            dir.path().join("configs/B.json"),
            r#"{"replacement_rules":[{"type":"profile","replace_ids":[777],"mode":"id","with_id":200}]}"#,
        )
        .expect("b");

        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");
        manager
            .set_enabled_configs(&["A".into(), "B".into()])
            .expect("enable");
        assert_eq!(
            manager
                .get_all_replacements()
                .replacements
                .get(&ReplacementKey::Id(777)),
            Some(&200)
        );

        manager
            .set_enabled_configs(&["B".into(), "A".into()])
            .expect("enable");
        assert_eq!(
            manager
                .get_all_replacements()
                .replacements
                .get(&ReplacementKey::Id(777)),
            Some(&100)
        );
    }

    #[test]
    fn groups_are_flattened_and_disabled_rules_skipped() {
        let dir = TempDir::new("groups");
        fs::create_dir_all(dir.path().join("configs")).expect("mkdir");
        fs::write(
            dir.path().join("configs/G.json"),
            r#"{"replacement_rules":[
                {"type":"group","name":"Outer","children":[
                    {"type":"group","name":"Inner","children":[
                        {"type":"profile","replace_ids":[1100],"mode":"remove"}
                    ]},
                    {"type":"profile","replace_ids":[1200],"mode":"remove","enabled":false}
                ]}
            ]}"#,
        )
        .expect("fixture");

        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");
        manager.set_enabled_configs(&["G".into()]).expect("enable");
        let maps = manager.get_all_replacements();
        assert!(maps.removals.contains(&ReplacementKey::Id(1100)));
        assert!(!maps.removals.contains(&ReplacementKey::Id(1200)));
        assert_eq!(manager.iter_enabled_rules().len(), 1);
    }

    #[test]
    fn filtered_rules_stay_out_of_the_unconditional_maps() {
        let dir = TempDir::new("filtered-maps");
        fs::create_dir_all(dir.path().join("configs")).expect("mkdir");
        fs::write(
            dir.path().join("configs/F.json"),
            r#"{"replacement_rules":[{"type":"profile","replace_ids":["audio"],"mode":"cdn",
                "cdn_url":"https://cdn/x","filters":{"min_kb":50}}]}"#,
        )
        .expect("fixture");

        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");
        manager.set_enabled_configs(&["F".into()]).expect("enable");
        assert!(manager.get_all_replacements().cdn_replacements.is_empty());
        let filtered = manager.get_filtered_replacements();
        assert_eq!(filtered.get(&ReplacementKey::Id(3)).map(Vec::len), Some(1));
    }

    #[test]
    fn import_destination_and_existing_file_refusal() {
        let dir = TempDir::new("import");
        let mut manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");

        // The import dialog picks a file inside the configs folder.
        let external = manager.configs_dir().join("Thing.txt");
        fs::write(&external, r#"{"replacement_rules": []}"#).expect("seed");
        assert_eq!(
            ConfigManager::config_import_destination(&external),
            manager.configs_dir().join("Thing.json")
        );

        let imported = manager.import_config_file(&external).expect("import");
        assert!(imported.exists());
        assert!(manager.config_names().iter().any(|name| name == "Thing"));

        let clash = manager.configs_dir().join("Thing.txt");
        fs::write(&clash, "{}").expect("seed");
        assert!(matches!(
            manager.import_config_file(&clash),
            Err(super::ImportError::Exists(_))
        ));
    }

    #[test]
    fn inspect_accepts_object_and_list_roots_but_not_scalars() {
        let dir = TempDir::new("inspect");
        let manager = ConfigManager::open_in(dir.path().to_path_buf()).expect("open");

        let list = dir.path().join("list.json");
        fs::write(&list, "[{\"replace_ids\": [1]}]").expect("seed");
        assert_eq!(
            manager.inspect_config_file(&list).status,
            ConfigFileStatus::Valid
        );

        let scalar = dir.path().join("scalar.json");
        fs::write(&scalar, "42").expect("seed");
        assert_eq!(
            manager.inspect_config_file(&scalar).status,
            ConfigFileStatus::Invalid
        );

        let missing = dir.path().join("missing.json");
        assert_eq!(
            manager.inspect_config_file(&missing).status,
            ConfigFileStatus::Unreadable
        );
    }

    #[test]
    fn normalisation_matches_python_shapes() {
        let object = normalise_config_data(&json!({"other": 1}));
        assert_eq!(object["replacement_rules"], json!([]));
        assert_eq!(object["other"], json!(1));

        let list = normalise_config_data(&Value::Array(vec![json!({"a": 1})]));
        assert_eq!(list["replacement_rules"], json!([{"a": 1}]));
    }

    #[test]
    fn settings_changes_persist_next_to_the_configs() {
        let (dir, mut manager) = manager("persist");
        manager
            .settings_mut()
            .set_proxy_mode("system_proxy")
            .expect("save");
        manager.save().expect("save");

        let reloaded = ConfigManager::open_in(dir.path().to_path_buf()).expect("reopen");
        assert_eq!(reloaded.settings().proxy_mode(), "system_proxy");
        assert!(dir.path().join("settings.json").exists());
    }
}
