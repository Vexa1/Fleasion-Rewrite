//! Replacer tab: replacement profiles and rules, wired to `fleasion-core`.
//!
//! Mirrors the Qt Replacer screen in `gui/replacer_config.py`: profile files
//! under `configs/`, per-profile enable checkboxes, a rule list that understands
//! groups written by the Python editor, and one add/edit form that auto-detects
//! the replacement mode (empty = remove, URL = CDN, path = local file, number =
//! asset ID). Every change goes through [`ConfigManager`], so the JSON shape,
//! normalisation and unknown-key preservation stay identical to Python.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use fleasion_core::config_watch::{ConfigWatchEvent, ConfigWatcher, ImportFailure};
use fleasion_core::configs::ConfigManager;
use fleasion_core::{config_dir, APP_NAME};
use serde_json::{json, Map, Value};

use crate::theme;

/// Where a replacement points, as detected from the replacement field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplacementMode {
    /// Empty replacement: strip the asset.
    Remove,
    /// Replace with another asset ID.
    Id(i64),
    /// Replace with a CDN URL.
    Cdn(String),
    /// Replace with a local file.
    Local(String),
}

impl ReplacementMode {
    /// Stored `mode` value.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Remove | Self::Id(_) => "id",
            Self::Cdn(_) => "cdn",
            Self::Local(_) => "local",
        }
    }

    /// Compact label for the rule list.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::Id(_) => "id",
            Self::Cdn(_) => "cdn",
            Self::Local(_) => "local",
        }
    }

    /// Text shown in the replacement column / edit field.
    #[must_use]
    pub fn display_value(&self) -> String {
        match self {
            Self::Remove => String::new(),
            Self::Id(id) => id.to_string(),
            Self::Cdn(url) => url.clone(),
            Self::Local(path) => path.clone(),
        }
    }
}

/// Detect the mode from a replacement field, matching `_detect_mode`.
///
/// An existing path without separators is made absolute like Python's
/// `Path.resolve()`; anything non-numeric that does not exist is rejected.
pub fn detect_mode(value: &str, configs_dir: &Path) -> Result<ReplacementMode, String> {
    let value = value.trim().trim_matches(['"', '\'']).trim();
    if value.is_empty() {
        return Ok(ReplacementMode::Remove);
    }
    if value.starts_with("http://") || value.starts_with("https://") {
        return Ok(ReplacementMode::Cdn(value.to_owned()));
    }
    let looks_like_path = value.contains('\\')
        || value.contains('/')
        || (value.len() > 2 && value.as_bytes()[1] == b':');
    if looks_like_path {
        return Ok(ReplacementMode::Local(value.to_owned()));
    }
    if let Ok(id) = value.parse::<i64>() {
        return Ok(ReplacementMode::Id(id));
    }

    let path = Path::new(value);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        configs_dir.join(path)
    };
    if resolved.exists() {
        return Ok(ReplacementMode::Local(
            resolved.to_string_lossy().into_owned(),
        ));
    }
    if path.exists() {
        return Ok(ReplacementMode::Local(
            path.to_path_buf().to_string_lossy().into_owned(),
        ));
    }
    Err(format!(
        "Invalid replacement value {value:?}: use an asset ID, an http(s) URL, a file path, or leave it empty to remove."
    ))
}

/// One row of the flattened rule list.
#[derive(Debug, Clone)]
pub struct RuleRow {
    /// Index path into `replacement_rules` (groups add one level).
    pub path: Vec<usize>,
    /// Nesting depth, 0 for top-level entries.
    pub depth: usize,
    /// Whether this row is a group folder.
    pub is_group: bool,
    /// Rule or group name.
    pub name: String,
    /// Profile enable flag (groups inherit their children).
    pub enabled: bool,
    /// `replace_ids` count.
    pub id_count: usize,
    /// Mode label.
    pub mode: String,
    /// Replacement summary.
    pub replacement: String,
}

/// Flatten profiles and groups for display, preserving unknown entries.
pub fn flatten_rows(
    entries: &[Value],
    depth: usize,
    prefix: &mut Vec<usize>,
    rows: &mut Vec<RuleRow>,
) {
    for (index, entry) in entries.iter().enumerate() {
        let Some(rule) = entry.as_object() else {
            continue;
        };
        let mut path = prefix.clone();
        path.push(index);
        if rule.get("type").and_then(Value::as_str) == Some("group") {
            let children = rule
                .get("children")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            rows.push(RuleRow {
                path: path.clone(),
                depth,
                is_group: true,
                name: rule
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Group")
                    .to_owned(),
                enabled: true,
                id_count: count_ids(&children),
                mode: "group".to_owned(),
                replacement: format!("{} rules", count_profiles(&children)),
            });
            let mut child_prefix = path;
            flatten_rows(&children, depth + 1, &mut child_prefix, rows);
        } else {
            let modes = mode_of(rule);
            rows.push(RuleRow {
                depth,
                path,
                is_group: false,
                name: rule
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .unwrap_or("Profile")
                    .to_owned(),
                enabled: rule.get("enabled").map(is_truthy).unwrap_or(true),
                id_count: rule
                    .get("replace_ids")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len),
                mode: modes.label().to_owned(),
                replacement: replacement_summary(rule),
            });
        }
    }
}

fn import_failure_label(reason: ImportFailure) -> &'static str {
    match reason {
        ImportFailure::Collision => "a different config already uses that name",
        ImportFailure::Io => "the file could not be moved",
        ImportFailure::Invalid => "the file is not valid JSON",
        ImportFailure::Unreadable => "the file could not be read",
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Null => false,
        Value::Number(number) => number.as_f64().is_some_and(|item| item != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn count_ids(entries: &[Value]) -> usize {
    entries
        .iter()
        .map(|entry| {
            let Some(rule) = entry.as_object() else {
                return 0;
            };
            if rule.get("type").and_then(Value::as_str) == Some("group") {
                rule.get("children")
                    .and_then(Value::as_array)
                    .map_or(0, |children| count_ids(children))
            } else {
                rule.get("replace_ids")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            }
        })
        .sum()
}

fn count_profiles(entries: &[Value]) -> usize {
    entries
        .iter()
        .map(|entry| {
            let Some(rule) = entry.as_object() else {
                return 0;
            };
            if rule.get("type").and_then(Value::as_str) == Some("group") {
                rule.get("children")
                    .and_then(Value::as_array)
                    .map_or(0, |children| count_profiles(children))
            } else {
                1
            }
        })
        .sum()
}

fn mode_of(rule: &Map<String, Value>) -> ReplacementMode {
    match rule.get("mode").and_then(Value::as_str).unwrap_or("id") {
        "cdn" => ReplacementMode::Cdn(
            rule.get("cdn_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ),
        "local" => ReplacementMode::Local(
            rule.get("local_path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ),
        _ => match rule.get("with_id") {
            Some(value) => match value.as_i64() {
                Some(id) => ReplacementMode::Id(id),
                None => ReplacementMode::Remove,
            },
            None => ReplacementMode::Remove,
        },
    }
}

fn replacement_summary(rule: &Map<String, Value>) -> String {
    match mode_of(rule) {
        ReplacementMode::Remove => "remove".to_owned(),
        ReplacementMode::Id(id) => id.to_string(),
        ReplacementMode::Cdn(url) => url,
        ReplacementMode::Local(path) => Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or(path),
    }
}

fn entry_at<'a>(entries: &'a [Value], path: &[usize]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    let entry = entries.get(*first)?;
    if rest.is_empty() {
        return Some(entry);
    }
    let children = entry.as_object()?.get("children")?.as_array()?;
    entry_at(children, rest)
}

fn entry_at_mut<'a>(entries: &'a mut [Value], path: &[usize]) -> Option<&'a mut Value> {
    let (first, rest) = path.split_first()?;
    if rest.is_empty() {
        return entries.get_mut(*first);
    }
    let children = entries
        .get_mut(*first)?
        .as_object_mut()?
        .get_mut("children")?
        .as_array_mut()?;
    entry_at_mut(children, rest)
}

fn children_at_mut<'a>(entries: &'a mut Vec<Value>, path: &[usize]) -> Option<&'a mut Vec<Value>> {
    let (last, parents) = path.split_last()?;
    let mut current = entries;
    for index in parents {
        current = current
            .get_mut(*index)?
            .as_object_mut()?
            .get_mut("children")?
            .as_array_mut()?;
    }
    if *last >= current.len() {
        return None;
    }
    Some(current)
}

fn remove_at(entries: &mut Vec<Value>, path: &[usize]) -> Option<Value> {
    let (last, _) = path.split_last()?;
    let container = children_at_mut(entries, path)?;
    if *last < container.len() {
        Some(container.remove(*last))
    } else {
        None
    }
}

fn parse_ids(text: &str) -> Vec<Value> {
    text.split([',', ' ', '\n', '\t', ';'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| match item.parse::<i64>() {
            Ok(id) => json!(id),
            Err(_) => json!(item),
        })
        .collect()
}

fn ids_text(rule: &Map<String, Value>) -> String {
    rule.get("replace_ids")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .map(|id| match id {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// Editable state of the Replacer tab.
pub struct ReplacerState {
    manager: ConfigManager,
    configs: Vec<String>,
    enabled: Vec<String>,
    selected_config: String,
    selected_rule: Option<Vec<usize>>,
    rules: Vec<Value>,
    name_input: String,
    ids_input: String,
    replacement_input: String,
    min_seconds: f64,
    max_seconds: f64,
    min_kb: f64,
    max_kb: f64,
    new_config_name: String,
    rename_name: String,
    import_path: String,
    export_path: String,
    notice: Option<(bool, String)>,
    watcher: ConfigWatcher,
    last_watch_poll: Instant,
}

impl ReplacerState {
    /// Open the Replacer tab against the user's config directory.
    pub fn open() -> Result<Self, String> {
        let manager = ConfigManager::open_in(config_dir()).map_err(|error| error.to_string())?;
        let watcher = ConfigWatcher::for_manager(&manager);
        let mut state = Self {
            manager,
            configs: Vec::new(),
            enabled: Vec::new(),
            selected_config: String::new(),
            selected_rule: None,
            rules: Vec::new(),
            name_input: String::new(),
            ids_input: String::new(),
            replacement_input: String::new(),
            min_seconds: 0.0,
            max_seconds: 0.0,
            min_kb: 0.0,
            max_kb: 0.0,
            new_config_name: String::new(),
            rename_name: String::new(),
            import_path: String::new(),
            export_path: String::new(),
            notice: None,
            watcher,
            last_watch_poll: Instant::now(),
        };
        state.reload();
        Ok(state)
    }

    /// Open a specific config directory (tests).
    pub fn open_in(dir: PathBuf) -> Result<Self, String> {
        let manager = ConfigManager::open_in(dir).map_err(|error| error.to_string())?;
        let watcher = ConfigWatcher::for_manager(&manager);
        let mut state = Self {
            manager,
            configs: Vec::new(),
            enabled: Vec::new(),
            selected_config: String::new(),
            selected_rule: None,
            rules: Vec::new(),
            name_input: String::new(),
            ids_input: String::new(),
            replacement_input: String::new(),
            min_seconds: 0.0,
            max_seconds: 0.0,
            min_kb: 0.0,
            max_kb: 0.0,
            new_config_name: String::new(),
            rename_name: String::new(),
            import_path: String::new(),
            export_path: String::new(),
            notice: None,
            watcher,
            last_watch_poll: Instant::now(),
        };
        state.reload();
        Ok(state)
    }

    /// Config names with their enabled state, for the tray menu.
    pub fn config_states(&mut self) -> Vec<(String, bool)> {
        self.configs = self.manager.config_names();
        self.enabled = self.manager.enabled_configs();
        self.configs
            .iter()
            .map(|name| (name.clone(), self.enabled.contains(name)))
            .collect()
    }

    /// Toggle one profile from the tray, keeping the tab lists in sync.
    pub fn toggle_config(&mut self, name: &str) -> Result<bool, String> {
        let enabled = self
            .manager
            .toggle_config_enabled(name)
            .map_err(|error| error.to_string())?;
        self.enabled = self.manager.enabled_configs();
        Ok(enabled)
    }

    /// Poll `configs/` for files copied in while Fleasion is open.
    ///
    /// Returns `true` when a profile was imported, so the tray menu can refresh.
    pub fn poll_external_changes(&mut self) -> bool {
        if self.last_watch_poll.elapsed() < Duration::from_millis(500) {
            return false;
        }
        self.last_watch_poll = Instant::now();
        let events = self.watcher.poll(&mut self.manager);
        let mut imported = false;
        for event in events {
            match event {
                ConfigWatchEvent::Imported {
                    source,
                    destination,
                } => {
                    imported = true;
                    self.reload();
                    self.set_notice(false, format!("Imported {source} as {destination}.json."));
                }
                ConfigWatchEvent::ImportFailure { name, reason } => {
                    self.set_notice(
                        true,
                        format!("Could not import {name}: {}.", import_failure_label(reason)),
                    );
                }
                ConfigWatchEvent::AssetsChanged => {}
            }
        }
        imported
    }

    /// Reload config names, enable flags and the selected profile's rules.
    fn reload(&mut self) {
        self.configs = self.manager.config_names();
        self.enabled = self.manager.enabled_configs();
        let last = self.manager.last_config();
        if self.selected_config.is_empty() || !self.configs.contains(&self.selected_config) {
            self.selected_config = if self.configs.contains(&last) {
                last
            } else {
                self.configs.first().cloned().unwrap_or_default()
            };
        }
        self.rules = if self.selected_config.is_empty() {
            Vec::new()
        } else {
            self.manager.get_replacement_rules(&self.selected_config)
        };
        self.selected_rule = None;
        self.clear_inputs();
    }

    fn select_config(&mut self, name: &str) {
        if self.selected_config == name {
            return;
        }
        self.selected_config = name.to_owned();
        let _ = self.manager.set_last_config(name);
        self.rules = self.manager.get_replacement_rules(name);
        self.selected_rule = None;
        self.clear_inputs();
    }

    fn clear_inputs(&mut self) {
        self.name_input.clear();
        self.ids_input.clear();
        self.replacement_input.clear();
        self.min_seconds = 0.0;
        self.max_seconds = 0.0;
        self.min_kb = 0.0;
        self.max_kb = 0.0;
    }

    fn set_notice(&mut self, error: bool, message: impl Into<String>) {
        self.notice = Some((error, message.into()));
    }

    fn save_rules(&mut self) -> bool {
        if self.selected_config.is_empty() {
            self.set_notice(true, "No configuration profile is selected.");
            return false;
        }
        match self
            .manager
            .set_replacement_rules(&self.selected_config, self.rules.clone())
        {
            Ok(()) => true,
            Err(error) => {
                self.set_notice(true, format!("Could not save the config: {error}"));
                false
            }
        }
    }

    fn load_selected_into_form(&mut self) {
        let Some(path) = self.selected_rule.clone() else {
            self.set_notice(true, "Select a rule first.");
            return;
        };
        let Some(entry) = entry_at(&self.rules, &path) else {
            return;
        };
        let Some(rule) = entry.as_object() else {
            return;
        };
        if rule.get("type").and_then(Value::as_str) == Some("group") {
            self.set_notice(true, "Groups cannot be edited as rules.");
            return;
        }
        self.name_input = rule
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.ids_input = ids_text(rule);
        let mode = mode_of(rule);
        self.replacement_input = mode.display_value();
        let filters = rule.get("filters").and_then(Value::as_object);
        let bound = |key: &str| {
            filters
                .and_then(|filters| filters.get(key))
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
        };
        self.min_seconds = bound("min_seconds");
        self.max_seconds = bound("max_seconds");
        self.min_kb = bound("min_kb");
        self.max_kb = bound("max_kb");
    }

    fn filters_value(&self) -> Option<Value> {
        if self.min_seconds <= 0.0
            && self.max_seconds <= 0.0
            && self.min_kb <= 0.0
            && self.max_kb <= 0.0
        {
            return None;
        }
        let mut filters = Map::new();
        if self.min_seconds > 0.0 {
            filters.insert("min_seconds".into(), json!(self.min_seconds));
        }
        if self.max_seconds > 0.0 {
            filters.insert("max_seconds".into(), json!(self.max_seconds));
        }
        if self.min_kb > 0.0 {
            filters.insert("min_kb".into(), json!(self.min_kb));
        }
        if self.max_kb > 0.0 {
            filters.insert("max_kb".into(), json!(self.max_kb));
        }
        Some(Value::Object(filters))
    }

    fn form_rule(&mut self, name: String) -> Option<Map<String, Value>> {
        let ids = parse_ids(&self.ids_input);
        if ids.is_empty() {
            self.set_notice(true, "Enter at least one asset ID or asset type.");
            return None;
        }
        let mode = match detect_mode(&self.replacement_input, self.manager.configs_dir()) {
            Ok(mode) => mode,
            Err(error) => {
                self.set_notice(true, error);
                return None;
            }
        };
        let mut rule = Map::new();
        rule.insert("name".into(), json!(name));
        rule.insert("replace_ids".into(), Value::Array(ids));
        rule.insert("mode".into(), json!(mode.as_str()));
        rule.insert("enabled".into(), json!(true));
        match &mode {
            ReplacementMode::Remove => {}
            ReplacementMode::Id(id) => {
                rule.insert("with_id".into(), json!(id));
            }
            ReplacementMode::Cdn(url) => {
                rule.insert("cdn_url".into(), json!(url));
            }
            ReplacementMode::Local(path) => {
                rule.insert("local_path".into(), json!(path));
            }
        }
        if matches!(mode, ReplacementMode::Cdn(_) | ReplacementMode::Local(_)) {
            if let Some(filters) = self.filters_value() {
                rule.insert("filters".into(), filters);
            }
        }
        Some(rule)
    }

    fn profile_count(&self) -> usize {
        count_profiles(&self.rules)
    }

    fn add_rule(&mut self) {
        let name = if self.name_input.trim().is_empty() {
            format!("Profile {}", self.profile_count() + 1)
        } else {
            self.name_input.trim().to_owned()
        };
        let Some(rule) = self.form_rule(name) else {
            return;
        };
        self.rules.push(Value::Object(rule));
        if self.save_rules() {
            self.set_notice(false, "Rule added.");
            self.selected_rule = None;
            self.clear_inputs();
        }
    }

    fn update_selected(&mut self) {
        let Some(path) = self.selected_rule.clone() else {
            self.set_notice(true, "Select a rule to update.");
            return;
        };
        let Some(existing) = entry_at(&self.rules, &path).and_then(Value::as_object) else {
            return;
        };
        if existing.get("type").and_then(Value::as_str) == Some("group") {
            self.set_notice(true, "Groups cannot be edited as rules.");
            return;
        }
        let name = if self.name_input.trim().is_empty() {
            existing
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Profile")
                .to_owned()
        } else {
            self.name_input.trim().to_owned()
        };
        let Some(rule) = self.form_rule(name) else {
            return;
        };
        let Some(target) = entry_at_mut(&mut self.rules, &path).and_then(Value::as_object_mut)
        else {
            return;
        };
        target.remove("with_id");
        target.remove("cdn_url");
        target.remove("local_path");
        target.remove("filters");
        target.remove("remove");
        for (key, value) in rule {
            target.insert(key, value);
        }
        if self.save_rules() {
            self.set_notice(false, "Rule updated.");
        }
    }

    fn delete_selected(&mut self) {
        let Some(path) = self.selected_rule.clone() else {
            self.set_notice(true, "Select a rule first.");
            return;
        };
        if remove_at(&mut self.rules, &path).is_none() {
            self.set_notice(true, "Could not find that rule.");
            return;
        }
        if self.save_rules() {
            self.set_notice(false, "Rule removed.");
            self.selected_rule = None;
            self.clear_inputs();
        }
    }

    fn toggle_rule(&mut self, path: &[usize]) {
        let Some(rule) = entry_at_mut(&mut self.rules, path).and_then(Value::as_object_mut) else {
            return;
        };
        let enabled = rule.get("enabled").map(is_truthy).unwrap_or(true);
        rule.insert("enabled".into(), json!(!enabled));
        if !self.save_rules() {
            // Reload so the checkbox cannot drift from disk.
            self.rules = self.manager.get_replacement_rules(&self.selected_config);
        }
    }

    fn create_config(&mut self) {
        let name = self.new_config_name.trim().to_owned();
        if name.is_empty() {
            self.set_notice(true, "Enter a name for the new profile.");
            return;
        }
        if self.manager.create_config(&name) {
            self.watcher.note_local_config(&name);
            self.new_config_name.clear();
            self.select_config(&name);
            self.reload();
            self.set_notice(false, format!("Created profile {name}."));
        } else {
            self.set_notice(true, format!("Could not create profile {name}."));
        }
    }

    fn duplicate_config(&mut self) {
        let name = self.new_config_name.trim().to_owned();
        if name.is_empty() {
            self.set_notice(true, "Enter a name for the copied profile.");
            return;
        }
        if self.manager.duplicate_config(&self.selected_config, &name) {
            self.watcher.note_local_config(&name);
            self.new_config_name.clear();
            self.select_config(&name);
            self.reload();
            self.set_notice(false, format!("Copied profile to {name}."));
        } else {
            self.set_notice(true, format!("Could not copy to {name}."));
        }
    }

    fn rename_config(&mut self) {
        let name = self.rename_name.trim().to_owned();
        if name.is_empty() {
            self.set_notice(true, "Enter the new profile name.");
            return;
        }
        let old = self.selected_config.clone();
        if self.manager.rename_config(&old, &name) {
            self.watcher.note_local_config(&name);
            self.selected_config = name.clone();
            self.rename_name.clear();
            self.reload();
            self.set_notice(false, format!("Renamed {old} to {name}."));
        } else {
            self.set_notice(true, format!("Could not rename {old}."));
        }
    }

    fn delete_config(&mut self) {
        let name = self.selected_config.clone();
        if self.manager.delete_config(&name) {
            self.reload();
            self.set_notice(false, format!("Deleted profile {name}."));
        } else {
            self.set_notice(
                true,
                "Could not delete the profile (the last config is protected).",
            );
        }
    }

    fn import_config(&mut self) {
        let raw = self.import_path.trim();
        if raw.is_empty() {
            self.set_notice(true, "Enter a config JSON path to import.");
            return;
        }
        let path = PathBuf::from(shellexpand_home(raw));
        match self.manager.import_config_file(&path) {
            Ok(destination) => {
                let name = destination
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default();
                self.watcher.note_local_config(&name);
                self.import_path.clear();
                self.reload();
                if self.configs.contains(&name) {
                    self.select_config(&name);
                }
                self.set_notice(false, format!("Imported {}.", destination.display()));
            }
            Err(error) => self.set_notice(true, error.to_string()),
        }
    }

    fn export_config(&mut self) {
        let raw = self.export_path.trim();
        if raw.is_empty() {
            self.set_notice(true, "Enter a path to export the selected profile to.");
            return;
        }
        let destination = PathBuf::from(shellexpand_home(raw));
        let data = self.manager.load_config(&self.selected_config);
        let text = match serde_json::to_string_pretty(&Value::Object(data)) {
            Ok(text) => text,
            Err(error) => {
                self.set_notice(true, format!("Could not serialise the config: {error}"));
                return;
            }
        };
        match std::fs::write(&destination, text) {
            Ok(()) => {
                self.export_path.clear();
                self.set_notice(false, format!("Exported to {}.", destination.display()));
            }
            Err(error) => self.set_notice(true, format!("Could not export: {error}")),
        }
    }

    /// Draw the Replacer tab.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Replacer");
        ui.label(
            RichText::new(
                "Replacement profiles are JSON files under configs/. Enabled profiles apply \
                 together, later rules winning.",
            )
            .weak(),
        );
        self.notice_ui(ui);
        theme::section(ui, "Profiles", |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("replacer_profiles_scroll")
                .show(ui, |ui| self.configs_ui(ui));
        });
        theme::section(ui, "Rules", |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("replacer_rules_scroll")
                .show(ui, |ui| self.rules_ui(ui));
        });
        theme::section(ui, "Add / edit rule", |ui| self.editor_ui(ui));
        theme::section(ui, "Import / export", |ui| self.transfer_ui(ui));
    }

    fn notice_ui(&mut self, ui: &mut egui::Ui) {
        if let Some((error, message)) = &self.notice {
            let color = if *error { theme::ERROR } else { theme::SUCCESS };
            ui.colored_label(color, message);
            ui.add_space(4.0);
        }
    }

    fn configs_ui(&mut self, ui: &mut egui::Ui) {
        let configs = self.configs.clone();
        if configs.is_empty() {
            theme::empty_state(
                ui,
                "No profiles yet. Create one below, import one, or press Reload.",
            );
        } else {
            let widths =
                theme::table_header(ui, "replacer_profiles", &["On", "Profile"], &[46.0, 340.0]);
            let mut toggle = None;
            let mut select = None;
            egui::ScrollArea::vertical()
                .id_salt("replacer_configs")
                .max_height(120.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (position, name) in configs.iter().enumerate() {
                        let mut enabled = self.enabled.contains(name);
                        theme::table_row(
                            ui,
                            &widths,
                            position % 2 == 1,
                            self.selected_config == *name,
                            |ui, widths| {
                                theme::cell(ui, widths[0], |ui| {
                                    if ui
                                        .checkbox(&mut enabled, "")
                                        .on_hover_text(
                                            "Apply this profile together with the others",
                                        )
                                        .changed()
                                    {
                                        toggle = Some(name.clone());
                                    }
                                });
                                theme::cell(ui, widths[1], |ui| {
                                    if ui
                                        .selectable_label(self.selected_config == *name, name)
                                        .on_hover_text("Select this profile for the rule editor")
                                        .clicked()
                                    {
                                        select = Some(name.clone());
                                    }
                                });
                            },
                        );
                    }
                });
            if let Some(name) = toggle {
                if let Err(error) = self.manager.toggle_config_enabled(&name) {
                    self.set_notice(true, error.to_string());
                }
                self.enabled = self.manager.enabled_configs();
            }
            if let Some(name) = select {
                self.select_config(&name);
            }
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Enabled profiles:");
            let enabled = self.enabled.clone();
            if enabled.is_empty() {
                ui.label("none");
            } else {
                ui.label(enabled.join(", "));
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Name");
            ui.add(
                egui::TextEdit::singleline(&mut self.new_config_name)
                    .hint_text("New profile name")
                    .desired_width(180.0),
            );
            if ui.button("Create").clicked() {
                self.create_config();
            }
            if ui.button("Duplicate").clicked() {
                self.duplicate_config();
            }
            ui.label("Rename");
            ui.add(
                egui::TextEdit::singleline(&mut self.rename_name)
                    .hint_text("New name")
                    .desired_width(140.0),
            );
            if ui.button("Rename selected").clicked() {
                self.rename_config();
            }
            if ui.button("Delete selected").clicked() {
                self.delete_config();
            }
            if ui.button("Reload").clicked() {
                self.reload();
                self.set_notice(false, "Reloaded configs from disk.");
            }
        });
    }

    fn rules_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(format!(
                "{} profile(s), {} ID(s)",
                count_profiles(&self.rules),
                count_ids(&self.rules)
            ))
            .weak(),
        );
        if self.rules.is_empty() {
            theme::empty_state(
                ui,
                "This profile has no rules yet. Add one in the card below.",
            );
            return;
        }
        let mut rows = Vec::new();
        flatten_rows(&self.rules, 0, &mut Vec::new(), &mut rows);
        let widths = theme::table_header(
            ui,
            "replacer_rules",
            &["On", "Name", "IDs", "Mode", "Replace with"],
            &[46.0, 300.0, 80.0, 90.0, 240.0],
        );
        let mut toggled = Vec::new();
        let mut selected = None;
        egui::ScrollArea::vertical()
            .id_salt("replacer_rules")
            .max_height(240.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (position, row) in rows.iter().enumerate() {
                    let is_selected = self.selected_rule.as_deref() == Some(row.path.as_slice());
                    theme::table_row(ui, &widths, position % 2 == 1, is_selected, |ui, widths| {
                        theme::cell(ui, widths[0], |ui| {
                            if row.is_group {
                                return;
                            }
                            let mut enabled = row.enabled;
                            if ui
                                .checkbox(&mut enabled, "")
                                .on_hover_text("Enable or disable this rule")
                                .changed()
                            {
                                toggled.push(row.path.clone());
                            }
                        });
                        theme::cell(ui, widths[1], |ui| {
                            ui.add_space(row.depth as f32 * 14.0);
                            let label = if row.is_group {
                                format!("📁 {}", row.name)
                            } else {
                                format!("{}  ({} IDs)", row.name, row.id_count)
                            };
                            if row.is_group {
                                ui.add(egui::Label::new(RichText::new(label).strong()).truncate());
                            } else if ui
                                .selectable_label(is_selected, label)
                                .on_hover_text("Load this rule into the editor")
                                .clicked()
                            {
                                selected = Some(row.path.clone());
                            }
                        });
                        theme::cell(ui, widths[2], |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(row.id_count.to_string()).monospace().weak(),
                                )
                                .truncate(),
                            );
                        });
                        theme::cell(ui, widths[3], |ui| {
                            ui.add(egui::Label::new(RichText::new(&row.mode)).truncate());
                        });
                        theme::cell(ui, widths[4], |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&row.replacement).weak()).truncate(),
                            );
                        });
                    });
                }
            });
        for path in toggled {
            self.toggle_rule(&path);
        }
        if let Some(path) = selected {
            self.selected_rule = Some(path);
            self.load_selected_into_form();
        }
    }

    fn editor_ui(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("replacer_editor")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Profile name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.name_input)
                        .hint_text("Optional; defaults to Profile N")
                        .desired_width(320.0),
                );
                ui.end_row();

                ui.label("Asset IDs");
                ui.add(
                    egui::TextEdit::singleline(&mut self.ids_input)
                        .hint_text("IDs or asset types separated by commas or spaces")
                        .desired_width(320.0),
                );
                ui.end_row();

                ui.label("Replace with");
                ui.add(
                    egui::TextEdit::singleline(&mut self.replacement_input)
                        .hint_text("Asset ID, https URL, file path, or empty to remove")
                        .desired_width(320.0),
                );
                ui.end_row();
            });
        ui.collapsing("Filters (local/CDN replacements)", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Min length (s)");
                ui.add(egui::DragValue::new(&mut self.min_seconds).range(0.0..=10_000_000.0));
                ui.label("Max length (s)");
                ui.add(egui::DragValue::new(&mut self.max_seconds).range(0.0..=10_000_000.0));
                ui.label("Min size (KiB)");
                ui.add(egui::DragValue::new(&mut self.min_kb).range(0.0..=10_000_000.0));
                ui.label("Max size (KiB)");
                ui.add(egui::DragValue::new(&mut self.max_kb).range(0.0..=10_000_000.0));
            });
            ui.label("0 means no limit; filters only apply to local and CDN rules.");
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Add rule").clicked() {
                self.add_rule();
            }
            if ui.button("Load selected").clicked() {
                self.load_selected_into_form();
            }
            if ui.button("Update selected").clicked() {
                self.update_selected();
            }
            if ui.button("Delete selected").clicked() {
                self.delete_selected();
            }
            if ui.button("Clear form").clicked() {
                self.clear_inputs();
            }
        });
    }

    fn transfer_ui(&mut self, ui: &mut egui::Ui) {
        {
            ui.horizontal_wrapped(|ui| {
                ui.label("Import JSON");
                ui.add(
                    egui::TextEdit::singleline(&mut self.import_path)
                        .hint_text("Path to a config JSON file")
                        .desired_width(280.0),
                );
                if ui.button("Import").clicked() {
                    self.import_config();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Export JSON");
                ui.add(
                    egui::TextEdit::singleline(&mut self.export_path)
                        .hint_text("Destination path")
                        .desired_width(280.0),
                );
                if ui.button("Export").clicked() {
                    self.export_config();
                }
            });
            ui.label(format!(
                "{} writes profiles to {}.",
                APP_NAME,
                self.manager.configs_dir().display()
            ));
        }
    }
}

fn shellexpand_home(value: &str) -> String {
    if let Some(rest) = value.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest).to_string_lossy().into_owned();
        }
    }
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(mode: ReplacementMode, ids: &[i64]) -> Value {
        let mut map = Map::new();
        map.insert("name".into(), json!("Test"));
        map.insert(
            "replace_ids".into(),
            Value::Array(ids.iter().map(|id| json!(id)).collect()),
        );
        map.insert("mode".into(), json!(mode.as_str()));
        map.insert("enabled".into(), json!(true));
        match mode {
            ReplacementMode::Remove => {}
            ReplacementMode::Id(id) => {
                map.insert("with_id".into(), json!(id));
            }
            ReplacementMode::Cdn(url) => {
                map.insert("cdn_url".into(), json!(url));
            }
            ReplacementMode::Local(path) => {
                map.insert("local_path".into(), json!(path));
            }
        }
        Value::Object(map)
    }

    #[test]
    fn mode_detection_matches_python() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            detect_mode("", dir.path()).unwrap(),
            ReplacementMode::Remove
        );
        assert_eq!(
            detect_mode("  \"https://cdn.example/x\" ", dir.path()).unwrap(),
            ReplacementMode::Cdn("https://cdn.example/x".to_owned())
        );
        assert_eq!(
            detect_mode("12345", dir.path()).unwrap(),
            ReplacementMode::Id(12345)
        );
        assert_eq!(
            detect_mode("/tmp/x.obj", dir.path()).unwrap(),
            ReplacementMode::Local("/tmp/x.obj".to_owned())
        );
        assert!(detect_mode("not-an-id", dir.path()).is_err());
    }

    #[test]
    fn rows_flatten_groups_and_keep_paths() {
        let rules = vec![
            rule(ReplacementMode::Id(9), &[1, 2]),
            json!({
                "type": "group",
                "name": "Folder",
                "children": [rule(ReplacementMode::Remove, &[3])],
            }),
        ];
        let mut rows = Vec::new();
        flatten_rows(&rules, 0, &mut Vec::new(), &mut rows);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].path, vec![1]);
        assert!(rows[1].is_group);
        assert_eq!(rows[2].path, vec![1, 0]);
        assert_eq!(rows[2].depth, 1);
        assert_eq!(rows[2].mode, "remove");
    }

    #[test]
    fn add_update_and_delete_rules_persist() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = ReplacerState::open_in(dir.path().to_path_buf()).unwrap();
        state.ids_input = "111, 222".to_owned();
        state.replacement_input = "999".to_owned();
        state.add_rule();
        assert_eq!(state.rules.len(), 1);
        assert_eq!(
            entry_at(&state.rules, &[0])
                .unwrap()
                .get("with_id")
                .unwrap(),
            999
        );

        state.selected_rule = Some(vec![0]);
        state.load_selected_into_form();
        assert_eq!(state.ids_input, "111, 222");
        state.name_input = "Renamed".to_owned();
        state.replacement_input = "https://cdn.example/a".to_owned();
        state.update_selected();
        let updated = entry_at(&state.rules, &[0]).unwrap();
        assert_eq!(updated.get("name").unwrap(), "Renamed");
        assert_eq!(updated.get("mode").unwrap(), "cdn");
        assert!(updated.get("with_id").is_none());

        state.delete_selected();
        assert!(state.rules.is_empty());
        let persisted = state.manager.get_replacement_rules(&state.selected_config);
        assert!(persisted.is_empty());
    }

    #[test]
    fn configs_create_duplicate_rename_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = ReplacerState::open_in(dir.path().to_path_buf()).unwrap();
        assert!(!state.configs.is_empty());
        state.new_config_name = "Second".to_owned();
        state.create_config();
        assert!(state.configs.contains(&"Second".to_owned()));
        assert_eq!(state.selected_config, "Second");

        state.new_config_name = "Copy".to_owned();
        state.duplicate_config();
        assert!(state.configs.contains(&"Copy".to_owned()));

        state.rename_name = "Renamed".to_owned();
        state.rename_config();
        assert!(state.configs.contains(&"Renamed".to_owned()));

        state.delete_config();
        assert!(!state.configs.contains(&"Renamed".to_owned()));
    }

    #[test]
    fn filters_are_only_saved_for_cdn_and_local_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = ReplacerState::open_in(dir.path().to_path_buf()).unwrap();
        state.ids_input = "5".to_owned();
        state.replacement_input = "/tmp/replacement.obj".to_owned();
        state.min_kb = 12.0;
        state.add_rule();
        let saved = entry_at(&state.rules, &[0]).unwrap();
        assert_eq!(saved["filters"]["min_kb"], 12.0);
    }

    #[test]
    fn export_writes_the_selected_profile() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = ReplacerState::open_in(dir.path().to_path_buf()).unwrap();
        state.ids_input = "7".to_owned();
        state.replacement_input = "8".to_owned();
        state.add_rule();
        let target = dir.path().join("export.json");
        state.export_path = target.to_string_lossy().into_owned();
        state.export_config();
        let text = std::fs::read_to_string(&target).unwrap();
        assert!(text.contains("\"replace_ids\""));
        assert!(text.contains("8"));
    }
}
