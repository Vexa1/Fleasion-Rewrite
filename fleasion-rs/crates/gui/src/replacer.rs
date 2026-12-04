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
    /// Profile enable flag; a group is enabled only when all children are.
    pub enabled: bool,
    /// A group with some, but not all, profiles enabled (shown as an em dash).
    pub mixed: bool,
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
            let child_profiles = count_profiles(&children);
            let child_enabled = count_enabled(&children);
            rows.push(RuleRow {
                path: path.clone(),
                depth,
                is_group: true,
                name: rule
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .unwrap_or("Group")
                    .to_owned(),
                enabled: child_profiles > 0 && child_enabled == child_profiles,
                mixed: child_enabled > 0 && child_enabled < child_profiles,
                id_count: count_ids(&children),
                mode: "group".to_owned(),
                replacement: profile_count_label(child_profiles),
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
                mixed: false,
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

fn count_enabled(entries: &[Value]) -> usize {
    entries
        .iter()
        .map(|entry| {
            let Some(rule) = entry.as_object() else {
                return 0;
            };
            if rule.get("type").and_then(Value::as_str) == Some("group") {
                rule.get("children")
                    .and_then(Value::as_array)
                    .map_or(0, |children| count_enabled(children))
            } else if rule.get("enabled").map(is_truthy).unwrap_or(true) {
                1
            } else {
                0
            }
        })
        .sum()
}

/// Python's `tr_count(count, 'count.id.one', 'count.id.other')`.
fn id_count_label(count: usize) -> String {
    if count == 1 {
        "1 ID".to_owned()
    } else {
        format!("{count} IDs")
    }
}

/// Python's `tr_count(count, 'count.profile.one', 'count.profile.other')`.
fn profile_count_label(count: usize) -> String {
    if count == 1 {
        "1 profile".to_owned()
    } else {
        format!("{count} profiles")
    }
}

/// Python's compact filter summary, such as `0-3s, <=200KB`.
fn filters_summary(rule: &Map<String, Value>) -> Option<String> {
    let filters = rule.get("filters")?.as_object()?;
    let bound = |key: &str| {
        filters
            .get(key)
            .and_then(Value::as_f64)
            .filter(|value| *value > 0.0)
    };
    let number = |value: f64| {
        if value.fract() == 0.0 {
            format!("{}", value as i64)
        } else {
            format!("{value}")
        }
    };
    let range = |low: Option<f64>, high: Option<f64>, unit: &str| match (low, high) {
        (Some(low), Some(high)) => Some(format!("{}-{}{unit}", number(low), number(high))),
        (Some(low), None) => Some(format!(">={}{unit}", number(low))),
        (None, Some(high)) => Some(format!("<={}{unit}", number(high))),
        (None, None) => None,
    };
    let parts: Vec<String> = [
        range(bound("min_seconds"), bound("max_seconds"), "s"),
        range(bound("min_kb"), bound("max_kb"), "KB"),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn set_enabled_recursive(entries: &mut [Value], enabled: bool) {
    for entry in entries {
        let Some(rule) = entry.as_object_mut() else {
            continue;
        };
        if rule.get("type").and_then(Value::as_str) == Some("group") {
            if let Some(children) = rule.get_mut("children").and_then(Value::as_array_mut) {
                set_enabled_recursive(children, enabled);
            }
        } else {
            rule.insert("enabled".into(), json!(enabled));
        }
    }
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
    let mut text = match mode_of(rule) {
        ReplacementMode::Remove => "-".to_owned(),
        ReplacementMode::Id(id) => id.to_string(),
        ReplacementMode::Cdn(url) => url,
        ReplacementMode::Local(path) => Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or(path),
    };
    let filtered = matches!(
        rule.get("mode").and_then(Value::as_str).unwrap_or("id"),
        "cdn" | "local"
    );
    if filtered {
        if let Some(summary) = filters_summary(rule) {
            text.push_str(" [");
            text.push_str(&summary);
            text.push(']');
        }
    }
    text
}

/// Python's mode label (`replacer.action.*`, `replacer.group.label`).
fn mode_label(mode: &str) -> &'static str {
    match mode {
        "group" => "Group",
        "cdn" => "CDN",
        "local" => "Local",
        "remove" => "Remove",
        _ => "ID",
    }
}

/// Python's status cell: `On`, `Off`, or an em dash while a group is mixed.
fn status_label(row: &RuleRow) -> &'static str {
    if row.mixed {
        "\u{2014}"
    } else if row.enabled {
        "On"
    } else {
        "Off"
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

/// A row action chosen from the right-click menu.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RowAction {
    /// Enable or disable this profile.
    Toggle(Vec<usize>),
    /// Load this profile into Add/Edit Profile.
    Load(Vec<usize>),
    /// Delete this profile or group.
    Delete(Vec<usize>),
    /// Enable or disable every profile inside a group.
    GroupEnabled(Vec<usize>, bool),
}

/// A button on the Replacer tab that the dashboard has to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacerAction {
    /// Nothing to do.
    None,
    /// Ask the dashboard to open its Clear Cache confirmation.
    ClearCache,
}

/// Tooltip for a control the Python UI has and this build does not.
const NOT_AVAILABLE: &str = "Not available in this build";

/// Height of one fixed rule row.
const RULE_ROW_HEIGHT: f32 = 32.0;

/// Python's `asset_type_filter._CATEGORY_TYPES`, with the same categories.
pub(crate) const ASSET_TYPE_CATEGORIES: [(&str, &[&str]); 8] = [
    (
        "Models (3D)",
        &["4", "10", "39", "40", "32", "17", "79", "75"],
    ),
    ("Images & textures", &["1", "13", "63", "21", "22", "18"]),
    ("Audio & video", &["3", "62", "33"]),
    (
        "Animations",
        &[
            "24",
            "R6Animation",
            "R15Animation",
            "NonPlayerAnimation",
            "48",
            "49",
            "50",
            "51",
            "52",
            "53",
            "54",
            "55",
            "56",
            "61",
            "78",
        ],
    ),
    (
        "Avatar parts",
        &["16", "25", "26", "27", "28", "29", "30", "31"],
    ),
    ("Clothing", &["2", "11", "12", "8", "19"]),
    (
        "Accessories",
        &[
            "41", "42", "43", "44", "45", "46", "47", "57", "58", "64", "65", "66", "67", "68",
            "69", "70", "71", "72", "76", "77",
        ],
    ),
    (
        "Scripts & data",
        &[
            "5", "6", "7", "37", "38", "80", "59", "74", "73", "35", "34", "9", "Json",
        ],
    ),
];

/// Display name for one asset-type token.
fn asset_type_display(token: &str) -> String {
    match token {
        "R6Animation" => "R6 Animation".to_owned(),
        "R15Animation" => "R15 Animation".to_owned(),
        "NonPlayerAnimation" => "Non-player animation".to_owned(),
        "Json" => "JSON".to_owned(),
        _ => match token.parse::<i64>() {
            Ok(id) => fleasion_core::asset_type_name(id),
            Err(_) => token.to_owned(),
        },
    }
}

/// Sort key for one row and column, matching Python's sort values.
fn row_sort_key(row: &RuleRow, column: usize) -> String {
    match column {
        0 => {
            if row.enabled && !row.mixed {
                "1".to_owned()
            } else {
                "0".to_owned()
            }
        }
        1 => row.name.to_ascii_lowercase(),
        2 => mode_label(&row.mode).to_ascii_lowercase(),
        3 => format!("{:08}", row.id_count),
        _ => row.replacement.to_ascii_lowercase(),
    }
}

/// Order the flattened rows by `column`, keeping every group above its
/// children the way Qt sorts a tree.
fn sorted_row_order(rows: &[RuleRow], column: usize, ascending: bool) -> Vec<usize> {
    let mut keys: Vec<Vec<String>> = Vec::with_capacity(rows.len());
    let mut ancestors: Vec<(usize, String)> = Vec::new();
    for row in rows {
        while ancestors
            .last()
            .is_some_and(|(depth, _key)| *depth >= row.depth)
        {
            ancestors.pop();
        }
        let own = row_sort_key(row, column);
        let mut key: Vec<String> = ancestors.iter().map(|(_depth, key)| key.clone()).collect();
        key.push(own.clone());
        keys.push(key);
        ancestors.push((row.depth, own));
    }
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by(|left, right| {
        let ordering = keys[*left].cmp(&keys[*right]);
        if ascending {
            ordering
        } else {
            ordering.reverse()
        }
    });
    order
}

/// The first local file dropped over `rect` this frame.
fn dropped_file_over(ui: &egui::Ui, rect: egui::Rect) -> Option<String> {
    if !ui.rect_contains_pointer(rect) {
        return None;
    }
    let dropped = ui.ctx().input(|input| input.raw.dropped_files.clone());
    dropped.iter().find_map(|file| {
        file.path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
    })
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
    /// Cached, sorted rows; rebuilt only when the rules or the sort change.
    rows: Vec<RuleRow>,
    rows_dirty: bool,
    /// Clicked column and direction of the rule table.
    sort_column: usize,
    sort_ascending: bool,
    /// The Delete button on the Configuration row opened its confirmation.
    confirm_delete_config: bool,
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
            rows: Vec::new(),
            rows_dirty: true,
            sort_column: 0,
            sort_ascending: true,
            confirm_delete_config: false,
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
            rows: Vec::new(),
            rows_dirty: true,
            sort_column: 0,
            sort_ascending: true,
            confirm_delete_config: false,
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
        self.rows_dirty = true;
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
        self.rows_dirty = true;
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
            Ok(()) => {
                self.rows_dirty = true;
                true
            }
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
            self.rows_dirty = true;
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
    ///
    /// Order follows the Qt tab: the Configuration bar, the Replacement
    /// Profiles table, Add/Edit Profile, then the footer.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> ReplacerAction {
        ui.heading("Replacer");
        self.notice_ui(ui);
        self.configuration_ui(ui);
        self.rules_ui(ui);
        self.editor_ui(ui);
        self.transfer_ui(ui);
        let action = self.footer_ui(ui);
        self.confirm_delete_window(ui.ctx());
        action
    }

    fn notice_ui(&mut self, ui: &mut egui::Ui) {
        if let Some((error, message)) = &self.notice {
            let color = if *error { theme::ERROR } else { theme::SUCCESS };
            ui.colored_label(color, message);
            ui.add_space(4.0);
        }
    }

    /// Python's Configuration group: Editing / Enabled, then the profile
    /// actions, with the selected profile's status underneath.
    fn configuration_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Configuration", |ui| {
            let mut switch_to: Option<String> = None;
            let mut toggle: Option<String> = None;
            ui.horizontal_wrapped(|ui| {
                ui.label("Editing:");
                let selected_text = if self.selected_config.is_empty() {
                    "No configs".to_owned()
                } else {
                    self.selected_config.clone()
                };
                egui::ComboBox::from_id_salt("replacer_editing")
                    .selected_text(selected_text)
                    .width(170.0)
                    .show_ui(ui, |ui| {
                        for name in &self.configs {
                            if ui
                                .selectable_label(name == &self.selected_config, name)
                                .clicked()
                            {
                                switch_to = Some(name.clone());
                            }
                        }
                    });
                ui.add_space(8.0);
                ui.label("Enabled:");
                let enabled_label = match self.enabled.len() {
                    0 => "No Configs Enabled".to_owned(),
                    1 => self.enabled[0].clone(),
                    count => format!("{count} configs enabled"),
                };
                ui.menu_button(enabled_label, |ui| {
                    for name in &self.configs {
                        let mut checked = self.enabled.iter().any(|item| item == name);
                        if ui.checkbox(&mut checked, name).changed() {
                            toggle = Some(name.clone());
                        }
                    }
                });
                ui.add_space(8.0);
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_config_name)
                        .hint_text("Name")
                        .desired_width(120.0),
                );
                let name_ready = !self.new_config_name.trim().is_empty();
                if ui
                    .button("New")
                    .on_hover_text("Create a config with the name in the field")
                    .clicked()
                {
                    self.create_config();
                }
                if ui
                    .add_enabled(name_ready, egui::Button::new("Duplicate"))
                    .on_hover_text("Copy the editing config under the name in the field")
                    .clicked()
                {
                    self.duplicate_config();
                }
                if ui
                    .add_enabled(name_ready, egui::Button::new("Rename"))
                    .on_hover_text("Rename the editing config to the name in the field")
                    .clicked()
                {
                    self.rename_name = self.new_config_name.clone();
                    self.rename_config();
                }
                if ui
                    .add_enabled(
                        !self.selected_config.is_empty(),
                        egui::Button::new("Delete"),
                    )
                    .on_hover_text("Delete the editing config")
                    .clicked()
                {
                    self.confirm_delete_config = true;
                }
                if ui
                    .button("Reload")
                    .on_hover_text("Re-read configs/ from disk")
                    .clicked()
                {
                    self.reload();
                    self.set_notice(false, "Reloaded configs from disk.");
                }
            });
            ui.add_space(4.0);
            let (status, color) = self.selection_status();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(status).strong().color(color));
                ui.label(
                    RichText::new(format!(
                        "{} profile(s), {} ID(s)",
                        count_profiles(&self.rules),
                        count_ids(&self.rules)
                    ))
                    .weak(),
                );
                ui.label(
                    RichText::new(format!("Configs: {}", self.manager.configs_dir().display()))
                        .small()
                        .weak(),
                );
            });
            if let Some(name) = switch_to {
                self.select_config(&name);
            }
            if let Some(name) = toggle {
                if let Err(error) = self.manager.toggle_config_enabled(&name) {
                    self.set_notice(true, error.to_string());
                }
                self.enabled = self.manager.enabled_configs();
            }
        });
    }

    /// On / Off / mixed for the profile being edited, like Python's status dot.
    fn selection_status(&self) -> (&'static str, egui::Color32) {
        let profiles = count_profiles(&self.rules);
        let enabled = count_enabled(&self.rules);
        if profiles == 0 || enabled == 0 {
            ("Off", theme::MUTED)
        } else if enabled == profiles {
            ("On", theme::SUCCESS)
        } else {
            ("\u{2014}", theme::WARNING)
        }
    }

    /// Python's Replacement Profiles tree flattened into a sortable table.
    fn rules_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Replacement Profiles:").strong());
        if self.rules.is_empty() {
            theme::empty_state(
                ui,
                "No replacement profiles yet. Add one in Add/Edit Profile, or import a config.",
            );
            return;
        }
        if self.rows_dirty {
            self.rebuild_rows();
        }
        let previous_sort = (self.sort_column, self.sort_ascending);
        let widths = theme::sortable_table_header(
            ui,
            "replacer_rules",
            &["Status", "Profile Name", "Mode", "Asset IDs", "Replacement"],
            &[96.0, 240.0, 96.0, 128.0, 300.0],
            &mut self.sort_column,
            &mut self.sort_ascending,
        );
        if previous_sort != (self.sort_column, self.sort_ascending) {
            self.rebuild_rows();
        }
        let mut selected: Option<Vec<usize>> = None;
        let mut action: Option<RowAction> = None;
        {
            let rows = &self.rows;
            let selected_rule = self.selected_rule.as_deref();
            egui::ScrollArea::horizontal()
                .id_salt("replacer_rules_scroll")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("replacer_rules")
                        .max_height(260.0)
                        .auto_shrink([false, true])
                        .show_rows(ui, RULE_ROW_HEIGHT, rows.len(), |ui, range| {
                            for index in range {
                                let Some(row) = rows.get(index) else {
                                    continue;
                                };
                                let is_selected = selected_rule == Some(row.path.as_slice());
                                let response = theme::table_row(
                                    ui,
                                    &widths,
                                    index % 2 == 1,
                                    is_selected,
                                    |ui, widths| {
                                        Self::rule_cells(ui, widths, row);
                                    },
                                );
                                let response =
                                    response.on_hover_text("Right-click for the row actions");
                                if response.clicked() {
                                    selected = Some(row.path.clone());
                                }
                                response.context_menu(|ui| {
                                    Self::rule_menu(ui, row, &mut action);
                                });
                            }
                        });
                });
        }
        if let Some(path) = selected {
            self.selected_rule = Some(path);
            self.load_selected_into_form();
        }
        if let Some(action) = action {
            self.apply_row_action(action);
        }
        ui.label(
            RichText::new("Dragging rows to reorder them is not available in this build.")
                .small()
                .weak(),
        );
    }

    /// One rule row, in Python's column order.
    fn rule_cells(ui: &mut egui::Ui, widths: &[f32], row: &RuleRow) {
        theme::cell(ui, widths[0], |ui| {
            let color = if row.mixed {
                theme::WARNING
            } else if row.enabled {
                theme::SUCCESS
            } else {
                theme::MUTED
            };
            ui.add(egui::Label::new(RichText::new(status_label(row)).color(color)).truncate());
        });
        theme::cell(ui, widths[1], |ui| {
            ui.add_space(row.depth as f32 * 14.0);
            let text = RichText::new(&row.name);
            let label = if row.is_group {
                egui::Label::new(text.strong()).truncate()
            } else {
                egui::Label::new(text).truncate()
            };
            ui.add(label).on_hover_text(&row.name);
        });
        theme::cell(ui, widths[2], |ui| {
            ui.add(egui::Label::new(RichText::new(mode_label(&row.mode))).truncate());
        });
        theme::cell(ui, widths[3], |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(id_count_label(row.id_count))
                        .monospace()
                        .weak(),
                )
                .truncate(),
            );
        });
        theme::cell(ui, widths[4], |ui| {
            ui.add(egui::Label::new(RichText::new(&row.replacement).weak()).truncate())
                .on_hover_text(&row.replacement);
        });
    }

    /// Python's right-click menu for one row.
    fn rule_menu(ui: &mut egui::Ui, row: &RuleRow, action: &mut Option<RowAction>) {
        if row.is_group {
            if ui.button("Enable Group").clicked() {
                *action = Some(RowAction::GroupEnabled(row.path.clone(), true));
            }
            if ui.button("Disable Group").clicked() {
                *action = Some(RowAction::GroupEnabled(row.path.clone(), false));
            }
            ui.separator();
            ui.add_enabled(false, egui::Button::new("Rename Group"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.separator();
            if ui.button("Delete Group").clicked() {
                *action = Some(RowAction::Delete(row.path.clone()));
            }
            return;
        }
        let toggle_label = if row.enabled {
            "Disable Profile"
        } else {
            "Enable Profile"
        };
        if ui.button(toggle_label).clicked() {
            *action = Some(RowAction::Toggle(row.path.clone()));
        }
        let load_hint = "Loads the profile into Add/Edit Profile";
        if ui
            .button("Rename Profile")
            .on_hover_text(load_hint)
            .clicked()
        {
            *action = Some(RowAction::Load(row.path.clone()));
        }
        if ui
            .button("Edit Asset IDs")
            .on_hover_text(load_hint)
            .clicked()
        {
            *action = Some(RowAction::Load(row.path.clone()));
        }
        if ui
            .button("Edit Replacement")
            .on_hover_text(load_hint)
            .clicked()
        {
            *action = Some(RowAction::Load(row.path.clone()));
        }
        if (row.mode == "cdn" || row.mode == "local")
            && ui
                .button("Filters\u{2026}")
                .on_hover_text(load_hint)
                .clicked()
        {
            *action = Some(RowAction::Load(row.path.clone()));
        }
        ui.separator();
        ui.add_enabled(false, egui::Button::new("Create Group"))
            .on_disabled_hover_text(NOT_AVAILABLE);
        ui.separator();
        if ui.button("Delete Profile").clicked() {
            *action = Some(RowAction::Delete(row.path.clone()));
        }
    }

    fn apply_row_action(&mut self, action: RowAction) {
        match action {
            RowAction::Toggle(path) => self.toggle_rule(&path),
            RowAction::Load(path) => {
                self.selected_rule = Some(path);
                self.load_selected_into_form();
                self.set_notice(
                    false,
                    "Loaded into Add/Edit Profile; change it and press Update Selected.",
                );
            }
            RowAction::Delete(path) => {
                self.selected_rule = Some(path);
                self.delete_selected();
            }
            RowAction::GroupEnabled(path, enabled) => self.set_group_enabled(&path, enabled),
        }
    }

    fn set_group_enabled(&mut self, path: &[usize], enabled: bool) {
        let Some(entry) = entry_at_mut(&mut self.rules, path).and_then(Value::as_object_mut) else {
            return;
        };
        let Some(children) = entry.get_mut("children").and_then(Value::as_array_mut) else {
            return;
        };
        set_enabled_recursive(children, enabled);
        if self.save_rules() {
            self.set_notice(
                false,
                if enabled {
                    "Group enabled."
                } else {
                    "Group disabled."
                },
            );
        }
    }

    /// Rebuild the flattened, sorted rows. Rebuilds only on a change.
    fn rebuild_rows(&mut self) {
        let mut rows = Vec::new();
        flatten_rows(&self.rules, 0, &mut Vec::new(), &mut rows);
        let order = sorted_row_order(&rows, self.sort_column, self.sort_ascending);
        let mut sorted = Vec::with_capacity(order.len());
        for index in order {
            if let Some(row) = rows.get(index) {
                sorted.push(row.clone());
            }
        }
        self.rows = sorted;
        self.rows_dirty = false;
    }

    /// Python's Add/Edit Profile group: the three fields, the asset-type
    /// filter popup and the rule actions.
    fn editor_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Add/Edit Profile", |ui| {
            egui::Grid::new("replacer_editor")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Profile Name:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.name_input)
                            .hint_text("Optional profile name")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label("Asset IDs:");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ids_input)
                                .hint_text("IDs or asset types separated by commas or spaces")
                                .desired_width(240.0),
                        );
                        self.asset_types_menu(ui);
                    });
                    ui.end_row();

                    ui.label("Replace With:");
                    ui.horizontal(|ui| {
                        let response = ui.add(
                            egui::TextEdit::singleline(&mut self.replacement_input)
                                .hint_text("Asset ID, https URL, file path, or empty to remove")
                                .desired_width(240.0),
                        );
                        if let Some(path) = dropped_file_over(ui, response.rect) {
                            self.replacement_input = path;
                        }
                        ui.add_enabled(false, egui::Button::new("Browse..."))
                            .on_disabled_hover_text(
                                "No native file dialog in this build; drop the file on the field",
                            );
                        ui.label(RichText::new("or drop a file here").small().weak());
                    });
                    ui.end_row();
                });
            ui.collapsing("Filters", |ui| {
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
                ui.label(
                    RichText::new("0 means no limit; filters only apply to local and CDN rules.")
                        .weak(),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Add New").clicked() {
                    self.add_rule();
                }
                if ui.button("Load Selected").clicked() {
                    self.load_selected_into_form();
                }
                if ui.button("Update Selected").clicked() {
                    self.update_selected();
                }
                if ui.button("Delete Selected").clicked() {
                    self.delete_selected();
                }
                if ui.button("Clear form").clicked() {
                    self.clear_inputs();
                }
                ui.add_enabled(false, egui::Button::new("Scraped games..."))
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
        });
    }

    /// Python's Asset Types popup: one collapsible section per category.
    fn asset_types_menu(&mut self, ui: &mut egui::Ui) {
        ui.menu_button("Asset Types", |ui| {
            egui::ScrollArea::vertical()
                .id_salt("replacer_asset_types")
                .max_height(340.0)
                .show(ui, |ui| {
                    for (category, types) in ASSET_TYPE_CATEGORIES {
                        ui.collapsing(category, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for token in types {
                                    let mut active = self.ids_has(token);
                                    if ui
                                        .checkbox(&mut active, asset_type_display(token))
                                        .changed()
                                    {
                                        self.set_id_token(token, active);
                                    }
                                }
                            });
                        });
                    }
                });
        });
    }

    fn ids_has(&self, token: &str) -> bool {
        self.ids_input
            .split([',', ' ', '\n', '\t', ';'])
            .any(|item| item.trim().eq_ignore_ascii_case(token))
    }

    fn set_id_token(&mut self, token: &str, on: bool) {
        let mut tokens: Vec<String> = self
            .ids_input
            .split([',', ' ', '\n', '\t', ';'])
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect();
        tokens.retain(|item| !item.eq_ignore_ascii_case(token));
        if on {
            tokens.push(token.to_owned());
        }
        self.ids_input = tokens.join(", ");
    }

    /// Rust-only JSON import/export of a whole profile.
    fn transfer_ui(&mut self, ui: &mut egui::Ui) {
        theme::section(ui, "Import / export", |ui| {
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
            ui.label(
                RichText::new(format!(
                    "{} writes profiles to {}.",
                    APP_NAME,
                    self.manager.configs_dir().display()
                ))
                .weak(),
            );
        });
    }

    /// Python's footer: configs path on the left, actions on the right.
    fn footer_ui(&mut self, ui: &mut egui::Ui) -> ReplacerAction {
        let mut action = ReplacerAction::None;
        ui.add_space(theme::SPACE);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Configs: {}", self.manager.configs_dir().display()))
                    .small()
                    .weak(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled(false, egui::Button::new("Undo (Ctrl+Z)"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                if ui
                    .button("Open Configs")
                    .on_hover_text("Open the configs folder in Finder")
                    .clicked()
                {
                    if let Err(error) = crate::integration::open_folder(&self.manager.configs_dir())
                    {
                        self.set_notice(true, error);
                    }
                }
                if ui
                    .button("Clear Cache\u{2026}")
                    .on_hover_text(
                        "Close Roblox and delete its storage and Fleasion's converted-object cache",
                    )
                    .clicked()
                {
                    action = ReplacerAction::ClearCache;
                }
                ui.add_enabled(false, egui::Button::new("?"))
                    .on_disabled_hover_text("View keybinds: not available in this build");
            });
        });
        action
    }

    /// Python's delete confirmation for the editing config.
    fn confirm_delete_window(&mut self, ctx: &egui::Context) {
        if !self.confirm_delete_config {
            return;
        }
        let name = self.selected_config.clone();
        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new("Delete")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Delete {name}?"));
                ui.horizontal(|ui| {
                    if ui.button("Delete").clicked() {
                        confirmed = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                });
            });
        if confirmed {
            self.confirm_delete_config = false;
            self.delete_config();
        } else if cancelled {
            self.confirm_delete_config = false;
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
    fn rows_sort_by_column_and_keep_groups_above_children() {
        let rules = vec![
            rule(ReplacementMode::Id(9), &[1]),
            json!({
                "type": "group",
                "name": "Folder",
                "children": [
                    rule(ReplacementMode::Id(2), &[3]),
                    rule(ReplacementMode::Remove, &[4]),
                ],
            }),
            rule(ReplacementMode::Id(7), &[5]),
        ];
        let mut rows = Vec::new();
        flatten_rows(&rules, 0, &mut Vec::new(), &mut rows);
        let order = sorted_row_order(&rows, 1, true);
        assert_eq!(order.len(), 5);
        assert!(rows[order[0]].is_group, "Folder sorts before Test");
        assert_eq!(rows[order[1]].depth, 1);
        assert_eq!(rows[order[2]].depth, 1);
        assert_eq!(rows[order[3]].depth, 0);
        assert_eq!(rows[order[4]].depth, 0);
        assert_eq!(rows[order[0]].path, vec![1]);
        assert_eq!(rows[order[1]].path, vec![1, 0]);
    }

    #[test]
    fn status_and_replacement_text_match_python() {
        let mut map = Map::new();
        map.insert("mode".into(), json!("cdn"));
        map.insert("cdn_url".into(), json!("https://cdn.example/a.rbxm"));
        map.insert("filters".into(), json!({"max_seconds": 3, "min_kb": 200}));
        assert_eq!(
            replacement_summary(&map),
            "https://cdn.example/a.rbxm [<=3s, >=200KB]"
        );
        let row = RuleRow {
            path: vec![0],
            depth: 0,
            is_group: true,
            name: "Folder".to_owned(),
            enabled: false,
            mixed: true,
            id_count: 2,
            mode: "group".to_owned(),
            replacement: "2 profiles".to_owned(),
        };
        assert_eq!(status_label(&row), "\u{2014}");
        assert_eq!(mode_label("cdn"), "CDN");
        assert_eq!(id_count_label(1), "1 ID");
        assert_eq!(profile_count_label(2), "2 profiles");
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
