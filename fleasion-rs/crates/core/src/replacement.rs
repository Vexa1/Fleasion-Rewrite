//! Replacement rules, ported from `config/manager.py`, `config/rules.py` and
//! `utils/replacement_filters.py`.
//!
//! A config file holds `replacement_rules`: a list of profile rules and
//! organisational groups. Profile rules claim asset IDs (or whole asset types)
//! and say what should happen to them: swap the ID, point at a CDN URL, serve a
//! local file, or remove the asset. The functions here produce exactly the four
//! maps the proxy consumes, with the same precedence and validation as Python.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::storage::JsonObject;

/// Highest ID reserved for asset *type* keys.
pub const RESERVED_ASSET_TYPE_ID_MAX: i64 = 80;

/// Folder depth allowed below `configs/` for portable asset paths.
pub const MAX_CONFIG_ASSET_FOLDER_DEPTH: usize = 10;

/// Key a rule can target: one asset ID or one asset type.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplacementKey {
    /// A numeric asset ID or asset type ID.
    Id(i64),
    /// A qualified key such as `TexturePack:123` or `500:600`.
    Named(String),
}

impl ReplacementKey {
    /// Textual form used by logs and the conflict report.
    #[must_use]
    pub fn as_config_text(&self) -> String {
        match self {
            Self::Id(id) => id.to_string(),
            Self::Named(name) => name.clone(),
        }
    }
}

impl std::fmt::Display for ReplacementKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.as_config_text())
    }
}

/// What a rule does with the keys it claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacementMode {
    /// Remove the asset from the response.
    Remove,
    /// Swap in another asset ID.
    Id,
    /// Serve the asset from a CDN URL.
    Cdn,
    /// Serve the asset from a local file.
    Local,
}

impl ReplacementMode {
    /// Mode a rule selects, including the legacy `remove` flag.
    #[must_use]
    pub fn from_rule(rule: &JsonObject) -> Self {
        if rule.contains_key("remove") && !rule.contains_key("mode") {
            return if is_truthy_option(rule.get("remove")) {
                Self::Remove
            } else {
                Self::Id
            };
        }
        match rule.get("mode").and_then(Value::as_str).unwrap_or("id") {
            "remove" => Self::Remove,
            "cdn" => Self::Cdn,
            "local" => Self::Local,
            _ => Self::Id,
        }
    }
}

/// Resolved replacement maps handed to the proxy.
#[derive(Debug, Default, Clone)]
pub struct ReplacementMaps {
    /// Asset key → replacement asset ID.
    pub replacements: BTreeMap<ReplacementKey, i64>,
    /// Asset keys to remove.
    pub removals: BTreeSet<ReplacementKey>,
    /// Asset key → CDN URL.
    pub cdn_replacements: BTreeMap<ReplacementKey, String>,
    /// Asset key → absolute local file path.
    pub local_replacements: BTreeMap<ReplacementKey, String>,
}

/// Inclusive size/duration bounds that gate a local or CDN replacement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReplacementFilter {
    /// Minimum audio length in seconds.
    pub min_seconds: Option<f64>,
    /// Maximum audio length in seconds.
    pub max_seconds: Option<f64>,
    /// Minimum original size in KiB.
    pub min_kb: Option<f64>,
    /// Maximum original size in KiB.
    pub max_kb: Option<f64>,
}

impl ReplacementFilter {
    /// Parse a rule's `filters` object; `None` when it sets no usable bound.
    #[must_use]
    pub fn from_config(raw: Option<&Value>) -> Option<Self> {
        let raw = raw?.as_object()?;
        let parsed = Self {
            min_seconds: positive_number(raw.get("min_seconds")),
            max_seconds: positive_number(raw.get("max_seconds")),
            min_kb: positive_number(raw.get("min_kb")),
            max_kb: positive_number(raw.get("max_kb")),
        };
        parsed.is_active().then_some(parsed)
    }

    /// Whether any bound is set.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.min_seconds.is_some()
            || self.max_seconds.is_some()
            || self.min_kb.is_some()
            || self.max_kb.is_some()
    }

    /// Whether a length check is required (which needs decodable audio).
    #[must_use]
    pub fn needs_duration(&self) -> bool {
        self.min_seconds.is_some() || self.max_seconds.is_some()
    }

    /// Serialise back into a `filters` object with the original key names.
    #[must_use]
    pub fn to_config(&self) -> JsonObject {
        let mut map = JsonObject::new();
        if let Some(value) = self.min_seconds {
            map.insert("min_seconds".into(), json!(value));
        }
        if let Some(value) = self.max_seconds {
            map.insert("max_seconds".into(), json!(value));
        }
        if let Some(value) = self.min_kb {
            map.insert("min_kb".into(), json!(value));
        }
        if let Some(value) = self.max_kb {
            map.insert("max_kb".into(), json!(value));
        }
        map
    }

    /// Whether an original of this size and audio length passes the filter.
    ///
    /// An asset whose length cannot be read never passes a length bound.
    #[must_use]
    pub fn matches(&self, size_bytes: u64, duration_seconds: Option<f64>) -> bool {
        let size_kb = size_bytes as f64 / 1024.0;
        if self.min_kb.is_some_and(|min| size_kb < min) {
            return false;
        }
        if self.max_kb.is_some_and(|max| size_kb > max) {
            return false;
        }
        if !self.needs_duration() {
            return true;
        }
        let Some(duration) = duration_seconds else {
            return false;
        };
        if self.min_seconds.is_some_and(|min| duration < min) {
            return false;
        }
        if self.max_seconds.is_some_and(|max| duration > max) {
            return false;
        }
        true
    }
}

fn positive_number(value: Option<&Value>) -> Option<f64> {
    let value = value?;
    if value.is_boolean() {
        return None;
    }
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    (number.is_finite() && number > 0.0).then_some(number)
}

/// A filtered local/CDN route, decided per download.
#[derive(Debug, Clone, PartialEq)]
pub struct FilteredRoute {
    /// Bounds the original must satisfy.
    pub filter: ReplacementFilter,
    /// `cdn` or `local`.
    pub mode: ReplacementMode,
    /// URL or resolved path.
    pub target: String,
}

/// Asset type names accepted in `replace_ids`.
const ASSET_TYPE_IDS: [(&str, i64); 74] = [
    ("image", 1),
    ("tshirt", 2),
    ("audio", 3),
    ("mesh", 4),
    ("lua", 5),
    ("html", 6),
    ("text", 7),
    ("hat", 8),
    ("place", 9),
    ("model", 10),
    ("shirt", 11),
    ("pants", 12),
    ("decal", 13),
    ("avatar", 16),
    ("head", 17),
    ("face", 18),
    ("gear", 19),
    ("badge", 21),
    ("groupemblem", 22),
    ("animation", 24),
    ("arms", 25),
    ("legs", 26),
    ("torso", 27),
    ("rightarm", 28),
    ("leftarm", 29),
    ("leftleg", 30),
    ("rightleg", 31),
    ("package", 32),
    ("youtubevideo", 33),
    ("gamepass", 34),
    ("app", 35),
    ("code", 37),
    ("plugin", 38),
    ("solidmodel", 39),
    ("meshpart", 40),
    ("hairaccessory", 41),
    ("faceaccessory", 42),
    ("neckaccessory", 43),
    ("shoulderaccessory", 44),
    ("frontaccessory", 45),
    ("backaccessory", 46),
    ("waistaccessory", 47),
    ("climbanimation", 48),
    ("deathanimation", 49),
    ("fallanimation", 50),
    ("idleanimation", 51),
    ("jumpanimation", 52),
    ("runanimation", 53),
    ("swimanimation", 54),
    ("walkanimation", 55),
    ("poseanimation", 56),
    ("earaccessory", 57),
    ("eyeaccessory", 58),
    ("localizationtablemanifest", 59),
    ("emoteanimation", 61),
    ("video", 62),
    ("texturepack", 63),
    ("tshirtaccessory", 64),
    ("shirtaccessory", 65),
    ("pantsaccessory", 66),
    ("jacketaccessory", 67),
    ("sweateraccessory", 68),
    ("shortsaccessory", 69),
    ("leftshoeaccessory", 70),
    ("rightshoeaccessory", 71),
    ("dressskirtaccessory", 72),
    ("fontfamily", 73),
    ("fontface", 74),
    ("meshhiddensurfaceremoval", 75),
    ("eyebrowaccessory", 76),
    ("eyelashaccessory", 77),
    ("moodanimation", 78),
    ("dynamichead", 79),
    ("codesnippet", 80),
];

/// Virtual animation keys that are not asset type names.
const VIRTUAL_ANIM_TYPES: [(&str, &str); 6] = [
    ("r6animation", "R6Animation"),
    ("r15animation", "R15Animation"),
    ("nonplayeranimation", "NonPlayerAnimation"),
    ("r6 animation", "R6Animation"),
    ("r15 animation", "R15Animation"),
    ("non-player animation", "NonPlayerAnimation"),
];

/// Asset type IDs that count as animations for overlap checks.
#[must_use]
pub fn animation_type_keys() -> BTreeSet<i64> {
    [
        "animation",
        "climbanimation",
        "deathanimation",
        "fallanimation",
        "idleanimation",
        "jumpanimation",
        "runanimation",
        "swimanimation",
        "walkanimation",
        "poseanimation",
        "emoteanimation",
        "moodanimation",
    ]
    .into_iter()
    .filter_map(|name| asset_type_id(name))
    .collect()
}

/// Look up an asset type ID by its lowercase name.
#[must_use]
pub fn asset_type_id(name: &str) -> Option<i64> {
    ASSET_TYPE_IDS
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, id)| *id)
}

/// TexturePack asset type ID.
#[must_use]
pub fn texturepack_type_key() -> i64 {
    asset_type_id("texturepack").unwrap_or(63)
}

/// Parse one `replace_ids` entry into a key, or `None` when it is ignored.
#[must_use]
pub fn parse_replacement_key(value: &Value) -> Option<ReplacementKey> {
    if let Some(text) = value.as_str() {
        if text.contains(':') {
            return parse_qualified_key(text).map(ReplacementKey::Named);
        }
        if let Some(id) = numeric_id(value) {
            return outside_reserved_range(id);
        }
        let lowered = text.to_lowercase();
        if let Some((_, animation)) = VIRTUAL_ANIM_TYPES.iter().find(|(name, _)| *name == lowered) {
            return Some(ReplacementKey::Named((*animation).to_owned()));
        }
        if let Some(id) = asset_type_id(&lowered) {
            return Some(ReplacementKey::Id(id));
        }
        return None;
    }

    numeric_id(value).and_then(outside_reserved_range)
}

fn outside_reserved_range(id: i64) -> Option<ReplacementKey> {
    if (1..=RESERVED_ASSET_TYPE_ID_MAX).contains(&id) {
        None
    } else {
        Some(ReplacementKey::Id(id))
    }
}

fn parse_qualified_key(text: &str) -> Option<String> {
    let (prefix, suffix) = text.split_once(':')?;
    if !suffix.chars().all(|item| item.is_ascii_digit()) || suffix.is_empty() {
        return None;
    }
    if prefix.chars().all(|item| item.is_ascii_digit()) {
        let prefix_id: i64 = prefix.parse().ok()?;
        return (prefix_id > RESERVED_ASSET_TYPE_ID_MAX).then(|| text.to_owned());
    }
    if prefix == "TexturePack" {
        return Some(text.to_owned());
    }
    None
}

/// Parse an integer ID without truncating JSON floats.
#[must_use]
pub fn numeric_id(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => {
            let trimmed = text.trim();
            if !trimmed.is_empty() && trimmed.chars().all(|item| item.is_ascii_digit()) {
                trimmed.parse().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parse every `replace_ids` entry, dropping ignored values.
#[must_use]
pub fn parse_replacement_keys(values: &[Value]) -> Vec<ReplacementKey> {
    values.iter().filter_map(parse_replacement_key).collect()
}

/// Rules list from a config object; anything but a list is empty.
#[must_use]
pub fn replacement_rules(data: &JsonObject) -> Vec<Value> {
    match data.get("replacement_rules") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

/// Whether a rule is enabled (`enabled` missing means enabled).
#[must_use]
pub fn is_rule_enabled(rule: &JsonObject) -> bool {
    match rule.get("enabled") {
        None => true,
        Some(value) => is_truthy(value),
    }
}

fn is_truthy_option(value: Option<&Value>) -> bool {
    value.is_some_and(is_truthy)
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|item| item != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// Apply one profile rule to the maps, exactly as Python does.
pub fn apply_replacement_rule(rule: &JsonObject, configs_dir: &Path, maps: &mut ReplacementMaps) {
    let keys = parse_replacement_keys(&id_values(rule));
    match ReplacementMode::from_rule(rule) {
        ReplacementMode::Remove => {
            maps.removals.extend(keys);
        }
        ReplacementMode::Cdn => match rule.get("cdn_url").and_then(Value::as_str) {
            Some(url) if !url.is_empty() => {
                for key in keys {
                    maps.cdn_replacements.insert(key, url.to_owned());
                }
            }
            _ => maps.removals.extend(keys),
        },
        ReplacementMode::Local => match rule.get("local_path").and_then(Value::as_str) {
            Some(path) if !path.is_empty() => {
                let resolved = resolve_local_replacement_path(path, configs_dir);
                let resolved = resolved.to_string_lossy().into_owned();
                for key in keys {
                    maps.local_replacements.insert(key, resolved.clone());
                }
            }
            _ => maps.removals.extend(keys),
        },
        ReplacementMode::Id => {
            let Some(target) = rule.get("with_id") else {
                maps.removals.extend(keys);
                return;
            };
            let Some(target_id) = numeric_id(target) else {
                return;
            };
            if (0..=RESERVED_ASSET_TYPE_ID_MAX).contains(&target_id) {
                return;
            }
            for key in keys {
                maps.replacements.insert(key, target_id);
            }
        }
    }
}

fn id_values(rule: &JsonObject) -> Vec<Value> {
    match rule.get("replace_ids") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

/// Whether a rule is a filtered local/CDN rule, and its route when usable.
#[must_use]
pub fn filtered_route(rule: &JsonObject, configs_dir: &Path) -> (bool, Option<FilteredRoute>) {
    let Some(filter) = ReplacementFilter::from_config(rule.get("filters")) else {
        return (false, None);
    };
    let mode = ReplacementMode::from_rule(rule);
    if !matches!(mode, ReplacementMode::Cdn | ReplacementMode::Local) {
        return (false, None);
    }
    if mode == ReplacementMode::Cdn {
        let url = rule.get("cdn_url").and_then(Value::as_str).unwrap_or("");
        if url.is_empty() {
            return (true, None);
        }
        return (
            true,
            Some(FilteredRoute {
                filter,
                mode,
                target: url.to_owned(),
            }),
        );
    }
    let path = rule.get("local_path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return (true, None);
    }
    let resolved = resolve_local_replacement_path(path, configs_dir);
    (
        true,
        Some(FilteredRoute {
            filter,
            mode,
            target: resolved.to_string_lossy().into_owned(),
        }),
    )
}

/// Normalised claims a rule contributes, for the conflict report.
#[must_use]
pub fn replacement_rule_claims(
    rule: &JsonObject,
    configs_dir: &Path,
) -> Vec<(ReplacementKey, ReplacementMode)> {
    let mut maps = ReplacementMaps::default();
    apply_replacement_rule(rule, configs_dir, &mut maps);
    let mut claims = Vec::new();
    claims.extend(
        maps.replacements
            .keys()
            .cloned()
            .map(|k| (k, ReplacementMode::Id)),
    );
    claims.extend(
        maps.removals
            .iter()
            .cloned()
            .map(|k| (k, ReplacementMode::Remove)),
    );
    claims.extend(
        maps.cdn_replacements
            .keys()
            .cloned()
            .map(|k| (k, ReplacementMode::Cdn)),
    );
    claims.extend(
        maps.local_replacements
            .keys()
            .cloned()
            .map(|k| (k, ReplacementMode::Local)),
    );
    claims
}

/// Depth-first walk over profile rules, skipping group containers.
#[must_use]
pub fn flatten_rules(entries: &[Value]) -> Vec<Value> {
    let mut flattened = Vec::new();
    for entry in entries {
        let Some(rule) = entry.as_object() else {
            flattened.push(entry.clone());
            continue;
        };
        if rule.get("type").and_then(Value::as_str) == Some("group") {
            let children = rule.get("children").and_then(Value::as_array).cloned();
            if let Some(children) = children {
                flattened.extend(flatten_rules(&children));
            }
            continue;
        }
        flattened.push(entry.clone());
    }
    flattened
}

/// Portable `configs/` parts for a `/Folder/file` value.
#[must_use]
pub fn config_asset_parts(value: &str) -> Option<Vec<String>> {
    let text = value.trim();
    if !text.starts_with('/') || text.starts_with("//") || text.contains('\\') {
        return None;
    }
    let parts: Vec<String> = text[1..].split('/').map(ToOwned::to_owned).collect();
    let folder_depth = parts.len().saturating_sub(1);
    if !(1..=MAX_CONFIG_ASSET_FOLDER_DEPTH).contains(&folder_depth) {
        return None;
    }
    if parts
        .iter()
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(parts)
}

/// Resolve a portable `configs/` asset path, falling back to an OS path.
#[must_use]
pub fn resolve_local_replacement_path(value: &str, configs_dir: &Path) -> PathBuf {
    let text = value.trim();
    let Some(parts) = config_asset_parts(text) else {
        return PathBuf::from(text);
    };

    let mut candidate = configs_dir.to_path_buf();
    for part in &parts {
        candidate.push(part);
    }
    if candidate.is_file() {
        return candidate;
    }

    let os_path = PathBuf::from(text);
    if os_path.is_file() {
        return os_path;
    }
    candidate
}

/// Store a path below `configs/` in portable `/Folder/file` notation.
#[must_use]
pub fn local_replacement_path_for_storage(value: &Path, configs_dir: &Path) -> String {
    let resolved_value = value.canonicalize().unwrap_or_else(|_| value.to_path_buf());
    let resolved_configs = configs_dir
        .canonicalize()
        .unwrap_or_else(|_| configs_dir.to_path_buf());
    let Ok(relative) = resolved_value.strip_prefix(&resolved_configs) else {
        return value.to_string_lossy().into_owned();
    };
    let parts: Vec<String> = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let folder_depth = parts.len().saturating_sub(1);
    if !(1..=MAX_CONFIG_ASSET_FOLDER_DEPTH).contains(&folder_depth)
        || parts
            .iter()
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return value.to_string_lossy().into_owned();
    }
    format!("/{}", parts.join("/"))
}

/// Validate a persisted rule entry the way `config/rules.py` does.
#[must_use]
pub fn is_rule_entry(value: &Value) -> bool {
    let Some(rule) = value.as_object() else {
        return false;
    };
    if rule.get("name").is_some_and(|name| !name.is_string()) {
        return false;
    }
    if rule.get("type").and_then(Value::as_str) == Some("group") {
        return rule.get("name").is_some_and(Value::is_string)
            && rule.get("expanded").is_none_or(Value::is_boolean);
    }
    is_profile_record(rule)
}

fn is_profile_record(rule: &JsonObject) -> bool {
    if rule
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind != "profile")
    {
        return false;
    }
    for key in ["enabled", "remove"] {
        if rule.get(key).is_some_and(|value| !value.is_boolean()) {
            return false;
        }
    }
    for key in ["mode", "cdn_url", "local_path"] {
        if rule.get(key).is_some_and(|value| !value.is_string()) {
            return false;
        }
    }
    match rule.get("with_id") {
        Some(Value::Number(number)) if number.as_i64().is_some() => {}
        Some(_) => return false,
        None => {}
    }
    let Some(ids) = rule.get("replace_ids") else {
        return true;
    };
    let Some(ids) = ids.as_array() else {
        return false;
    };
    ids.iter().all(|item| item.is_string() || item.is_i64())
}

/// Whether a rule entry is an organisational group.
#[must_use]
pub fn is_group_rule(value: &Value) -> bool {
    is_rule_entry(value)
        && value
            .as_object()
            .and_then(|rule| rule.get("type"))
            .and_then(Value::as_str)
            == Some("group")
}

/// Whether a rule entry is a replacement profile.
#[must_use]
pub fn is_profile_rule(value: &Value) -> bool {
    is_rule_entry(value)
        && value
            .as_object()
            .and_then(|rule| rule.get("type"))
            .and_then(Value::as_str)
            != Some("group")
}

/// Build the `replacement_rules` object shape used for a new config file.
#[must_use]
pub fn empty_config() -> JsonObject {
    let mut map = JsonObject::new();
    map.insert("replacement_rules".into(), json!([]));
    map
}

#[cfg(test)]
mod tests {
    use super::{
        apply_replacement_rule, config_asset_parts, filtered_route, is_rule_entry,
        local_replacement_path_for_storage, parse_replacement_key, resolve_local_replacement_path,
        ReplacementKey, ReplacementMaps, ReplacementMode,
    };
    use crate::storage::tempdir::TempDir;
    use serde_json::{json, Value};

    fn rule(value: Value) -> serde_json::Map<String, Value> {
        value.as_object().cloned().expect("object rule")
    }

    #[test]
    fn asset_ids_and_type_names_parse_like_python() {
        assert_eq!(
            parse_replacement_key(&json!(123456)),
            Some(ReplacementKey::Id(123456))
        );
        assert_eq!(
            parse_replacement_key(&json!(24)),
            None,
            "type range is ignored"
        );
        assert_eq!(
            parse_replacement_key(&json!("audio")),
            Some(ReplacementKey::Id(3))
        );
        assert_eq!(
            parse_replacement_key(&json!("R6 Animation")),
            Some(ReplacementKey::Named("R6Animation".into()))
        );
        assert_eq!(
            parse_replacement_key(&json!("TexturePack:99")),
            Some(ReplacementKey::Named("TexturePack:99".into()))
        );
        assert_eq!(
            parse_replacement_key(&json!("123:456")),
            Some(ReplacementKey::Named("123:456".into()))
        );
        assert_eq!(parse_replacement_key(&json!("5:6")), None);
        assert_eq!(parse_replacement_key(&json!(true)), None);
        assert_eq!(parse_replacement_key(&json!("not a type")), None);
    }

    #[test]
    fn id_rules_ignore_reserved_targets_and_missing_targets_remove() {
        let dir = TempDir::new("rules");
        let mut maps = ReplacementMaps::default();

        apply_replacement_rule(
            &rule(json!({"replace_ids": [100], "mode": "id", "with_id": 200})),
            dir.path(),
            &mut maps,
        );
        assert_eq!(maps.replacements.get(&ReplacementKey::Id(100)), Some(&200));
        assert_eq!(maps.replacements.len(), 1);

        apply_replacement_rule(
            &rule(json!({"replace_ids": [101], "mode": "id", "with_id": 24})),
            dir.path(),
            &mut maps,
        );
        assert!(!maps.replacements.contains_key(&ReplacementKey::Id(101)));

        apply_replacement_rule(
            &rule(json!({"replace_ids": [102], "mode": "id"})),
            dir.path(),
            &mut maps,
        );
        assert!(maps.removals.contains(&ReplacementKey::Id(102)));
    }

    #[test]
    fn legacy_remove_flag_selects_mode() {
        let dir = TempDir::new("legacy-remove");
        let mut maps = ReplacementMaps::default();
        apply_replacement_rule(
            &rule(json!({"replace_ids": [700], "remove": true})),
            dir.path(),
            &mut maps,
        );
        assert!(maps.removals.contains(&ReplacementKey::Id(700)));
        assert_eq!(
            ReplacementMode::from_rule(&rule(json!({"remove": true}))),
            ReplacementMode::Remove
        );
    }

    #[test]
    fn cdn_and_local_rules_need_a_target_else_remove() {
        let dir = TempDir::new("cdn-local");
        let mut maps = ReplacementMaps::default();
        apply_replacement_rule(
            &rule(json!({"replace_ids": [500], "mode": "cdn", "cdn_url": "https://x/y"})),
            dir.path(),
            &mut maps,
        );
        assert_eq!(
            maps.cdn_replacements
                .get(&ReplacementKey::Id(500))
                .map(String::as_str),
            Some("https://x/y")
        );
        apply_replacement_rule(
            &rule(json!({"replace_ids": [501], "mode": "cdn"})),
            dir.path(),
            &mut maps,
        );
        assert!(maps.removals.contains(&ReplacementKey::Id(501)));
        apply_replacement_rule(
            &rule(json!({"replace_ids": [502], "mode": "local", "local_path": "/A/file.obj"})),
            dir.path(),
            &mut maps,
        );
        assert!(maps
            .local_replacements
            .get(&ReplacementKey::Id(502))
            .is_some_and(|path| path.ends_with("/A/file.obj")));
    }

    #[test]
    fn filtered_rules_are_detected_but_not_applied() {
        let dir = TempDir::new("filtered");
        let filters = json!({"min_kb": 10, "max_seconds": "30"});
        let entry = rule(json!({
            "replace_ids": [900],
            "mode": "cdn",
            "cdn_url": "https://cdn/asset",
            "filters": filters
        }));
        let (is_filtered, route) = filtered_route(&entry, dir.path());
        assert!(is_filtered);
        let route = route.expect("usable route");
        assert!(route.filter.matches(20 * 1024, Some(5.0)));
        assert!(!route.filter.matches(1024, Some(5.0)));
        assert!(!route.filter.matches(20 * 1024, None));
    }

    #[test]
    fn portable_asset_paths_allow_one_to_ten_folders() {
        assert_eq!(
            config_asset_parts("/StickObj/stick.obj"),
            Some(vec!["StickObj".into(), "stick.obj".into()])
        );
        assert_eq!(config_asset_parts("/stick.obj"), None);
        assert_eq!(config_asset_parts("stick.obj"), None);
        assert_eq!(config_asset_parts("//server/share.obj"), None);
        let deepest = format!("/{}", vec!["a"; 11].join("/"));
        assert!(
            config_asset_parts(&deepest).is_some(),
            "ten folders are allowed"
        );
        let too_deep = format!("/{}", vec!["a"; 12].join("/"));
        assert_eq!(config_asset_parts(&too_deep), None);
    }

    #[test]
    fn configs_asset_wins_then_absolute_path_falls_back() {
        let dir = TempDir::new("resolve");
        let configs = dir.path().join("configs");
        std::fs::create_dir_all(configs.join("StickObj")).expect("mkdir");
        let portable = configs.join("StickObj/stick.obj");
        std::fs::write(&portable, b"obj").expect("write");

        assert_eq!(
            resolve_local_replacement_path("/StickObj/stick.obj", &configs),
            portable
        );
        assert_eq!(
            resolve_local_replacement_path("/definitely/missing.obj", &configs),
            configs.join("definitely/missing.obj")
        );
        assert_eq!(
            local_replacement_path_for_storage(&portable, &configs),
            "/StickObj/stick.obj"
        );
    }

    #[test]
    fn rule_validation_matches_python() {
        assert!(is_rule_entry(&json!({"name": "A", "type": "profile"})));
        assert!(is_rule_entry(
            &json!({"name": "G", "type": "group", "expanded": true})
        ));
        assert!(!is_rule_entry(&json!({"type": "group"})));
        assert!(!is_rule_entry(&json!({"name": 5})));
        assert!(!is_rule_entry(&json!({"with_id": true})));
        assert!(!is_rule_entry(&json!({"replace_ids": [true]})));
        assert!(!is_rule_entry(&json!({"mode": 1})));
    }
}
