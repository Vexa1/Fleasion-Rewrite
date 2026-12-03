//! Asset-type table and replacement-key normalisation.
//!
//! Copied from `texture_stripper.ASSET_TYPES`, `config/manager._ASSET_TYPE_IDS`
//! and `texture_stripper._VIRTUAL_ANIM_RIG` / `_ANIM_TYPE_IDS`.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use serde_json::{Map, Value};

use super::animation::Rig;

/// Roblox asset types now live in `fleasion_core` so the cache manager and the
/// proxy share one table.
pub use fleasion_core::asset_types::{asset_type_id, asset_type_name, ASSET_TYPES};

/// Asset types counted as animations (`config.manager.ANIMATION_TYPE_KEYS`).
pub const ANIMATION_TYPE_IDS: [i64; 12] = [24, 48, 49, 50, 51, 52, 53, 54, 55, 56, 61, 78];

/// Virtual rig-filter keys and the rigs they cover.
pub const VIRTUAL_ANIM_RIG: [(&str, Rig); 3] = [
    ("R6Animation", Rig::R6),
    ("R15Animation", Rig::R15),
    ("NonPlayerAnimation", Rig::Unknown),
];

/// A replacement key: a numeric asset/type ID or a textual name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleKey {
    /// Numeric ID, including asset-type IDs.
    Id(i64),
    /// Asset type name or virtual animation key, verbatim.
    Text(String),
}

impl RuleKey {
    /// Numeric key.
    #[must_use]
    pub fn id(id: i64) -> Self {
        Self::Id(id)
    }

    /// Numeric value, when this key is numeric.
    #[must_use]
    pub fn as_id(&self) -> Option<i64> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Text(_) => None,
        }
    }

    /// Whether this key is textual.
    #[must_use]
    pub fn is_text(&self) -> bool {
        matches!(self, Self::Text(_))
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => write!(formatter, "{id}"),
            Self::Text(text) => write!(formatter, "{text}"),
        }
    }
}

/// Whether an asset type ID is an animation type.
#[must_use]
pub fn is_animation_type(type_id: i64) -> bool {
    ANIMATION_TYPE_IDS.contains(&type_id)
}

/// Whether a textual asset type name is an animation type.
#[must_use]
pub fn is_animation_type_name(type_name: &str) -> bool {
    asset_type_id(type_name).is_some_and(is_animation_type)
}

/// Rig covered by a virtual animation key, if the key is one.
#[must_use]
pub fn virtual_rig(key: &str) -> Option<Rig> {
    VIRTUAL_ANIM_RIG
        .iter()
        .find_map(|(name, rig)| (*name == key).then_some(*rig))
}

/// Python `isinstance(value, int | str) and not isinstance(value, bool)`.
fn int_or_text(value: Option<&Value>) -> Option<RuleKey> {
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|u| i64::try_from(u).ok()))
            .map(RuleKey::Id),
        Some(Value::String(text)) => Some(RuleKey::Text(text.clone())),
        _ => None,
    }
}

/// Normalise a JSON asset ID the way `_normalize_asset_id` does.
///
/// Booleans and non-scalars are rejected, integral numbers become numeric keys,
/// ASCII-digit strings are converted to numbers and other strings stay textual.
#[must_use]
pub fn normalize_asset_id(value: Option<&Value>) -> Option<RuleKey> {
    match value {
        Some(Value::Bool(_)) | None => None,
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|u| i64::try_from(u).ok()))
            .map(RuleKey::Id),
        Some(Value::String(text)) => {
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
                Some(
                    text.parse::<i64>()
                        .map_or_else(|_| RuleKey::Text(text.clone()), RuleKey::Id),
                )
            } else {
                Some(RuleKey::Text(text.clone()))
            }
        }
        Some(_) => None,
    }
}

/// Python `_get_type_keys`: `assetTypeId`, then `assetType` and its reverse ID.
#[must_use]
pub fn type_keys(item: &Map<String, Value>) -> Vec<RuleKey> {
    let mut keys = Vec::new();
    if let Some(key) = int_or_text(item.get("assetTypeId")) {
        keys.push(key);
    }
    match int_or_text(item.get("assetType")) {
        Some(RuleKey::Text(name)) if !name.is_empty() => {
            if let Some(mapped) = asset_type_id(&name) {
                keys.push(RuleKey::Text(name));
                keys.push(RuleKey::Id(mapped));
            } else {
                keys.push(RuleKey::Text(name));
            }
        }
        Some(key @ RuleKey::Id(_)) => keys.push(key),
        _ => {}
    }
    keys
}

/// Python `_is_anim_entry`: animation `assetTypeId` or animation type name.
#[must_use]
pub fn is_animation_entry(item: &Map<String, Value>) -> bool {
    if let Some(Value::Number(number)) = item.get("assetTypeId") {
        if let Some(id) = number.as_i64() {
            if is_animation_type(id) {
                return true;
            }
        }
    }
    if let Some(Value::String(text)) = item.get("assetTypeId") {
        if let Ok(id) = text.parse::<i64>() {
            if is_animation_type(id) {
                return true;
            }
        }
    }
    matches!(item.get("assetType"), Some(Value::String(name)) if is_animation_type_name(name))
}

/// Virtual keys that must be considered for an animation entry.
#[must_use]
pub fn virtual_rig_keys() -> Vec<RuleKey> {
    VIRTUAL_ANIM_RIG
        .iter()
        .map(|(name, _)| RuleKey::Text((*name).to_owned()))
        .collect()
}

/// Rigs covered by every virtual rule that points at `path`.
#[must_use]
pub fn covered_rigs(
    local: &HashMap<RuleKey, std::path::PathBuf>,
    path: &std::path::Path,
) -> BTreeSet<Rig> {
    VIRTUAL_ANIM_RIG
        .iter()
        .filter(|(name, _)| {
            local
                .get(&RuleKey::Text((*name).to_owned()))
                .is_some_and(|candidate| candidate == path)
        })
        .map(|(_, rig)| *rig)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn asset_types_match_python_table() {
        assert_eq!(asset_type_name(1), "Image");
        assert_eq!(asset_type_name(63), "TexturePack");
        assert_eq!(asset_type_name(999), "Unknown(999)");
        assert_eq!(asset_type_id("texturepack"), Some(63));
        assert_eq!(asset_type_id("NotAType"), None);
    }

    #[test]
    fn animation_ids_match_python() {
        assert!(is_animation_type(24));
        assert!(is_animation_type(56));
        assert!(is_animation_type(61));
        assert!(is_animation_type(78));
        assert!(!is_animation_type(1));
        assert!(is_animation_type_name("EmoteAnimation"));
        assert!(!is_animation_type_name("TexturePack"));
    }

    #[test]
    fn normalisation_rejects_bool_and_accepts_digits() {
        assert_eq!(normalize_asset_id(Some(&json!(true))), None);
        assert_eq!(normalize_asset_id(Some(&json!(12))), Some(RuleKey::Id(12)));
        assert_eq!(
            normalize_asset_id(Some(&json!("12"))),
            Some(RuleKey::Id(12))
        );
        assert_eq!(
            normalize_asset_id(Some(&json!("R6Animation"))),
            Some(RuleKey::Text("R6Animation".to_owned()))
        );
        assert_eq!(normalize_asset_id(Some(&json!(null))), None);
    }

    #[test]
    fn type_keys_include_name_and_reverse_id() {
        let keys = type_keys(&object(
            json!({"assetTypeId": 24, "assetType": "Animation"}),
        ));
        assert_eq!(
            keys,
            vec![
                RuleKey::Id(24),
                RuleKey::Text("Animation".to_owned()),
                RuleKey::Id(24)
            ]
        );

        let keys = type_keys(&object(json!({"assetTypeId": "24"})));
        assert_eq!(keys, vec![RuleKey::Text("24".to_owned())]);

        let keys = type_keys(&object(json!({"assetTypeId": true, "assetType": ""})));
        assert!(keys.is_empty());
    }

    #[test]
    fn animation_entry_accepts_id_and_name_forms() {
        assert!(is_animation_entry(&object(json!({"assetTypeId": 53}))));
        assert!(is_animation_entry(&object(json!({"assetTypeId": "53"}))));
        assert!(is_animation_entry(&object(
            json!({"assetType": "RunAnimation"})
        )));
        assert!(!is_animation_entry(&object(json!({"assetTypeId": 1}))));
    }
}
