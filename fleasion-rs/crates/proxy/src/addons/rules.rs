//! Replacement matching, ported from `texture_stripper.py`'s batch-request
//! decision block (`_get_type_keys`, `_should_remove`, `winning_keys`,
//! `_VIRTUAL_ANIM_RIG`) and `rewrite_direct_asset_id`.
//!
//! Specificity, from strongest to weakest, is: TexturePack slot key, asset ID,
//! wildcard type key, then type keys. Within the winning specificity a local
//! file beats a CDN URL, and both beat an ID swap. Removal rules only apply when
//! no replacement of any kind matched the entry.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::addons::animation::RequiredRig;
use crate::addons::asset_delivery::{direct_asset_id, query_pairs, url_path};
use crate::addons::types::{
    covered_rigs, is_animation_entry, normalize_asset_id, type_keys, virtual_rig, virtual_rig_keys,
    RuleKey, VIRTUAL_ANIM_RIG,
};

/// Target of a matched replacement rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedTarget {
    /// Serve a local file.
    Local(PathBuf),
    /// Redirect to a CDN URL.
    Cdn(String),
    /// Rewrite `assetId` to another asset.
    ReplaceId(i64),
}

/// A matched replacement rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// What to serve.
    pub target: ResolvedTarget,
    /// The key that won.
    pub key: RuleKey,
    /// For animation entries with a virtual rig key: the rigs it may serve.
    pub required_rig: Option<RequiredRig>,
}

/// Outcome of applying the replacement rules to one batch entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Drop the entry from the batch.
    Remove,
    /// Route the entry's CDN download.
    Route(Resolved),
    /// Leave the entry untouched.
    Pass,
}

/// Enabled-config replacement maps (`get_all_replacements`).
#[derive(Clone, Debug, Default)]
pub struct ReplacementConfig {
    /// Asset ID / type key → replacement asset ID.
    pub replacements: HashMap<RuleKey, i64>,
    /// Asset ID / type key → remove entirely.
    pub removals: HashSet<RuleKey>,
    /// Asset ID / type key → CDN URL.
    pub cdn: HashMap<RuleKey, String>,
    /// Asset ID / type key → local file.
    pub local: HashMap<RuleKey, PathBuf>,
    /// Private replacement IDs already downloaded by Fleasion itself.
    pub predownloaded: HashMap<i64, PathBuf>,
}

impl ReplacementConfig {
    /// Whether any of `keys` has a local, CDN or ID replacement.
    #[must_use]
    pub fn has_any_replacement(&self, keys: &[RuleKey]) -> bool {
        keys.iter().any(|key| {
            self.local.contains_key(key)
                || self.cdn.contains_key(key)
                || self.replacements.contains_key(key)
        })
    }

    /// The first key group that matches something, in priority order.
    #[must_use]
    pub fn winning_keys(&self, groups: &[Vec<RuleKey>]) -> Vec<RuleKey> {
        groups
            .iter()
            .find(|keys| self.has_any_replacement(keys))
            .cloned()
            .unwrap_or_default()
    }

    /// First key with a local replacement.
    #[must_use]
    pub fn first_local(&self, keys: &[RuleKey]) -> Option<RuleKey> {
        keys.iter()
            .find(|key| self.local.contains_key(*key))
            .cloned()
    }

    /// First key with a CDN replacement.
    #[must_use]
    pub fn first_cdn(&self, keys: &[RuleKey]) -> Option<RuleKey> {
        keys.iter().find(|key| self.cdn.contains_key(*key)).cloned()
    }

    /// First key with an ID replacement.
    #[must_use]
    pub fn first_replacement(&self, keys: &[RuleKey]) -> Option<RuleKey> {
        keys.iter()
            .find(|key| self.replacements.contains_key(*key))
            .cloned()
    }

    /// Rigs allowed for an animation local replacement (`required_rig`).
    #[must_use]
    pub fn required_rig_for(&self, key: &RuleKey, path: &Path) -> RequiredRig {
        let covered = covered_rigs(&self.local, path);
        match key {
            RuleKey::Text(name) if virtual_rig(name).is_some() => RequiredRig::from_rigs(covered),
            _ => RequiredRig::Any,
        }
    }

    /// Apply the rules to one batch entry.
    #[must_use]
    pub fn resolve_entry(&self, item: &Map<String, Value>) -> Resolution {
        let aid = normalize_asset_id(item.get("assetId"));
        let types = type_keys(item);
        let animation = is_animation_entry(item);

        let mut replacement_keys: Vec<RuleKey> = Vec::new();
        if let Some(aid) = &aid {
            replacement_keys.push(aid.clone());
        }
        replacement_keys.extend(types.iter().cloned());
        if animation {
            replacement_keys.extend(virtual_rig_keys());
        }

        // A replacement, of any specificity, protects the entry from removal.
        if !self.has_any_replacement(&replacement_keys) && self.is_removed(item) {
            return Resolution::Remove;
        }

        let mut groups: Vec<Vec<RuleKey>> = Vec::new();
        if let Some(aid) = &aid {
            groups.push(vec![aid.clone()]);
        }
        groups.push(types);
        let winning = self.winning_keys(&groups);

        if let Some(key) = self.first_local(&winning) {
            let path = self.local[&key].clone();
            let required_rig = animation.then(|| self.required_rig_for(&key, &path));
            return Resolution::Route(Resolved {
                target: ResolvedTarget::Local(path),
                key,
                required_rig,
            });
        }
        if let Some(key) = self.first_cdn(&winning) {
            let url = self.cdn[&key].clone();
            return Resolution::Route(Resolved {
                target: ResolvedTarget::Cdn(url),
                key,
                required_rig: None,
            });
        }
        if let Some(key) = self.first_replacement(&winning) {
            let replacement = self.replacements[&key];
            if replacement != 0
                && replacement != 1
                && aid.as_ref().and_then(RuleKey::as_id) != Some(replacement)
            {
                return Resolution::Route(Resolved {
                    target: ResolvedTarget::ReplaceId(replacement),
                    key,
                    required_rig: None,
                });
            }
        }
        Resolution::Pass
    }

    /// Python `_should_remove`: asset ID, `assetTypeId`, then `assetType` name
    /// and its reverse-mapped ID.
    #[must_use]
    pub fn is_removed(&self, item: &Map<String, Value>) -> bool {
        if let Some(aid) = normalize_asset_id(item.get("assetId")) {
            if self.removals.contains(&aid) {
                return true;
            }
        }
        if let Some(Value::Number(number)) = item.get("assetTypeId") {
            if let Some(id) = number.as_i64() {
                if self.removals.contains(&RuleKey::Id(id)) {
                    return true;
                }
            }
        }
        if let Some(Value::String(text)) = item.get("assetTypeId") {
            if self.removals.contains(&RuleKey::Text(text.clone())) {
                return true;
            }
        }
        match item.get("assetType") {
            Some(Value::String(name)) if !name.is_empty() => {
                if self.removals.contains(&RuleKey::Text(name.clone())) {
                    return true;
                }
                if let Some(mapped) = crate::addons::types::asset_type_id(name) {
                    if self.removals.contains(&RuleKey::Id(mapped)) {
                        return true;
                    }
                }
            }
            Some(Value::Number(number)) => {
                if let Some(id) = number.as_i64() {
                    if self.removals.contains(&RuleKey::Id(id)) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// Rewrite one direct asset-delivery request path, if an ID rule applies.
    ///
    /// Removals, local and CDN rules, `0`/`1` targets, no-op swaps and
    /// Fleasion's own predownloaded targets all keep the original path.
    #[must_use]
    pub fn rewrite_direct_asset_id(&self, path: &str) -> Option<String> {
        let current = direct_asset_id(path)?;
        let current_id: i64 = current.parse().ok()?;
        let current_key = RuleKey::Id(current_id);
        if self.removals.contains(&current_key)
            || self.local.contains_key(&current_key)
            || self.cdn.contains_key(&current_key)
        {
            return None;
        }
        let replacement = *self.replacements.get(&current_key)?;
        if replacement <= 1 {
            return None;
        }
        if replacement == current_id || self.predownloaded.contains_key(&replacement) {
            return None;
        }
        Some(replace_id_in_path(path, &current, replacement))
    }
}

/// Replace the direct asset ID in a path, keeping the surrounding shape.
fn replace_id_in_path(path: &str, current: &str, replacement: i64) -> String {
    let replacement = replacement.to_string();
    let parsed = url_path(path);
    if let Some(index) = parsed.find("/assetId/") {
        let prefix_len = index + "/assetId/".len();
        let digits_len = parsed[prefix_len..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let tail_start = prefix_len + digits_len;
        return format!(
            "{}{}{}",
            &path[..prefix_len],
            replacement,
            &path[tail_start..]
        );
    }
    let mut rebuilt = String::with_capacity(path.len() + replacement.len());
    let (head, query) = match path.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (path, None),
    };
    rebuilt.push_str(head);
    if let Some(query) = query {
        rebuilt.push('?');
        let mut first = true;
        for (key, value) in query_pairs(query) {
            if !first {
                rebuilt.push('&');
            }
            first = false;
            if key == "id" && value == current {
                rebuilt.push_str("id=");
                rebuilt.push_str(&replacement);
            } else {
                rebuilt.push_str(&key);
                if !value.is_empty() {
                    rebuilt.push('=');
                    rebuilt.push_str(&value);
                }
            }
        }
    }
    rebuilt
}

/// Local keys that also happen to be virtual rig names.
#[must_use]
pub fn virtual_local_keys(local: &HashMap<RuleKey, PathBuf>) -> Vec<RuleKey> {
    VIRTUAL_ANIM_RIG
        .iter()
        .map(|(name, _)| RuleKey::Text((*name).to_owned()))
        .filter(|key| local.contains_key(key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn base_config() -> ReplacementConfig {
        let mut config = ReplacementConfig::default();
        config.replacements.insert(RuleKey::Id(10), 99);
        config.local.insert(
            RuleKey::Text("Animation".to_owned()),
            PathBuf::from("/tmp/anim.rbxm"),
        );
        config
            .cdn
            .insert(RuleKey::Id(20), "https://cdn.example/20".to_owned());
        config.removals.insert(RuleKey::Id(30));
        config
            .removals
            .insert(RuleKey::Text("TexturePack".to_owned()));
        config
    }

    #[test]
    fn id_replacement_wins_over_type_rule() {
        let mut cfg = base_config();
        cfg.replacements.insert(RuleKey::Id(24), 77);
        let item = object(json!({"assetId": 10, "assetTypeId": 24}));
        match cfg.resolve_entry(&item) {
            Resolution::Route(resolved) => {
                assert_eq!(resolved.key, RuleKey::Id(10));
                assert_eq!(resolved.target, ResolvedTarget::ReplaceId(99));
            }
            other => panic!("expected ID route, got {other:?}"),
        }
    }

    #[test]
    fn local_beats_cdn_at_the_same_specificity() {
        let mut cfg = base_config();
        cfg.local
            .insert(RuleKey::Id(20), PathBuf::from("/tmp/20.png"));
        let item = object(json!({"assetId": 20}));
        assert_eq!(
            cfg.resolve_entry(&item),
            Resolution::Route(Resolved {
                target: ResolvedTarget::Local(PathBuf::from("/tmp/20.png")),
                key: RuleKey::Id(20),
                required_rig: None,
            })
        );
    }

    #[test]
    fn type_name_matching_is_exact_case() {
        let item = object(json!({"assetId": 1, "assetType": "Animation"}));
        assert_eq!(
            base_config().resolve_entry(&item),
            Resolution::Route(Resolved {
                target: ResolvedTarget::Local(PathBuf::from("/tmp/anim.rbxm")),
                key: RuleKey::Text("Animation".to_owned()),
                required_rig: Some(RequiredRig::Any),
            })
        );
        // Python matches `assetType` exactly, so a lowercase value misses the
        // name key but still reaches the reverse-mapped type ID.
        let lowercase = object(json!({"assetId": 1, "assetType": "animation"}));
        assert_eq!(base_config().resolve_entry(&lowercase), Resolution::Pass);
    }

    #[test]
    fn removal_requires_no_matching_replacement() {
        assert_eq!(
            base_config().resolve_entry(&object(json!({"assetId": 30}))),
            Resolution::Remove
        );
        // Removing by type name also drops other IDs of that type.
        assert_eq!(
            base_config()
                .resolve_entry(&object(json!({"assetId": 31, "assetType": "TexturePack"}))),
            Resolution::Remove
        );
        // A replacement for the entry protects it from a type removal.
        let mut cfg = base_config();
        cfg.local
            .insert(RuleKey::Id(31), PathBuf::from("/tmp/texture.png"));
        assert!(matches!(
            cfg.resolve_entry(&object(json!({"assetId": 31, "assetType": "TexturePack"}))),
            Resolution::Route(_)
        ));
    }

    #[test]
    fn zero_and_one_targets_are_ignored() {
        let mut cfg = ReplacementConfig::default();
        cfg.replacements.insert(RuleKey::Id(5), 0);
        cfg.replacements.insert(RuleKey::Id(6), 1);
        cfg.replacements.insert(RuleKey::Id(7), 7);
        assert_eq!(
            cfg.resolve_entry(&object(json!({"assetId": 5}))),
            Resolution::Pass
        );
        assert_eq!(
            cfg.resolve_entry(&object(json!({"assetId": 6}))),
            Resolution::Pass
        );
        assert_eq!(
            cfg.resolve_entry(&object(json!({"assetId": 7}))),
            Resolution::Pass
        );
    }

    #[test]
    fn animation_local_rules_receive_rig_filters() {
        let mut cfg = ReplacementConfig::default();
        let path = PathBuf::from("/tmp/r15.rbxm");
        cfg.local
            .insert(RuleKey::Text("R15Animation".to_owned()), path.clone());
        let item = object(json!({
            "assetId": 500,
            "assetTypeId": 24,
            "assetType": "R15Animation"
        }));
        let Resolution::Route(resolved) = cfg.resolve_entry(&item) else {
            panic!("expected a local route");
        };
        assert_eq!(
            resolved.required_rig,
            Some(RequiredRig::Only(
                [crate::addons::animation::Rig::R15].into_iter().collect()
            ))
        );

        // A rule covering both player rigs and non-player animations is "any".
        cfg.local
            .insert(RuleKey::Text("R6Animation".to_owned()), path.clone());
        cfg.local
            .insert(RuleKey::Text("NonPlayerAnimation".to_owned()), path);
        let Resolution::Route(resolved) = cfg.resolve_entry(&item) else {
            panic!("expected a local route");
        };
        assert_eq!(resolved.required_rig, Some(RequiredRig::Any));
    }

    #[test]
    fn direct_asset_rewrite_respects_blocking_rules() {
        let cfg = base_config();
        assert_eq!(
            cfg.rewrite_direct_asset_id("/v1/asset/?id=10").as_deref(),
            Some("/v1/asset/?id=99")
        );
        assert_eq!(
            cfg.rewrite_direct_asset_id("/v2/assetId/10").as_deref(),
            Some("/v2/assetId/99")
        );
        // No rule.
        assert_eq!(cfg.rewrite_direct_asset_id("/v1/asset/?id=11"), None);
        // Removal, local and CDN rules keep the original request.
        assert_eq!(cfg.rewrite_direct_asset_id("/v1/asset/?id=30"), None);
        assert_eq!(cfg.rewrite_direct_asset_id("/v1/asset/?id=20"), None);
        // Not a direct endpoint at all.
        assert_eq!(cfg.rewrite_direct_asset_id("/v1/assets/batch"), None);
    }

    #[test]
    fn predownloaded_targets_are_not_rewritten() {
        let mut cfg = base_config();
        cfg.predownloaded.insert(99, PathBuf::from("/tmp/private"));
        assert_eq!(cfg.rewrite_direct_asset_id("/v1/asset/?id=10"), None);
    }
}
