//! Batch request/response rewriting and CDN routing, ported from
//! `proxy/addons/texture_stripper.py`.
//!
//! The flow is the same as Python's:
//!
//! 1. `process_batch_request` drops removed entries, rewrites `assetId` for ID
//!    replacements and remembers one pending route per `requestId` for local
//!    files and CDN URLs.
//! 2. `process_batch_response` turns the returned `locations` into CDN routes so
//!    the following CDN request can be answered locally. When Roblox reports a
//!    private/unavailable asset only by `errors`, a synthetic CDN URL is issued
//!    and mapped back to the pending replacement.
//! 3. `check_cdn_request` consumes those routes.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;

use rand_core::{OsRng, RngCore};
use serde_json::Value;

use crate::addons::animation::RequiredRig;
use crate::addons::asset_delivery::{batch_locations, strip_query, url_path};
use crate::addons::rules::{ReplacementConfig, Resolution, ResolvedTarget};

/// Host of the synthetic CDN URLs issued for private assets.
pub const SYNTHETIC_CDN_HOST: &str = "fts.rbxcdn.com";

/// Path prefix of the synthetic CDN URLs issued for private assets.
pub const SYNTHETIC_ASSET_PREFIX: &str = "/__fleasion__/asset/";

/// Maximum number of synthetic routes kept (`_SYNTHETIC_CDN_ROUTE_LIMIT`).
pub const SYNTHETIC_ROUTE_LIMIT: usize = 8192;

/// What a pending or committed route serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteTarget {
    /// A local replacement file.
    Local(PathBuf),
    /// A CDN redirect.
    Cdn(String),
}

/// Animation replacement awaiting upstream rig detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnimTarget {
    /// Local replacement file.
    pub path: PathBuf,
    /// Rigs the replacement may serve.
    pub required: RequiredRig,
}

/// Answer for one CDN request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdnRoute {
    /// Serve this local file.
    Local(PathBuf),
    /// Redirect to this URL.
    Cdn(String),
    /// Let the request through, then pick a rig-matched local file.
    AnimRig(AnimTarget),
}

/// Result of rewriting one batch request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRequestResult {
    /// Body to send to Roblox.
    pub body: Vec<u8>,
    /// Body to feed the cache scraper (original IDs restored).
    pub scraper_body: Vec<u8>,
    /// Whether [`Self::body`] differs from the input.
    pub modified: bool,
}

/// Replacement state machine.
#[derive(Debug, Default)]
pub struct TextureStripper {
    pending: HashMap<String, RouteTarget>,
    anim_pending: HashMap<String, AnimTarget>,
    local_redirects: HashMap<String, PathBuf>,
    cdn_redirects: HashMap<String, String>,
    anim_rig: HashMap<String, AnimTarget>,
    synthetic: HashMap<String, RouteTarget>,
    synthetic_order: VecDeque<String>,
}

impl TextureStripper {
    /// Fresh state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every route and pending download, keeping nothing behind.
    pub fn clear_routes(&mut self) {
        self.pending.clear();
        self.anim_pending.clear();
        self.local_redirects.clear();
        self.cdn_redirects.clear();
        self.anim_rig.clear();
        self.synthetic.clear();
        self.synthetic_order.clear();
    }

    /// Number of pending downloads waiting for a batch response.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Rewrite one `assets/batch` request body.
    ///
    /// Entries are visited in order. Removed entries are dropped; ID rules swap
    /// `assetId` while `scraper_body` keeps the original IDs so the cache stores
    /// the payload under the asset Roblox asked for; local and CDN rules
    /// register a pending route keyed by `<batch_id>_<requestId>`.
    #[must_use]
    pub fn process_batch_request(
        &mut self,
        body: &[u8],
        batch_id: &str,
        config: &ReplacementConfig,
    ) -> BatchRequestResult {
        let unchanged = BatchRequestResult {
            body: body.to_vec(),
            scraper_body: body.to_vec(),
            modified: false,
        };
        let Some(Value::Array(items)) = serde_json::from_slice::<Value>(body).ok() else {
            return unchanged;
        };

        let mut filtered: Vec<Value> = Vec::with_capacity(items.len());
        let mut id_swaps: Vec<(usize, Value)> = Vec::new();
        let mut modified = false;

        for item in items {
            let Some(object) = item.as_object() else {
                // Python skips non-object entries whenever it rebuilds the batch.
                continue;
            };
            match config.resolve_entry(object) {
                Resolution::Remove => modified = true,
                Resolution::Pass => filtered.push(item),
                Resolution::Route(resolved) => {
                    let request_id = object.get("requestId").map(key_text).unwrap_or_default();
                    let has_id = object.get("assetId").is_some();
                    match resolved.target {
                        ResolvedTarget::Local(path) => {
                            if !request_id.is_empty() && has_id {
                                let key = pending_key(batch_id, &request_id);
                                self.pending
                                    .insert(key.clone(), RouteTarget::Local(path.clone()));
                                if let Some(required) = resolved.required_rig {
                                    self.anim_pending.insert(key, AnimTarget { path, required });
                                }
                            }
                            filtered.push(item);
                        }
                        ResolvedTarget::Cdn(url) => {
                            if !request_id.is_empty() && has_id {
                                self.pending.insert(
                                    pending_key(batch_id, &request_id),
                                    RouteTarget::Cdn(url),
                                );
                            }
                            filtered.push(item);
                        }
                        ResolvedTarget::ReplaceId(replacement) => {
                            let mut object = object.clone();
                            let original = object.get("assetId").cloned().unwrap_or(Value::Null);
                            object.insert("assetId".to_owned(), Value::from(replacement));
                            id_swaps.push((filtered.len(), original));
                            filtered.push(Value::Object(object));
                            modified = true;
                        }
                    }
                }
            }
        }

        if !modified {
            return unchanged;
        }

        let mut scraper_items = filtered.clone();
        for (index, original) in id_swaps {
            if let Some(object) = scraper_items.get_mut(index).and_then(Value::as_object_mut) {
                object.insert("assetId".to_owned(), original);
            }
        }
        BatchRequestResult {
            body: serialize(&Value::Array(filtered)),
            scraper_body: serialize(&Value::Array(scraper_items)),
            modified: true,
        }
    }

    /// Register the CDN routes announced by one batch response.
    ///
    /// Returns the rewritten response body only when a private asset needed a
    /// synthetic location; otherwise the response must be forwarded untouched.
    pub fn process_batch_response(
        &mut self,
        request_body: &[u8],
        response_body: &[u8],
        batch_id: &str,
    ) -> Option<Vec<u8>> {
        let (Value::Array(requests), Value::Array(mut responses)) = (
            serde_json::from_slice::<Value>(request_body).ok()?,
            serde_json::from_slice::<Value>(response_body).ok()?,
        ) else {
            return None;
        };

        let mut changed = false;
        for (index, response) in responses.iter_mut().enumerate() {
            let Some(response_object) = response.as_object() else {
                continue;
            };
            let request_object = requests.get(index).and_then(Value::as_object);
            let request_id = request_object
                .and_then(|object| object.get("requestId"))
                .map(key_text)
                .or_else(|| {
                    response_object
                        .get("requestId")
                        .map(key_text)
                        .filter(|id| !id.is_empty())
                })
                .unwrap_or_default();
            if request_id.is_empty() {
                continue;
            }
            let key = pending_key(batch_id, &request_id);
            let has_pending = self.pending.contains_key(&key);
            let locations = batch_locations(response_object);

            if has_pending
                && locations.is_empty()
                && response_object.get("errors").is_some_and(Value::is_object)
                && !matches!(
                    response_object.get("location"),
                    Some(Value::String(url)) if !url.is_empty()
                )
                && request_object.is_some_and(|object| object.get("assetId").is_some())
            {
                let Some(target) = self.pending.remove(&key) else {
                    continue;
                };
                self.anim_pending.remove(&key);
                let url = format!(
                    "https://{SYNTHETIC_CDN_HOST}{SYNTHETIC_ASSET_PREFIX}{}",
                    random_hex()
                );
                self.insert_synthetic(url.clone(), target);
                if let Some(object) = response.as_object_mut() {
                    if object.contains_key("locations") {
                        object.insert(
                            "locations".to_owned(),
                            Value::Array(vec![serde_json::json!({ "location": url })]),
                        );
                    } else {
                        object.insert("location".to_owned(), Value::String(url));
                    }
                    object.remove("errors");
                    if !object.contains_key("assetTypeId") {
                        if let Some(asset_type) =
                            request_object.and_then(|object| object.get("assetTypeId"))
                        {
                            object.insert("assetTypeId".to_owned(), asset_type.clone());
                        }
                    }
                }
                changed = true;
                continue;
            }

            if locations.is_empty() || !has_pending {
                continue;
            }
            let Some(target) = self.pending.remove(&key) else {
                continue;
            };
            let anim = self.anim_pending.remove(&key);
            for location in locations {
                let base = strip_query(&location).to_owned();
                if let Some(anim) = &anim {
                    self.anim_rig.insert(base, anim.clone());
                } else {
                    match &target {
                        RouteTarget::Local(path) => {
                            self.local_redirects.insert(base, path.clone());
                        }
                        RouteTarget::Cdn(url) => {
                            self.cdn_redirects.insert(base, url.clone());
                        }
                    }
                }
            }
        }

        changed.then(|| serialize(&Value::Array(responses)))
    }

    /// Answer for one CDN request, consuming its one-shot route.
    ///
    /// Synthetic routes are kept (Roblox may fetch them more than once), while
    /// local, CDN and animation routes are pop-once like Python's.
    pub fn check_cdn_request(&mut self, host: &str, path: &str) -> Option<CdnRoute> {
        let base = format!("https://{host}{path}");
        let base = strip_query(&base).to_owned();
        if is_synthetic_cdn_request(host, path) {
            return self.synthetic.get(&base).map(|target| match target {
                RouteTarget::Local(path) => CdnRoute::Local(path.clone()),
                RouteTarget::Cdn(url) => CdnRoute::Cdn(url.clone()),
            });
        }
        if let Some(anim) = self.anim_rig.remove(&base) {
            return Some(CdnRoute::AnimRig(anim));
        }
        if let Some(path) = self.local_redirects.remove(&base) {
            return Some(CdnRoute::Local(path));
        }
        self.cdn_redirects.remove(&base).map(CdnRoute::Cdn)
    }

    /// Whether a route exists for a CDN request without consuming it.
    #[must_use]
    pub fn has_cdn_route(&self, host: &str, path: &str) -> bool {
        if is_synthetic_cdn_request(host, path) {
            return true;
        }
        let base = format!("https://{host}{path}");
        let base = strip_query(&base);
        self.local_redirects.contains_key(base)
            || self.cdn_redirects.contains_key(base)
            || self.anim_rig.contains_key(base)
    }

    fn insert_synthetic(&mut self, url: String, target: RouteTarget) {
        if self.synthetic.insert(url.clone(), target).is_none() {
            self.synthetic_order.push_back(url);
        }
        while self.synthetic_order.len() > SYNTHETIC_ROUTE_LIMIT {
            if let Some(oldest) = self.synthetic_order.pop_front() {
                self.synthetic.remove(&oldest);
            }
        }
    }
}

/// Whether a request targets the synthetic private-asset registry.
#[must_use]
pub fn is_synthetic_cdn_request(host: &str, path: &str) -> bool {
    host == SYNTHETIC_CDN_HOST && url_path(path).starts_with(SYNTHETIC_ASSET_PREFIX)
}

fn pending_key(batch_id: &str, request_id: &str) -> String {
    format!("{batch_id}_{request_id}")
}

/// Python `str(value)` for request IDs.
fn key_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn serialize(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// 24 random bytes as 48 lowercase hex characters, like `secrets.token_hex(24)`.
fn random_hex() -> String {
    let mut bytes = [0u8; 24];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(48);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addons::animation::Rig;
    use crate::addons::types::RuleKey;
    use serde_json::json;

    fn local_rule(asset_id: i64) -> ReplacementConfig {
        let mut config = ReplacementConfig::default();
        config.local.insert(
            RuleKey::Id(asset_id),
            PathBuf::from("/tmp/replacement.rbxm"),
        );
        config
    }

    #[test]
    fn id_swap_rewrites_body_and_restores_scraper_ids() {
        let mut config = ReplacementConfig::default();
        config.replacements.insert(RuleKey::Id(10), 99);
        let body = serde_json::to_vec(&json!([{"assetId": 10, "requestId": "r1"}])).unwrap();
        let mut stripper = TextureStripper::new();
        let result = stripper.process_batch_request(&body, "b1", &config);
        assert!(result.modified);
        let sent: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(sent[0]["assetId"], 99);
        let scraped: Value = serde_json::from_slice(&result.scraper_body).unwrap();
        assert_eq!(scraped[0]["assetId"], 10);
    }

    #[test]
    fn removals_drop_entries_and_unmatched_batches_are_untouched() {
        let mut config = ReplacementConfig::default();
        config.removals.insert(RuleKey::Id(10));
        let body = serde_json::to_vec(&json!([
            {"assetId": 10, "requestId": "r1"},
            {"assetId": 11, "requestId": "r2"}
        ]))
        .unwrap();
        let mut stripper = TextureStripper::new();
        let result = stripper.process_batch_request(&body, "b1", &config);
        assert!(result.modified);
        let sent: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(sent.as_array().unwrap().len(), 1);
        assert_eq!(sent[0]["assetId"], 11);

        let clean = serde_json::to_vec(&json!([{"assetId": 11, "requestId": "r2"}])).unwrap();
        let untouched = stripper.process_batch_request(&clean, "b2", &ReplacementConfig::default());
        assert!(!untouched.modified);
        assert_eq!(untouched.body, clean);
        assert_eq!(untouched.scraper_body, clean);
    }

    #[test]
    fn local_route_is_registered_from_the_batch_response_and_consumed_once() {
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": 10, "requestId": "r1"}])).unwrap();
        let result = stripper.process_batch_request(&request, "b1", &local_rule(10));
        assert!(!result.modified);
        assert_eq!(stripper.pending_count(), 1);

        let response = serde_json::to_vec(&json!([
            {"location": "https://fts.rbxcdn.com/asset/abc?token=1"}
        ]))
        .unwrap();
        assert_eq!(
            stripper.process_batch_response(&request, &response, "b1"),
            None
        );
        assert_eq!(stripper.pending_count(), 0);
        assert_eq!(
            stripper.check_cdn_request("fts.rbxcdn.com", "/asset/abc?token=1"),
            Some(CdnRoute::Local(PathBuf::from("/tmp/replacement.rbxm")))
        );
        assert_eq!(
            stripper.check_cdn_request("fts.rbxcdn.com", "/asset/abc"),
            None
        );
    }

    #[test]
    fn cdn_rule_is_a_redirect() {
        let mut config = ReplacementConfig::default();
        config
            .cdn
            .insert(RuleKey::Id(10), "https://example.test/10.png".to_owned());
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": 10, "requestId": "r1"}])).unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &config);
        let response = serde_json::to_vec(&json!([
            {"locations": [{"location": "https://cdn.test/x"}, {"location": "https://cdn.test/y"}]}
        ]))
        .unwrap();
        stripper.process_batch_response(&request, &response, "b1");
        assert_eq!(
            stripper.check_cdn_request("cdn.test", "/x"),
            Some(CdnRoute::Cdn("https://example.test/10.png".to_owned()))
        );
        assert_eq!(
            stripper.check_cdn_request("cdn.test", "/y"),
            Some(CdnRoute::Cdn("https://example.test/10.png".to_owned()))
        );
    }

    #[test]
    fn private_assets_get_a_synthetic_location() {
        let mut config = ReplacementConfig::default();
        config
            .local
            .insert(RuleKey::Id(10), PathBuf::from("/tmp/private.png"));
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([
            {"assetId": 10, "assetTypeId": 1, "requestId": "r1"}
        ]))
        .unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &config);
        let response = serde_json::to_vec(&json!([
            {"location": null, "errors": {"AssetNotFound": "not available"}}
        ]))
        .unwrap();
        let rewritten = stripper
            .process_batch_response(&request, &response, "b1")
            .expect("private assets are rewritten");
        let parsed: Value = serde_json::from_slice(&rewritten).unwrap();
        let location = parsed[0]["location"]
            .as_str()
            .expect("a location is issued");
        assert!(location.starts_with("https://fts.rbxcdn.com/__fleasion__/asset/"));
        assert_eq!(
            location.len(),
            "https://fts.rbxcdn.com/__fleasion__/asset/".len() + 48
        );
        assert_eq!(parsed[0]["assetTypeId"], 1);
        assert!(parsed[0].get("errors").is_none());

        let path = location.trim_start_matches("https://fts.rbxcdn.com");
        assert_eq!(
            stripper.check_cdn_request("fts.rbxcdn.com", path),
            Some(CdnRoute::Local(PathBuf::from("/tmp/private.png")))
        );
        // Synthetic routes survive repeat fetches.
        assert_eq!(
            stripper.check_cdn_request("fts.rbxcdn.com", path),
            Some(CdnRoute::Local(PathBuf::from("/tmp/private.png")))
        );
    }

    #[test]
    fn unavailable_asset_without_errors_is_left_alone() {
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": 10, "requestId": "r1"}])).unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &local_rule(10));
        let response =
            serde_json::to_vec(&json!([{"location": null, "errors": "not an object"}])).unwrap();
        assert_eq!(
            stripper.process_batch_response(&request, &response, "b1"),
            None
        );
        assert_eq!(stripper.pending_count(), 1);
    }

    #[test]
    fn animation_replacements_wait_for_rig_detection() {
        let mut config = ReplacementConfig::default();
        let path = PathBuf::from("/tmp/r15.rbxm");
        config
            .local
            .insert(RuleKey::Text("R15Animation".to_owned()), path.clone());
        let mut stripper = TextureStripper::new();
        // Virtual rig keys become type keys when the batch entry reports them as
        // its `assetType`, exactly like Python's `_get_type_keys`.
        let request = serde_json::to_vec(&json!([
            {"assetId": 10, "assetTypeId": 24, "assetType": "R15Animation", "requestId": "r1"}
        ]))
        .unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &config);
        let response = serde_json::to_vec(&json!([{"location": "https://cdn.test/anim"}])).unwrap();
        stripper.process_batch_response(&request, &response, "b1");
        let route = stripper
            .check_cdn_request("cdn.test", "/anim")
            .expect("animation route");
        assert_eq!(
            route,
            CdnRoute::AnimRig(AnimTarget {
                path,
                required: RequiredRig::Only([Rig::R15].into_iter().collect()),
            })
        );
        // Consumed once.
        assert_eq!(stripper.check_cdn_request("cdn.test", "/anim"), None);
    }

    #[test]
    fn synthetic_registry_evicts_oldest_routes() {
        let mut stripper = TextureStripper::new();
        for index in 0..=SYNTHETIC_ROUTE_LIMIT {
            stripper.insert_synthetic(
                format!("https://fts.rbxcdn.com/__fleasion__/asset/{index:048x}"),
                RouteTarget::Local(PathBuf::from("/tmp/x")),
            );
        }
        assert_eq!(stripper.synthetic.len(), SYNTHETIC_ROUTE_LIMIT);
        assert_eq!(
            stripper
                .check_cdn_request("fts.rbxcdn.com", &format!("/__fleasion__/asset/{:048x}", 0)),
            None
        );
        assert!(stripper
            .check_cdn_request(
                "fts.rbxcdn.com",
                &format!("/__fleasion__/asset/{:048x}", SYNTHETIC_ROUTE_LIMIT)
            )
            .is_some());
    }

    #[test]
    fn clear_routes_drops_everything() {
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": 10, "requestId": "r1"}])).unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &local_rule(10));
        assert!(stripper.has_cdn_route("fts.rbxcdn.com", "/__fleasion__/asset/x"));
        stripper.clear_routes();
        assert_eq!(stripper.pending_count(), 0);
    }

    #[test]
    fn missing_request_id_does_not_register_a_route() {
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": 10}])).unwrap();
        let result = stripper.process_batch_request(&request, "b1", &local_rule(10));
        assert!(!result.modified);
        assert_eq!(stripper.pending_count(), 0);
    }

    #[test]
    fn ids_are_normalised_before_matching() {
        let mut stripper = TextureStripper::new();
        let request = serde_json::to_vec(&json!([{"assetId": "10", "requestId": 7}])).unwrap();
        let _ = stripper.process_batch_request(&request, "b1", &local_rule(10));
        assert_eq!(stripper.pending_count(), 1);
        // Strings and numbers are equivalent asset IDs.
        assert_eq!(
            crate::addons::types::normalize_asset_id(Some(&json!("10")))
                .and_then(|key| key.as_id()),
            Some(10)
        );
    }
}
