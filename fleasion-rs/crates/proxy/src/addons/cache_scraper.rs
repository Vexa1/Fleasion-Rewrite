//! Asset learning, ported from `proxy/addons/cache_scraper.py`.
//!
//! CDN URLs learned from `assetdelivery` batch responses are indexed in a
//! `HashMap`, so turning a CDN request back into its asset IDs is O(1) instead
//! of a scan over every logged asset. When the CDN payload arrives, the IDs
//! waiting on that URL are marked cached and stored with the metadata that was
//! known before the data: base URL, content type, wire length and CDN hash.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::addons::asset_delivery::{batch_locations, strip_query};
use crate::addons::store::{AssetStore, CacheMetadata};

/// One learned asset (`cache_logs[asset_id]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheLog {
    /// Base CDN URL the asset was announced on.
    pub location: String,
    /// Roblox asset type.
    pub asset_type: i64,
    /// Whether the payload has already been stored.
    pub cached: bool,
}

/// One asset stored from a CDN response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedAsset {
    /// Asset ID.
    pub asset_id: i64,
    /// Asset type.
    pub asset_type: i64,
    /// Request URL that delivered the bytes.
    pub url: String,
    /// Metadata recorded before the payload.
    pub metadata: CacheMetadata,
}

/// Asset IDs announced on one CDN URL.
#[derive(Clone, Debug, Default)]
struct SameUrlAssets {
    ids: Vec<i64>,
    index: HashSet<i64>,
}

impl SameUrlAssets {
    fn push(&mut self, asset_id: i64) -> bool {
        if !self.index.insert(asset_id) {
            return false;
        }
        self.ids.push(asset_id);
        true
    }
}

/// Learned asset registry.
#[derive(Debug, Default)]
pub struct CacheScraper {
    enabled: bool,
    logs: HashMap<i64, CacheLog>,
    urls: HashMap<String, SameUrlAssets>,
}

impl CacheScraper {
    /// A scraper that starts disabled, like Python before `set_enabled`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable learning. Disabling keeps what was already learned.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Whether learning is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Learned assets by ID.
    #[must_use]
    pub fn cache_logs(&self) -> &HashMap<i64, CacheLog> {
        &self.logs
    }

    /// One learned asset.
    #[must_use]
    pub fn cache_log(&self, asset_id: i64) -> Option<&CacheLog> {
        self.logs.get(&asset_id)
    }

    /// Asset IDs announced on a CDN URL, in announcement order (O(1)).
    #[must_use]
    pub fn asset_ids_for_url(&self, url: &str) -> &[i64] {
        self.urls
            .get(strip_query(url))
            .map_or(&[], |entry| entry.ids.as_slice())
    }

    /// Number of tracked CDN URLs.
    #[must_use]
    pub fn tracked_url_count(&self) -> usize {
        self.urls.len()
    }

    /// Drop everything learned (`clear_tracking`).
    pub fn clear_tracking(&mut self) {
        self.logs.clear();
        self.urls.clear();
    }

    /// Learn asset IDs, CDN URLs and types from a batch exchange.
    ///
    /// Returns the `(source, copy)` asset-ID pairs that were duplicated because a
    /// sibling with the same CDN URL was already cached.
    pub fn process_batch_response(
        &mut self,
        request_body: &[u8],
        response_body: &[u8],
        store: &mut dyn AssetStore,
    ) -> Vec<(i64, i64)> {
        let mut copies = Vec::new();
        if !self.enabled {
            return copies;
        }
        let (Some(request), Some(response)) = (
            parse_json_array(request_body),
            parse_json_array(response_body),
        ) else {
            return copies;
        };

        for (index, response_item) in response.iter().enumerate() {
            let Some(response_item) = response_item.as_object() else {
                continue;
            };
            let Some(request_item) = request.get(index).and_then(Value::as_object) else {
                continue;
            };
            let Some(asset_id) = normalize_id(request_item.get("assetId")) else {
                continue;
            };
            let mut asset_type = response_item
                .get("assetTypeId")
                .and_then(Value::as_i64)
                .filter(|id| *id != 0);
            if asset_type.is_none() {
                asset_type = self.logs.get(&asset_id).map(|log| log.asset_type);
            }
            let Some(asset_type) = asset_type else {
                continue;
            };

            let mut location = String::new();
            let mut copied = false;
            for url in batch_locations(response_item) {
                let base = strip_query(&url).to_owned();
                if location.is_empty() {
                    location.clone_from(&base);
                }
                let entry = self.urls.entry(base.clone()).or_default();
                entry.push(asset_id);
                let sibling = entry.ids.iter().copied().find(|candidate| {
                    *candidate != asset_id && self.logs.get(candidate).is_some_and(|log| log.cached)
                });
                if let Some(source) = sibling {
                    if store.copy_asset(source, asset_id, asset_type, &base) {
                        copies.push((source, asset_id));
                        copied = true;
                        break;
                    }
                }
            }
            if location.is_empty() {
                continue;
            }
            let was_cached = self.logs.get(&asset_id).is_some_and(|log| log.cached);
            self.logs.insert(
                asset_id,
                CacheLog {
                    location,
                    asset_type,
                    cached: copied || was_cached,
                },
            );
        }
        copies
    }

    /// Store the payload for every asset announced on `url` and not yet cached.
    ///
    /// Gzip payloads are inspected through their inner bytes, exactly like
    /// Python; zstd payloads are stored as received because no pure-Rust zstd
    /// decoder is part of this port.
    pub fn process_cdn_response(
        &mut self,
        full_url: &str,
        body: &[u8],
        content_type: &str,
        store: &mut dyn AssetStore,
    ) -> Vec<CachedAsset> {
        if !self.enabled || body.is_empty() {
            return Vec::new();
        }
        let base = strip_query(full_url).to_owned();
        let pending: Vec<i64> = match self.urls.get(&base) {
            Some(entry) => entry
                .ids
                .iter()
                .copied()
                .filter(|asset_id| self.logs.get(asset_id).is_some_and(|log| !log.cached))
                .collect(),
            None => return Vec::new(),
        };
        if pending.is_empty() {
            return Vec::new();
        }

        let metadata = CacheMetadata {
            url: base.clone(),
            content_type: content_type.to_owned(),
            content_length: body.len(),
            hash: base.rsplit('/').next().unwrap_or_default().to_owned(),
        };
        let payload = inner_payload(body);

        let mut stored = Vec::with_capacity(pending.len());
        for asset_id in pending {
            let Some(asset_type) = self.logs.get(&asset_id).map(|log| log.asset_type) else {
                continue;
            };
            if let Some(log) = self.logs.get_mut(&asset_id) {
                log.cached = true;
            }
            if store.store(asset_id, asset_type, &payload, full_url, &metadata) {
                stored.push(CachedAsset {
                    asset_id,
                    asset_type,
                    url: full_url.to_owned(),
                    metadata: metadata.clone(),
                });
            }
        }
        stored
    }
}

/// Parse a JSON array body, or `None` when it is not an array.
fn parse_json_array(body: &[u8]) -> Option<Vec<Value>> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Array(items) => Some(items),
        _ => None,
    }
}

/// An asset ID as Python accepts it: an integer or a numeric string, not a bool.
fn normalize_id(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(number) => number.as_i64(),
        Value::String(text)
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            text.parse().ok()
        }
        _ => None,
    }
}

/// Python's gzip/zstd inspection: gzip payloads are decompressed first.
fn inner_payload(body: &[u8]) -> Vec<u8> {
    if body.len() > 2 && body[..2] == [0x1f, 0x8b] {
        let mut decoded = Vec::new();
        if std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(body), &mut decoded).is_ok()
        {
            return decoded;
        }
    }
    body.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addons::store::DirectoryAssetStore;
    use serde_json::json;

    fn request() -> Vec<u8> {
        serde_json::to_vec(&json!([
            {"assetId": 111, "requestId": "a"},
            {"assetId": "222", "requestId": "b"},
        ]))
        .unwrap()
    }

    fn response(extra: Value) -> Vec<u8> {
        serde_json::to_vec(&json!([
            {"location": "https://fts.rbxcdn.com/v1/1?token=x", "assetTypeId": 1},
            extra,
        ]))
        .unwrap()
    }

    fn scraper() -> CacheScraper {
        let mut scraper = CacheScraper::new();
        scraper.set_enabled(true);
        scraper
    }

    #[test]
    fn batch_response_learns_ids_urls_and_types() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        let response = response(json!({
            "locations": [{"location": "https://cdn/2?a=1"}],
            "assetTypeId": 13
        }));

        assert!(scraper
            .process_batch_response(&request(), &response, &mut store)
            .is_empty());
        assert_eq!(
            scraper.cache_log(111),
            Some(&CacheLog {
                location: "https://fts.rbxcdn.com/v1/1".to_owned(),
                asset_type: 1,
                cached: false,
            })
        );
        assert_eq!(scraper.cache_log(222).unwrap().asset_type, 13);
        assert_eq!(scraper.asset_ids_for_url("https://cdn/2?a=1"), &[222]);
        assert_eq!(
            scraper.asset_ids_for_url("https://fts.rbxcdn.com/v1/1"),
            &[111]
        );
    }

    #[test]
    fn types_fall_back_to_previously_learned_values() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        let first = response(json!({"location": "https://cdn/first", "assetTypeId": 3}));
        scraper.process_batch_response(&request(), &first, &mut store);

        let second = serde_json::to_vec(&json!([
            {"location": "https://cdn/1"},
            {"location": "https://cdn/2", "assetTypeId": 3},
        ]))
        .unwrap();
        scraper.process_batch_response(&request(), &second, &mut store);
        assert_eq!(scraper.cache_log(222).unwrap().asset_type, 3);
    }

    #[test]
    fn cdn_response_stores_pending_ids_once_with_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        scraper.process_batch_response(
            &request(),
            &response(json!({"location": "https://cdn/2", "assetTypeId": 13})),
            &mut store,
        );

        let stored = scraper.process_cdn_response(
            "https://fts.rbxcdn.com/v1/1?token=abc",
            b"\x89PNG\r\n\x1a\ndata",
            "image/png",
            &mut store,
        );
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].asset_id, 111);
        assert_eq!(stored[0].metadata.url, "https://fts.rbxcdn.com/v1/1");
        assert_eq!(stored[0].metadata.content_type, "image/png");
        assert_eq!(stored[0].metadata.content_length, 12);
        assert_eq!(stored[0].metadata.hash, "1");
        assert!(scraper.cache_log(111).unwrap().cached);

        // A second response for the same URL stores nothing new.
        assert!(scraper
            .process_cdn_response(
                "https://fts.rbxcdn.com/v1/1",
                b"again",
                "image/png",
                &mut store,
            )
            .is_empty());
    }

    #[test]
    fn disabled_scraper_and_empty_bodies_do_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = CacheScraper::new();
        assert!(scraper
            .process_batch_response(
                &request(),
                &response(json!({"location": "https://cdn/2"})),
                &mut store
            )
            .is_empty());
        scraper.set_enabled(true);
        scraper.process_batch_response(
            &request(),
            &response(json!({"location": "https://cdn/2"})),
            &mut store,
        );
        assert!(scraper
            .process_cdn_response("https://cdn/1", b"", "text/plain", &mut store)
            .is_empty());
    }

    #[test]
    fn cached_siblings_are_copied_and_marked_cached() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        let first_request =
            serde_json::to_vec(&json!([{"assetId": 111, "requestId": "a"}])).unwrap();
        let first_response = serde_json::to_vec(&json!([
            {"location": "https://cdn/shared", "assetTypeId": 1}
        ]))
        .unwrap();
        scraper.process_batch_response(&first_request, &first_response, &mut store);
        assert!(scraper
            .process_cdn_response("https://cdn/shared", b"bytes", "image/png", &mut store)
            .iter()
            .any(|asset| asset.asset_id == 111));

        let second_request =
            serde_json::to_vec(&json!([{"assetId": 222, "requestId": "b"}])).unwrap();
        let copies = scraper.process_batch_response(&second_request, &first_response, &mut store);
        assert_eq!(copies, vec![(111, 222)]);
        assert!(scraper.cache_log(222).unwrap().cached);
        assert_eq!(store.load(222, 1).as_deref(), Some(b"bytes".as_slice()));
    }

    #[test]
    fn gzip_payloads_store_inner_bytes() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        scraper.process_batch_response(
            &request(),
            &response(json!({"location": "https://cdn/2"})),
            &mut store,
        );

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"inner bytes").unwrap();
        let gz = encoder.finish().unwrap();
        let stored = scraper.process_cdn_response(
            "https://fts.rbxcdn.com/v1/1",
            &gz,
            "application/octet-stream",
            &mut store,
        );
        assert_eq!(stored[0].metadata.content_length, gz.len());
        assert_eq!(
            store.load(111, 1).as_deref(),
            Some(b"inner bytes".as_slice())
        );
    }

    #[test]
    fn url_lookup_is_exact_after_query_strip() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        scraper.process_batch_response(
            &request(),
            &response(json!({"location": "https://cdn/2", "assetTypeId": 1})),
            &mut store,
        );
        assert_eq!(scraper.asset_ids_for_url("https://cdn/2?other=1"), &[222]);
        assert!(scraper.asset_ids_for_url("https://cdn/3").is_empty());
        assert_eq!(scraper.tracked_url_count(), 2);
    }

    #[test]
    fn non_array_or_bad_items_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let mut scraper = scraper();
        assert!(scraper
            .process_batch_response(b"{}", b"[]", &mut store)
            .is_empty());
        let bad = serde_json::to_vec(&json!([
            {"location": "https://cdn/1", "assetTypeId": 1},
            "not an object"
        ]))
        .unwrap();
        let req = serde_json::to_vec(&json!([{"assetId": true}, {"assetId": 5}])).unwrap();
        assert!(scraper
            .process_batch_response(&req, &bad, &mut store)
            .is_empty());
        assert_eq!(scraper.cache_logs().len(), 0);
    }
}
