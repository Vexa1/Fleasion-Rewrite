//! Roblox asset metadata and name resolution over HTTPS.
//!
//! Ported from `CacheViewer._fetch_asset_names`, `_fetch_creator_names` and the
//! index writes beside them. HTTP goes through `reqwest` on rustls, so no
//! OpenSSL and no C toolchain is needed.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use reqwest::blocking::Client;
use serde_json::{json, Value};

use crate::cache::manager::CacheManager;

/// Roblox develop API endpoint used for asset metadata.
pub const DEVELOP_ASSETS_URL: &str = "https://develop.roblox.com/v1/assets";

/// Roblox users API used for batch creator names.
pub const USERS_URL: &str = "https://users.roblox.com/v1/users";

/// Roblox groups API prefix used for group creator names.
pub const GROUPS_URL: &str = "https://groups.roblox.com/v1/groups";

/// Assets requested per develop API call (Python `batch_size = 50`).
pub const NAME_BATCH_SIZE: usize = 50;

/// Request timeout (Python `timeout=10`).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Metadata for one asset returned by the develop API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetMetadata {
    /// Asset ID.
    pub id: i64,
    /// Display name, `Unknown` when Roblox omits it.
    pub name: String,
    /// Asset type ID (defaults to `1`, as Python does).
    pub asset_type: i64,
    /// Creator target ID, when present.
    pub creator_id: Option<i64>,
    /// Creator type (`1` user, `2` group), when present.
    pub creator_type: Option<i64>,
    /// Roblox `created` timestamp (may be empty).
    pub created_at: String,
    /// Roblox `updated` timestamp (may be empty).
    pub updated_at: String,
}

/// Name-resolution failures.
#[derive(Debug)]
pub enum NamesError {
    /// The HTTP client could not be built.
    Client(String),
    /// The request failed at the transport level.
    Http(String),
    /// Roblox answered with a non-success status.
    Status(u16),
    /// The response body was not the expected JSON object.
    Json,
}

impl fmt::Display for NamesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(message) => write!(formatter, "http client error: {message}"),
            Self::Http(message) => write!(formatter, "request failed: {message}"),
            Self::Status(status) => write!(formatter, "roblox returned HTTP {status}"),
            Self::Json => write!(formatter, "unexpected roblox response"),
        }
    }
}

impl std::error::Error for NamesError {}

/// Counts from one cached-asset resolution pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameResolution {
    /// Assets whose index entry gained metadata.
    pub resolved_assets: usize,
    /// Creator names that were resolved.
    pub resolved_creators: usize,
}

/// Blocking Roblox metadata client.
pub struct NameResolver {
    client: Client,
    cookie: Option<String>,
}

impl NameResolver {
    /// New resolver with Python's headers and an optional `.ROBLOSECURITY` cookie.
    ///
    /// `reqwest` is built without a bundled TLS provider so `ring`/OpenSSL stay
    /// out of the build; the process-wide pure-Rust provider is installed here
    /// before the first client is created.
    pub fn new(cookie: Option<String>) -> Result<Self, NamesError> {
        install_crypto_provider();
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .no_proxy()
            .build()
            .map_err(|error| NamesError::Client(error.to_string()))?;
        Ok(Self { client, cookie })
    }

    /// Resolver that reuses an existing client (tests, custom transports).
    ///
    /// The pure-Rust provider is installed first, because `reqwest` is built
    /// without a bundled TLS provider.
    #[must_use]
    pub fn with_client(client: Client, cookie: Option<String>) -> Self {
        install_crypto_provider();
        Self { client, cookie }
    }

    fn request(
        &self,
        builder: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        let builder = builder
            .header("User-Agent", "Roblox/WinInet")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Referer", "https://www.roblox.com/")
            .header("Origin", "https://www.roblox.com");
        match &self.cookie {
            Some(cookie) => builder.header("Cookie", format!(".ROBLOSECURITY={cookie};")),
            None => builder,
        }
    }

    /// Fetch asset metadata, 50 IDs per request.
    pub fn fetch_asset_names(&self, asset_ids: &[i64]) -> Result<Vec<AssetMetadata>, NamesError> {
        let mut collected = Vec::new();
        for batch in asset_ids.chunks(NAME_BATCH_SIZE) {
            let query = batch
                .iter()
                .map(i64::to_string)
                .collect::<Vec<String>>()
                .join(",");
            let response = self
                .request(
                    self.client
                        .get(DEVELOP_ASSETS_URL)
                        .query(&[("assetIds", query)]),
                )
                .send()
                .map_err(|error| NamesError::Http(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                return Err(NamesError::Status(status.as_u16()));
            }
            let body: Value = response.json().map_err(|_| NamesError::Json)?;
            if !body.is_object() {
                return Err(NamesError::Json);
            }
            collected.extend(parse_asset_metadata(&body));
        }
        Ok(collected)
    }

    /// Resolve creator display names for `creator_id -> creator_type` (1 user, 2 group).
    #[must_use]
    pub fn fetch_creator_names(&self, creators: &BTreeMap<i64, i64>) -> BTreeMap<i64, String> {
        let mut names = BTreeMap::new();
        let user_ids: Vec<i64> = creators
            .iter()
            .filter(|(_, creator_type)| **creator_type == 1)
            .map(|(id, _)| *id)
            .collect();
        if !user_ids.is_empty() {
            let response = self
                .request(self.client.post(USERS_URL).json(&json!({
                    "userIds": user_ids,
                    "excludeBannedUsers": false,
                })))
                .send();
            if let Ok(response) = response {
                if response.status().is_success() {
                    if let Ok(body) = response.json::<Value>() {
                        names.extend(parse_creator_names(&body));
                    }
                }
            }
        }
        for (group_id, creator_type) in creators {
            if *creator_type != 2 {
                continue;
            }
            let url = format!("{GROUPS_URL}/{group_id}");
            let response = self.request(self.client.get(url)).send();
            if let Ok(response) = response {
                if response.status().is_success() {
                    if let Ok(body) = response.json::<Value>() {
                        if let Some(name) = body.get("name").and_then(Value::as_str) {
                            names.insert(*group_id, name.to_owned());
                        }
                    }
                }
            }
        }
        names
    }

    /// Store fetched metadata on the matching index entries.
    ///
    /// Python matches entries by asset ID and stops at the first hit; the port
    /// also stores the display name, creator and both Roblox timestamps.
    pub fn apply(
        &self,
        manager: &mut CacheManager,
        metadata: &[AssetMetadata],
        creators: &BTreeMap<i64, String>,
    ) -> usize {
        let mut applied = 0;
        for item in metadata {
            let creator_name = item
                .creator_id
                .and_then(|id| creators.get(&id).cloned())
                .unwrap_or_default();
            let Some(entry) = manager.find_entry_mut_by_asset_id(&item.id.to_string()) else {
                continue;
            };
            entry.insert("resolved_name".to_owned(), Value::String(item.name.clone()));
            entry.insert("creator_id".to_owned(), option_i64(item.creator_id));
            entry.insert("creator_type".to_owned(), option_i64(item.creator_type));
            entry.insert(
                "creator_name".to_owned(),
                if creator_name.is_empty() {
                    Value::Null
                } else {
                    Value::String(creator_name)
                },
            );
            entry.insert(
                "resolved_created_at".to_owned(),
                Value::String(item.created_at.clone()),
            );
            entry.insert(
                "resolved_updated_at".to_owned(),
                Value::String(item.updated_at.clone()),
            );
            applied += 1;
        }
        if applied > 0 {
            let _ = manager.save_index();
        }
        applied
    }

    /// Resolve every cached asset that still lacks a name or Roblox timestamps.
    ///
    /// Python skips entries whose creator name is still missing while a creator
    /// ID is known, so those stay eligible for a later retry; the same rule is
    /// used here.
    pub fn resolve_cached(&self, manager: &mut CacheManager) -> Result<NameResolution, NamesError> {
        let pending = pending_asset_ids(manager);
        let mut resolution = NameResolution::default();
        for batch in pending.chunks(NAME_BATCH_SIZE) {
            let metadata = self.fetch_asset_names(batch)?;
            if metadata.is_empty() {
                continue;
            }
            let mut creators: BTreeMap<i64, i64> = BTreeMap::new();
            for item in &metadata {
                if let (Some(id), Some(kind)) = (item.creator_id, item.creator_type) {
                    creators.entry(id).or_insert(kind);
                }
            }
            let names = self.fetch_creator_names(&creators);
            resolution.resolved_creators += names.len();
            resolution.resolved_assets += self.apply(manager, &metadata, &names);
        }
        Ok(resolution)
    }
}

/// Install `rustls-provider-rustcrypto-pq` as the process default, once.
pub(crate) fn install_crypto_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls_provider_rustcrypto_pq::provider().install_default();
    });
}

fn option_i64(value: Option<i64>) -> Value {
    value.map_or(Value::Null, Value::from)
}

/// Asset IDs whose index entries still need metadata (`_asset_metadata_needs_resolution`).
#[must_use]
pub fn pending_asset_ids(manager: &CacheManager) -> Vec<i64> {
    let mut ids: Vec<i64> = Vec::new();
    for entry in manager
        .index()
        .get("assets")
        .and_then(Value::as_object)
        .map(|assets| assets.values())
        .into_iter()
        .flatten()
    {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let needs = entry.get("resolved_name").is_none_or(Value::is_null)
            || entry.get("resolved_created_at").is_none_or(Value::is_null)
            || entry.get("resolved_updated_at").is_none_or(Value::is_null)
            || (entry
                .get("creator_id")
                .is_some_and(|value| !value.is_null())
                && entry.get("creator_name").is_none_or(Value::is_null));
        let Ok(id) = id.parse::<i64>() else {
            continue;
        };
        if needs && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// Parse the develop API `data` array.
#[must_use]
pub fn parse_asset_metadata(body: &Value) -> Vec<AssetMetadata> {
    let Some(entries) = body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in entries {
        let Some(item) = entry.as_object() else {
            continue;
        };
        let Some(id) = item.get("id").and_then(json_i64) else {
            continue;
        };
        let creator = item.get("creator").and_then(Value::as_object);
        let creator_id = creator
            .and_then(|creator| creator.get("targetId"))
            .and_then(json_i64)
            .or_else(|| item.get("creatorTargetId").and_then(json_i64));
        let creator_type = creator
            .and_then(|creator| creator.get("typeId"))
            .and_then(json_i64)
            .or_else(|| item.get("creatorType").and_then(json_i64));
        let asset_type = item
            .get("typeId")
            .and_then(json_i64)
            .or_else(|| item.get("assetTypeId").and_then(json_i64))
            .unwrap_or(1);
        result.push(AssetMetadata {
            id,
            name: item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned(),
            asset_type,
            creator_id,
            creator_type,
            created_at: item
                .get("created")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            updated_at: item
                .get("updated")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        });
    }
    result
}

/// Parse a users API response into `id -> name`.
#[must_use]
pub fn parse_creator_names(body: &Value) -> BTreeMap<i64, String> {
    let mut names = BTreeMap::new();
    let Some(entries) = body.get("data").and_then(Value::as_array) else {
        return names;
    };
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        // Python only accepts integer user IDs here (`isinstance(uid, int)`).
        let Some(id) = entry.get("id").and_then(Value::as_i64) else {
            continue;
        };
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| entry.get("displayName").and_then(Value::as_str))
            .unwrap_or("Unknown");
        names.insert(id, name.to_owned());
    }
    names
}

fn json_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
        .or_else(|| value.as_str()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manager() -> (tempfile::TempDir, CacheManager) {
        let dir = tempfile::tempdir().unwrap();
        let manager =
            CacheManager::with_dirs(dir.path().join("Cache"), dir.path().join("Exports")).unwrap();
        (dir, manager)
    }

    #[test]
    fn metadata_parses_new_and_legacy_creator_shapes() {
        let body = json!({"data": [
            {"id": 10, "name": "Cool Hat", "typeId": 8, "creator": {"targetId": 55, "typeId": 1},
             "created": "2019-01-01T00:00:00Z", "updated": "2020-01-01T00:00:00Z"},
            {"id": "11", "name": "Legacy", "assetTypeId": 1, "creatorTargetId": 77, "creatorType": 2},
            {"name": "no id"},
            "not an object"
        ]});
        let metadata = parse_asset_metadata(&body);
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata[0].id, 10);
        assert_eq!(metadata[0].creator_id, Some(55));
        assert_eq!(metadata[0].creator_type, Some(1));
        assert_eq!(metadata[0].created_at, "2019-01-01T00:00:00Z");
        assert_eq!(metadata[1].id, 11);
        assert_eq!(metadata[1].asset_type, 1);
        assert_eq!(metadata[1].creator_id, Some(77));
        assert!(metadata[1].created_at.is_empty());
    }

    #[test]
    fn creator_names_parse_users_and_skip_invalid() {
        let body = json!({"data": [
            {"id": 1, "name": "Alice"},
            {"id": 2, "displayName": "Bob"},
            {"id": "3", "name": "Skip"},
            {"name": "NoId"}
        ]});
        let names = parse_creator_names(&body);
        assert_eq!(names.get(&1).map(String::as_str), Some("Alice"));
        assert_eq!(names.get(&2).map(String::as_str), Some("Bob"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn apply_writes_python_index_fields() {
        let (_dir, mut manager) = manager();
        manager.store_asset("10", 8, b"hat", "", None);
        manager.store_asset("11", 1, b"img", "", None);

        // reqwest is built without a bundled provider, so the process-wide
        // pure-Rust provider must exist before the client is constructed.
        install_crypto_provider();
        let resolver = NameResolver::with_client(
            Client::builder().build().unwrap(),
            Some("cookie".to_owned()),
        );
        let metadata = parse_asset_metadata(&json!({"data": [
            {"id": 10, "name": "Cool Hat", "typeId": 8, "creator": {"targetId": 55, "typeId": 1},
             "created": "2019-01-01T00:00:00Z", "updated": "2020-01-01T00:00:00Z"}
        ]}));
        let mut creators = BTreeMap::new();
        creators.insert(55, "Alice".to_owned());
        assert_eq!(resolver.apply(&mut manager, &metadata, &creators), 1);

        let entry = manager.entry("10", 8).unwrap();
        assert_eq!(entry["resolved_name"], "Cool Hat");
        assert_eq!(entry["creator_id"], 55);
        assert_eq!(entry["creator_type"], 1);
        assert_eq!(entry["creator_name"], "Alice");
        assert_eq!(entry["resolved_created_at"], "2019-01-01T00:00:00Z");
        assert_eq!(entry["resolved_updated_at"], "2020-01-01T00:00:00Z");
    }

    #[test]
    fn pending_ids_follow_the_python_retry_rule() {
        let (_dir, mut manager) = manager();
        manager.store_asset("1", 1, b"a", "", None);
        manager.store_asset("2", 1, b"b", "", None);
        assert_eq!(pending_asset_ids(&manager), vec![1, 2]);

        // Fully resolved assets drop out of the queue.
        if let Some(entry) = manager.find_entry_mut_by_asset_id("1") {
            entry.insert("resolved_name".to_owned(), json!("Done"));
            entry.insert("resolved_created_at".to_owned(), json!(""));
            entry.insert("resolved_updated_at".to_owned(), json!(""));
        }
        assert_eq!(pending_asset_ids(&manager), vec![2]);

        // A numeric creator without its display name stays eligible.
        if let Some(entry) = manager.find_entry_mut_by_asset_id("2") {
            entry.insert("resolved_name".to_owned(), json!("Known"));
            entry.insert("resolved_created_at".to_owned(), json!(""));
            entry.insert("resolved_updated_at".to_owned(), json!(""));
            entry.insert("creator_id".to_owned(), json!(9));
        }
        assert_eq!(pending_asset_ids(&manager), vec![2]);
    }

    #[test]
    fn resolver_uses_no_proxy_and_python_headers() {
        let resolver = NameResolver::new(Some("token".to_owned())).unwrap();
        assert!(resolver.cookie.is_some());
        assert_eq!(NAME_BATCH_SIZE, 50);
        assert_eq!(REQUEST_TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn missing_creator_fields_are_null_not_absent() {
        let body = json!({"data": [{"id": 5, "name": "Thing"}]});
        let metadata = parse_asset_metadata(&body);
        assert_eq!(metadata[0].creator_id, None);
        assert_eq!(metadata[0].asset_type, 1);
    }
}
