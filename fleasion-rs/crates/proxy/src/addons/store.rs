//! Cache payload storage for learned assets.
//!
//! Mirrors `cache/cache_manager.py` (`_store_asset_impl`, `store_asset`,
//! `store_raw_asset`) with one ordering guarantee the proxy relies on: the
//! metadata that was already known when the CDN response arrived is written
//! **before** the bytes, so an asset is never discoverable without its URL,
//! content type, length and CDN hash.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::addons::types::asset_type_name;

/// Payloads larger than this are gzipped on disk (`_store_asset_impl`).
pub const COMPRESSION_THRESHOLD: usize = 10 * 1024;

/// Metadata known before the CDN payload is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheMetadata {
    /// Base CDN URL without the query string.
    pub url: String,
    /// `Content-Type` of the upstream response.
    pub content_type: String,
    /// Byte length of the payload as received (before decompression).
    pub content_length: usize,
    /// Last path segment of the CDN URL.
    pub hash: String,
}

impl CacheMetadata {
    /// Python's `metadata` dict.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "url": self.url,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "hash": self.hash,
        })
    }
}

/// Storage backend used by the cache scraper.
///
/// The scraper never reads files itself, so the cache can be faked in tests and
/// replaced by a different store later without touching the learning logic.
pub trait AssetStore {
    /// Store one learned asset. Returns whether it was stored.
    fn store(
        &mut self,
        asset_id: i64,
        asset_type: i64,
        data: &[u8],
        url: &str,
        metadata: &CacheMetadata,
    ) -> bool;

    /// Copy an already cached asset under a second ID (cached sibling).
    fn copy_asset(&mut self, source: i64, dest: i64, asset_type: i64, url: &str) -> bool;
}

/// Directory store using `<root>/<TypeName>/<id>.meta.json` and `<id>.bin`.
#[derive(Debug)]
pub struct DirectoryAssetStore {
    root: PathBuf,
}

impl DirectoryAssetStore {
    /// Store below `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Python `get_asset_type_name`: unknown IDs render as `Unknown(<id>)`.
    #[must_use]
    pub fn type_dir_name(asset_type: i64) -> String {
        asset_type_name(asset_type)
    }

    fn type_dir(&self, asset_type: i64) -> PathBuf {
        self.root.join(Self::type_dir_name(asset_type))
    }

    /// `<type>/<id>.bin`.
    #[must_use]
    pub fn asset_path(&self, asset_id: i64, asset_type: i64) -> PathBuf {
        self.type_dir(asset_type).join(format!("{asset_id}.bin"))
    }

    /// `<type>/<id>.meta.json`.
    #[must_use]
    pub fn metadata_path(&self, asset_id: i64, asset_type: i64) -> PathBuf {
        self.type_dir(asset_type)
            .join(format!("{asset_id}.meta.json"))
    }

    /// Read stored metadata, if present.
    #[must_use]
    pub fn metadata(&self, asset_id: i64, asset_type: i64) -> Option<Value> {
        let raw = fs::read(self.metadata_path(asset_id, asset_type)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Read stored bytes, decompressing when the entry was gzipped.
    #[must_use]
    pub fn load(&self, asset_id: i64, asset_type: i64) -> Option<Vec<u8>> {
        let raw = fs::read(self.asset_path(asset_id, asset_type)).ok()?;
        let compressed = self
            .metadata(asset_id, asset_type)
            .and_then(|entry| entry.get("compressed").and_then(Value::as_bool))
            .unwrap_or(false);
        if compressed {
            let mut decoded = Vec::new();
            std::io::Read::read_to_end(&mut GzDecoder::new(raw.as_slice()), &mut decoded).ok()?;
            Some(decoded)
        } else {
            Some(raw)
        }
    }
}

impl AssetStore for DirectoryAssetStore {
    fn store(
        &mut self,
        asset_id: i64,
        asset_type: i64,
        data: &[u8],
        url: &str,
        metadata: &CacheMetadata,
    ) -> bool {
        let type_dir = self.type_dir(asset_type);
        if fs::create_dir_all(&type_dir).is_err() {
            return false;
        }
        let compressed = data.len() > COMPRESSION_THRESHOLD;
        let digest = Sha256::digest(data);
        let digest_hex: String = digest
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let entry = json!({
            "id": asset_id.to_string(),
            "type": asset_type,
            "type_name": Self::type_dir_name(asset_type),
            "url": url,
            "size": data.len(),
            "compressed": compressed,
            "hash": digest_hex,
            "metadata": metadata.to_json(),
        });
        // Metadata first: a reader never sees bytes without their provenance.
        if fs::write(
            self.metadata_path(asset_id, asset_type),
            entry.to_string().into_bytes(),
        )
        .is_err()
        {
            return false;
        }
        let payload = if compressed {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            if encoder.write_all(data).is_err() {
                return false;
            }
            match encoder.finish() {
                Ok(bytes) => bytes,
                Err(_) => return false,
            }
        } else {
            data.to_vec()
        };
        fs::write(self.asset_path(asset_id, asset_type), payload).is_ok()
    }

    fn copy_asset(&mut self, source: i64, dest: i64, asset_type: i64, url: &str) -> bool {
        let Some(data) = self.load(source, asset_type) else {
            return false;
        };
        let metadata = self
            .metadata(source, asset_type)
            .and_then(|entry| entry.get("metadata").cloned())
            .map_or_else(CacheMetadata::default, |value| CacheMetadata {
                url: value
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                content_type: value
                    .get("content_type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                content_length: value
                    .get("content_length")
                    .and_then(Value::as_u64)
                    .and_then(|length| usize::try_from(length).ok())
                    .unwrap_or(0),
                hash: value
                    .get("hash")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        self.store(dest, asset_type, &data, url, &metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> CacheMetadata {
        CacheMetadata {
            url: "https://fts.rbxcdn.com/abc".to_owned(),
            content_type: "image/png".to_owned(),
            content_length: 3,
            hash: "abc".to_owned(),
        }
    }

    #[test]
    fn metadata_is_written_before_and_with_the_payload() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let data = b"\x89PNG\r\n\x1a\nbody";
        assert!(store.store(42, 1, data, "https://fts.rbxcdn.com/abc", &metadata()));

        let entry = store
            .metadata(42, 1)
            .expect("metadata is written with the payload");
        assert_eq!(entry["id"], "42");
        assert_eq!(entry["type"], 1);
        assert_eq!(entry["type_name"], "Image");
        assert_eq!(entry["size"], data.len());
        assert_eq!(entry["compressed"], false);
        assert_eq!(entry["metadata"]["content_type"], "image/png");
        assert_eq!(entry["metadata"]["content_length"], 3);
        assert_eq!(entry["metadata"]["hash"], "abc");
        assert_eq!(store.load(42, 1).as_deref(), Some(data.as_slice()));
        assert!(store.asset_path(42, 1).ends_with("Image/42.bin"));
    }

    #[test]
    fn large_payloads_are_compressed_and_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let data = vec![7u8; COMPRESSION_THRESHOLD + 1];
        assert!(store.store(7, 4, &data, "u", &CacheMetadata::default()));
        assert_eq!(store.metadata(7, 4).unwrap()["compressed"], true);
        assert_eq!(store.load(7, 4), Some(data));
    }

    #[test]
    fn copy_asset_duplicates_bytes_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DirectoryAssetStore::new(dir.path());
        let data = b"cached sibling";
        assert!(store.store(1, 1, data, "https://cdn/1", &metadata()));
        assert!(store.copy_asset(1, 2, 1, "https://cdn/1"));
        assert_eq!(store.load(2, 1).as_deref(), Some(data.as_slice()));
        assert_eq!(
            store.metadata(2, 1).unwrap()["metadata"]["hash"],
            Value::String("abc".to_owned())
        );
        assert!(!store.copy_asset(99, 3, 1, ""));
    }

    #[test]
    fn unknown_types_use_python_directory_name() {
        assert_eq!(DirectoryAssetStore::type_dir_name(999), "Unknown(999)");
        assert_eq!(DirectoryAssetStore::type_dir_name(63), "TexturePack");
    }
}
