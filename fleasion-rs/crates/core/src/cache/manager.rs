//! Cache storage, indexing, hashing, timestamps and export.
//!
//! Ported from `cache/cache_manager.py`. The manager owns the index and the
//! payload files; `cache::names` fills in Roblox metadata and
//! `cache::roblox_cache` clears Roblox's own caches on macOS.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::cache::index_commit::DebouncedIndexWriter;
use crate::cache::texturepack_slots::{self, Ktx2Header, SlotStoreOutcome, TexturePackSlotError};
use crate::paths::{asset_cache_dir, asset_exports_dir};
use crate::storage::{read_json_file, StorageError};

/// Payloads larger than this are gzipped on disk (`_store_asset_impl`).
pub const COMPRESSION_THRESHOLD: usize = 10 * 1024;

/// In-memory payload cache size (Python `_asset_cache_maxsize`).
pub const MEMORY_CACHE_SIZE: usize = 256;

/// Index version written by Python.
pub const INDEX_VERSION: &str = "1.0";

/// Cache errors.
#[derive(Debug)]
pub enum CacheError {
    /// Filesystem failure.
    Io(std::io::Error),
    /// Index JSON could not be read.
    Index(StorageError),
}

impl fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "cache io error: {error}"),
            Self::Index(error) => write!(formatter, "cache index error: {error}"),
        }
    }
}

impl std::error::Error for CacheError {}

impl From<std::io::Error> for CacheError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Export failures.
#[derive(Debug)]
pub enum ExportError {
    /// The asset is not cached.
    NotCached,
    /// The requested conversion is not part of this port.
    UnsupportedConversion(&'static str),
    /// Writing the export failed.
    Io(std::io::Error),
    /// The asset ID is not a valid numeric ID.
    InvalidAssetId,
}

impl fmt::Display for ExportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotCached => write!(formatter, "asset is not cached"),
            Self::UnsupportedConversion(what) => {
                write!(formatter, "conversion not ported: {what}")
            }
            Self::Io(error) => write!(formatter, "export io error: {error}"),
            Self::InvalidAssetId => write!(formatter, "asset id must be numeric"),
        }
    }
}

impl std::error::Error for ExportError {}

impl From<std::io::Error> for ExportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Filter for [`CacheManager::list_assets`].
#[derive(Clone, Debug, Default)]
pub struct AssetFilter {
    /// Numeric asset type IDs.
    pub type_ids: Vec<i64>,
    /// `detected_type` names (`Image`, `Audio`, `Json`, ...).
    pub detected_types: Vec<String>,
}

/// Cache totals (`get_cache_stats`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Number of indexed assets.
    pub total_assets: usize,
    /// Sum of the recorded payload sizes.
    pub total_size: u64,
    /// Assets per display type name.
    pub types_count: BTreeMap<String, u64>,
}

/// Asset cache manager.
#[derive(Debug)]
pub struct CacheManager {
    cache_dir: PathBuf,
    export_dir: PathBuf,
    index_file: PathBuf,
    index: Value,
    memory: HashMap<String, Vec<u8>>,
    memory_order: VecDeque<String>,
    memory_limit: usize,
    naming: Vec<String>,
    index_writer: Arc<DebouncedIndexWriter>,
}

impl CacheManager {
    /// Manager rooted at the standard Python layout.
    pub fn new() -> Result<Self, CacheError> {
        Self::with_dirs(asset_cache_dir(), asset_exports_dir())
    }

    /// Manager rooted at explicit cache and export directories.
    pub fn with_dirs(cache_dir: PathBuf, export_dir: PathBuf) -> Result<Self, CacheError> {
        fs::create_dir_all(&cache_dir)?;
        fs::create_dir_all(&export_dir)?;
        let index_file = cache_dir.join("index.json");
        let index = load_index(&index_file);
        Ok(Self {
            cache_dir,
            export_dir,
            index_file: index_file.clone(),
            index,
            memory: HashMap::new(),
            memory_order: VecDeque::new(),
            memory_limit: MEMORY_CACHE_SIZE,
            naming: vec!["name".to_owned(), "id".to_owned()],
            index_writer: DebouncedIndexWriter::new(index_file),
        })
    }

    /// Cache directory.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Export directory.
    #[must_use]
    pub fn export_dir(&self) -> &Path {
        &self.export_dir
    }

    /// `index.json` path.
    #[must_use]
    pub fn index_file(&self) -> &Path {
        &self.index_file
    }

    /// Whole index document.
    #[must_use]
    pub fn index(&self) -> &Value {
        &self.index
    }

    /// Use a different export naming order (`settings.export_naming`).
    pub fn set_export_naming(&mut self, naming: Vec<String>) {
        self.naming = naming;
    }

    /// Change the in-memory cache size; mainly for tests and small machines.
    pub fn set_memory_limit(&mut self, limit: usize) {
        self.memory_limit = limit;
        self.trim_memory();
    }

    /// Save the index immediately, cancelling a pending debounced write.
    pub fn save_index(&self) -> Result<(), StorageError> {
        self.index_writer.save(&self.index)
    }

    /// Write the queued index snapshot now (`_flush_index`).
    ///
    /// A no-op when nothing is queued; [`Drop`] and [`Self::save_index`] both
    /// flush, so callers rarely need this.
    pub fn flush_index(&self) -> Result<(), StorageError> {
        self.index_writer.flush()
    }

    /// Whether a debounced write is waiting for its 500 ms quiet period.
    #[must_use]
    pub fn has_pending_index(&self) -> bool {
        self.index_writer.has_pending()
    }

    /// Completed index writes, for tests and diagnostics.
    #[must_use]
    pub fn index_write_count(&self) -> u64 {
        self.index_writer.write_count()
    }

    fn schedule_index_commit(&self) -> Result<(), CacheError> {
        self.index_writer
            .schedule(&self.index)
            .map_err(CacheError::Index)
    }

    /// Reload the index from disk, dropping pending in-memory changes.
    pub fn reload_index(&mut self) -> Result<(), CacheError> {
        self.index = load_index(&self.index_file);
        Ok(())
    }

    /// Asset type name, `Unknown(<id>)` for unknown IDs.
    #[must_use]
    pub fn asset_type_name(type_id: i64) -> String {
        crate::asset_type_name(type_id)
    }

    /// Payload path, creating the type directory.
    pub fn asset_path(&self, asset_id: &str, asset_type: i64) -> Result<PathBuf, CacheError> {
        let directory = self.type_dir(asset_type)?;
        Ok(directory.join(format!("{asset_id}.bin")))
    }

    /// Raw pre-conversion sidecar path, creating the type directory.
    pub fn raw_asset_path(&self, asset_id: &str, asset_type: i64) -> Result<PathBuf, CacheError> {
        let directory = self.type_dir(asset_type)?;
        Ok(directory.join(format!("{asset_id}.raw")))
    }

    fn type_dir(&self, asset_type: i64) -> Result<PathBuf, CacheError> {
        let directory = self.cache_dir.join(Self::asset_type_name(asset_type));
        fs::create_dir_all(&directory)?;
        Ok(directory)
    }

    /// Store an asset and index it.
    ///
    /// Payload bytes are written first, then the index entry (Python order), so
    /// the index never points at a missing file.
    pub fn store_asset(
        &mut self,
        asset_id: &str,
        asset_type: i64,
        data: &[u8],
        url: &str,
        metadata: Option<&Value>,
    ) -> bool {
        match self.store_asset_inner(asset_id, asset_type, data, url, metadata) {
            Ok(()) => true,
            Err(_) => false,
        }
    }

    fn store_asset_inner(
        &mut self,
        asset_id: &str,
        asset_type: i64,
        data: &[u8],
        url: &str,
        metadata: Option<&Value>,
    ) -> Result<(), CacheError> {
        let asset_path = self.asset_path(asset_id, asset_type)?;
        let compressed = data.len() > COMPRESSION_THRESHOLD;
        if compressed {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data)?;
            fs::write(&asset_path, encoder.finish()?)?;
        } else {
            fs::write(&asset_path, data)?;
        }

        let detected = detect_payload_type(data, asset_type);
        let mut entry = Map::new();
        entry.insert("id".to_owned(), Value::String(asset_id.to_owned()));
        entry.insert("type".to_owned(), json!(asset_type));
        entry.insert(
            "type_name".to_owned(),
            Value::String(Self::asset_type_name(asset_type)),
        );
        entry.insert("url".to_owned(), Value::String(url.to_owned()));
        entry.insert("size".to_owned(), json!(data.len()));
        entry.insert("compressed".to_owned(), json!(compressed));
        entry.insert("hash".to_owned(), Value::String(payload_hash(data)));
        entry.insert("cached_at".to_owned(), Value::String(now_timestamp()));
        entry.insert(
            "metadata".to_owned(),
            metadata
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new())),
        );
        if let Some(detected) = detected {
            entry.insert("detected_type".to_owned(), Value::String(detected.clone()));
            entry.insert("type_name".to_owned(), Value::String(detected));
        }

        self.assets_mut()
            .insert(index_key(asset_id, asset_type), Value::Object(entry));
        self.forget_memory(asset_id, asset_type);
        self.schedule_index_commit()
    }

    /// Store the raw pre-conversion sidecar (`store_raw_asset`).
    pub fn store_raw_asset(&mut self, asset_id: &str, asset_type: i64, data: &[u8]) -> bool {
        let Ok(path) = self.raw_asset_path(asset_id, asset_type) else {
            return false;
        };
        if fs::write(path, data).is_err() {
            return false;
        }
        self.record_raw_asset_size(asset_id, asset_type, data.len());
        true
    }

    /// Read the raw sidecar, if present.
    #[must_use]
    pub fn get_raw_asset(&self, asset_id: &str, asset_type: i64) -> Option<Vec<u8>> {
        let path = self.raw_asset_path(asset_id, asset_type).ok()?;
        fs::read(path).ok()
    }

    /// Record a raw payload size; only existing index entries are updated
    /// (`_record_raw_asset_size`). Returns whether the entry changed.
    pub fn record_raw_asset_size(&mut self, asset_id: &str, asset_type: i64, size: usize) -> bool {
        if let Some(entry) = self
            .assets_mut()
            .get_mut(&index_key(asset_id, asset_type))
            .and_then(Value::as_object_mut)
        {
            entry.insert("raw_size".to_owned(), json!(size));
            let _ = self.schedule_index_commit();
            true
        } else {
            false
        }
    }

    /// Read an asset, decompressing it when needed, with the FIFO memory cache.
    pub fn get_asset(&mut self, asset_id: &str, asset_type: i64) -> Option<Vec<u8>> {
        let key = index_key(asset_id, asset_type);
        if let Some(data) = self.memory.get(&key) {
            return Some(data.clone());
        }
        let path = self.asset_path(asset_id, asset_type).ok()?;
        if !path.exists() {
            return None;
        }
        let compressed = self
            .entry(asset_id, asset_type)
            .and_then(|entry| entry.get("compressed"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let data = if compressed {
            let raw = fs::read(&path).ok()?;
            let mut decoded = Vec::new();
            GzDecoder::new(raw.as_slice())
                .read_to_end(&mut decoded)
                .ok()?;
            decoded
        } else {
            fs::read(&path).ok()?
        };
        self.remember(key, data.clone());
        Some(data)
    }

    fn remember(&mut self, key: String, data: Vec<u8>) {
        if self.memory_limit == 0 {
            return;
        }
        self.trim_memory();
        if self.memory.len() >= self.memory_limit {
            if let Some(oldest) = self.memory_order.pop_front() {
                self.memory.remove(&oldest);
            }
        }
        self.memory_order.push_back(key.clone());
        self.memory.insert(key, data);
    }

    fn trim_memory(&mut self) {
        while self.memory.len() > self.memory_limit {
            match self.memory_order.pop_front() {
                Some(oldest) => {
                    self.memory.remove(&oldest);
                }
                None => break,
            }
        }
    }

    fn forget_memory(&mut self, asset_id: &str, asset_type: i64) {
        let key = index_key(asset_id, asset_type);
        self.memory.remove(&key);
        self.memory_order.retain(|candidate| candidate != &key);
    }

    /// Evict every in-memory payload, returning how many were dropped.
    pub fn clear_memory_cache(&mut self) -> usize {
        let count = self.memory.len();
        self.memory.clear();
        self.memory_order.clear();
        count
    }

    /// Read only the first `max_bytes` of an asset without filling the memory cache.
    pub fn peek_asset_bytes(
        &self,
        asset_id: &str,
        asset_type: i64,
        max_bytes: usize,
    ) -> Option<Vec<u8>> {
        if max_bytes == 0 {
            return Some(Vec::new());
        }
        let path = self.asset_path(asset_id, asset_type).ok()?;
        if !path.exists() {
            return None;
        }
        let compressed = self
            .entry(asset_id, asset_type)
            .and_then(|entry| entry.get("compressed"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if compressed {
            let raw = fs::read(path).ok()?;
            let mut decoder = GzDecoder::new(raw.as_slice());
            let mut buffer = vec![0u8; max_bytes];
            let mut filled = 0;
            while filled < max_bytes {
                match decoder.read(&mut buffer[filled..]) {
                    Ok(0) => break,
                    Ok(read) => filled += read,
                    Err(_) => break,
                }
            }
            buffer.truncate(filled);
            Some(buffer)
        } else {
            let mut file = fs::File::open(path).ok()?;
            let mut buffer = vec![0u8; max_bytes];
            let mut filled = 0;
            while filled < max_bytes {
                match file.read(&mut buffer[filled..]) {
                    Ok(0) => break,
                    Ok(read) => filled += read,
                    Err(_) => return None,
                }
            }
            buffer.truncate(filled);
            Some(buffer)
        }
    }

    /// Corrected display type for image/mesh/decal payloads (`detect_asset_type_from_header`).
    pub fn detect_asset_type_from_header(&self, asset_id: &str, asset_type: i64) -> Option<String> {
        if !matches!(asset_type, 1 | 4 | 13) {
            return None;
        }
        let data = self.peek_asset_bytes(asset_id, asset_type, 16)?;
        if data.is_empty() {
            return None;
        }
        detect_payload_type(&data, asset_type)
    }

    /// Persistent TexturePack slot directory (`get_texturepack_slot_dir`).
    pub fn texturepack_slot_dir(&self) -> Result<PathBuf, TexturePackSlotError> {
        texturepack_slots::slot_dir(&self.cache_dir)
    }

    /// Canonical highest-resolution KTX2 path for one slot.
    pub fn texturepack_slot_path(
        &self,
        asset_id: &str,
        slot: i64,
    ) -> Result<PathBuf, TexturePackSlotError> {
        texturepack_slots::canonical_slot_path(&self.cache_dir, asset_id, slot)
    }

    /// Archived raw mip-pack path (`get_texturepack_slot_pack_path`).
    pub fn texturepack_slot_pack_path(
        &self,
        asset_id: &str,
        slot: i64,
        pack_index: Option<i64>,
        quality: i64,
        header: Ktx2Header,
        digest: &str,
    ) -> Result<PathBuf, TexturePackSlotError> {
        texturepack_slots::archived_slot_path(
            &self.cache_dir,
            asset_id,
            slot,
            pack_index,
            quality,
            header,
            digest,
        )
    }

    /// Archived mip-pack files for an asset, optionally one slot.
    pub fn texturepack_slot_pack_paths(
        &self,
        asset_id: &str,
        slot: Option<i64>,
    ) -> Result<Vec<PathBuf>, TexturePackSlotError> {
        texturepack_slots::archived_slot_paths(&self.cache_dir, asset_id, slot)
    }

    /// Delete every canonical and archived slot file for one TexturePack.
    pub fn delete_texturepack_slot_files(
        &self,
        asset_id: &str,
    ) -> Result<usize, TexturePackSlotError> {
        texturepack_slots::delete_slot_files(&self.cache_dir, asset_id)
    }

    /// Archive one captured KTX2 payload and update the highest-resolution
    /// canonical file. When the pack is indexed, `raw_size` follows the
    /// canonical payload (`_store_texpack_slot_ktx2_unchecked`).
    pub fn store_texturepack_slot(
        &mut self,
        asset_id: &str,
        slot: i64,
        quality: i64,
        data: &[u8],
    ) -> Result<SlotStoreOutcome, TexturePackSlotError> {
        let outcome =
            texturepack_slots::store_slot(&self.cache_dir, asset_id, slot, quality, data)?;
        if let SlotStoreOutcome::Stored { canonical_path, .. } = &outcome {
            if let Ok(metadata) = fs::metadata(canonical_path) {
                self.record_raw_asset_size(asset_id, 63, metadata.len() as usize);
            }
        }
        Ok(outcome)
    }

    /// Metadata entry for an asset.
    #[must_use]
    pub fn entry(&self, asset_id: &str, asset_type: i64) -> Option<&Map<String, Value>> {
        self.assets()
            .get(&index_key(asset_id, asset_type))
            .and_then(Value::as_object)
    }

    /// Persist a detected type and use it as the display name.
    pub fn set_detected_type(&mut self, asset_id: &str, asset_type: i64, detected: &str) {
        if let Some(entry) = self
            .assets_mut()
            .get_mut(&index_key(asset_id, asset_type))
            .and_then(Value::as_object_mut)
        {
            entry.insert(
                "detected_type".to_owned(),
                Value::String(detected.to_owned()),
            );
            entry.insert("type_name".to_owned(), Value::String(detected.to_owned()));
            let _ = self.schedule_index_commit();
        }
    }

    /// Display type for an asset, healing image/mesh/decal entries from their bytes.
    pub fn get_type_name_for_asset(
        &mut self,
        asset_id: &str,
        asset_type: i64,
        probe_payload: bool,
    ) -> String {
        if let Some(detected) = self
            .entry(asset_id, asset_type)
            .and_then(|entry| entry.get("detected_type"))
            .and_then(Value::as_str)
            .map(str::to_owned)
        {
            return detected;
        }
        if probe_payload && matches!(asset_type, 1 | 4 | 13) {
            if let Some(detected) = self.detect_asset_type_from_header(asset_id, asset_type) {
                self.set_detected_type(asset_id, asset_type, &detected);
                return detected;
            }
        }
        Self::asset_type_name(asset_type)
    }

    /// All indexed assets, newest `cached_at` first.
    #[must_use]
    pub fn list_assets(&self, filter: Option<&AssetFilter>) -> Vec<Map<String, Value>> {
        let mut assets: Vec<Map<String, Value>> = self
            .assets()
            .values()
            .filter_map(Value::as_object)
            .cloned()
            .collect();

        if let Some(filter) = filter {
            if !filter.type_ids.is_empty() || !filter.detected_types.is_empty() {
                assets.retain(|asset| {
                    let type_id = asset.get("type").and_then(Value::as_i64);
                    if type_id.is_some_and(|id| filter.type_ids.contains(&id)) {
                        return true;
                    }
                    asset
                        .get("detected_type")
                        .and_then(Value::as_str)
                        .is_some_and(|name| filter.detected_types.iter().any(|want| want == name))
                });
            }
        }

        for asset in &mut assets {
            if let Some(detected) = asset.get("detected_type").cloned() {
                asset.insert("type_name".to_owned(), detected);
            }
        }
        assets.sort_by(|left, right| {
            let left = left.get("cached_at").and_then(Value::as_str).unwrap_or("");
            let right = right.get("cached_at").and_then(Value::as_str).unwrap_or("");
            right.cmp(left)
        });
        assets
    }

    /// Update `cached_at` values without re-storing payloads.
    pub fn update_asset_timestamps(&mut self, timestamps: &HashMap<String, String>) {
        for (asset_key, cached_at) in timestamps {
            if let Some(entry) = self
                .assets_mut()
                .get_mut(asset_key)
                .and_then(Value::as_object_mut)
            {
                entry.insert("cached_at".to_owned(), Value::String(cached_at.clone()));
            }
        }
        let _ = self.schedule_index_commit();
    }

    /// Delete one asset's files and index entry.
    pub fn delete_asset(&mut self, asset_id: &str, asset_type: i64) -> bool {
        if self.delete_asset_files(asset_id, asset_type).is_err() {
            return false;
        }
        self.assets_mut().remove(&index_key(asset_id, asset_type));
        self.forget_memory(asset_id, asset_type);
        self.save_index().is_ok()
    }

    fn delete_asset_files(&self, asset_id: &str, asset_type: i64) -> Result<(), CacheError> {
        if let Ok(path) = self.asset_path(asset_id, asset_type) {
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        if let Ok(path) = self.raw_asset_path(asset_id, asset_type) {
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Delete many assets, writing the index once (`delete_assets_batch`).
    pub fn delete_assets_batch(&mut self, assets: &[(String, i64)]) -> (usize, usize) {
        let mut deleted = 0;
        let mut failed = 0;
        for (asset_id, asset_type) in assets {
            if self.delete_asset_files(asset_id, *asset_type).is_ok() {
                deleted += 1;
            } else {
                failed += 1;
            }
        }
        for (asset_id, asset_type) in assets {
            self.assets_mut().remove(&index_key(asset_id, *asset_type));
            self.forget_memory(asset_id, *asset_type);
        }
        if deleted > 0 {
            let _ = self.save_index();
        }
        (deleted, failed)
    }

    /// Clear the whole cache, or one asset type (`clear_cache`).
    pub fn clear_cache(&mut self, asset_type: Option<i64>) -> usize {
        let targets: Vec<(String, i64)> = self
            .assets()
            .values()
            .filter_map(Value::as_object)
            .filter(|entry| {
                asset_type.is_none() || entry.get("type").and_then(Value::as_i64) == asset_type
            })
            .filter_map(|entry| {
                let id = entry.get("id").and_then(Value::as_str)?.to_owned();
                let type_id = entry.get("type").and_then(Value::as_i64)?;
                Some((id, type_id))
            })
            .collect();
        if targets.is_empty() {
            return 0;
        }
        self.delete_assets_batch(&targets).0
    }

    /// Cache totals.
    #[must_use]
    pub fn get_cache_stats(&self) -> CacheStats {
        let assets: Vec<&Map<String, Value>> = self
            .assets()
            .values()
            .filter_map(Value::as_object)
            .collect();
        let mut types_count: BTreeMap<String, u64> = BTreeMap::new();
        let mut total_size = 0u64;
        for asset in &assets {
            total_size += asset.get("size").and_then(Value::as_u64).unwrap_or(0);
            let name = asset
                .get("type_name")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            *types_count.entry(name).or_default() += 1;
        }
        CacheStats {
            total_assets: assets.len(),
            total_size,
            types_count,
        }
    }

    /// Export formats available for an asset type (`get_available_export_formats`).
    #[must_use]
    pub fn available_export_formats(asset_type: i64) -> Vec<&'static str> {
        let mut formats: Vec<&'static str> = vec!["raw"];
        formats.push("bin");
        match asset_type {
            4 => formats.insert(0, "converted_obj"),
            3 => formats.insert(0, "converted_audio"),
            1 | 13 => formats.insert(0, "converted_png"),
            63 => {
                formats.insert(0, "slot_ktx2");
                formats.insert(0, "converted_images");
                formats.insert(0, "converted");
            }
            24 => {
                formats.insert(0, "converted_rbxmx");
                formats.insert(1, "converted_rbxmx_curve");
            }
            39 => {
                formats.insert(0, "converted_rbxmx_model");
                formats.insert(0, "converted_obj");
            }
            73 => formats.insert(0, "converted_json"),
            74 => formats.insert(0, "converted_font"),
            _ => {}
        }
        formats
    }

    /// Export formats for a cached asset, including payload-detected ones.
    #[must_use]
    pub fn available_export_formats_for_asset(
        &mut self,
        asset_id: &str,
        asset_type: i64,
    ) -> Vec<&'static str> {
        let detected = self.get_type_name_for_asset(asset_id, asset_type, true);
        let effective = match detected.as_str() {
            "Audio" => 3,
            "Image" => 1,
            "Mesh" => 4,
            _ => asset_type,
        };
        Self::available_export_formats(effective)
    }

    /// Export one asset (`export_asset`).
    ///
    /// `format` accepts the Python names (`converted`, `bin`, `raw`,
    /// `converted_png`, `converted_audio`, `converted_font`, ...). Conversions
    /// that need subsystems this port does not have return
    /// [`ExportError::UnsupportedConversion`].
    pub fn export_asset(
        &mut self,
        asset_id: &str,
        asset_type: i64,
        output_path: Option<&Path>,
        resolved_name: Option<&str>,
        format: &str,
    ) -> Result<Option<PathBuf>, ExportError> {
        let Some(data) = self.get_asset(asset_id, asset_type) else {
            return Err(ExportError::NotCached);
        };
        if let Some(output_path) = output_path {
            if let Some(parent) = output_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(output_path, &data)?;
            return Ok(Some(output_path.to_path_buf()));
        }
        let (directory, filename) =
            self.export_directory_and_filename(asset_id, asset_type, resolved_name, format);
        fs::create_dir_all(&directory)?;
        let path = self.write_export(&data, asset_id, asset_type, format, &directory, &filename)?;
        Ok(Some(path))
    }

    /// `<Exports>/<raw|bin|converted>/<Type>` plus the file stem.
    #[must_use]
    pub fn export_directory_and_filename(
        &mut self,
        asset_id: &str,
        asset_type: i64,
        resolved_name: Option<&str>,
        format: &str,
    ) -> (PathBuf, String) {
        let type_name = self.get_type_name_for_asset(asset_id, asset_type, true);
        let directory = if format.starts_with("converted") {
            self.export_dir.join("converted").join(&type_name)
        } else if format == "bin" {
            self.export_dir.join("bin").join(&type_name)
        } else {
            self.export_dir.join("raw").join(&type_name)
        };

        let hash = self
            .entry(asset_id, asset_type)
            .and_then(|entry| entry.get("hash"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut parts: Vec<String> = Vec::new();
        if self.naming.iter().any(|option| option == "name") {
            if let Some(name) = resolved_name {
                let sanitized: String = name
                    .chars()
                    .map(|character| {
                        if character.is_alphanumeric() || matches!(character, ' ' | '-' | '_') {
                            character
                        } else {
                            '_'
                        }
                    })
                    .collect();
                parts.push(sanitized.chars().take(100).collect());
            }
        }
        if self.naming.iter().any(|option| option == "id") && !asset_id.is_empty() {
            parts.push(asset_id.to_owned());
        }
        if self.naming.iter().any(|option| option == "hash") && !hash.is_empty() {
            parts.push(hash.to_owned());
        }
        if parts.is_empty() {
            parts.push(if asset_id.is_empty() {
                hash.to_owned()
            } else {
                asset_id.to_owned()
            });
        }
        let stem: String = parts.join("_").chars().take(200).collect();
        (directory, stem)
    }

    fn write_export(
        &self,
        data: &[u8],
        asset_id: &str,
        asset_type: i64,
        format: &str,
        directory: &Path,
        filename: &str,
    ) -> Result<PathBuf, ExportError> {
        let write = |extension: &str, bytes: &[u8]| -> Result<PathBuf, ExportError> {
            let path = directory.join(format!("{filename}{extension}"));
            fs::write(&path, bytes)?;
            Ok(path)
        };
        match format {
            "raw" => write(".bin", data),
            "bin" => {
                if asset_type == 63 {
                    if let Some(raw) = self.get_raw_asset(asset_id, asset_type) {
                        return write(".ktx2", &raw);
                    }
                }
                write(detect_extension(data, asset_type), data)
            }
            "converted" => {
                if data.starts_with(b"<roblox") {
                    return Err(ExportError::UnsupportedConversion(
                        "Roblox document conversion",
                    ));
                }
                if asset_type == 63 {
                    return write(".xml", &gunzip(data));
                }
                write(".bin", data)
            }
            "converted_audio" => {
                if data.starts_with(b"OggS") {
                    write(".ogg", data)
                } else if data.starts_with(b"ID3") || data.starts_with(&[0xff, 0xfb]) {
                    write(".mp3", data)
                } else {
                    write(".ogg", data)
                }
            }
            "converted_png" => {
                if is_ktx2(data) {
                    return Err(ExportError::UnsupportedConversion("KTX2 to PNG"));
                }
                write(".png", data)
            }
            "converted_json" if asset_type == 73 => write(".json", data),
            "converted_font" if asset_type == 74 => write(detect_font_extension(data), data),
            "converted_obj" => Err(ExportError::UnsupportedConversion("mesh to OBJ")),
            "converted_rbxmx_model" => {
                Err(ExportError::UnsupportedConversion("SolidModel to RBXMX"))
            }
            "converted_rbxmx" | "converted_rbxmx_curve" => {
                Err(ExportError::UnsupportedConversion("animation to RBXMX"))
            }
            "converted_images" => Err(ExportError::UnsupportedConversion(
                "TexturePack image export",
            )),
            "slot_ktx2" => Err(ExportError::UnsupportedConversion("TexturePack slots")),
            "converted_rigged_glb" => Err(ExportError::UnsupportedConversion("rigged mesh to GLB")),
            _ => write(detect_extension(data, asset_type), data),
        }
    }

    /// First index entry whose `id` equals `asset_id` (Python matches first hit).
    pub fn find_entry_mut_by_asset_id(
        &mut self,
        asset_id: &str,
    ) -> Option<&mut Map<String, Value>> {
        self.assets_mut()
            .values_mut()
            .filter_map(Value::as_object_mut)
            .find(|entry| entry.get("id").and_then(Value::as_str) == Some(asset_id))
    }

    fn assets(&self) -> &Map<String, Value> {
        self.index
            .get("assets")
            .and_then(Value::as_object)
            .expect("index always has an assets object")
    }

    fn assets_mut(&mut self) -> &mut Map<String, Value> {
        if !self.index.get("assets").is_some_and(Value::is_object) {
            self.index["assets"] = Value::Object(Map::new());
        }
        self.index
            .get_mut("assets")
            .and_then(Value::as_object_mut)
            .expect("assets was just ensured")
    }
}

impl Drop for CacheManager {
    fn drop(&mut self) {
        // Flush the debounced snapshot so a quit right after a store keeps it.
        self.index_writer.shutdown();
    }
}

/// `TypeName_id`, the index and memory-cache key (`f'{type}_{id}'`).
#[must_use]
pub fn index_key(asset_id: &str, asset_type: i64) -> String {
    format!("{asset_type}_{asset_id}")
}

/// Load or initialise `index.json`.
fn load_index(path: &Path) -> Value {
    let mut index = if path.exists() {
        read_json_file(path).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if !index.is_object() {
        index = json!({});
    }
    if !index.get("assets").is_some_and(Value::is_object) {
        index["assets"] = Value::Object(Map::new());
    }
    if index.get("version").is_none() {
        index["version"] = Value::String(INDEX_VERSION.to_owned());
    }
    index
}

/// `sha256(data).hexdigest()[:16]`.
#[must_use]
pub fn payload_hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Local naive ISO timestamp with microseconds (`datetime.isoformat()`).
#[must_use]
pub fn now_timestamp() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond()
    )
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    if !data.starts_with(&[0x1f, 0x8b]) {
        return data.to_vec();
    }
    let mut decoded = Vec::new();
    if GzDecoder::new(data).read_to_end(&mut decoded).is_ok() {
        decoded
    } else {
        data.to_vec()
    }
}

fn is_ktx2(data: &[u8]) -> bool {
    data.starts_with(b"\xabKTX 11\xbb\r\n\x1a\n") || data.starts_with(b"\xabKTX 20\xbb\r\n\x1a\n")
}

/// Python `_detect_payload_type`.
#[must_use]
pub fn detect_payload_type(data: &[u8], asset_type: i64) -> Option<String> {
    if !matches!(asset_type, 1 | 13) && is_image_data(data) {
        return Some("Image".to_owned());
    }
    if asset_type != 4 && is_mesh_data(data) {
        return Some("Mesh".to_owned());
    }
    if asset_type != 3 && is_audio_data(data) {
        return Some("Audio".to_owned());
    }
    let name = crate::asset_type_name(asset_type);
    if name.starts_with("Unknown") && is_json_data(data) {
        return Some("Json".to_owned());
    }
    None
}

fn is_image_data(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        return true;
    }
    data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"\xabKTX 11\xbb\r\n\x1a\n")
        || data.starts_with(b"\xabKTX 20\xbb\r\n\x1a\n")
}

fn is_mesh_data(data: &[u8]) -> bool {
    data.starts_with(b"version ")
}

fn is_audio_data(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    data.starts_with(b"OggS")
        || data.starts_with(b"ID3")
        || data.starts_with(&[0xff, 0xfb])
        || data.starts_with(&[0xff, 0xf3])
        || data.starts_with(&[0xff, 0xf2])
        || data.starts_with(b"fLaC")
        || (data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WAVE")
}

fn is_json_data(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let decoded = gunzip(data);
    let text = match std::str::from_utf8(&decoded) {
        Ok(text) => text,
        Err(_) => return false,
    };
    matches!(
        serde_json::from_str::<Value>(text),
        Ok(Value::Object(_)
            | Value::Array(_)
            | Value::String(_)
            | Value::Number(_)
            | Value::Bool(_))
    )
}

/// Python `_detect_extension`.
#[must_use]
pub fn detect_extension(data: &[u8], asset_type: i64) -> &'static str {
    match asset_type {
        39 => return ".bin",
        73 => return ".json",
        74 => return detect_font_extension(data),
        _ => {}
    }
    if data.starts_with(b"<roblox") {
        let binary = data.starts_with(b"<roblox!");
        return match asset_type {
            9 => {
                if binary {
                    ".rbxl"
                } else {
                    ".rbxlx"
                }
            }
            63 => ".xml",
            _ => {
                if binary {
                    ".rbxm"
                } else {
                    ".rbxmx"
                }
            }
        };
    }
    if data.len() >= 12 && data.starts_with(b"RIFF") {
        return match &data[8..12] {
            b"WAVE" => ".wav",
            b"WEBP" => ".webp",
            _ => ".bin",
        };
    }
    const PREFIXES: [(&[u8], &str); 8] = [
        (b"\x89PNG", ".png"),
        (b"\xff\xd8\xff", ".jpg"),
        (b"OggS", ".ogg"),
        (b"ID3", ".mp3"),
        (b"fLaC", ".flac"),
        (b"version ", ".mesh"),
        (b"\xabKTX", ".ktx"),
        (b"\x1f\x8b", ".gz"),
    ];
    for (signature, extension) in PREFIXES {
        if data.starts_with(signature) {
            return extension;
        }
    }
    if data.starts_with(&[0xff, 0xfb])
        || data.starts_with(&[0xff, 0xf3])
        || data.starts_with(&[0xff, 0xf2])
    {
        return ".mp3";
    }
    ".bin"
}

/// Python `_detect_font_extension`.
#[must_use]
pub fn detect_font_extension(data: &[u8]) -> &'static str {
    if data.len() >= 4 {
        match &data[..4] {
            b"\x00\x01\x00\x00" => return ".ttf",
            b"OTTO" => return ".otf",
            b"ttcf" => return ".ttc",
            _ => {}
        }
    }
    if data.starts_with(&[0x01, 0x00]) {
        return ".ttf";
    }
    ".ttf"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> (tempfile::TempDir, CacheManager) {
        let dir = tempfile::tempdir().unwrap();
        let manager =
            CacheManager::with_dirs(dir.path().join("Cache"), dir.path().join("Exports")).unwrap();
        (dir, manager)
    }

    #[test]
    fn store_writes_payload_and_index_entry() {
        let (_dir, mut manager) = manager();
        let data = b"\x89PNG\r\n\x1a\nbody";
        let metadata = json!({"url": "https://cdn/1", "content_type": "image/png"});
        assert!(manager.store_asset("42", 1, data, "https://cdn/1", Some(&metadata)));

        let entry = manager.entry("42", 1).expect("indexed");
        assert_eq!(entry["id"], "42");
        assert_eq!(entry["type"], 1);
        assert_eq!(entry["type_name"], "Image");
        assert_eq!(entry["url"], "https://cdn/1");
        assert_eq!(entry["size"], data.len());
        assert_eq!(entry["compressed"], false);
        assert_eq!(entry["hash"], payload_hash(data));
        assert_eq!(entry["hash"].as_str().unwrap().len(), 16);
        assert!(entry["cached_at"].as_str().unwrap().contains('T'));
        assert_eq!(entry["metadata"]["content_type"], "image/png");
        assert!(manager
            .asset_path("42", 1)
            .unwrap()
            .ends_with("Image/42.bin"));

        // Index is on disk and reloads identically.
        manager.flush_index().unwrap();
        let reloaded =
            CacheManager::with_dirs(manager.cache_dir.clone(), manager.export_dir.clone()).unwrap();
        assert_eq!(reloaded.entry("42", 1).unwrap()["hash"], entry["hash"]);
        assert_eq!(reloaded.index()["version"], "1.0");
    }

    #[test]
    fn large_payloads_are_gzipped_and_read_back() {
        let (_dir, mut manager) = manager();
        let data = vec![9u8; COMPRESSION_THRESHOLD + 5];
        assert!(manager.store_asset("7", 3, &data, "", None));
        assert_eq!(manager.entry("7", 3).unwrap()["compressed"], true);
        assert_eq!(manager.get_asset("7", 3), Some(data.clone()));
        assert_eq!(manager.peek_asset_bytes("7", 3, 4), Some(vec![9u8; 4]));
        assert_eq!(manager.get_asset("7", 3).as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn unknown_index_keys_survive_a_rewrite() {
        let (dir, mut manager) = manager();
        manager.store_asset("1", 1, b"x", "", None);
        manager.flush_index().unwrap();
        let mut raw: Value =
            serde_json::from_slice(&fs::read(dir.path().join("Cache/index.json")).unwrap())
                .unwrap();
        raw["assets"]["1_1"]["resolved_name"] = json!("Hat");
        raw["assets"]["1_1"]["resolved_created_at"] = json!("2020-01-01T00:00:00Z");
        fs::write(
            dir.path().join("Cache/index.json"),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();

        manager.reload_index().unwrap();
        assert!(manager.store_asset("2", 1, b"y", "", None));
        manager.flush_index().unwrap();
        assert_eq!(manager.entry("1", 1).unwrap()["resolved_name"], "Hat");
        assert_eq!(
            manager.entry("1", 1).unwrap()["resolved_created_at"],
            "2020-01-01T00:00:00Z"
        );
    }

    #[test]
    fn memory_cache_is_bounded_and_clearable() {
        let (_dir, mut manager) = manager();
        manager.set_memory_limit(2);
        for id in ["1", "2", "3"] {
            assert!(manager.store_asset(id, 1, b"png", "", None));
        }
        assert_eq!(manager.get_asset("1", 1), Some(b"png".to_vec()));
        assert_eq!(manager.get_asset("2", 1), Some(b"png".to_vec()));
        assert_eq!(manager.get_asset("3", 1), Some(b"png".to_vec()));
        assert_eq!(manager.memory.len(), 2);
        assert_eq!(manager.clear_memory_cache(), 2);
        assert!(manager.memory.is_empty());
    }

    #[test]
    fn memory_cache_evicts_in_python_insertion_order() {
        let (_dir, mut manager) = manager();
        manager.set_memory_limit(2);
        for id in ["1", "2", "3"] {
            manager.store_asset(id, 1, b"png", "", None);
        }
        assert_eq!(manager.get_asset("1", 1), Some(b"png".to_vec()));
        assert_eq!(manager.get_asset("2", 1), Some(b"png".to_vec()));
        // Python's dict cache does not refresh a hit, so reading 1 again still
        // leaves it as the eviction candidate when 3 is inserted.
        assert_eq!(manager.get_asset("1", 1), Some(b"png".to_vec()));
        assert_eq!(manager.get_asset("3", 1), Some(b"png".to_vec()));
        assert_eq!(manager.memory.len(), 2);
        assert!(manager.memory.contains_key("1_2"));
        assert!(manager.memory.contains_key("1_3"));
        assert!(!manager.memory.contains_key("1_1"));
    }

    #[test]
    fn storing_an_asset_invalidates_its_memory_entry() {
        let (_dir, mut manager) = manager();
        manager.store_asset("8", 1, b"old", "", None);
        assert_eq!(manager.get_asset("8", 1), Some(b"old".to_vec()));
        manager.store_asset("8", 1, b"new", "", None);
        assert!(!manager.memory.contains_key("1_8"));
        assert_eq!(manager.get_asset("8", 1), Some(b"new".to_vec()));
    }

    #[test]
    fn index_writes_are_debounced_and_flushed_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("Cache");
        let mut manager =
            CacheManager::with_dirs(cache_dir.clone(), dir.path().join("Exports")).unwrap();
        for id in ["1", "2", "3", "4", "5"] {
            assert!(manager.store_asset(id, 1, b"png", "", None));
        }
        assert!(manager.has_pending_index());
        assert_eq!(manager.index_write_count(), 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while manager.index_write_count() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!manager.has_pending_index());
        assert_eq!(manager.index_write_count(), 1, "burst coalesced");
        let on_disk: Value =
            serde_json::from_slice(&fs::read(cache_dir.join("index.json")).unwrap()).unwrap();
        assert_eq!(on_disk["assets"].as_object().unwrap().len(), 5);

        assert!(manager.store_asset("6", 1, b"png", "", None));
        drop(manager);
        let reopened = CacheManager::with_dirs(cache_dir, dir.path().join("Exports")).unwrap();
        assert!(
            reopened.entry("6", 1).is_some(),
            "drop flushed the last store"
        );
    }

    #[test]
    fn texturepack_slots_store_archive_and_delete() {
        let (_dir, mut manager) = manager();
        manager.store_asset("631", 63, b"<roblox x", "", None);
        manager.flush_index().unwrap();
        assert!(manager
            .texturepack_slot_dir()
            .unwrap()
            .ends_with("TexturePack/slots"));

        let small = texturepack_slots::ktx2_fixture(256, 256, 9, Some(0));
        let large = texturepack_slots::ktx2_fixture(1024, 1024, 11, Some(1));
        let first = manager.store_texturepack_slot("631", 1, 0, &small).unwrap();
        assert!(matches!(
            first,
            SlotStoreOutcome::Stored {
                canonical: texturepack_slots::CanonicalUpdate::Created,
                ..
            }
        ));
        let second = manager.store_texturepack_slot("631", 1, 1, &large).unwrap();
        assert!(matches!(
            second,
            SlotStoreOutcome::Stored {
                canonical: texturepack_slots::CanonicalUpdate::Upgraded { .. },
                ..
            }
        ));
        let canonical = manager.texturepack_slot_path("631", 1).unwrap();
        assert_eq!(fs::read(&canonical).unwrap(), large);
        assert_eq!(
            manager
                .texturepack_slot_pack_paths("631", None)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            manager
                .texturepack_slot_pack_paths("631", Some(1))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(manager.entry("631", 63).unwrap()["raw_size"], large.len());
        manager.flush_index().unwrap();
        assert!(!manager.has_pending_index());

        assert_eq!(manager.delete_texturepack_slot_files("631").unwrap(), 3);
        assert!(!canonical.exists());
        assert!(manager
            .texturepack_slot_pack_paths("631", None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn detected_types_heal_entries_and_listings() {
        let (_dir, mut manager) = manager();
        assert!(manager.store_asset("5", 4, b"\x89PNG\r\n\x1a\nimage", "", None));
        assert_eq!(manager.entry("5", 4).unwrap()["detected_type"], "Image");
        assert_eq!(manager.get_type_name_for_asset("5", 4, true), "Image");
        let listed = manager.list_assets(None);
        assert_eq!(listed[0]["type_name"], "Image");

        // A Mesh-typed payload keeps its Mesh type (Python skips the probe for
        // type 4), but mesh bytes stored under another type are corrected.
        assert!(manager.store_asset("6", 10, b"version 1.0 mesh", "", None));
        assert_eq!(manager.entry("6", 10).unwrap()["detected_type"], "Mesh");
        let filter = AssetFilter {
            type_ids: vec![4],
            detected_types: vec!["Image".to_owned()],
        };
        assert_eq!(manager.list_assets(Some(&filter)).len(), 1);
        let only_images = AssetFilter {
            type_ids: Vec::new(),
            detected_types: vec!["Image".to_owned()],
        };
        let assets = manager.list_assets(Some(&only_images));
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0]["id"], "5");
    }

    #[test]
    fn unknown_types_with_json_payloads_report_json() {
        let (_dir, mut manager) = manager();
        assert!(manager.store_asset("9", 999, br#"{"a": 1}"#, "", None));
        assert_eq!(manager.entry("9", 999).unwrap()["detected_type"], "Json");
        assert_eq!(manager.get_type_name_for_asset("9", 999, false), "Json");
    }

    #[test]
    fn delete_and_clear_update_files_and_index() {
        let (_dir, mut manager) = manager();
        for (id, type_id) in [("1", 1), ("2", 1), ("3", 3)] {
            assert!(manager.store_asset(id, type_id, b"data", "", None));
        }
        assert!(manager.delete_asset("1", 1));
        assert!(manager.get_asset("1", 1).is_none());
        assert!(manager.entry("1", 1).is_none());

        assert_eq!(manager.clear_cache(Some(1)), 1);
        assert!(manager.entry("2", 1).is_none());
        assert!(manager.entry("3", 3).is_some());

        let (deleted, failed) =
            manager.delete_assets_batch(&[("3".to_owned(), 3), ("404".to_owned(), 3)]);
        assert_eq!((deleted, failed), (2, 0));
        assert_eq!(manager.get_cache_stats().total_assets, 0);
    }

    #[test]
    fn stats_and_timestamps() {
        let (_dir, mut manager) = manager();
        manager.store_asset("1", 1, b"abcd", "", None);
        manager.store_asset("2", 3, b"ef", "", None);
        let stats = manager.get_cache_stats();
        assert_eq!(stats.total_assets, 2);
        assert_eq!(stats.total_size, 6);
        assert_eq!(stats.types_count["Image"], 1);
        assert_eq!(stats.types_count["Audio"], 1);

        let mut timestamps = HashMap::new();
        timestamps.insert("1_1".to_owned(), "2001-02-03T04:05:06".to_owned());
        manager.update_asset_timestamps(&timestamps);
        assert_eq!(
            manager.entry("1", 1).unwrap()["cached_at"],
            "2001-02-03T04:05:06"
        );
        let listed = manager.list_assets(None);
        assert_eq!(listed.first().unwrap()["id"], "2");
    }

    #[test]
    fn raw_sidecar_is_stored_and_deleted() {
        let (_dir, mut manager) = manager();
        manager.store_asset("63", 63, b"<roblox!xml", "", None);
        assert!(manager.store_raw_asset("63", 63, b"ktx2"));
        assert_eq!(
            manager.get_raw_asset("63", 63).as_deref(),
            Some(b"ktx2".as_slice())
        );
        assert_eq!(manager.entry("63", 63).unwrap()["raw_size"], 4);
        assert!(manager.delete_asset("63", 63));
        assert!(manager.get_raw_asset("63", 63).is_none());
    }

    #[test]
    fn export_naming_and_extension_rules() {
        let (_dir, mut manager) = manager();
        manager.set_export_naming(vec!["name".to_owned(), "id".to_owned(), "hash".to_owned()]);
        manager.store_asset("11", 1, b"\x89PNG\r\n\x1a\nbody", "", None);
        let path = manager
            .export_asset("11", 1, None, Some("My Hat/Name"), "bin")
            .unwrap()
            .expect("exported");
        assert!(path.starts_with(manager.export_dir().join("bin").join("Image")));
        let stem = path.file_stem().unwrap().to_string_lossy();
        assert!(stem.starts_with("My Hat_Name_11_"), "{stem}");
        assert!(path.extension().unwrap() == "png");

        let raw = manager
            .export_asset("11", 1, None, None, "raw")
            .unwrap()
            .unwrap();
        assert_eq!(raw.extension().unwrap(), "bin");
        assert!(manager.export_dir().join("raw").join("Image").exists());
    }

    #[test]
    fn export_handles_audio_fonts_and_unsupported_conversions() {
        let (_dir, mut manager) = manager();
        manager.store_asset("a", 3, b"OggSdata", "", None);
        let ogg = manager
            .export_asset("a", 3, None, None, "converted_audio")
            .unwrap()
            .unwrap();
        assert_eq!(ogg.extension().unwrap(), "ogg");

        manager.store_asset("m", 3, b"ID3data", "", None);
        let mp3 = manager
            .export_asset("m", 3, None, None, "converted_audio")
            .unwrap()
            .unwrap();
        assert_eq!(mp3.extension().unwrap(), "mp3");

        manager.store_asset("f", 74, b"OTTOfont", "", None);
        let otf = manager
            .export_asset("f", 74, None, None, "converted_font")
            .unwrap()
            .unwrap();
        assert_eq!(otf.extension().unwrap(), "otf");

        manager.store_asset("k", 1, b"\xabKTX 20\xbb\r\n\x1a\nbody", "", None);
        assert!(matches!(
            manager.export_asset("k", 1, None, None, "converted_png"),
            Err(ExportError::UnsupportedConversion("KTX2 to PNG"))
        ));

        manager.store_asset("doc", 10, b"<roblox!binary", "", None);
        assert!(matches!(
            manager.export_asset("doc", 10, None, None, "converted"),
            Err(ExportError::UnsupportedConversion(
                "Roblox document conversion"
            ))
        ));

        assert!(matches!(
            manager.export_asset("missing", 1, None, None, "bin"),
            Err(ExportError::NotCached)
        ));
    }

    #[test]
    fn explicit_output_path_is_honoured() {
        let (dir, mut manager) = manager();
        manager.store_asset("1", 1, b"pngbytes", "", None);
        let target = dir.path().join("custom/out.png");
        let path = manager
            .export_asset("1", 1, Some(&target), None, "raw")
            .unwrap()
            .unwrap();
        assert_eq!(path, target);
        assert_eq!(fs::read(path).unwrap(), b"pngbytes");
    }

    #[test]
    fn extensions_follow_python_signatures() {
        assert_eq!(detect_extension(b"\x89PNGfff", 1), ".png");
        assert_eq!(detect_extension(b"\xff\xd8\xffjpg", 1), ".jpg");
        assert_eq!(detect_extension(b"RIFFxxxxWAVEfmt", 3), ".wav");
        assert_eq!(detect_extension(b"RIFFxxxxWEBPVP8", 1), ".webp");
        assert_eq!(detect_extension(b"<roblox!x", 9), ".rbxl");
        assert_eq!(detect_extension(b"<roblox x", 9), ".rbxlx");
        assert_eq!(detect_extension(b"<roblox x", 63), ".xml");
        assert_eq!(detect_extension(b"<roblox!x", 10), ".rbxm");
        assert_eq!(detect_extension(b"<roblox x", 10), ".rbxmx");
        assert_eq!(detect_extension(b"version 1", 4), ".mesh");
        assert_eq!(detect_extension(b"abc", 39), ".bin");
        assert_eq!(detect_extension(b"{}", 73), ".json");
        assert_eq!(detect_extension(b"\x1f\x8bxx", 1), ".gz");
        assert_eq!(detect_extension(b"???", 1), ".bin");
        assert_eq!(detect_font_extension(b"ttcf"), ".ttc");
        assert_eq!(detect_font_extension(b""), ".ttf");
    }

    #[test]
    fn available_formats_match_python_order() {
        assert_eq!(
            CacheManager::available_export_formats(4),
            vec!["converted_obj", "raw", "bin"]
        );
        assert_eq!(
            CacheManager::available_export_formats(1),
            vec!["converted_png", "raw", "bin"]
        );
        assert_eq!(
            CacheManager::available_export_formats(24),
            vec!["converted_rbxmx", "converted_rbxmx_curve", "raw", "bin"]
        );
        assert_eq!(
            CacheManager::available_export_formats(63),
            vec!["converted", "converted_images", "slot_ktx2", "raw", "bin"]
        );
        assert_eq!(
            CacheManager::available_export_formats(74),
            vec!["converted_font", "raw", "bin"]
        );
    }
}
