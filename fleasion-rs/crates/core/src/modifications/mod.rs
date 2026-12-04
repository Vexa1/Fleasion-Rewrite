//! Eager file modifications into Roblox's resource directory.
//!
//! Ports `modifications/manager.py`: each entry maps a target path inside a
//! Roblox `Resources` directory to a source (local file, bundled asset, asset
//! ID or CDN URL). Files are written immediately and the original is stashed
//! under `ModOriginals/<install key>/<relative target>`, so a restore can put
//! it back (or delete the file when Fleasion created it).
//!
//! The FastFlag half of the manager (the built-in presets written to
//! `ClientAppSettings.json`) lives in [`presets`]; the built-in modification
//! catalog lives in [`builtins`].

pub mod builtins;
pub mod experiments;
pub mod fflag_static;
pub mod font_utils;
pub mod global_settings;
pub mod presets;
pub mod roblox_security;
pub mod security_scan;
pub mod stash;

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::storage::{clear_read_only, read_json_file, write_json, JsonObject};

pub use font_utils::{
    apply_custom_font, apply_custom_font_with_loader, restore_font_families, validate_font_bytes,
    FamilyManifestLoader, FontApplyReport, FontRestoreReport, CUSTOM_FONT_PATH,
};
pub use global_settings::{
    find_all_user_roblox_dirs, read_framerate_cap_from, settings_stash_path,
    write_framerate_cap_to, GlobalSettingsManager, DEFAULT_FRAMERATE_CAP, GLOBAL_SETTINGS_FILENAME,
};
pub use stash::{migrate_legacy_macos_stash, resource_stash_dir, resource_stash_key};

/// Suffix of the marker written when the target did not exist before a mod.
pub const NEW_FILE_MARKER_SUFFIX: &str = ".fleasion_new";

/// Entry status values Python persists.
pub const STATUS_PENDING: &str = "pending";
/// The modification is written into every install.
pub const STATUS_APPLIED: &str = "applied";
/// The source could not be resolved or written.
pub const STATUS_ERROR: &str = "error";

/// Source kinds Python accepts.
pub const SOURCE_LOCAL_FILE: &str = "local_file";
/// A file shipped inside the application (`bundled:empty.mp3`).
pub const SOURCE_BUNDLED: &str = "bundled";
/// A Roblox asset ID fetched through the cache scraper/proxy.
pub const SOURCE_ASSET_ID: &str = "asset_id";
/// A direct CDN URL.
pub const SOURCE_CDN_URL: &str = "cdn_url";

/// Why an entry could not be applied or restored.
#[derive(Debug)]
pub enum ModificationError {
    /// The target path is absolute, escapes the resource root or is empty.
    InvalidTargetPath(String),
    /// The source file or asset does not exist.
    MissingSource(String),
    /// The replacement needs a converter that is not ported yet.
    UnsupportedConversion(&'static str),
    /// A remote source could not be downloaded.
    Fetch(String),
    /// A file operation failed.
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying error.
        error: io::Error,
    },
    /// Persisting `modifications.json` failed.
    Save(String),
}

impl std::fmt::Display for ModificationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTargetPath(message) => write!(formatter, "{message}"),
            Self::MissingSource(message) => write!(formatter, "{message}"),
            Self::UnsupportedConversion(what) => write!(
                formatter,
                "{what} conversion is not available in the Rust port yet"
            ),
            Self::Fetch(message) => write!(formatter, "{message}"),
            Self::Io { path, error } => write!(formatter, "{}: {error}", path.display()),
            Self::Save(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for ModificationError {}

/// Supplies asset-ID bytes without coupling core to the proxy.
///
/// Python delegates this to the running cache scraper, which holds the
/// `.ROBLOSECURITY` cookie and the proxy connection. The GUI implements this
/// trait on top of the proxy's cache scraper; without one, asset-ID entries
/// report the same "proxy must be running" message Python uses.
pub trait AssetFetcher: Send + Sync {
    /// Fetch one asset's bytes.
    fn fetch_asset(&self, asset_id: &str) -> Result<Vec<u8>, String>;
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// Normalise a logical target path into a relative resource path.
///
/// Backslashes become separators (built-ins are stored Windows-style), and
/// absolute paths, drive letters and `..` are rejected.
pub fn normalise_target_path(target_path: &str) -> Result<PathBuf, ModificationError> {
    let text = target_path.trim();
    if text.is_empty() {
        return Err(ModificationError::InvalidTargetPath(
            "Target path is empty".to_owned(),
        ));
    }
    let text = text.replace('\\', "/");
    let bytes = text.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if text.starts_with('/') || has_drive {
        return Err(ModificationError::InvalidTargetPath(
            "Target path must be relative to the Roblox resources directory".to_owned(),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(ModificationError::InvalidTargetPath(
                "Target path cannot contain \"..\" segments".to_owned(),
            ));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(ModificationError::InvalidTargetPath(
            "Target path is empty".to_owned(),
        ));
    }
    Ok(parts.iter().collect())
}

/// Build a new entry object with Python's persisted field set.
#[must_use]
pub fn new_entry(
    display_name: &str,
    target_path: &str,
    source_type: Option<&str>,
    source_value: Option<&str>,
) -> JsonObject {
    let mut entry = JsonObject::new();
    entry.insert("display_name".to_owned(), json!(display_name));
    entry.insert("target_path".to_owned(), json!(target_path));
    entry.insert(
        "source_type".to_owned(),
        source_type.map_or(Value::Null, |value| json!(value)),
    );
    entry.insert(
        "source_value".to_owned(),
        source_value.map_or(Value::Null, |value| json!(value)),
    );
    entry.insert("status".to_owned(), json!(STATUS_PENDING));
    entry.insert("error_message".to_owned(), Value::Null);
    entry.insert("converted_cache_path".to_owned(), Value::Null);
    entry
}

/// Build the entry a built-in catalog row creates.
#[must_use]
pub fn builtin_entry(builtin: &builtins::BuiltinModification, display_name: &str) -> JsonObject {
    new_entry(
        display_name,
        builtin.target_path,
        builtin.bundled.map(|_| SOURCE_BUNDLED),
        builtin.bundled,
    )
}

fn entry_string<'a>(entry: &'a JsonObject, key: &str) -> &'a str {
    entry.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Return an entry's identifier.
#[must_use]
pub fn entry_id(entry: &JsonObject) -> &str {
    entry_string(entry, "id")
}

/// Return an entry's logical target path.
#[must_use]
pub fn entry_target_path(entry: &JsonObject) -> &str {
    entry_string(entry, "target_path")
}

fn replace_entry<'a>(entries: &'a mut [Value], entry_id: &str) -> Option<&'a mut JsonObject> {
    entries
        .iter_mut()
        .filter_map(Value::as_object_mut)
        .find(|entry| entry_string(entry, "id") == entry_id)
}

/// Keep the last entry per target path, preserving first-seen order.
fn normalise_loaded_data(value: Value) -> JsonObject {
    let mut data = value.as_object().cloned().unwrap_or_default();

    let entries: Vec<Value> = data
        .remove("entries")
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    let mut order: Vec<String> = Vec::new();
    let mut kept: Vec<Value> = Vec::new();
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        let key = {
            let target = entry_string(object, "target_path");
            if target.is_empty() {
                entry_string(object, "id").to_owned()
            } else {
                target.to_owned()
            }
        };
        if let Some(index) = order.iter().position(|candidate| candidate == &key) {
            kept[index] = entry;
        } else {
            order.push(key);
            kept.push(entry);
        }
    }
    data.insert("entries".to_owned(), Value::Array(kept));

    if !data.get("global_settings").is_some_and(Value::is_object) {
        data.insert("global_settings".to_owned(), json!({}));
    }
    if !data.get("fast_flags").is_some_and(Value::is_object) {
        data.insert("fast_flags".to_owned(), json!({}));
    }
    if !data
        .get("fast_flags_enabled")
        .is_some_and(Value::is_boolean)
    {
        data.insert("fast_flags_enabled".to_owned(), json!(false));
    }

    let legacy_framerate = data
        .get_mut("fast_flags")
        .and_then(Value::as_object_mut)
        .and_then(|flags| flags.remove("framerate_cap"));
    if let Some(framerate) = legacy_framerate {
        if let Some(global) = data
            .get_mut("global_settings")
            .and_then(Value::as_object_mut)
        {
            if global.get("framerate_cap").is_none_or(Value::is_null) {
                global.insert("framerate_cap".to_owned(), framerate);
            }
        }
    }
    data
}

/// Pending FastFlag/framerate changes queued while Roblox is running.
#[derive(Debug, Default)]
pub struct PendingModificationsQueue {
    fast_flags: Option<JsonObject>,
    framerate_cap: Option<i64>,
}

impl PendingModificationsQueue {
    /// Queue a FastFlag settings update.
    pub fn enqueue_fast_flags(&mut self, settings: JsonObject) {
        self.fast_flags = Some(settings);
    }

    /// Queue a framerate cap update.
    pub fn enqueue_framerate_cap(&mut self, value: i64) {
        self.framerate_cap = Some(value);
    }

    /// Whether anything is waiting.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.fast_flags.is_some() || self.framerate_cap.is_some()
    }

    /// Take and clear all pending changes.
    pub fn take(&mut self) -> (Option<JsonObject>, Option<i64>) {
        (self.fast_flags.take(), self.framerate_cap.take())
    }

    /// Drop every pending change.
    pub fn clear(&mut self) {
        self.fast_flags = None;
        self.framerate_cap = None;
    }
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Owns the modification entries, their stash and the built-in flag writer.
pub struct ModificationManager {
    config_dir: PathBuf,
    stash_dir: PathBuf,
    cache_dir: PathBuf,
    data: JsonObject,
    roblox_dirs: Vec<PathBuf>,
    permission_denied: BTreeSet<PathBuf>,
    asset_fetcher: Option<Box<dyn AssetFetcher>>,
    sequence: u64,
    counter: u64,
    /// FastFlag/framerate changes waiting for Roblox to exit.
    pub pending: PendingModificationsQueue,
}

impl std::fmt::Debug for ModificationManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ModificationManager")
            .field("config_dir", &self.config_dir)
            .field("roblox_dirs", &self.roblox_dirs)
            .field("entries", &self.entries().len())
            .finish_non_exhaustive()
    }
}

impl ModificationManager {
    /// Open the manager below a configuration directory.
    pub fn open_in(config_dir: PathBuf) -> Result<Self, ModificationError> {
        Self::open_with_dirs(config_dir, Vec::new())
    }

    /// Open the manager with the Roblox resource directories already known.
    pub fn open_with_dirs(
        config_dir: PathBuf,
        roblox_dirs: Vec<PathBuf>,
    ) -> Result<Self, ModificationError> {
        let stash_dir = config_dir.join("ModOriginals");
        let cache_dir = config_dir.join("ModCache");
        for directory in [&stash_dir, &cache_dir] {
            fs::create_dir_all(directory).map_err(|error| ModificationError::Io {
                path: directory.clone(),
                error,
            })?;
        }

        let data_path = config_dir.join("modifications.json");
        let data = read_json_file(&data_path)
            .ok()
            .map(normalise_loaded_data)
            .unwrap_or_else(|| normalise_loaded_data(json!({})));
        migrate_legacy_macos_stash(&stash_dir, &roblox_dirs);

        let mut manager = Self {
            config_dir,
            stash_dir,
            cache_dir,
            data,
            roblox_dirs,
            permission_denied: BTreeSet::new(),
            asset_fetcher: None,
            sequence: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos() as u64),
            counter: 0,
            pending: PendingModificationsQueue::default(),
        };
        if manager.migrate_target_paths() {
            manager.persist()?;
        }
        Ok(manager)
    }

    /// Attach the asset-ID source used by `asset_id` entries.
    pub fn set_asset_fetcher(&mut self, fetcher: Box<dyn AssetFetcher>) {
        self.asset_fetcher = Some(fetcher);
    }

    /// Return every entry in stored order.
    #[must_use]
    pub fn entries(&self) -> Vec<JsonObject> {
        self.data
            .get("entries")
            .and_then(Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(Value::as_object)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Read-only view of the persisted document (unknown keys included).
    #[must_use]
    pub fn data(&self) -> &JsonObject {
        &self.data
    }

    /// Replace the discovered Roblox resource directories.
    pub fn set_roblox_dirs(&mut self, roblox_dirs: Vec<PathBuf>) {
        self.roblox_dirs = roblox_dirs;
    }

    /// Resource directories currently targeted.
    #[must_use]
    pub fn roblox_dirs(&self) -> &[PathBuf] {
        &self.roblox_dirs
    }

    /// Directory holding stashed originals.
    #[must_use]
    pub fn stash_dir(&self) -> &Path {
        &self.stash_dir
    }

    /// Directory holding downloaded sources.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Protected installs seen since the last call.
    pub fn take_permission_denied_dirs(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.permission_denied)
            .into_iter()
            .collect()
    }

    fn persist(&self) -> Result<(), ModificationError> {
        write_json(
            &self.config_dir.join("modifications.json"),
            &Value::Object(self.data.clone()),
        )
        .map_err(|error| ModificationError::Save(error.to_string()))
    }

    fn migrate_target_paths(&mut self) -> bool {
        // macOS targets are already logical; this keeps the hook so a future
        // platform adapter can map stored paths the way Python's
        // `canonical_target_path` does for Sober.
        false
    }

    fn next_id(&mut self) -> String {
        self.counter = self.counter.wrapping_add(1);
        let mut hasher = Sha256::new();
        hasher.update(self.sequence.to_le_bytes());
        hasher.update(self.counter.to_le_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }

    fn entry_mut(&mut self, entry_id: &str) -> Option<&mut JsonObject> {
        self.data
            .get_mut("entries")
            .and_then(Value::as_array_mut)
            .and_then(|entries| replace_entry(entries.as_mut_slice(), entry_id))
    }

    fn find_entry(&self, entry_id: &str) -> Option<JsonObject> {
        self.entries()
            .into_iter()
            .find(|entry| entry_string(entry, "id") == entry_id)
    }

    fn set_status(&mut self, entry_id: &str, status: &str, message: Option<&str>) {
        if let Some(entry) = self.entry_mut(entry_id) {
            entry.insert("status".to_owned(), json!(status));
            entry.insert(
                "error_message".to_owned(),
                message.map_or(Value::Null, |text| json!(text)),
            );
        }
    }

    /// Add an entry and apply it immediately.
    ///
    /// An entry with the same target path is reused (Python treats that as an
    /// update) so duplicates cannot accumulate.
    pub fn add_entry(&mut self, mut entry: JsonObject) -> Result<String, ModificationError> {
        let target = entry
            .get("target_path")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        normalise_target_path(&target)?;

        if let Some(existing) = self
            .entries()
            .into_iter()
            .find(|candidate| entry_target_path(candidate) == target)
        {
            let existing_id = entry_id(&existing).to_owned();
            entry.remove("id");
            entry.remove("target_path");
            let display = entry_string(&entry, "display_name").to_owned();
            if display.is_empty() {
                entry.remove("display_name");
            }
            self.update_entry(&existing_id, std::mem::take(&mut entry))?;
            return Ok(existing_id);
        }

        let id = self.next_id();
        entry.insert("id".to_owned(), json!(id));
        entry
            .entry("status".to_owned())
            .or_insert_with(|| json!(STATUS_PENDING));
        entry
            .entry("error_message".to_owned())
            .or_insert(Value::Null);
        entry
            .entry("converted_cache_path".to_owned())
            .or_insert(Value::Null);

        if let Some(entries) = self
            .data
            .entry("entries".to_owned())
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            entries.push(Value::Object(entry));
        }
        self.persist()?;

        if let Err(error) = self.apply_entry(&id) {
            let message = error.to_string();
            self.set_status(&id, STATUS_ERROR, Some(&message));
            self.persist()?;
            return Err(error);
        }
        Ok(id)
    }

    /// Change an entry's fields, restoring the old file first.
    pub fn update_entry(
        &mut self,
        entry_id: &str,
        changes: JsonObject,
    ) -> Result<bool, ModificationError> {
        let Some(entry) = self.find_entry(entry_id) else {
            return Ok(true);
        };
        let source_type = entry.get("source_type").and_then(Value::as_str);
        if source_type.is_some() {
            self.restore_entry_object(&entry)?;
        }
        let Some(stored) = self.entry_mut(entry_id) else {
            return Ok(true);
        };
        let generation = stored
            .get("_apply_gen")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        stored.insert("_apply_gen".to_owned(), json!(generation));
        for (key, value) in changes {
            if key == "target_path" || key == "id" {
                continue;
            }
            stored.insert(key, value);
        }
        stored.insert("status".to_owned(), json!(STATUS_PENDING));
        stored.insert("error_message".to_owned(), Value::Null);
        self.persist()?;

        match self.apply_entry(entry_id) {
            Ok(()) => Ok(true),
            Err(error) => {
                self.set_status(entry_id, STATUS_ERROR, Some(&error.to_string()));
                self.persist()?;
                Err(error)
            }
        }
    }

    /// Remove an entry without restoring its original.
    pub fn remove_entry(&mut self, entry_id: &str) -> Result<bool, ModificationError> {
        let Some(entry) = self.find_entry(entry_id) else {
            return Ok(true);
        };
        self.restore_entry_object(&entry)?;
        self.drop_entry(entry_id);
        self.persist()?;
        Ok(true)
    }

    /// Restore the original file and forget the entry.
    pub fn clear_entry(&mut self, entry_id: &str) -> Result<bool, ModificationError> {
        let Some(entry) = self.find_entry(entry_id) else {
            return Ok(true);
        };
        self.restore_entry_object(&entry)?;
        self.drop_entry(entry_id);
        self.persist()?;
        Ok(true)
    }

    fn drop_entry(&mut self, entry_id: &str) {
        if let Some(entries) = self.data.get_mut("entries").and_then(Value::as_array_mut) {
            entries.retain(|value| {
                value
                    .as_object()
                    .is_some_and(|entry| entry_string(entry, "id") != entry_id)
            });
        }
    }

    /// Resolve, write and record one entry.
    pub fn apply_entry(&mut self, entry_id: &str) -> Result<(), ModificationError> {
        let Some(entry) = self.find_entry(entry_id) else {
            return Ok(());
        };
        let target = entry_target_path(&entry).to_owned();
        normalise_target_path(&target)?;
        let bytes = self.resolve_source(&entry)?;
        if target.to_ascii_lowercase().ends_with("customfont.ttf")
            || entry.get("_is_font").and_then(Value::as_bool) == Some(true)
        {
            return Err(ModificationError::UnsupportedConversion("Custom font"));
        }
        if target.to_ascii_lowercase().ends_with(".mesh") && looks_like_obj(&bytes) {
            return Err(ModificationError::UnsupportedConversion(
                "OBJ to Roblox mesh",
            ));
        }

        self.stash_and_write(&target, &bytes)?;
        self.set_status(entry_id, STATUS_APPLIED, None);
        self.persist()?;
        Ok(())
    }

    fn resolve_source(&self, entry: &JsonObject) -> Result<Vec<u8>, ModificationError> {
        let source_type = entry.get("source_type").and_then(Value::as_str);
        let source_value = entry_string(entry, "source_value");
        match source_type {
            Some(SOURCE_LOCAL_FILE) => {
                let path = PathBuf::from(source_value);
                if !path.is_file() {
                    return Err(ModificationError::MissingSource(format!(
                        "File not found: {source_value}"
                    )));
                }
                fs::read(&path).map_err(|error| ModificationError::Io { path, error })
            }
            Some(SOURCE_BUNDLED) => builtins::bundled_bytes(source_value)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| {
                    ModificationError::MissingSource(format!(
                        "Bundled file not found: {}",
                        source_value
                            .strip_prefix("bundled:")
                            .unwrap_or(source_value)
                    ))
                }),
            Some(SOURCE_ASSET_ID) => self.fetch_asset(source_value),
            Some(SOURCE_CDN_URL) => self.fetch_cdn_url(source_value),
            _ => Err(ModificationError::MissingSource(
                "Could not resolve source data".to_owned(),
            )),
        }
    }

    fn cached_source(&self, path: &Path) -> Option<Vec<u8>> {
        path.is_file().then(|| fs::read(path).ok()).flatten()
    }

    fn fetch_asset(&self, asset_id: &str) -> Result<Vec<u8>, ModificationError> {
        let cache_file = self.cache_dir.join(format!("{asset_id}.bin"));
        if let Some(bytes) = self.cached_source(&cache_file) {
            return Ok(bytes);
        }
        let fetcher = self.asset_fetcher.as_ref().ok_or_else(|| {
            ModificationError::Fetch(
                "No cache scraper available. Asset ID download requires the proxy to be running."
                    .to_owned(),
            )
        })?;
        let bytes = fetcher.fetch_asset(asset_id).map_err(|message| {
            if message.contains("403") {
                ModificationError::Fetch(
                    "Asset not found or private. Add .ROBLOSECURITY cookie.".to_owned(),
                )
            } else {
                ModificationError::Fetch(format!("Asset download failed: {message}"))
            }
        })?;
        let _ = fs::write(&cache_file, &bytes);
        Ok(bytes)
    }

    fn fetch_cdn_url(&self, url: &str) -> Result<Vec<u8>, ModificationError> {
        let mut hasher = Sha256::new();
        hasher.update(url.as_bytes());
        let digest = hasher.finalize();
        let hash: String = digest
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let extension = url_extension(url);
        let cache_file = self.cache_dir.join(format!("cdn_{hash}{extension}"));
        if let Some(bytes) = self.cached_source(&cache_file) {
            return Ok(bytes);
        }

        crate::cache::names::install_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| ModificationError::Fetch(format!("CDN download failed: {error}")))?;
        let response = client
            .get(url)
            .header("User-Agent", "Mozilla/5.0")
            .send()
            .map_err(|error| ModificationError::Fetch(format!("CDN download failed: {error}")))?;
        if !response.status().is_success() {
            return Err(ModificationError::Fetch(format!(
                "CDN download failed: HTTP {}",
                response.status()
            )));
        }
        let bytes = response
            .bytes()
            .map_err(|error| ModificationError::Fetch(format!("CDN download failed: {error}")))?
            .to_vec();
        let _ = fs::write(&cache_file, &bytes);
        Ok(bytes)
    }

    fn stash_and_write(
        &mut self,
        target_path: &str,
        bytes: &[u8],
    ) -> Result<(), ModificationError> {
        let relative = normalise_target_path(target_path)?;
        let mut failures: Vec<PathBuf> = Vec::new();
        for roblox_dir in self.roblox_dirs.clone() {
            let result = stash_and_write_for_dir(&self.stash_dir, &roblox_dir, &relative, bytes);
            if let Err(error) = result {
                self.permission_denied.insert(roblox_dir.clone());
                failures.push(roblox_dir.clone());
                if error.kind() != io::ErrorKind::PermissionDenied {
                    // Keep going for other installs but remember the failure.
                    let _ = error;
                }
            }
        }
        if failures.is_empty() {
            return Ok(());
        }
        Err(ModificationError::Io {
            path: failures[0].clone(),
            error: io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Permission denied in Roblox installation(s): {}",
                    failures
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
        })
    }

    fn restore_entry_object(&mut self, entry: &JsonObject) -> Result<(), ModificationError> {
        let target = entry_target_path(entry);
        let relative = normalise_target_path(target)?;
        for roblox_dir in self.roblox_dirs.clone() {
            restore_for_dir(&self.stash_dir, &roblox_dir, &relative);
        }
        Ok(())
    }

    /// Restore an orphaned stash that has no tracked entry.
    pub fn restore_orphaned_stash(&mut self, target_path: &str) -> Result<bool, ModificationError> {
        let relative = normalise_target_path(target_path)?;
        let mut restored = false;
        for roblox_dir in self.roblox_dirs.clone() {
            restored |= restore_for_dir(&self.stash_dir, &roblox_dir, &relative);
        }
        Ok(restored)
    }

    /// Restore every applied entry and the FastFlag file.
    pub fn restore_all(&mut self) {
        for entry in self.entries() {
            if entry_string(&entry, "status") == STATUS_APPLIED {
                let _ = self.restore_entry_object(&entry);
            }
        }
        if self.fast_flags_enabled() {
            let _ = presets::restore_client_app_settings(&self.roblox_dirs, &self.stash_dir);
        }
    }

    /// Re-apply every entry and the saved FastFlags (crash recovery).
    pub fn reapply_all(&mut self) {
        for entry in self.entries() {
            if entry.get("source_type").and_then(Value::as_str).is_some()
                && !entry_string(&entry, "source_value").is_empty()
            {
                let id = entry_id(&entry).to_owned();
                let _ = self.apply_entry(&id);
            }
        }
        if self.fast_flags_enabled() && !self.fast_flags().is_empty() {
            let settings = Value::Object(self.fast_flags());
            let roblox_dirs = self.roblox_dirs.clone();
            let outcome = presets::write_client_app_settings(
                &roblox_dirs,
                &self.stash_dir,
                settings.as_object().unwrap_or(&JsonObject::new()),
            );
            self.permission_denied.extend(outcome.failed_dirs);
        }
    }

    /// Whether the built-in FastFlag presets are enabled.
    #[must_use]
    pub fn fast_flags_enabled(&self) -> bool {
        self.data
            .get("fast_flags_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// Enable or disable the built-in presets (disabling restores the file).
    pub fn set_fast_flags_enabled(&mut self, enabled: bool) -> Result<(), ModificationError> {
        self.data
            .insert("fast_flags_enabled".to_owned(), json!(enabled));
        if !enabled {
            let _ = presets::restore_client_app_settings(&self.roblox_dirs, &self.stash_dir);
        }
        self.persist()
    }

    /// Return the saved preset settings.
    #[must_use]
    pub fn fast_flags(&self) -> JsonObject {
        self.data
            .get("fast_flags")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }

    /// Replace the saved preset settings without writing them.
    pub fn set_fast_flags(&mut self, settings: JsonObject) -> Result<(), ModificationError> {
        let mut settings = settings;
        settings.remove("framerate_cap");
        self.data
            .insert("fast_flags".to_owned(), Value::Object(settings));
        self.persist()
    }

    /// Save and write the preset settings to every install.
    pub fn write_fast_flags(&mut self, settings: JsonObject) -> Result<(), ModificationError> {
        self.set_fast_flags(settings)?;
        self.data
            .insert("fast_flags_enabled".to_owned(), json!(true));
        self.persist()?;
        let outcome = presets::write_client_app_settings(
            &self.roblox_dirs,
            &self.stash_dir,
            &self.fast_flags(),
        );
        self.permission_denied.extend(outcome.failed_dirs);
        Ok(())
    }

    /// Re-merge presets into a bootstrapper's freshly written launch file.
    #[must_use]
    pub fn reassert_macos_bootstrapper_fast_flags(&self) -> usize {
        if !self.fast_flags_enabled() || self.fast_flags().is_empty() {
            return 0;
        }
        presets::reassert_macos_bootstrapper_flags(&self.roblox_dirs, &self.fast_flags())
    }
}

/// Heuristic for a Wavefront OBJ replacement of a `.mesh` target.
#[must_use]
pub fn looks_like_obj(data: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&data[..data.len().min(512)]);
    let trimmed = head.trim_start();
    ["v ", "vn ", "#", "o ", "g "]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

fn url_extension(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or("");
    match Path::new(path).extension() {
        Some(extension) => format!(".{}", extension.to_string_lossy().to_ascii_lowercase()),
        None => ".bin".to_owned(),
    }
}

fn stash_and_write_for_dir(
    stash_dir: &Path,
    roblox_dir: &Path,
    relative: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    let dst = roblox_dir.join(relative);
    let stash = resource_stash_dir(stash_dir, roblox_dir).join(relative);
    let marker = marker_path(&stash);

    if dst.exists() && !stash.exists() {
        if let Some(parent) = stash.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&dst, &stash)?;
        let _ = fs::remove_file(&marker);
    } else if !dst.exists() && !stash.exists() && !marker.exists() {
        if let Some(parent) = stash.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&marker, b"")?;
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = clear_read_only(&dst);
    fs::write(&dst, bytes)
}

fn marker_path(stash: &Path) -> PathBuf {
    let mut name = stash.file_name().unwrap_or_default().to_os_string();
    name.push(NEW_FILE_MARKER_SUFFIX);
    stash.with_file_name(name)
}

fn restore_for_dir(stash_dir: &Path, roblox_dir: &Path, relative: &Path) -> bool {
    let dst = roblox_dir.join(relative);
    let stash = resource_stash_dir(stash_dir, roblox_dir).join(relative);
    let marker = marker_path(&stash);

    if stash.exists() {
        if let Some(parent) = dst.parent() {
            if fs::create_dir_all(parent).is_err() {
                return false;
            }
        }
        let _ = clear_read_only(&dst);
        if fs::copy(&stash, &dst).is_err() {
            return false;
        }
        let _ = clear_read_only(&stash);
        let _ = fs::remove_file(&stash);
        return true;
    }
    if marker.exists() {
        let _ = fs::remove_file(&marker);
        if dst.exists() {
            let _ = clear_read_only(&dst);
            let _ = fs::remove_file(&dst);
        }
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install(dir: &Path) -> PathBuf {
        let resources = dir.join("Roblox.app/Contents/Resources");
        fs::create_dir_all(resources.join("content/sounds")).unwrap();
        resources
    }

    fn manager(dir: &Path, resources: PathBuf) -> ModificationManager {
        ModificationManager::open_with_dirs(dir.join("config"), vec![resources]).expect("manager")
    }

    #[test]
    fn target_paths_reject_escapes() {
        assert_eq!(
            normalise_target_path(r"content\sounds\oof.ogg").unwrap(),
            PathBuf::from("content/sounds/oof.ogg")
        );
        assert!(normalise_target_path("../etc/passwd").is_err());
        assert!(normalise_target_path("/content").is_err());
        assert!(normalise_target_path("C:/content").is_err());
        assert!(normalise_target_path("  ").is_err());
        assert_eq!(
            normalise_target_path("./content//head.mesh").unwrap(),
            PathBuf::from("content/head.mesh")
        );
    }

    #[test]
    fn adding_an_entry_stashes_and_writes_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        fs::write(resources.join("content/sounds/oof.ogg"), b"original").unwrap();
        let mut manager = manager(dir.path(), resources.clone());

        let id = manager
            .add_entry(new_entry(
                "Oof",
                r"content\sounds\oof.ogg",
                Some(SOURCE_BUNDLED),
                Some("bundled:empty.ogg"),
            ))
            .expect("applied");
        assert_eq!(manager.entries().len(), 1);
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            builtins::bundled_bytes("bundled:empty.ogg")
                .unwrap()
                .to_vec()
        );

        assert!(manager.clear_entry(&id).unwrap());
        assert!(manager.entries().is_empty());
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            b"original".to_vec()
        );
    }

    #[test]
    fn new_files_are_deleted_on_restore() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        let mut manager = manager(dir.path(), resources.clone());

        let target = resources.join("content/new.txt");
        fs::write(dir.path().join("source.txt"), b"hello").unwrap();
        let id = manager
            .add_entry(new_entry(
                "New file",
                r"content\new.txt",
                Some(SOURCE_LOCAL_FILE),
                Some(dir.path().join("source.txt").to_str().unwrap()),
            ))
            .expect("applied");
        assert!(target.is_file());

        manager.clear_entry(&id).unwrap();
        assert!(!target.exists());
    }

    #[test]
    fn same_target_reuses_the_entry() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        let mut manager = manager(dir.path(), resources.clone());

        let first = manager
            .add_entry(new_entry(
                "Oof",
                r"content\sounds\oof.ogg",
                Some(SOURCE_BUNDLED),
                Some("bundled:zero"),
            ))
            .unwrap();
        let second = manager
            .add_entry(new_entry(
                "Oof again",
                r"content\sounds\oof.ogg",
                Some(SOURCE_BUNDLED),
                Some("bundled:empty.ogg"),
            ))
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(manager.entries().len(), 1);
        assert_eq!(
            manager.entries()[0]
                .get("display_name")
                .and_then(Value::as_str),
            Some("Oof again")
        );
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            builtins::bundled_bytes("bundled:empty.ogg")
                .unwrap()
                .to_vec()
        );
    }

    #[test]
    fn missing_sources_and_fonts_report_errors() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        let mut manager = manager(dir.path(), resources);

        let missing = manager
            .add_entry(new_entry(
                "Missing",
                r"content\missing.bin",
                Some(SOURCE_LOCAL_FILE),
                Some("/definitely/not/here.bin"),
            ))
            .unwrap_err();
        assert!(matches!(missing, ModificationError::MissingSource(_)));

        let font = manager
            .add_entry(new_entry(
                "Font",
                r"content/fonts/CustomFont.ttf",
                Some(SOURCE_BUNDLED),
                Some("bundled:empty.mp3"),
            ))
            .unwrap_err();
        assert!(matches!(font, ModificationError::UnsupportedConversion(_)));
    }

    #[test]
    fn entries_survive_a_reopen_and_unknown_keys_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        {
            let mut manager = manager(dir.path(), resources.clone());
            manager
                .add_entry(new_entry(
                    "Oof",
                    r"content\sounds\oof.ogg",
                    Some(SOURCE_BUNDLED),
                    Some("bundled:empty.ogg"),
                ))
                .unwrap();
            manager
                .data_mut_for_test()
                .insert("future_key".to_owned(), json!(7));
            manager.persist().unwrap();
        }
        let reopened = manager(dir.path(), resources);
        assert_eq!(reopened.entries().len(), 1);
        assert_eq!(
            reopened.entries()[0].get("status").and_then(Value::as_str),
            Some(STATUS_APPLIED)
        );
        assert_eq!(reopened.data().get("future_key"), Some(&json!(7)));
    }

    #[test]
    fn reapply_and_restore_all_cover_every_entry() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        fs::write(resources.join("content/sounds/oof.ogg"), b"original").unwrap();
        let mut manager = manager(dir.path(), resources.clone());
        manager
            .add_entry(new_entry(
                "Oof",
                r"content\sounds\oof.ogg",
                Some(SOURCE_BUNDLED),
                Some("bundled:empty.ogg"),
            ))
            .unwrap();

        fs::write(resources.join("content/sounds/oof.ogg"), b"changed").unwrap();
        manager.reapply_all();
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            builtins::bundled_bytes("bundled:empty.ogg")
                .unwrap()
                .to_vec()
        );

        manager.restore_all();
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            b"original".to_vec()
        );
    }

    #[test]
    fn orphaned_stash_restores_without_an_entry() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        fs::write(resources.join("content/sounds/oof.ogg"), b"modded").unwrap();
        let mut manager = manager(dir.path(), resources.clone());

        let stash =
            resource_stash_dir(manager.stash_dir(), &resources).join("content/sounds/oof.ogg");
        fs::create_dir_all(stash.parent().unwrap()).unwrap();
        fs::write(&stash, b"original").unwrap();

        assert!(manager
            .restore_orphaned_stash(r"content\sounds\oof.ogg")
            .unwrap());
        assert_eq!(
            fs::read(resources.join("content/sounds/oof.ogg")).unwrap(),
            b"original".to_vec()
        );
    }

    #[test]
    fn fast_flag_presets_are_saved_written_and_restored() {
        let dir = tempfile::tempdir().unwrap();
        let resources = install(dir.path());
        let mut manager = manager(dir.path(), resources.clone());

        let mut settings = JsonObject::new();
        settings.insert("grey_sky".to_owned(), json!(true));
        manager.write_fast_flags(settings).unwrap();
        assert!(manager.fast_flags_enabled());
        let written =
            fs::read_to_string(resources.join("ClientSettings/ClientAppSettings.json")).unwrap();
        assert!(written.contains("FFlagDebugSkyGray"));

        manager.set_fast_flags_enabled(false).unwrap();
        assert!(!resources
            .join("ClientSettings/ClientAppSettings.json")
            .exists());
    }

    #[test]
    fn loaded_entries_are_deduplicated_by_target() {
        let data = normalise_loaded_data(json!({
            "entries": [
                {"id": "a", "target_path": "content/a.txt", "status": "applied"},
                {"id": "b", "target_path": "content/b.txt", "status": "applied"},
                {"id": "c", "target_path": "content/a.txt", "status": "applied"}
            ]
        }));
        let entries = data["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["id"], "c");
        assert_eq!(entries[1]["id"], "b");
    }

    #[test]
    fn legacy_framerate_moves_to_global_settings() {
        let data = normalise_loaded_data(json!({
            "fast_flags": {"framerate_cap": 144},
            "global_settings": {}
        }));
        assert_eq!(data["global_settings"]["framerate_cap"], 144);
        assert!(data["fast_flags"].get("framerate_cap").is_none());
    }

    #[test]
    fn pending_queue_keeps_the_last_value() {
        let mut queue = PendingModificationsQueue::default();
        assert!(!queue.has_pending());
        queue.enqueue_fast_flags(JsonObject::new());
        queue.enqueue_framerate_cap(60);
        queue.enqueue_framerate_cap(144);
        assert!(queue.has_pending());
        let (flags, framerate) = queue.take();
        assert!(flags.is_some());
        assert_eq!(framerate, Some(144));
        assert!(!queue.has_pending());
    }

    impl ModificationManager {
        fn data_mut_for_test(&mut self) -> &mut JsonObject {
            &mut self.data
        }
    }
}
