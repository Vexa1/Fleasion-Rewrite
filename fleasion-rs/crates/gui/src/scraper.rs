//! Scraper tab: cached-asset browser with image, audio and text/JSON previews.
//!
//! The list comes from [`CacheManager::list_assets`], so it shows exactly what
//! the cache scraper stored (Python's Scraper/Cache viewer). Selecting a row
//! reads the payload through the cache manager (gzip is handled there) and
//! classifies it:
//!
//! * images (PNG/JPEG/GIF/WebP/BMP) are decoded and uploaded as an egui texture;
//! * audio (OGG/MP3/WAV/FLAC) gets play/pause/stop via rodio on macOS;
//! * JSON is pretty-printed and any other UTF-8 text is shown monospaced;
//! * everything else is summarised with its byte count.

use eframe::egui::{self, RichText, TextureHandle, TextureOptions};
use fleasion_core::CacheManager;
use serde_json::Value;

#[cfg(target_os = "macos")]
use crate::audio::AudioPreview;
use crate::theme;
use crate::viewer3d::{self, AnimationClip, ObjMesh, OrbitCamera, Playback};

/// Largest payload previewed as text/JSON.
const TEXT_PREVIEW_CAP: usize = 256 * 1024;
/// Largest image previewed (bytes); bigger images are refused to bound memory.
const IMAGE_PREVIEW_CAP: usize = 32 * 1024 * 1024;
/// Longest edge of the decoded preview texture.
const MAX_TEXTURE_EDGE: u32 = 2048;

/// One indexed cache row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRow {
    /// Asset ID as stored in the index.
    pub id: String,
    /// Numeric Roblox asset type.
    pub asset_type: i64,
    /// Display type (`Sound`, `Image`, ...).
    pub type_name: String,
    /// Payload size in bytes.
    pub size: u64,
    /// Resolved name, when the cache learned one.
    pub name: String,
    /// Source URL.
    pub url: String,
    /// ISO timestamp from the index.
    pub cached_at: String,
    /// Content hash, when the index stored one.
    pub hash: String,
    /// Creator display name.
    pub creator_name: String,
    /// Creator ID.
    pub creator_id: String,
    /// ISO timestamp of the last update.
    pub updated_at: String,
    /// ISO timestamp of creation.
    pub created_at: String,
}

impl AssetRow {
    fn from_index(entry: &serde_json::Map<String, Value>) -> Option<Self> {
        let id = match entry.get("id")? {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            _ => return None,
        };
        Some(Self {
            id,
            asset_type: entry.get("type").and_then(Value::as_i64).unwrap_or(0),
            type_name: entry
                .get("type_name")
                .or_else(|| entry.get("detected_type"))
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned(),
            size: entry.get("size").and_then(Value::as_u64).unwrap_or(0),
            name: entry
                .get("resolved_name")
                .or_else(|| entry.get("name"))
                .and_then(Value::as_str)
                .or_else(|| {
                    entry
                        .get("metadata")
                        .and_then(Value::as_object)
                        .and_then(|metadata| {
                            metadata
                                .get("resolved_name")
                                .or_else(|| metadata.get("name"))
                                .or_else(|| metadata.get("display_name"))
                                .and_then(Value::as_str)
                        })
                })
                .unwrap_or_default()
                .to_owned(),
            url: entry
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            cached_at: entry
                .get("cached_at")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            hash: entry
                .get("hash")
                .or_else(|| entry.get("sha256"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            creator_name: entry
                .get("creator_name")
                .or_else(|| entry.get("creator"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            creator_id: entry
                .get("creator_id")
                .and_then(|value| match value {
                    Value::String(text) => Some(text.clone()),
                    Value::Number(number) => Some(number.to_string()),
                    _ => None,
                })
                .or_else(|| {
                    entry.get("creator").and_then(|value| match value {
                        Value::Number(number) => Some(number.to_string()),
                        _ => None,
                    })
                })
                .unwrap_or_default(),
            updated_at: entry
                .get("updated_at")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            created_at: entry
                .get("created_at")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        })
    }

    /// Whether a search string matches this row.
    #[must_use]
    pub fn matches(&self, needle: &str) -> bool {
        let needle = needle.trim().to_ascii_lowercase();
        needle.is_empty()
            || self.id.to_ascii_lowercase().contains(&needle)
            || self.type_name.to_ascii_lowercase().contains(&needle)
            || self.name.to_ascii_lowercase().contains(&needle)
            || self.url.to_ascii_lowercase().contains(&needle)
    }

    /// What the Hash/Name column shows: the resolved name, else the hash.
    #[must_use]
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.hash
        } else {
            &self.name
        }
    }
}

/// Sniff a cached audio payload from its first bytes.
#[must_use]
pub fn audio_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"OggS") {
        return Some("OGG");
    }
    if bytes.starts_with(b"fLaC") {
        return Some("FLAC");
    }
    if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WAVE" {
        return Some("WAV");
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() > 1 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0)
    {
        return Some("MP3");
    }
    None
}

fn printable_text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    let sample: String = text.chars().take(4096).collect();
    if sample.is_empty() {
        return Some(text);
    }
    let printable = sample
        .chars()
        .filter(|character| matches!(character, '\n' | '\r' | '\t') || !character.is_control())
        .count();
    (printable as f64 / sample.chars().count() as f64 >= 0.9).then_some(text)
}

fn truncate_chars(text: &str, limit: usize) -> (String, bool) {
    if text.chars().count() <= limit {
        return (text.to_owned(), false);
    }
    (text.chars().take(limit).collect(), true)
}

/// The classified payload shown in the preview pane.
pub enum Preview {
    /// Nothing selected.
    Empty,
    /// Decoded image ready for the texture upload.
    Image {
        /// RGBA pixels.
        image: egui::ColorImage,
        /// Original width.
        width: u32,
        /// Original height.
        height: u32,
        /// Container format name.
        format: &'static str,
        /// Payload size.
        bytes: usize,
        /// Whether the texture was downscaled.
        scaled: bool,
    },
    /// Audio bytes for rodio.
    Audio {
        /// Decoded-on-play payload.
        bytes: Vec<u8>,
        /// Container format name.
        format: &'static str,
    },
    /// Pretty-printed JSON.
    Json {
        /// Formatted document.
        text: String,
        /// Whether the document was cut for display.
        truncated: bool,
    },
    /// UTF-8 text.
    Text {
        /// Payload text.
        text: String,
        /// Whether the payload was cut for display.
        truncated: bool,
    },
    /// Parsed OBJ mesh, painted in 3D.
    Mesh {
        /// Normalised mesh.
        mesh: ObjMesh,
        /// Raw payload size.
        bytes: usize,
    },
    /// Parsed animation clip, painted as an articulated rig.
    Animation {
        /// Keyframes and detected rig.
        clip: AnimationClip,
        /// Raw payload size.
        bytes: usize,
    },
    /// Unsupported binary payload.
    Binary {
        /// Payload size.
        bytes: usize,
        /// Cache type name.
        type_name: String,
    },
    /// The payload could not be read.
    Message(String),
}

impl Preview {
    /// Short label for the preview header.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Empty => "Nothing selected",
            Self::Image { .. } => "Image",
            Self::Audio { .. } => "Audio",
            Self::Mesh { .. } => "3D mesh",
            Self::Animation { .. } => "3D animation",
            Self::Json { .. } => "JSON",
            Self::Text { .. } => "Text",
            Self::Binary { .. } => "Binary",
            Self::Message(_) => "Unavailable",
        }
    }

    /// Classify cached bytes. Images are decoded here so the UI only uploads.
    #[must_use]
    pub fn classify(bytes: &[u8], type_name: &str) -> Self {
        if bytes.is_empty() {
            return Self::Message("The cached payload is empty.".to_owned());
        }
        if let Some(format) = audio_format(bytes) {
            return Self::Audio {
                bytes: bytes.to_vec(),
                format,
            };
        }

        if bytes.len() <= IMAGE_PREVIEW_CAP {
            if let Ok(decoded) = image::load_from_memory(bytes) {
                let format = image::guess_format(bytes)
                    .map(|format| format.extensions_str().first().copied().unwrap_or("image"))
                    .unwrap_or("image");
                let (width, height) = (decoded.width(), decoded.height());
                let scaled = width > MAX_TEXTURE_EDGE || height > MAX_TEXTURE_EDGE;
                let decoded = if scaled {
                    decoded.thumbnail(MAX_TEXTURE_EDGE, MAX_TEXTURE_EDGE)
                } else {
                    decoded
                };
                let rgba = decoded.to_rgba8();
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [rgba.width() as usize, rgba.height() as usize],
                    rgba.as_raw(),
                );
                return Self::Image {
                    image,
                    width,
                    height,
                    format,
                    bytes: bytes.len(),
                    scaled,
                };
            }
        }

        if bytes.len() <= IMAGE_PREVIEW_CAP {
            if viewer3d::looks_like_animation(bytes) {
                if let Some(clip) = AnimationClip::parse(bytes) {
                    return Self::Animation {
                        clip,
                        bytes: bytes.len(),
                    };
                }
            }
            if viewer3d::looks_like_obj(bytes) {
                if let Some(mesh) = ObjMesh::parse(bytes) {
                    return Self::Mesh {
                        mesh,
                        bytes: bytes.len(),
                    };
                }
            }
        }

        let trimmed = bytes
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .map_or(&bytes[..0], |start| &bytes[start..]);
        if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
            if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
                if let Ok(pretty) = serde_json::to_string_pretty(&value) {
                    let (text, truncated) = truncate_chars(&pretty, TEXT_PREVIEW_CAP);
                    return Self::Json { text, truncated };
                }
            }
        }

        if let Some(text) = printable_text(bytes) {
            let (text, truncated) = truncate_chars(text, TEXT_PREVIEW_CAP);
            return Self::Text { text, truncated };
        }

        Self::Binary {
            bytes: bytes.len(),
            type_name: type_name.to_owned(),
        }
    }
}

const ROW_HEIGHT: f32 = 32.0;
const NOT_AVAILABLE: &str = "Not available in this build";

/// What the Scraper tab asks the dashboard to do after drawing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScraperAction {
    /// Nothing.
    #[default]
    None,
    /// Show the dashboard's clear-cache confirmation.
    ClearCache,
}

/// One column of the cached-asset table, in Python's order.
struct ColumnDef {
    key: &'static str,
    label: &'static str,
    default_visible: bool,
    width: f32,
}

const COLUMNS: [ColumnDef; 9] = [
    ColumnDef {
        key: "hash_name",
        label: "Hash/Name",
        default_visible: true,
        width: 200.0,
    },
    ColumnDef {
        key: "creator",
        label: "Creator",
        default_visible: false,
        width: 140.0,
    },
    ColumnDef {
        key: "asset_id",
        label: "Asset ID",
        default_visible: true,
        width: 110.0,
    },
    ColumnDef {
        key: "type",
        label: "Type",
        default_visible: true,
        width: 120.0,
    },
    ColumnDef {
        key: "size",
        label: "Size",
        default_visible: true,
        width: 90.0,
    },
    ColumnDef {
        key: "cached_at",
        label: "Cached At",
        default_visible: true,
        width: 150.0,
    },
    ColumnDef {
        key: "updated_at",
        label: "Updated At",
        default_visible: false,
        width: 160.0,
    },
    ColumnDef {
        key: "created_at",
        label: "Created At",
        default_visible: false,
        width: 160.0,
    },
    ColumnDef {
        key: "url",
        label: "URL",
        default_visible: false,
        width: 300.0,
    },
];

/// Fields the text search can cover, with the defaults Python enables.
const SEARCH_COLUMNS: [(&str, &str, bool); 9] = [
    ("id", "Asset ID", true),
    ("type", "Type", true),
    ("name", "Name", true),
    ("creator", "Creator", true),
    ("hash", "Hash", true),
    ("cached_at", "Cached At", true),
    ("updated_at", "Updated At", false),
    ("created_at", "Created At", false),
    ("url", "URL", false),
];

/// One command chosen from a row's context menu.
enum RowMenuAction {
    /// Label and text to put on the clipboard.
    Copy(String, String),
    /// Label and export format name.
    Export(&'static str, &'static str),
    /// Delete every selected asset.
    Delete,
}

/// Whether a row belongs to one of the selected asset-type categories.
fn category_matches(filters: &std::collections::BTreeSet<&'static str>, row: &AssetRow) -> bool {
    crate::replacer::ASSET_TYPE_CATEGORIES
        .iter()
        .filter(|(name, _tokens)| filters.contains(name))
        .any(|(_name, tokens)| {
            tokens.iter().any(|token| {
                token
                    .parse::<i64>()
                    .map_or_else(|_| *token == row.type_name, |id| id == row.asset_type)
            })
        })
}

/// Whether the needle appears in one of the selected search fields.
fn row_matches_search(
    row: &AssetRow,
    needle: &str,
    columns: &std::collections::BTreeSet<&'static str>,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    columns.iter().any(|key| {
        let field = match *key {
            "id" => &row.id,
            "type" => &row.type_name,
            "name" => &row.name,
            "creator" => &row.creator_name,
            "hash" => &row.hash,
            "cached_at" => &row.cached_at,
            "updated_at" => &row.updated_at,
            "created_at" => &row.created_at,
            "url" => &row.url,
            _ => "",
        };
        field.to_ascii_lowercase().contains(needle)
    })
}

/// Format an index timestamp for the table.
fn format_timestamp(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        value.replace('T', " ").trim_end_matches('Z').to_owned()
    }
}

/// Text, monospace and weak flags for one column of a row.
fn cell_text(row: &AssetRow, key: &str) -> (String, bool, bool) {
    match key {
        "hash_name" => {
            let text = row.display_name();
            (
                if text.is_empty() {
                    "\u{2014}".to_owned()
                } else {
                    text.to_owned()
                },
                false,
                false,
            )
        }
        "creator" => (
            if row.creator_name.is_empty() {
                row.creator_id.clone()
            } else {
                row.creator_name.clone()
            },
            false,
            true,
        ),
        "asset_id" => (row.id.clone(), true, false),
        "type" => (row.type_name.clone(), false, false),
        "size" => (fleasion_proxy::traffic::format_size(row.size), true, true),
        "cached_at" => (format_timestamp(&row.cached_at), false, true),
        "updated_at" => (format_timestamp(&row.updated_at), false, true),
        "created_at" => (format_timestamp(&row.created_at), false, true),
        "url" => (row.url.clone(), true, true),
        _ => (String::new(), false, true),
    }
}

/// Compare two rows for the given column.
fn compare_rows(left: &AssetRow, right: &AssetRow, column: usize) -> std::cmp::Ordering {
    match column {
        0 => left
            .display_name()
            .to_ascii_lowercase()
            .cmp(&right.display_name().to_ascii_lowercase()),
        1 => left
            .creator_name
            .to_ascii_lowercase()
            .cmp(&right.creator_name.to_ascii_lowercase()),
        2 => match (left.id.parse::<u64>(), right.id.parse::<u64>()) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            _ => left.id.cmp(&right.id),
        },
        3 => left.type_name.cmp(&right.type_name),
        4 => left.size.cmp(&right.size),
        5 => left.cached_at.cmp(&right.cached_at),
        6 => left.updated_at.cmp(&right.updated_at),
        7 => left.created_at.cmp(&right.created_at),
        _ => left.url.cmp(&right.url),
    }
}

/// Python's row context menu.
fn row_context_menu(ui: &mut egui::Ui, row: &AssetRow, pending: &mut Option<RowMenuAction>) {
    ui.add_enabled(false, egui::Button::new("Replace"))
        .on_disabled_hover_text(NOT_AVAILABLE);
    ui.add_enabled(false, egui::Button::new("Replace with"))
        .on_disabled_hover_text(NOT_AVAILABLE);
    ui.menu_button("Export Selected", |ui| {
        for (label, format, enabled) in [
            ("Raw (original cache)", "raw", true),
            ("Binary (decompressed)", "bin", true),
            ("Converted", "converted", false),
            ("Converted PNG", "converted_png", false),
            ("Converted audio", "converted_audio", false),
        ] {
            if ui
                .add_enabled(enabled, egui::Button::new(label))
                .on_disabled_hover_text(NOT_AVAILABLE)
                .clicked()
            {
                *pending = Some(RowMenuAction::Export(label, format));
                ui.close();
            }
        }
    });
    ui.menu_button("Copy", |ui| {
        let mut items: Vec<(&str, String)> = Vec::new();
        let name = row.display_name();
        if !name.is_empty() {
            items.push(("Hash/Name", name.to_owned()));
        }
        items.push(("Asset ID", row.id.clone()));
        if !row.url.is_empty() {
            items.push(("URL", row.url.clone()));
        }
        if !row.creator_name.is_empty() {
            items.push(("Creator Name", row.creator_name.clone()));
        }
        if !row.creator_id.is_empty() {
            items.push(("Creator ID", row.creator_id.clone()));
        }
        for (label, text) in items {
            if ui.button(label).clicked() {
                *pending = Some(RowMenuAction::Copy(label.to_owned(), text));
                ui.close();
            }
        }
        ui.add_enabled(false, egui::Button::new("Converted Data"))
            .on_disabled_hover_text(NOT_AVAILABLE);
    });
    ui.add_enabled(false, egui::Button::new("Open Creator"))
        .on_disabled_hover_text(NOT_AVAILABLE);
    ui.add_enabled(false, egui::Button::new("Export as Game Dump"))
        .on_disabled_hover_text(NOT_AVAILABLE);
    ui.separator();
    if ui.button("Delete Selected").clicked() {
        *pending = Some(RowMenuAction::Delete);
        ui.close();
    }
}

/// Scraper tab state.
pub struct ScraperState {
    manager: CacheManager,
    assets: Vec<AssetRow>,
    search: String,
    selection: std::collections::BTreeSet<usize>,
    column_visibility: std::collections::BTreeMap<&'static str, bool>,
    type_filters: std::collections::BTreeSet<&'static str>,
    search_columns: std::collections::BTreeSet<&'static str>,
    sort_column: usize,
    sort_ascending: bool,
    view: Vec<usize>,
    view_dirty: bool,
    stats: (usize, u64),
    columns_open: bool,
    confirm_delete_db: bool,
    ui_copy: Option<String>,
    exported: Option<std::path::PathBuf>,
    preview: Preview,
    texture: Option<TextureHandle>,
    camera: OrbitCamera,
    playback: Playback,
    notice: Option<String>,
    #[cfg(target_os = "macos")]
    audio: Option<AudioPreview>,
    audio_error: Option<String>,
}

impl ScraperState {
    /// Open the user's asset cache.
    pub fn open() -> Result<Self, String> {
        let manager = CacheManager::new().map_err(|error| error.to_string())?;
        Ok(Self::with_manager(manager))
    }

    /// Open an explicit cache/export directory pair (tests).
    pub fn open_in(
        cache_dir: std::path::PathBuf,
        export_dir: std::path::PathBuf,
    ) -> Result<Self, String> {
        let manager =
            CacheManager::with_dirs(cache_dir, export_dir).map_err(|error| error.to_string())?;
        Ok(Self::with_manager(manager))
    }

    fn with_manager(manager: CacheManager) -> Self {
        let mut state = Self {
            manager,
            assets: Vec::new(),
            search: String::new(),
            selection: std::collections::BTreeSet::new(),
            column_visibility: COLUMNS
                .iter()
                .map(|column| (column.key, column.default_visible))
                .collect(),
            type_filters: std::collections::BTreeSet::new(),
            search_columns: SEARCH_COLUMNS
                .iter()
                .filter(|(_key, _label, default)| *default)
                .map(|(key, _label, _default)| *key)
                .collect(),
            sort_column: 5,
            sort_ascending: false,
            view: Vec::new(),
            view_dirty: true,
            stats: (0, 0),
            columns_open: false,
            confirm_delete_db: false,
            ui_copy: None,
            exported: None,
            preview: Preview::Empty,
            texture: None,
            camera: OrbitCamera::default(),
            playback: Playback::default(),
            notice: None,
            #[cfg(target_os = "macos")]
            audio: None,
            audio_error: None,
        };
        state.refresh();
        state
    }

    /// Delete every cached asset and refresh the list.
    pub fn clear_cache(&mut self) -> usize {
        #[cfg(target_os = "macos")]
        if let Some(audio) = self.audio.as_mut() {
            audio.stop();
        }
        let removed = self.manager.clear_cache(None);
        self.clear_preview();
        self.refresh();
        removed
    }

    /// Re-read the cache index.
    pub fn refresh(&mut self) {
        let keys: Vec<(String, i64)> = self
            .selection
            .iter()
            .filter_map(|index| self.assets.get(*index))
            .map(|row| (row.id.clone(), row.asset_type))
            .collect();
        self.assets = self
            .manager
            .list_assets(None)
            .iter()
            .filter_map(AssetRow::from_index)
            .collect();
        self.selection = keys
            .iter()
            .filter_map(|(id, asset_type)| {
                self.assets
                    .iter()
                    .position(|row| row.id == *id && row.asset_type == *asset_type)
            })
            .collect();
        if self.selection.is_empty() {
            self.clear_preview();
        }
        let stats = self.manager.get_cache_stats();
        self.stats = (stats.total_assets, stats.total_size);
        self.view_dirty = true;
        self.notice = None;
    }

    /// Drop the preview and every selected row.
    fn clear_preview(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(audio) = self.audio.as_mut() {
            audio.stop();
        }
        self.selection.clear();
        self.preview = Preview::Empty;
        self.texture = None;
        self.notice = None;
    }

    fn select(&mut self, index: usize, ctx: &egui::Context) {
        let Some(row) = self.assets.get(index).cloned() else {
            return;
        };
        self.texture = None;
        self.notice = None;
        self.audio_error = None;
        #[cfg(target_os = "macos")]
        if let Some(audio) = self.audio.as_mut() {
            audio.stop();
        }

        match self.manager.get_asset(&row.id, row.asset_type) {
            Some(bytes) => {
                self.preview = Preview::classify(&bytes, &row.type_name);
                match &self.preview {
                    Preview::Mesh { .. } => self.camera.reset(),
                    Preview::Animation { .. } => {
                        self.camera.reset();
                        self.playback.restart();
                    }
                    _ => {}
                }
                if let Preview::Image { image, .. } = &self.preview {
                    self.texture = Some(ctx.load_texture(
                        format!("cache-preview-{}-{}", row.id, row.asset_type),
                        image.clone(),
                        TextureOptions::LINEAR,
                    ));
                }
            }
            None => {
                self.preview = Preview::Message(format!(
                    "Could not read cached bytes for {} ({}).",
                    row.id, row.type_name
                ));
            }
        }
    }

    /// Rebuild the filtered, sorted view of the asset index.
    fn rebuild_view(&mut self) {
        let needle = self.search.trim().to_ascii_lowercase();
        let columns = self.search_columns.clone();
        let filters = self.type_filters.clone();
        let mut view: Vec<usize> = self
            .assets
            .iter()
            .enumerate()
            .filter(|(_index, row)| filters.is_empty() || category_matches(&filters, row))
            .filter(|(_index, row)| row_matches_search(row, &needle, &columns))
            .map(|(index, _row)| index)
            .collect();
        let column = self.sort_column;
        let ascending = self.sort_ascending;
        view.sort_by(|left, right| {
            let ordering = compare_rows(&self.assets[*left], &self.assets[*right], column);
            if ascending {
                ordering
            } else {
                ordering.reverse()
            }
        });
        self.view = view;
        self.view_dirty = false;
    }

    /// Draw the Scraper tab.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> ScraperAction {
        let mut action = ScraperAction::None;
        if self.view_dirty {
            self.rebuild_view();
        }
        if let Some(text) = self.ui_copy.take() {
            ui.ctx().copy_text(text);
        }
        self.filters_ui(ui);
        if let Some(notice) = self.notice.clone() {
            ui.colored_label(theme::ERROR, notice);
        }
        self.footer_ui(ui, &mut action);
        if !self.selection.is_empty() {
            egui::SidePanel::right("scraper_preview_panel")
                .resizable(true)
                .default_width(400.0)
                .min_width(260.0)
                .show_inside(ui, |ui| self.preview_pane(ui));
        }
        self.table_ui(ui);
        self.columns_window(ui);
        self.confirm_delete_window(ui);
        action
    }

    fn filters_ui(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
            ui.label("Search:");
            let changed = ui
                .add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search columns")
                        .desired_width(220.0),
                )
                .changed();
            if changed {
                self.view_dirty = true;
            }

            let type_label = match self.type_filters.len() {
                0 => "Type: All Types".to_owned(),
                1 => format!(
                    "Type: {}",
                    self.type_filters.iter().next().copied().unwrap_or_default()
                ),
                count => format!("{count} Filters..."),
            };
            ui.menu_button(type_label, |ui| {
                ui.set_min_width(200.0);
                for (category, _tokens) in crate::replacer::ASSET_TYPE_CATEGORIES {
                    let mut active = self.type_filters.contains(category);
                    if ui.checkbox(&mut active, category).changed() {
                        if active {
                            self.type_filters.insert(category);
                        } else {
                            self.type_filters.remove(category);
                        }
                        self.view_dirty = true;
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("All").clicked() {
                        for (category, _tokens) in crate::replacer::ASSET_TYPE_CATEGORIES {
                            self.type_filters.insert(category);
                        }
                        self.view_dirty = true;
                    }
                    if ui.button("None").clicked() {
                        self.type_filters.clear();
                        self.view_dirty = true;
                    }
                });
            });

            let search_label = if self.search_columns.len() == SEARCH_COLUMNS.len() {
                "Search columns: All".to_owned()
            } else if self.search_columns.is_empty() {
                "Search columns: None".to_owned()
            } else if self.search_columns.len() == 1 {
                let key = self.search_columns.iter().next().copied().unwrap_or_default();
                let label = SEARCH_COLUMNS
                    .iter()
                    .find(|(column, _label, _default)| *column == key)
                    .map_or(key, |(_column, label, _default)| *label);
                format!("Search columns: {label}")
            } else {
                format!("Search columns: {} selected", self.search_columns.len())
            };
            ui.menu_button(search_label, |ui| {
                ui.set_min_width(180.0);
                for (key, label, _default) in SEARCH_COLUMNS {
                    let mut active = self.search_columns.contains(key);
                    if ui.checkbox(&mut active, label).changed() {
                        if active {
                            self.search_columns.insert(key);
                        } else {
                            self.search_columns.remove(key);
                        }
                        self.view_dirty = true;
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("All").clicked() {
                        for (key, _label, _default) in SEARCH_COLUMNS {
                            self.search_columns.insert(key);
                        }
                        self.view_dirty = true;
                    }
                    if ui.button("None").clicked() {
                        self.search_columns.clear();
                        self.view_dirty = true;
                    }
                });
            });

            ui.separator();
            let mut scraper_on = true;
            ui.add_enabled(
                false,
                egui::Checkbox::new(&mut scraper_on, "Enable Cache Scraper"),
            )
            .on_disabled_hover_text(
                "Capture follows the proxy master switch in this build; stop the proxy to stop scraping.",
            );
            ui.separator();
            ui.label(format!("Total: {} assets", self.stats.0));
            ui.separator();
            ui.label(format!(
                "Size: {}",
                fleasion_proxy::traffic::format_size(self.stats.1)
            ));
        });
        });
    }

    fn footer_ui(&mut self, ui: &mut egui::Ui, action: &mut ScraperAction) {
        egui::TopBottomPanel::bottom("scraper_footer").show_inside(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Delete DB").clicked() {
                    self.confirm_delete_db = true;
                }
                if ui.button("Clear Cache…").clicked() {
                    *action = ScraperAction::ClearCache;
                }
                let has_preview = !self.selection.is_empty();
                if ui
                    .add_enabled(has_preview, egui::Button::new("Export Selected"))
                    .on_disabled_hover_text("Select an asset first")
                    .clicked()
                {
                    self.export_selected();
                }
                if ui
                    .add_enabled(has_preview, egui::Button::new("Stop Preview"))
                    .on_disabled_hover_text("Nothing is being previewed")
                    .clicked()
                {
                    self.clear_preview();
                }
                ui.add_enabled(false, egui::Button::new("Swap to RBXM View"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Open Export Folder").clicked() {
                        let path = self.manager.export_dir().to_path_buf();
                        self.open_folder(path);
                    }
                    if ui.button("Open Cache Folder").clicked() {
                        let path = self.manager.cache_dir().to_path_buf();
                        self.open_folder(path);
                    }
                    ui.add_enabled(false, egui::Button::new("Load Asset…"))
                        .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.add_enabled(false, egui::Button::new("Blacklist IDs…"))
                        .on_disabled_hover_text(NOT_AVAILABLE);
                });
            });
            ui.add_space(4.0);
        });
    }

    fn export_selected(&mut self) {
        self.apply_menu_action(RowMenuAction::Export("Raw (original cache)", "raw"));
    }

    fn open_folder(&mut self, path: std::path::PathBuf) {
        if let Err(error) = crate::integration::open_folder(&path) {
            self.notice = Some(error);
        }
    }

    fn columns_window(&mut self, ui: &mut egui::Ui) {
        if !self.columns_open {
            return;
        }
        let mut open = self.columns_open;
        egui::Window::new("Columns")
            .open(&mut open)
            .resizable(false)
            .collapsible(false)
            .show(ui.ctx(), |ui| {
                for column in &COLUMNS {
                    let mut visible = self.column_visibility[column.key];
                    if ui.checkbox(&mut visible, column.label).changed() {
                        self.column_visibility.insert(column.key, visible);
                    }
                }
            });
        self.columns_open = open;
    }

    fn table_ui(&mut self, ui: &mut egui::Ui) {
        if self.assets.is_empty() {
            theme::empty_state(
                ui,
                "No assets captured yet. Start the proxy and launch Roblox.",
            );
            return;
        }
        if self.view.is_empty() {
            theme::empty_state(
                ui,
                "No cached assets match this filter. Clear the filter or press Refresh.",
            );
            return;
        }
        let mut keys: Vec<&'static str> = Vec::new();
        let mut headers: Vec<&str> = Vec::new();
        let mut defaults: Vec<f32> = Vec::new();
        for column in &COLUMNS {
            if self.column_visibility[column.key] {
                keys.push(column.key);
                headers.push(column.label);
                defaults.push(column.width);
            }
        }
        if headers.is_empty() {
            theme::empty_state(
                ui,
                "Every column is hidden. Pick a column from the \u{25BC} menu.",
            );
            return;
        }
        let mut sort_index = keys
            .iter()
            .position(|key| *key == COLUMNS[self.sort_column].key)
            .unwrap_or(0);
        let mut ascending = self.sort_ascending;
        let mut pending: Option<RowMenuAction> = None;
        let mut clicked: Option<(usize, bool)> = None;
        let view = std::mem::take(&mut self.view);
        // Nine columns are wider than the 860pt window; the strip scrolls sideways
        // so the last columns stay readable instead of being cut off.
        egui::ScrollArea::horizontal()
            .id_salt("scraper_assets_horizontal")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let mut widths = Vec::new();
                ui.horizontal(|ui| {
                    if ui
                        .button("\u{25BC}")
                        .on_hover_text("Choose which columns are shown")
                        .clicked()
                    {
                        self.columns_open = true;
                    }
                    widths = theme::sortable_table_header(
                        ui,
                        "scraper_assets",
                        &headers,
                        &defaults,
                        &mut sort_index,
                        &mut ascending,
                    );
                });
                if sort_index < keys.len() {
                    let new_column = COLUMNS
                        .iter()
                        .position(|column| column.key == keys[sort_index])
                        .unwrap_or(0);
                    if new_column != self.sort_column || ascending != self.sort_ascending {
                        self.sort_column = new_column;
                        self.sort_ascending = ascending;
                        self.view_dirty = true;
                        self.rebuild_view();
                    }
                }

                egui::ScrollArea::vertical()
                    .id_salt("scraper_asset_rows")
                    .auto_shrink([true, false])
                    .show_rows(ui, ROW_HEIGHT, view.len(), |ui, range| {
                        for position in range {
                            let index = view[position];
                            let Some(row) = self.assets.get(index).cloned() else {
                                continue;
                            };
                            let selected = self.selection.contains(&index);
                            let mut response = theme::table_row(
                                ui,
                                &widths,
                                position % 2 == 1,
                                selected,
                                |ui, widths| {
                                    for (slot, key) in keys.iter().enumerate() {
                                        let width = widths[slot];
                                        theme::cell(ui, width, |ui| {
                                            let (text, mono, weak) = cell_text(&row, key);
                                            let mut rich = RichText::new(text);
                                            if mono {
                                                rich = rich.monospace();
                                            }
                                            if weak {
                                                rich = rich.weak();
                                            }
                                            ui.add(egui::Label::new(rich).truncate());
                                        });
                                    }
                                },
                            );
                            let tip = if row.url.is_empty() {
                                "Click to preview this asset".to_owned()
                            } else {
                                row.url.clone()
                            };
                            response = response.on_hover_text(tip);
                            response.context_menu(|ui| row_context_menu(ui, &row, &mut pending));
                            if response.clicked() {
                                let additive = ui.input(|input| {
                                    input.modifiers.command || input.modifiers.shift
                                });
                                clicked = Some((index, additive));
                            }
                        }
                    });
            });
        self.view = view;
        if let Some((index, additive)) = clicked {
            if additive {
                if !self.selection.remove(&index) {
                    self.selection.insert(index);
                }
                if let Some(only) = self.selection.iter().next().copied() {
                    self.select(only, ui.ctx());
                } else {
                    self.clear_preview();
                }
            } else {
                self.selection.clear();
                self.selection.insert(index);
                self.select(index, ui.ctx());
            }
        }
        if let Some(action) = pending {
            self.apply_menu_action(action);
        }
    }

    fn apply_menu_action(&mut self, action: RowMenuAction) {
        match action {
            RowMenuAction::Copy(_label, text) => {
                self.ui_copy = Some(text);
            }
            RowMenuAction::Delete => {
                let pairs: Vec<(String, i64)> = self
                    .selection
                    .iter()
                    .filter_map(|index| self.assets.get(*index))
                    .map(|row| (row.id.clone(), row.asset_type))
                    .collect();
                if pairs.is_empty() {
                    self.notice = Some("Please select an asset to delete.".to_owned());
                    return;
                }
                let (deleted, failed) = self.manager.delete_assets_batch(&pairs);
                self.refresh();
                self.notice = Some(if failed > 0 {
                    format!("{deleted} deleted, {failed} failed.")
                } else {
                    format!("{deleted} cached asset(s) deleted.")
                });
            }
            RowMenuAction::Export(_label, format) => {
                let Some(index) = self.selection.iter().next().copied() else {
                    self.notice = Some("Please select an asset to export.".to_owned());
                    return;
                };
                let Some(row) = self.assets.get(index).cloned() else {
                    return;
                };
                let name = if row.name.is_empty() {
                    None
                } else {
                    Some(row.name.clone())
                };
                match self.manager.export_asset(
                    &row.id,
                    row.asset_type,
                    None,
                    name.as_deref(),
                    format,
                ) {
                    Ok(Some(path)) => {
                        self.notice = None;
                        self.exported = Some(path);
                    }
                    Ok(None) => self.notice = Some("Nothing was exported.".to_owned()),
                    Err(error) => self.notice = Some(format!("Failed to export asset: {error}")),
                }
            }
        }
    }

    fn confirm_delete_window(&mut self, ui: &mut egui::Ui) {
        if !self.confirm_delete_db {
            return;
        }
        let mut open = true;
        let cache_dir = self.manager.cache_dir().display().to_string();
        egui::Window::new("Delete Database")
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .show(ui.ctx(), |ui| {
            ui.label(
                "This will delete all cached assets AND the database index.\nThis cannot be undone. Continue?",
            );
            ui.add_space(theme::SPACE);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    self.confirm_delete_db = false;
                }
                if ui
                    .add(theme::danger_button("Delete"))
                    .on_hover_text(format!("Removes every file in {cache_dir}"))
                    .clicked()
                {
                    let removed = self.clear_cache();
                    self.notice = Some(format!("{removed} cached asset(s) deleted."));
                }
            });
        });
        if !open {
            self.confirm_delete_db = false;
        }
    }

    fn preview_pane(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Preview").strong());
        if let Some(path) = self.exported.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(theme::SUCCESS, "Exported to");
                ui.label(RichText::new(path.display().to_string()).monospace().weak());
            });
            if ui.button("Open Export Folder").clicked() {
                let folder = self.manager.export_dir().to_path_buf();
                self.open_folder(folder);
            }
            ui.separator();
        }
        self.preview_ui(ui);
    }

    fn preview_ui(&mut self, ui: &mut egui::Ui) {
        let Some(index) = self.selection.iter().next().copied() else {
            ui.label(RichText::new("Select an asset to preview").weak());
            return;
        };
        let Some(row) = self.assets.get(index).cloned() else {
            ui.label(RichText::new("Select an asset to preview").weak());
            return;
        };
        egui::ScrollArea::vertical()
            .id_salt("scraper_preview_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new(&row.id).strong());
                ui.label(RichText::new(format!("{} ({})", row.type_name, row.asset_type)).weak());
                if !row.name.is_empty() {
                    ui.label(format!("Name: {}", row.name));
                }
                if !row.creator_name.is_empty() || !row.creator_id.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Creator: {} ({})",
                            row.creator_name, row.creator_id
                        ))
                        .weak(),
                    );
                }
                ui.label(fleasion_proxy::traffic::format_size(row.size));
                if !row.url.is_empty() {
                    ui.label(RichText::new(&row.url).monospace().weak());
                }
                if !row.cached_at.is_empty() {
                    ui.label(RichText::new(format!("Cached: {}", row.cached_at)).weak());
                }
                ui.separator();
                self.preview_body(ui);
            });
    }

    fn preview_body(&mut self, ui: &mut egui::Ui) {
        match &self.preview {
            Preview::Empty => {
                ui.label(RichText::new("Select an asset to preview").weak());
            }
            Preview::Message(message) => {
                ui.colored_label(theme::ERROR, message);
            }
            Preview::Image {
                width,
                height,
                format,
                bytes,
                scaled,
                ..
            } => {
                ui.label(format!(
                    "{format} · {width}×{height} · {}{}",
                    fleasion_proxy::traffic::format_size(*bytes as u64),
                    if *scaled { " · downscaled" } else { "" }
                ));
                if let Some(texture) = &self.texture {
                    let available = ui.available_width().min(760.0);
                    let scale = (available / *width as f32)
                        .min(480.0 / *height as f32)
                        .min(1.0);
                    let size = egui::vec2(*width as f32 * scale, *height as f32 * scale);
                    ui.add(egui::Image::new((texture.id(), size)));
                }
            }
            Preview::Audio { bytes, format } => {
                ui.label(format!(
                    "{format} audio · {}",
                    fleasion_proxy::traffic::format_size(bytes.len() as u64)
                ));
                let bytes = bytes.clone();
                #[cfg(target_os = "macos")]
                self.audio_controls(ui, bytes);
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = bytes;
                    ui.label("Audio playback is available in the macOS build.");
                }
            }
            Preview::Json { text, truncated } => {
                ui.label("Formatted JSON");
                if *truncated {
                    ui.label(RichText::new("Preview truncated.").weak());
                }
                show_text(ui, text);
            }
            Preview::Text { text, truncated } => {
                if *truncated {
                    ui.label(RichText::new("Preview truncated.").weak());
                }
                show_text(ui, text);
            }
            Preview::Mesh { mesh, bytes } => {
                ui.label(format!(
                    "OBJ mesh · {}",
                    fleasion_proxy::traffic::format_size(*bytes as u64)
                ));
                mesh.show(ui, &mut self.camera);
            }
            Preview::Animation { clip, bytes } => {
                ui.label(format!(
                    "Animation clip · {} · {} keyframe(s)",
                    fleasion_proxy::traffic::format_size(*bytes as u64),
                    clip.keyframes.len()
                ));
                clip.show(ui, &mut self.camera, &mut self.playback);
            }
            Preview::Binary { bytes, type_name } => {
                ui.label(format!(
                    "{type_name} payload · {} · no preview for this format.",
                    fleasion_proxy::traffic::format_size(*bytes as u64)
                ));
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn audio_controls(&mut self, ui: &mut egui::Ui, bytes: Vec<u8>) {
        if self.audio.is_none() {
            match AudioPreview::new() {
                Ok(audio) => self.audio = Some(audio),
                Err(error) => {
                    self.audio_error = Some(error);
                    return;
                }
            }
        }
        let Some(audio) = self.audio.as_mut() else {
            return;
        };
        let playing = audio.is_playing();
        let paused = audio.is_paused();
        let mut error = None;
        ui.horizontal(|ui| {
            let label = if playing {
                "Pause"
            } else if paused {
                "Resume"
            } else {
                "Play"
            };
            if ui.button(label).clicked() {
                if playing || paused {
                    audio.toggle_pause();
                } else if let Err(failure) = audio.play_bytes(bytes.clone()) {
                    error = Some(failure);
                }
            }
            if ui.button("Stop").clicked() {
                audio.stop();
            }
            if playing {
                ui.label("Playing…");
            } else if paused {
                ui.label("Paused");
            }
        });
        match error {
            Some(error) => self.audio_error = Some(error),
            None => self.audio_error = None,
        }
        if audio_error_visible(self.audio_error.as_deref()) {
            if let Some(error) = &self.audio_error {
                ui.colored_label(theme::ERROR, error);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn audio_error_visible(error: Option<&str>) -> bool {
    error.is_some_and(|message| !message.is_empty())
}

fn show_text(ui: &mut egui::Ui, text: &str) {
    egui::ScrollArea::vertical()
        .id_salt("scraper_text_preview")
        .auto_shrink([false, false])
        .max_height(520.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut text.to_owned())
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .interactive(false),
            );
        });
}

/// Text detection used by the preview classifier (exposed for tests).
#[must_use]
pub fn is_probably_text(bytes: &[u8]) -> bool {
    printable_text(bytes).is_some()
}

/// Sniff the container of an image payload, if any.
#[must_use]
pub fn image_format(bytes: &[u8]) -> Option<image::ImageFormat> {
    image::guess_format(bytes).ok()
}

/// Decode an image payload.
#[must_use]
pub fn decode_image(bytes: &[u8]) -> Option<image::DynamicImage> {
    image::load_from_memory(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn png_bytes() -> Vec<u8> {
        let image = image::RgbaImage::from_pixel(4, 3, image::Rgba([10, 20, 30, 255]));
        let mut bytes = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut bytes, image::ImageFormat::Png)
            .expect("encode png");
        bytes.into_inner()
    }

    #[test]
    fn images_decode_with_dimensions() {
        let preview = Preview::classify(&png_bytes(), "Image");
        match preview {
            Preview::Image {
                width,
                height,
                format,
                ..
            } => {
                assert_eq!((width, height), (4, 3));
                assert_eq!(format, "png");
            }
            other => panic!("expected image, got {}", other.label()),
        }
    }

    #[test]
    fn json_is_pretty_printed_and_text_is_kept() {
        match Preview::classify(br#"{"a":1,"b":[2,3]}"#, "Lua") {
            Preview::Json { text, truncated } => {
                assert!(text.contains("\"a\": 1"));
                assert!(!truncated);
            }
            other => panic!("expected json, got {}", other.label()),
        }
        match Preview::classify(b"hello cache", "Text") {
            Preview::Text { text, .. } => assert_eq!(text, "hello cache"),
            other => panic!("expected text, got {}", other.label()),
        }
    }

    #[test]
    fn obj_payloads_are_recognised_as_meshes() {
        let obj = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n";
        match Preview::classify(obj, "Mesh") {
            Preview::Mesh { mesh, bytes } => {
                assert_eq!(mesh.triangles.len(), 1);
                assert_eq!(bytes, obj.len());
                assert_eq!(Preview::classify(obj, "Mesh").label(), "3D mesh");
            }
            other => panic!("expected a mesh preview, got {}", other.label()),
        }
    }

    #[test]
    fn animation_xml_is_recognised_as_a_rig() {
        let xml = br#"<roblox version="4"><Item class="KeyframeSequence">
<Item class="Keyframe"><Properties><float name="Time">0</float></Properties>
<Item class="Pose"><Properties><string name="Name">UpperTorso</string>
<CoordinateFrame name="CFrame"><X>0</X><Y>0</Y><Z>0</Z>
<R00>1</R00><R01>0</R01><R02>0</R02><R10>0</R10><R11>1</R11><R12>0</R12>
<R20>0</R20><R21>0</R21><R22>1</R22></CoordinateFrame>
</Properties></Item></Item></Item></roblox>"#;
        match Preview::classify(xml, "Animation") {
            Preview::Animation { clip, .. } => {
                assert_eq!(clip.rig, crate::viewer3d::RigKind::R15);
                assert_eq!(clip.keyframes.len(), 1);
                assert_eq!(Preview::classify(xml, "Animation").label(), "3D animation");
            }
            other => panic!("expected an animation preview, got {}", other.label()),
        }
    }

    #[test]
    fn binary_payloads_are_summarised() {
        match Preview::classify(&[0, 159, 146, 150, 255, 0], "Mesh") {
            Preview::Binary { bytes, type_name } => {
                assert_eq!(bytes, 6);
                assert_eq!(type_name, "Mesh");
            }
            other => panic!("expected binary, got {}", other.label()),
        }
    }

    #[test]
    fn audio_magic_is_recognised() {
        assert_eq!(audio_format(b"OggS...."), Some("OGG"));
        assert_eq!(audio_format(b"fLaC...."), Some("FLAC"));
        assert_eq!(audio_format(b"RIFF1234WAVEfmt "), Some("WAV"));
        assert_eq!(audio_format(b"ID3\x04"), Some("MP3"));
        assert_eq!(audio_format(b"\x00\x01\x02"), None);
    }

    #[test]
    fn empty_payloads_are_reported() {
        assert_eq!(Preview::classify(b"", "Image").label(), "Unavailable");
    }

    #[test]
    fn rows_match_search_fields_and_refresh_from_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager =
            CacheManager::with_dirs(dir.path().join("cache"), dir.path().join("exports")).unwrap();
        assert!(manager.store_asset(
            "123",
            3,
            b"OggS-fake-audio",
            "https://assetdelivery.roblox.com/v1/asset?id=123",
            Some(&serde_json::json!({"resolved_name": "Boom"})),
        ));
        let mut state = ScraperState::with_manager(manager);
        assert_eq!(state.assets.len(), 1);
        let row = &state.assets[0];
        assert_eq!(row.id, "123");
        assert_eq!(row.asset_type, 3);
        assert!(row.matches("boom"));
        assert!(row.matches("assetdelivery"));
        assert!(row.matches("123"));
        assert!(!row.matches("nope"));

        state.search = "boom".to_owned();
        state.refresh();
        assert_eq!(state.assets.len(), 1);
    }

    #[test]
    fn sorting_filters_and_search_columns_follow_the_python_table() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager =
            CacheManager::with_dirs(dir.path().join("cache"), dir.path().join("exports")).unwrap();
        assert!(manager.store_asset(
            "200",
            3,
            b"OggS-fake-audio",
            "https://assetdelivery.roblox.com/v1/asset?id=200",
            Some(&serde_json::json!({"resolved_name": "Boom"})),
        ));
        assert!(manager.store_asset(
            "100",
            1,
            png_bytes().as_slice(),
            "https://assetdelivery.roblox.com/v1/asset?id=100",
            Some(&serde_json::json!({"resolved_name": "Alert"})),
        ));
        let mut state = ScraperState::with_manager(manager);
        assert_eq!(state.assets.len(), 2);
        state.view_dirty = true;
        state.rebuild_view();
        assert_eq!(state.view.len(), 2);

        state.sort_column = 0;
        state.sort_ascending = true;
        state.view_dirty = true;
        state.rebuild_view();
        assert_eq!(state.assets[state.view[0]].display_name(), "Alert");
        assert_eq!(state.assets[state.view[1]].display_name(), "Boom");

        state.sort_column = 2;
        state.sort_ascending = true;
        state.view_dirty = true;
        state.rebuild_view();
        assert_eq!(state.assets[state.view[0]].id, "100");

        let audio_category = crate::replacer::ASSET_TYPE_CATEGORIES[2].0;
        state.type_filters.insert(audio_category);
        state.view_dirty = true;
        state.rebuild_view();
        assert_eq!(state.view.len(), 1);
        assert_eq!(state.assets[state.view[0]].id, "200");

        state.type_filters.clear();
        state.search = "alert".to_owned();
        state.search_columns = ["name"].into_iter().collect();
        state.view_dirty = true;
        state.rebuild_view();
        assert_eq!(state.view.len(), 1);
        state.search_columns = ["url"].into_iter().collect();
        state.view_dirty = true;
        state.rebuild_view();
        assert!(state.view.is_empty());
    }

    #[test]
    fn format_helpers_are_cheap_and_stable() {
        assert!(is_probably_text(b"plain text\n"));
        assert!(!is_probably_text(&[0, 255, 1, 2]));
        assert!(image_format(&png_bytes()).is_some());
        assert!(decode_image(&png_bytes()).is_some());
    }
}
