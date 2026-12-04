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

/// Scraper tab state.
pub struct ScraperState {
    manager: CacheManager,
    assets: Vec<AssetRow>,
    search: String,
    selected: Option<usize>,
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
            selected: None,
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
        self.preview = Preview::Empty;
        self.texture = None;
        self.selected = None;
        self.refresh();
        removed
    }

    /// Re-read the cache index.
    pub fn refresh(&mut self) {
        let selected_key = self.selected.and_then(|index| {
            self.assets
                .get(index)
                .map(|row| (row.id.clone(), row.asset_type))
        });
        self.assets = self
            .manager
            .list_assets(None)
            .iter()
            .filter_map(AssetRow::from_index)
            .collect();
        self.selected = selected_key.and_then(|(id, asset_type)| {
            self.assets
                .iter()
                .position(|row| row.id == id && row.asset_type == asset_type)
        });
        if self.selected.is_none() {
            self.preview = Preview::Empty;
            self.texture = None;
        }
        self.notice = None;
    }

    fn select(&mut self, index: usize, ctx: &egui::Context) {
        let Some(row) = self.assets.get(index).cloned() else {
            return;
        };
        self.selected = Some(index);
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

    /// Draw the Scraper tab.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Scraper");
        ui.label(
            RichText::new(format!(
                "{} cached asset(s) in {}.",
                self.assets.len(),
                self.manager.cache_dir().display()
            ))
            .weak(),
        );
        theme::section(ui, "Captured assets", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button("Refresh")
                    .on_hover_text("Re-read the asset cache from disk")
                    .clicked()
                {
                    self.refresh();
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Filter by ID, type, name or URL")
                        .desired_width(260.0),
                );
                if ui.button("Clear filter").clicked() {
                    self.search.clear();
                }
            });
            if let Some(notice) = &self.notice {
                ui.colored_label(theme::ERROR, notice);
            }
            ui.add_space(theme::SPACE);
            self.list_ui(ui);
        });
        theme::section(ui, "Preview", |ui| self.preview_ui(ui));
    }

    fn list_ui(&mut self, ui: &mut egui::Ui) {
        let query = self.search.clone();
        let rows: Vec<(usize, AssetRow)> = self
            .assets
            .iter()
            .enumerate()
            .filter(|(_, row)| row.matches(&query))
            .map(|(index, row)| (index, row.clone()))
            .collect();
        ui.label(RichText::new(format!("{} match(es)", rows.len())).weak());
        if self.assets.is_empty() {
            theme::empty_state(
                ui,
                "No assets captured yet. Start the proxy and launch Roblox.",
            );
            return;
        }
        if rows.is_empty() {
            theme::empty_state(
                ui,
                "No cached assets match this filter. Clear the filter or press Refresh.",
            );
            return;
        }
        let selected = self.selected;
        let clicked = egui::ScrollArea::horizontal()
            .id_salt("scraper_table_scroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let widths = theme::table_header(
                    ui,
                    "scraper_assets",
                    &["Type", "ID", "Size", "Name / URL"],
                    &[110.0, 150.0, 100.0, 320.0],
                );
                let mut clicked = None;
                egui::ScrollArea::vertical()
                    .id_salt("scraper_asset_list")
                    .max_height(320.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (position, (index, row)) in rows.iter().enumerate() {
                            let response = theme::table_row(
                                ui,
                                &widths,
                                position % 2 == 1,
                                selected == Some(*index),
                                |ui, widths| {
                                    theme::cell(ui, widths[0], |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&row.type_name).monospace(),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    theme::cell(ui, widths[1], |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&row.id).monospace().weak(),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    theme::cell(ui, widths[2], |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(
                                                    fleasion_proxy::traffic::format_size(row.size),
                                                )
                                                .monospace()
                                                .weak(),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    let label = if row.name.is_empty() {
                                        row.url.as_str()
                                    } else {
                                        row.name.as_str()
                                    };
                                    theme::cell(ui, widths[3], |ui| {
                                        ui.add(egui::Label::new(RichText::new(label)).truncate());
                                    });
                                },
                            );
                            let response = response.on_hover_text(if row.url.is_empty() {
                                "Click to preview this asset"
                            } else {
                                &row.url
                            });
                            if response.clicked() {
                                clicked = Some(*index);
                            }
                        }
                    });
                clicked
            })
            .inner;
        if let Some(index) = clicked {
            self.select(index, ui.ctx());
        }
    }

    fn preview_ui(&mut self, ui: &mut egui::Ui) {
        let Some(index) = self.selected else {
            ui.label("Select a cached asset to preview it.");
            return;
        };
        let Some(row) = self.assets.get(index).cloned() else {
            ui.label("Select a cached asset to preview it.");
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(row.id.clone()).strong());
            ui.label(format!("{} ({})", row.type_name, row.asset_type));
            ui.label(fleasion_proxy::traffic::format_size(row.size));
        });
        if !row.name.is_empty() {
            ui.label(format!("Name: {}", row.name));
        }
        if !row.url.is_empty() {
            ui.label(RichText::new(&row.url).monospace().weak());
        }
        if !row.cached_at.is_empty() {
            ui.label(RichText::new(format!("Cached: {}", row.cached_at)).weak());
        }
        ui.separator();

        match &self.preview {
            Preview::Empty => {
                ui.label("No preview.");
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
    fn format_helpers_are_cheap_and_stable() {
        assert!(is_probably_text(b"plain text\n"));
        assert!(!is_probably_text(&[0, 255, 1, 2]));
        assert!(image_format(&png_bytes()).is_some());
        assert!(decode_image(&png_bytes()).is_some());
    }
}
