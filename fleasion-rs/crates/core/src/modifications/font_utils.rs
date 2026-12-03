//! Custom font installation and font-family manifest rewriting.
//!
//! Ports `modifications/font_utils.py` (itself a port of Fishstrap's
//! `Bootstrapper.cs`). A validated font is copied to
//! `content/fonts/CustomFont.ttf` and every `content/fonts/families/*.json`
//! manifest has its `assetId` fields pointed at
//! `rbxasset://fonts/CustomFont.ttf`.
//!
//! Originals are stashed per install under `ModOriginals/<install key>/`.
//! Manifests that did not exist in the writable overlay (packaged manifests
//! supplied by a bootstrapper for clients such as Sober) are materialised and
//! recorded in a marker file so a restore removes exactly what Fleasion
//! created, and nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::modifications::{resource_stash_dir, ModificationError};
use crate::storage::clear_read_only;

/// Recognised font magic bytes: TrueType, OpenType and font collections.
pub const FONT_HEADERS: [(&str, [u8; 4]); 3] = [
    ("ttf", [0x00, 0x01, 0x00, 0x00]),
    ("otf", [0x4f, 0x54, 0x54, 0x4f]),
    ("ttc", [0x74, 0x74, 0x63, 0x66]),
];

/// `assetId` value every family face is rewritten to.
pub const CUSTOM_FONT_PATH: &str = "rbxasset://fonts/CustomFont.ttf";

/// `content/fonts/CustomFont.ttf` below a Roblox resource root.
#[must_use]
pub fn custom_font_rel() -> PathBuf {
    Path::new("content").join("fonts").join("CustomFont.ttf")
}

/// `content/fonts/families` below a Roblox resource root.
#[must_use]
pub fn families_rel() -> PathBuf {
    Path::new("content").join("fonts").join("families")
}

/// Marker written when Fleasion created `CustomFont.ttf` itself.
#[must_use]
pub fn generated_font_marker_rel() -> PathBuf {
    Path::new("content")
        .join("fonts")
        .join(".fleasion-generated-custom-font")
}

/// Marker listing packaged manifests Fleasion materialised.
#[must_use]
pub fn generated_families_marker_rel() -> PathBuf {
    Path::new("content")
        .join("fonts")
        .join(".fleasion-generated-family-manifests.json")
}

/// Whether a byte slice starts with a recognised font header.
#[must_use]
pub fn validate_font_bytes(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let header = &data[..4];
    FONT_HEADERS
        .iter()
        .any(|(_, magic)| header == magic.as_slice())
}

/// Supplies packaged family manifests for one Roblox directory.
///
/// Used by clients such as Sober whose originals live inside an APK instead of
/// the writable resource root.
pub trait FamilyManifestLoader {
    /// Return manifest file name → raw JSON bytes.
    fn load(&self, roblox_dir: &Path) -> BTreeMap<String, Vec<u8>>;
}

/// Result of applying a custom font.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FontApplyReport {
    /// Directories visited.
    pub dirs: usize,
    /// Directories whose font file was written.
    pub fonts_written: usize,
    /// Existing manifests whose `assetId` values changed.
    pub manifests_rewritten: usize,
    /// Packaged manifests materialised from the loader.
    pub manifests_created: usize,
    /// Python-style log lines.
    pub messages: Vec<String>,
}

/// Result of removing a custom font.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FontRestoreReport {
    /// Directories visited.
    pub dirs: usize,
    /// Font files restored from a stash.
    pub fonts_restored: usize,
    /// Font files deleted because Fleasion created them.
    pub fonts_removed: usize,
    /// Family manifests restored from a stash.
    pub manifests_restored: usize,
    /// Generated manifests deleted.
    pub manifests_removed: usize,
    /// Python-style log lines.
    pub messages: Vec<String>,
}

fn io_error(path: &Path, error: io::Error) -> ModificationError {
    ModificationError::Io {
        path: path.to_path_buf(),
        error,
    }
}

fn valid_manifest_name(name: &str) -> bool {
    Path::new(name)
        .file_name()
        .is_some_and(|file_name| file_name == name)
        && name.to_lowercase().ends_with(".json")
}

fn load_generated_names(marker_path: &Path) -> BTreeSet<String> {
    let Ok(bytes) = fs::read(marker_path) else {
        return BTreeSet::new();
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return BTreeSet::new();
    };
    let Some(items) = value.as_array() else {
        return BTreeSet::new();
    };
    items
        .iter()
        .filter_map(Value::as_str)
        .filter(|name| valid_manifest_name(name))
        .map(str::to_owned)
        .collect()
}

fn save_generated_names(marker_path: &Path, names: &BTreeSet<String>) -> io::Result<()> {
    if names.is_empty() {
        match fs::remove_file(marker_path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    if let Some(parent) = marker_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let value = json!(names.iter().cloned().collect::<Vec<_>>());
    let text = serde_json::to_string_pretty(&value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    fs::write(marker_path, text)
}

fn existing_manifests(families_dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut existing = BTreeMap::new();
    let Ok(entries) = fs::read_dir(families_dir) else {
        return existing;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") {
            existing.insert(name, entry.path());
        }
    }
    existing
}

fn rewrite_manifest(family: &mut Value) -> bool {
    let Some(faces) = family.get_mut("faces").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut changed = false;
    for face in faces {
        let Some(object) = face.as_object_mut() else {
            continue;
        };
        if object.get("assetId").and_then(Value::as_str) != Some(CUSTOM_FONT_PATH) {
            object.insert(
                "assetId".to_owned(),
                Value::String(CUSTOM_FONT_PATH.to_owned()),
            );
            changed = true;
        }
    }
    changed
}

fn write_family(path: &Path, family: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = clear_read_only(path);
    let text = serde_json::to_string_pretty(family)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    fs::write(path, text)
}

/// Copy the custom font and rewrite family manifests in every Roblox dir.
pub fn apply_custom_font(
    font_data: &[u8],
    roblox_dirs: &[PathBuf],
    stash_dir: &Path,
) -> Result<FontApplyReport, ModificationError> {
    apply_custom_font_with_loader(font_data, roblox_dirs, stash_dir, None)
}

/// Apply the custom font, optionally materialising packaged manifests.
pub fn apply_custom_font_with_loader(
    font_data: &[u8],
    roblox_dirs: &[PathBuf],
    stash_dir: &Path,
    loader: Option<&dyn FamilyManifestLoader>,
) -> Result<FontApplyReport, ModificationError> {
    let mut report = FontApplyReport::default();
    for roblox_dir in roblox_dirs {
        report.dirs += 1;
        let destination_font = roblox_dir.join(custom_font_rel());
        if let Some(parent) = destination_font.parent() {
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
        }

        let install_stash = resource_stash_dir(stash_dir, roblox_dir);
        let stash_font = install_stash.join(custom_font_rel());
        let generated_font_marker = install_stash.join(generated_font_marker_rel());
        if destination_font.exists() && !stash_font.exists() && !generated_font_marker.exists() {
            if let Some(parent) = stash_font.parent() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
            fs::copy(&destination_font, &stash_font)
                .map_err(|error| io_error(&destination_font, error))?;
        } else if !destination_font.exists()
            && !stash_font.exists()
            && !generated_font_marker.exists()
        {
            if let Some(parent) = generated_font_marker.parent() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
            fs::write(&generated_font_marker, b"")
                .map_err(|error| io_error(&generated_font_marker, error))?;
        }

        let _ = clear_read_only(&destination_font);
        fs::write(&destination_font, font_data)
            .map_err(|error| io_error(&destination_font, error))?;
        report.fonts_written += 1;

        let families_dir = roblox_dir.join(families_rel());
        let marker_path = install_stash.join(generated_families_marker_rel());
        let mut generated_names = load_generated_names(&marker_path);
        let packaged = loader
            .map(|loader| loader.load(roblox_dir))
            .unwrap_or_default();
        let existing = existing_manifests(&families_dir);

        let mut candidates: BTreeSet<String> = existing.keys().cloned().collect();
        candidates.extend(packaged.keys().cloned());
        for name in candidates {
            if !valid_manifest_name(&name) {
                continue;
            }
            let json_path = existing
                .get(&name)
                .cloned()
                .unwrap_or_else(|| families_dir.join(&name));
            let generated = generated_names.contains(&name);
            let needs_write = !json_path.is_file();

            let mut family = if needs_write {
                let Some(source) = packaged.get(&name) else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<Value>(source) else {
                    continue;
                };
                if !value.is_object() {
                    continue;
                }
                generated_names.insert(name.clone());
                // Persist ownership before creating the overlay file so a
                // crash cannot strand an untracked generated manifest.
                if let Err(error) = save_generated_names(&marker_path, &generated_names) {
                    return Err(io_error(&marker_path, error));
                }
                report.manifests_created += 1;
                value
            } else {
                let stash_json = install_stash.join(families_rel()).join(&name);
                if !generated && !stash_json.exists() {
                    if let Some(parent) = stash_json.parent() {
                        fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
                    }
                    fs::copy(&json_path, &stash_json)
                        .map_err(|error| io_error(&json_path, error))?;
                }
                let Ok(bytes) = fs::read(&json_path) else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
                    continue;
                };
                if !value.is_object() {
                    continue;
                }
                value
            };

            let changed = rewrite_manifest(&mut family);
            if changed || needs_write {
                write_family(&json_path, &family).map_err(|error| io_error(&json_path, error))?;
                if !needs_write {
                    report.manifests_rewritten += 1;
                }
            }
        }

        let label = roblox_dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        report
            .messages
            .push(format!("Applied custom font in {label}"));
    }
    Ok(report)
}

/// Remove `CustomFont.ttf` and restore original family manifests.
pub fn restore_font_families(
    roblox_dirs: &[PathBuf],
    stash_dir: &Path,
) -> Result<FontRestoreReport, ModificationError> {
    let mut report = FontRestoreReport::default();
    for roblox_dir in roblox_dirs {
        report.dirs += 1;
        let destination_font = roblox_dir.join(custom_font_rel());
        let install_stash = resource_stash_dir(stash_dir, roblox_dir);
        let stash_font = install_stash.join(custom_font_rel());
        let generated_font_marker = install_stash.join(generated_font_marker_rel());
        if stash_font.exists() {
            let _ = clear_read_only(&destination_font);
            fs::copy(&stash_font, &destination_font)
                .map_err(|error| io_error(&stash_font, error))?;
            let _ = clear_read_only(&stash_font);
            let _ = fs::remove_file(&stash_font);
            report.fonts_restored += 1;
        } else if destination_font.exists() {
            let _ = clear_read_only(&destination_font);
            let _ = fs::remove_file(&destination_font);
            report.fonts_removed += 1;
        }
        let _ = fs::remove_file(&generated_font_marker);

        let families_dir = roblox_dir.join(families_rel());
        let stash_families = install_stash.join(families_rel());
        if stash_families.is_dir() {
            if let Ok(entries) = fs::read_dir(&stash_families) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(".json") {
                        continue;
                    }
                    let destination_json = families_dir.join(&name);
                    if let Some(parent) = destination_json.parent() {
                        fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
                    }
                    let _ = clear_read_only(&destination_json);
                    fs::copy(entry.path(), &destination_json)
                        .map_err(|error| io_error(&entry.path(), error))?;
                    let _ = clear_read_only(&entry.path());
                    let _ = fs::remove_file(entry.path());
                    report.manifests_restored += 1;
                }
            }
        }

        let marker_path = install_stash.join(generated_families_marker_rel());
        let generated_names = load_generated_names(&marker_path);
        for name in &generated_names {
            let destination_json = families_dir.join(name);
            if destination_json.exists() {
                let _ = clear_read_only(&destination_json);
                let _ = fs::remove_file(&destination_json);
                report.manifests_removed += 1;
            }
        }
        // Clear the marker; a missing file is fine.
        let _ = save_generated_names(&marker_path, &BTreeSet::new());

        for directory in [&families_dir, &roblox_dir.join("content").join("fonts")] {
            let _ = fs::remove_dir(directory);
        }

        let label = roblox_dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        report
            .messages
            .push(format!("Restored font families in {label}"));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    fn font_bytes() -> Vec<u8> {
        let mut data = vec![0x00, 0x01, 0x00, 0x00];
        data.extend_from_slice(&[0u8; 32]);
        data
    }

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let roblox = dir.path().join("Resources");
        let stash = dir.path().join("ModOriginals");
        fs::create_dir_all(roblox.join(families_rel())).unwrap();
        (dir, roblox, stash)
    }

    fn write_manifest(roblox: &Path, name: &str, faces: Value) {
        let path = roblox.join(families_rel()).join(name);
        fs::write(
            path,
            serde_json::to_vec(&json!({"name": "Test", "faces": faces})).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn font_magic_validation_accepts_known_headers() {
        assert!(validate_font_bytes(&font_bytes()));
        assert!(validate_font_bytes(b"OTTOdata"));
        assert!(validate_font_bytes(b"ttcfdata"));
        assert!(!validate_font_bytes(b"wOFF"));
        assert!(!validate_font_bytes(&[0, 1, 0]));
    }

    #[test]
    fn apply_stashes_and_rewrites_only_asset_ids() {
        let (_dir, roblox, stash) = setup();
        write_manifest(
            &roblox,
            "roboto.json",
            json!([{"assetId": "rbxasset://fonts/old.ttf", "weight": 400}]),
        );
        fs::write(roblox.join(custom_font_rel()), b"original font").unwrap();
        let original = fs::read(roblox.join(families_rel()).join("roboto.json")).unwrap();

        let report =
            apply_custom_font(&font_bytes(), std::slice::from_ref(&roblox), &stash).unwrap();
        assert_eq!(report.fonts_written, 1);
        assert_eq!(report.manifests_rewritten, 1);
        assert_eq!(
            fs::read(roblox.join(custom_font_rel())).unwrap(),
            font_bytes()
        );
        let rewritten: Value = serde_json::from_slice(
            &fs::read(roblox.join(families_rel()).join("roboto.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(rewritten["faces"][0]["assetId"], CUSTOM_FONT_PATH);
        assert_eq!(rewritten["faces"][0]["weight"], 400);

        let key = resource_stash_dir(&stash, &roblox);
        assert_eq!(
            fs::read(key.join(families_rel()).join("roboto.json")).unwrap(),
            original
        );
        assert!(key.join(custom_font_rel()).exists());
    }

    #[test]
    fn apply_is_idempotent_and_records_created_fonts() {
        let (_dir, roblox, stash) = setup();
        write_manifest(&roblox, "one.json", json!([{"assetId": CUSTOM_FONT_PATH}]));
        let report =
            apply_custom_font(&font_bytes(), std::slice::from_ref(&roblox), &stash).unwrap();
        assert_eq!(report.manifests_rewritten, 0);
        let key = resource_stash_dir(&stash, &roblox);
        assert!(key.join(generated_font_marker_rel()).exists());
        assert!(!key.join(custom_font_rel()).exists());

        let second =
            apply_custom_font(&font_bytes(), std::slice::from_ref(&roblox), &stash).unwrap();
        assert_eq!(second.manifests_rewritten, 0);
    }

    struct Loader(BTreeMap<String, Vec<u8>>);

    impl FamilyManifestLoader for Loader {
        fn load(&self, _roblox_dir: &Path) -> BTreeMap<String, Vec<u8>> {
            self.0.clone()
        }
    }

    #[test]
    fn packaged_manifests_are_materialised_and_removed_on_restore() {
        let (_dir, roblox, stash) = setup();
        let loader = Loader(BTreeMap::from([(
            "packaged.json".to_owned(),
            serde_json::to_vec(&json!({"faces": [{"assetId": "apk://font.ttf"}]})).unwrap(),
        )]));
        let report = apply_custom_font_with_loader(
            &font_bytes(),
            std::slice::from_ref(&roblox),
            &stash,
            Some(&loader),
        )
        .unwrap();
        assert_eq!(report.manifests_created, 1);
        let created = roblox.join(families_rel()).join("packaged.json");
        assert!(created.exists());
        let value: Value = serde_json::from_slice(&fs::read(&created).unwrap()).unwrap();
        assert_eq!(value["faces"][0]["assetId"], CUSTOM_FONT_PATH);

        let key = resource_stash_dir(&stash, &roblox);
        let marker: Value =
            serde_json::from_slice(&fs::read(key.join(generated_families_marker_rel())).unwrap())
                .unwrap();
        assert_eq!(marker, json!(["packaged.json"]));

        let restored = restore_font_families(std::slice::from_ref(&roblox), &stash).unwrap();
        assert_eq!(restored.manifests_removed, 1);
        assert!(!created.exists());
        assert!(!key.join(generated_families_marker_rel()).exists());
    }

    #[test]
    fn restore_puts_originals_back_and_deletes_generated_files() {
        let (_dir, roblox, stash) = setup();
        write_manifest(
            &roblox,
            "kept.json",
            json!([{"assetId": "rbxasset://fonts/original.ttf"}]),
        );
        fs::write(roblox.join(custom_font_rel()), b"original font").unwrap();
        let original = fs::read(roblox.join(families_rel()).join("kept.json")).unwrap();
        apply_custom_font(&font_bytes(), std::slice::from_ref(&roblox), &stash).unwrap();
        assert_ne!(
            fs::read(roblox.join(families_rel()).join("kept.json")).unwrap(),
            original
        );

        let report = restore_font_families(std::slice::from_ref(&roblox), &stash).unwrap();
        assert_eq!(report.manifests_restored, 1);
        assert_eq!(report.fonts_restored, 1);
        assert_eq!(
            fs::read(roblox.join(families_rel()).join("kept.json")).unwrap(),
            original
        );

        let _ = restore_font_families(std::slice::from_ref(&roblox), &stash).unwrap();
        assert!(!roblox.join(custom_font_rel()).exists());
    }

    #[test]
    fn invalid_manifests_and_names_are_skipped() {
        let (_dir, roblox, stash) = setup();
        fs::write(
            roblox.join(families_rel()).join("broken.json"),
            b"{not json",
        )
        .unwrap();
        write_manifest(&roblox, "good.json", json!([{"assetId": "x"}]));
        let loader = Loader(BTreeMap::from([
            ("../escape.json".to_owned(), b"{}".to_vec()),
            ("broken.json".to_owned(), b"{not json".to_vec()),
        ]));
        let report = apply_custom_font_with_loader(
            &font_bytes(),
            std::slice::from_ref(&roblox),
            &stash,
            Some(&loader),
        )
        .unwrap();
        assert_eq!(report.manifests_rewritten, 1);
        assert_eq!(report.manifests_created, 0);
        assert!(!roblox.parent().unwrap().join("escape.json").exists());
    }

    #[test]
    fn read_only_files_are_made_writable_for_the_rewrite() {
        let (_dir, roblox, stash) = setup();
        write_manifest(&roblox, "ro.json", json!([{"assetId": "old"}]));
        let manifest = roblox.join(families_rel()).join("ro.json");
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o444)).unwrap();
        apply_custom_font(&font_bytes(), std::slice::from_ref(&roblox), &stash).unwrap();
        let value: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
        assert_eq!(value["faces"][0]["assetId"], CUSTOM_FONT_PATH);
    }
}
