//! FastFlag presets and `ClientAppSettings.json` writing.
//!
//! Ports `modifications/fflag_manager.py`: the Fishstrap preset mapping, the
//! `ClientAppSettings.json` writer/restorer with its per-install stash, and the
//! macOS bootstrapper re-assert. These are the built-in flag modifications the
//! GUI configures (rendering mode, MSAA, texture quality, mesh LOD, FRM
//! quality and the standalone toggles).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::stash::resource_stash_dir;
use crate::fflags::{get_flag, set_flag, FlagSet};
use crate::storage::{clear_read_only, JsonObject};

/// Preset flag names, mirroring Fishstrap's `PresetFlags`.
pub const PRESET_FLAGS: [(&str, &str); 15] = [
    (
        "Rendering.ManualFullscreen",
        "FFlagHandleAltEnterFullscreenManually",
    ),
    ("Rendering.DisableScaling", "DFFlagDisableDPIScale"),
    ("Rendering.MSAA", "FIntDebugForceMSAASamples"),
    (
        "Rendering.FRMQualityOverride",
        "DFIntDebugFRMQualityLevelOverride",
    ),
    (
        "Rendering.Mode.DisableD3D11",
        "FFlagDebugGraphicsDisableDirect3D11",
    ),
    ("Rendering.Mode.D3D11", "FFlagDebugGraphicsPreferD3D11"),
    ("Rendering.Mode.Vulkan", "FFlagDebugGraphicsPreferVulkan"),
    ("Rendering.Mode.OpenGL", "FFlagDebugGraphicsPreferOpenGL"),
    (
        "Geometry.MeshLOD.Static",
        "DFIntCSGLevelOfDetailSwitchingDistanceStatic",
    ),
    (
        "Geometry.MeshLOD.L0",
        "DFIntCSGLevelOfDetailSwitchingDistance",
    ),
    (
        "Geometry.MeshLOD.L12",
        "DFIntCSGLevelOfDetailSwitchingDistanceL12",
    ),
    (
        "Geometry.MeshLOD.L23",
        "DFIntCSGLevelOfDetailSwitchingDistanceL23",
    ),
    (
        "Geometry.MeshLOD.L34",
        "DFIntCSGLevelOfDetailSwitchingDistanceL34",
    ),
    (
        "Rendering.TextureQuality.OverrideEnabled",
        "DFFlagTextureQualityOverrideEnabled",
    ),
    (
        "Rendering.TextureQuality.Level",
        "DFIntTextureQualityOverride",
    ),
];

/// Standalone toggles that are not part of the preset dictionary.
pub const EXTRA_FLAGS: [(&str, &str); 5] = [
    ("grey_sky", "FFlagDebugSkyGray"),
    ("pause_voxelizer", "DFFlagDebugPauseVoxelizer"),
    ("grass_max", "FIntFRMMaxGrassDistance"),
    ("grass_min", "FIntFRMMinGrassDistance"),
    ("grass_motion", "FIntGrassMovementReducedMotionFactor"),
];

/// Mesh LOD flag names in level order.
pub const LOD_LEVELS: [&str; 4] = ["L0", "L12", "L23", "L34"];

const CLIENT_SETTINGS_REL: &str = "ClientSettings/ClientAppSettings.json";
const APPLEBLOX_CLIENT_SETTINGS_REL: &str = "MacOS/ClientSettings/ClientAppSettings.json";

fn preset(name: &str) -> Option<&'static str> {
    PRESET_FLAGS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, flag)| *flag)
}

fn extra(name: &str) -> Option<&'static str> {
    EXTRA_FLAGS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, flag)| *flag)
}

fn string_setting<'a>(settings: &'a JsonObject, key: &str, default: &'a str) -> &'a str {
    settings.get(key).and_then(Value::as_str).unwrap_or(default)
}

fn truthy(settings: &JsonObject, key: &str) -> bool {
    match settings.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        _ => false,
    }
}

fn int_setting(settings: &JsonObject, key: &str) -> Option<i64> {
    let value = settings.get(key)?;
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            number
                .as_f64()
                .map(|float| float.trunc() as i64)
                .filter(|_| float_is_finite(number.as_f64()))
        }),
        Value::String(text) => text
            .trim()
            .parse::<f64>()
            .ok()
            .map(|float| float.trunc() as i64),
        Value::Bool(flag) => Some(i64::from(*flag)),
        _ => None,
    }
}

fn float_is_finite(value: Option<f64>) -> bool {
    value.is_some_and(f64::is_finite)
}

/// Convert the modifications settings object into the flags that become
/// `ClientAppSettings.json`.
#[must_use]
pub fn build_flags(settings: &JsonObject) -> FlagSet {
    let mut flags: FlagSet = FlagSet::new();

    let mode = string_setting(settings, "rendering_mode", "Default");
    if mode != "Default" {
        if let Some(flag) = preset(&format!("Rendering.Mode.{mode}")) {
            set_flag(&mut flags, flag, "True");
        }
        if matches!(mode, "Vulkan" | "OpenGL") {
            if let Some(flag) = preset("Rendering.Mode.DisableD3D11") {
                set_flag(&mut flags, flag, "True");
            }
        }
    }

    let msaa = string_setting(settings, "msaa", "Default");
    if msaa != "Default" {
        let value = msaa.replace('x', "");
        let value = value.split(' ').next().unwrap_or("");
        if let Some(flag) = preset("Rendering.MSAA") {
            set_flag(&mut flags, flag, value);
        }
    }

    if truthy(settings, "disable_dpi_scale") {
        if let Some(flag) = preset("Rendering.DisableScaling") {
            set_flag(&mut flags, flag, "True");
        }
    }
    if truthy(settings, "alt_enter_fullscreen") {
        if let Some(flag) = preset("Rendering.ManualFullscreen") {
            set_flag(&mut flags, flag, "True");
        }
    }

    let texture = string_setting(settings, "texture_quality", "Default");
    if texture != "Default" {
        let value = texture.replace("Level ", "");
        let value = value.split(' ').next().unwrap_or("");
        if let Some(flag) = preset("Rendering.TextureQuality.OverrideEnabled") {
            set_flag(&mut flags, flag, "True");
        }
        if let Some(flag) = preset("Rendering.TextureQuality.Level") {
            set_flag(&mut flags, flag, value);
        }
    }

    if truthy(settings, "mesh_lod_enabled") {
        let level = int_setting(settings, "mesh_lod")
            .unwrap_or(4)
            .clamp(1, i64::try_from(LOD_LEVELS.len()).unwrap_or(4));
        for (index, lod) in LOD_LEVELS.iter().enumerate() {
            let index = i64::try_from(index).unwrap_or(0);
            let value = (level - 1 - index).clamp(0, 3);
            if let Some(flag) = preset(&format!("Geometry.MeshLOD.{lod}")) {
                set_flag(&mut flags, flag, &value.to_string());
            }
        }
        if let Some(flag) = preset("Geometry.MeshLOD.Static") {
            set_flag(&mut flags, flag, &(level - 1).to_string());
        }
    }

    if truthy(settings, "frm_quality_enabled") {
        let value = int_setting(settings, "frm_quality").unwrap_or(21);
        if value > 0 {
            if let Some(flag) = preset("Rendering.FRMQualityOverride") {
                set_flag(&mut flags, flag, &value.to_string());
            }
        }
    }

    if truthy(settings, "grey_sky") {
        if let Some(flag) = extra("grey_sky") {
            set_flag(&mut flags, flag, "True");
        }
    }
    if truthy(settings, "pause_voxelizer") {
        if let Some(flag) = extra("pause_voxelizer") {
            set_flag(&mut flags, flag, "True");
        }
    }
    for key in ["grass_max", "grass_min", "grass_motion"] {
        let Some(value) = settings.get(key) else {
            continue;
        };
        if value.is_null() || value.as_str() == Some("") {
            continue;
        }
        if let (Some(number), Some(flag)) = (int_setting(settings, key), extra(key)) {
            set_flag(&mut flags, flag, &number.to_string());
        }
    }

    flags
}

/// Live and stashed settings targets for one resource root.
#[must_use]
pub fn client_settings_targets(roblox_dir: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut targets = vec![(roblox_dir.join(CLIENT_SETTINGS_REL), CLIENT_SETTINGS_REL)];
    if is_app_resource_dir(roblox_dir) {
        targets.push((
            roblox_dir
                .parent()
                .unwrap_or(roblox_dir)
                .join(APPLEBLOX_CLIENT_SETTINGS_REL),
            APPLEBLOX_CLIENT_SETTINGS_REL,
        ));
    }
    targets
}

fn is_app_resource_dir(roblox_dir: &Path) -> bool {
    roblox_dir.name_is("Resources")
        && roblox_dir
            .parent()
            .is_some_and(|parent| parent.name_is("Contents"))
        && roblox_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::extension)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
}

trait PathName {
    fn name_is(&self, expected: &str) -> bool;
}

impl PathName for Path {
    fn name_is(&self, expected: &str) -> bool {
        self.file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(expected))
    }
}

fn flags_document(flags: &FlagSet) -> Vec<u8> {
    if flags.is_empty() {
        return b"{}".to_vec();
    }
    let mut object = JsonObject::new();
    for (name, value) in flags {
        object.insert(name.clone(), Value::String(value.clone()));
    }
    serde_json::to_vec_pretty(&Value::Object(object)).unwrap_or_else(|_| b"{}".to_vec())
}

fn write_preserving_mode(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = clear_read_only(path);
    fs::write(path, bytes)
}

fn stash_original(dst: &Path, stash: &Path) -> std::io::Result<()> {
    if dst.exists() && !stash.exists() {
        if let Some(parent) = stash.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(dst, stash)?;
    }
    Ok(())
}

/// Result of writing presets into every Roblox installation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FastFlagWriteOutcome {
    /// Directories that received the file.
    pub written_dirs: usize,
    /// Directories skipped because a file could not be written.
    pub failed_dirs: BTreeSet<PathBuf>,
    /// Number of flags written.
    pub flags: usize,
}

/// Build, stash and write `ClientAppSettings.json` for every install.
#[must_use]
pub fn write_client_app_settings(
    roblox_dirs: &[PathBuf],
    stash_dir: &Path,
    settings: &JsonObject,
) -> FastFlagWriteOutcome {
    let flags = build_flags(settings);
    let content = flags_document(&flags);
    let mut outcome = FastFlagWriteOutcome {
        flags: flags.len(),
        ..FastFlagWriteOutcome::default()
    };

    for roblox_dir in roblox_dirs {
        let install_stash = resource_stash_dir(stash_dir, roblox_dir);
        let mut wrote = false;
        for (dst, stash_rel) in client_settings_targets(roblox_dir) {
            let stash = install_stash.join(stash_rel);
            let result =
                stash_original(&dst, &stash).and_then(|()| write_preserving_mode(&dst, &content));
            match result {
                Ok(()) => wrote = true,
                Err(_) => {
                    outcome.failed_dirs.insert(roblox_dir.clone());
                }
            }
        }
        if wrote {
            outcome.written_dirs += 1;
        }
    }
    outcome
}

/// Restore (or delete) `ClientAppSettings.json` in every install.
#[must_use]
pub fn restore_client_app_settings(roblox_dirs: &[PathBuf], stash_dir: &Path) -> usize {
    let mut restored = 0;
    for roblox_dir in roblox_dirs {
        let install_stash = resource_stash_dir(stash_dir, roblox_dir);
        let mut restored_dir = false;
        for (dst, stash_rel) in client_settings_targets(roblox_dir) {
            let stash = install_stash.join(stash_rel);
            if stash.exists() {
                if let Some(parent) = dst.parent() {
                    if fs::create_dir_all(parent).is_err() {
                        continue;
                    }
                }
                let _ = clear_read_only(&dst);
                if fs::copy(&stash, &dst).is_ok() {
                    let _ = clear_read_only(&stash);
                    let _ = fs::remove_file(&stash);
                    restored_dir = true;
                }
            } else if dst.exists() {
                let _ = clear_read_only(&dst);
                if fs::remove_file(&dst).is_ok() {
                    restored_dir = true;
                }
            }
        }
        restored += usize::from(restored_dir);
    }
    restored
}

/// Merge Fleasion's flags into the settings a macOS bootstrapper just rewrote.
///
/// Only existing launch files are touched, and they are not stashed: normal
/// writes already captured the pre-Fleasion state, and the bootstrapper's
/// generated payload must never become an "original".
#[must_use]
pub fn reassert_macos_bootstrapper_flags(roblox_dirs: &[PathBuf], settings: &JsonObject) -> usize {
    let flags = build_flags(settings);
    if flags.is_empty() {
        return 0;
    }
    let mut updated = 0;
    for roblox_dir in roblox_dirs {
        if !is_app_resource_dir(roblox_dir) {
            continue;
        }
        let Some(parent) = roblox_dir.parent() else {
            continue;
        };
        let target = parent.join("MacOS").join(CLIENT_SETTINGS_REL);
        if !target.is_file() {
            continue;
        }
        let mut merged = fs::read(&target)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        let before = Value::Object(merged.clone());
        for (name, value) in &flags {
            merged.insert(name.clone(), Value::String(value.clone()));
        }
        if Value::Object(merged.clone()) == before {
            continue;
        }
        let bytes = serde_json::to_vec_pretty(&Value::Object(merged)).unwrap_or_default();
        if write_preserving_mode(&target, &bytes).is_ok() {
            updated += 1;
        }
    }
    updated
}

/// Return the value of one built flag (used by tests and the GUI preview).
#[must_use]
pub fn built_value(settings: &JsonObject, flag: &str) -> Option<String> {
    get_flag(&build_flags(settings), flag).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings(pairs: &[(&str, Value)]) -> JsonObject {
        let mut object = JsonObject::new();
        for (key, value) in pairs {
            object.insert((*key).to_owned(), value.clone());
        }
        object
    }

    #[test]
    fn defaults_write_nothing() {
        assert!(build_flags(&JsonObject::new()).is_empty());
        let defaults = settings(&[
            ("rendering_mode", json!("Default")),
            ("msaa", json!("Default")),
            ("texture_quality", json!("Default")),
            ("mesh_lod_enabled", json!(false)),
        ]);
        assert!(build_flags(&defaults).is_empty());
    }

    #[test]
    fn rendering_and_texture_presets_match_python() {
        let flags = build_flags(&settings(&[
            ("rendering_mode", json!("Vulkan")),
            ("msaa", json!("4x (Highest)")),
            ("texture_quality", json!("Level 3 (Lowest)")),
            ("disable_dpi_scale", json!(true)),
            ("alt_enter_fullscreen", json!(true)),
        ]));
        assert_eq!(
            get_flag(&flags, "FFlagDebugGraphicsPreferVulkan"),
            Some("True")
        );
        assert_eq!(
            get_flag(&flags, "FFlagDebugGraphicsDisableDirect3D11"),
            Some("True")
        );
        assert_eq!(get_flag(&flags, "FIntDebugForceMSAASamples"), Some("4"));
        assert_eq!(get_flag(&flags, "DFIntTextureQualityOverride"), Some("3"));
        assert_eq!(
            get_flag(&flags, "DFFlagTextureQualityOverrideEnabled"),
            Some("True")
        );
        assert_eq!(get_flag(&flags, "DFFlagDisableDPIScale"), Some("True"));
        assert_eq!(
            get_flag(&flags, "FFlagHandleAltEnterFullscreenManually"),
            Some("True")
        );
    }

    #[test]
    fn mesh_lod_and_frm_quality_follow_the_slider_mapping() {
        let flags = build_flags(&settings(&[
            ("mesh_lod_enabled", json!(true)),
            ("mesh_lod", json!(3)),
            ("frm_quality_enabled", json!(true)),
            ("frm_quality", json!(21)),
            ("grey_sky", json!(true)),
            ("grass_max", json!(300)),
            ("grass_min", json!("")),
        ]));
        assert_eq!(
            get_flag(&flags, "DFIntCSGLevelOfDetailSwitchingDistance"),
            Some("2")
        );
        assert_eq!(
            get_flag(&flags, "DFIntCSGLevelOfDetailSwitchingDistanceL12"),
            Some("1")
        );
        assert_eq!(
            get_flag(&flags, "DFIntCSGLevelOfDetailSwitchingDistanceL34"),
            Some("0")
        );
        assert_eq!(
            get_flag(&flags, "DFIntCSGLevelOfDetailSwitchingDistanceStatic"),
            Some("2")
        );
        assert_eq!(
            get_flag(&flags, "DFIntDebugFRMQualityLevelOverride"),
            Some("21")
        );
        assert_eq!(get_flag(&flags, "FFlagDebugSkyGray"), Some("True"));
        assert_eq!(get_flag(&flags, "FIntFRMMaxGrassDistance"), Some("300"));
        assert_eq!(get_flag(&flags, "FIntFRMMinGrassDistance"), None);
    }

    #[test]
    fn writing_stashes_the_original_and_restore_puts_it_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        fs::create_dir_all(resources.join("ClientSettings")).unwrap();
        fs::write(resources.join(CLIENT_SETTINGS_REL), b"{\"Old\":\"1\"}").unwrap();

        let stash = dir.path().join("ModOriginals");
        let outcome = write_client_app_settings(
            std::slice::from_ref(&resources),
            &stash,
            &settings(&[("grey_sky", json!(true))]),
        );
        assert_eq!(outcome.written_dirs, 1);
        assert_eq!(outcome.flags, 1);
        let written = fs::read_to_string(resources.join(CLIENT_SETTINGS_REL)).unwrap();
        assert!(written.contains("FFlagDebugSkyGray"));

        let restored = restore_client_app_settings(std::slice::from_ref(&resources), &stash);
        assert_eq!(restored, 1);
        assert_eq!(
            fs::read_to_string(resources.join(CLIENT_SETTINGS_REL)).unwrap(),
            "{\"Old\":\"1\"}"
        );
    }

    #[test]
    fn restore_deletes_a_file_fleasion_created() {
        let dir = tempfile::tempdir().expect("temp dir");
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        let stash = dir.path().join("ModOriginals");
        let _ = write_client_app_settings(
            std::slice::from_ref(&resources),
            &stash,
            &settings(&[("grey_sky", json!(true))]),
        );
        assert!(resources.join(CLIENT_SETTINGS_REL).is_file());
        let _ = restore_client_app_settings(std::slice::from_ref(&resources), &stash);
        assert!(!resources.join(CLIENT_SETTINGS_REL).exists());
    }

    #[test]
    fn appleblox_launch_settings_are_merged() {
        let dir = tempfile::tempdir().expect("temp dir");
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        let launch = dir.path().join("Roblox.app/Contents/MacOS/ClientSettings");
        fs::create_dir_all(&launch).unwrap();
        fs::create_dir_all(&resources).unwrap();
        fs::write(
            launch.join("ClientAppSettings.json"),
            b"{\"Bootstrapper\":\"True\"}",
        )
        .unwrap();

        let updated = reassert_macos_bootstrapper_flags(
            std::slice::from_ref(&resources),
            &settings(&[("grey_sky", json!(true))]),
        );
        assert_eq!(updated, 1);
        let merged: Value =
            serde_json::from_slice(&fs::read(launch.join("ClientAppSettings.json")).unwrap())
                .unwrap();
        assert_eq!(merged["Bootstrapper"], "True");
        assert_eq!(merged["FFlagDebugSkyGray"], "True");
    }
}
