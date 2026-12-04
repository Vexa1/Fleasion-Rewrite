//! Roblox resource-directory discovery on macOS.
//!
//! Ported from `src/fleasion/utils/platform_macos.py`
//! (`find_roblox_resource_dirs`, `find_bootstrapper_restore_resource_dirs`,
//! `resource_root_from_executable`) and the macOS branch of
//! `src/fleasion/modifications/manager.py::_find_roblox_dirs`.
//!
//! Roblox Studio is never returned unless `include_studio` is set: the env
//! proxy must not touch, relaunch or patch Studio.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fleasion_core::stores::RobloxDirStore;
use fleasion_core::user_home;

use crate::commands;
use crate::{ROBLOX_PROCESS, ROBLOX_STUDIO_PROCESS};

/// Roblox Player bundles in the usual two application folders.
#[must_use]
pub fn player_app_candidates() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/Applications/Roblox.app"),
        user_home().join("Applications").join("Roblox.app"),
    ]
}

/// Roblox Studio bundles, only used by code paths that must exclude them.
#[must_use]
pub fn studio_app_candidates() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/Applications/RobloxStudio.app"),
        user_home().join("Applications").join("RobloxStudio.app"),
    ]
}

/// Froststrap's per-version Roblox bundles.
#[must_use]
pub fn froststrap_player_apps() -> Vec<PathBuf> {
    let versions = crate::froststrap_versions_dir();
    let Ok(entries) = fs::read_dir(&versions) else {
        return Vec::new();
    };
    let mut apps: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("version-") {
            continue;
        }
        let app = entry.path().join("RobloxPlayer.app");
        if app.is_dir() {
            apps.push(app);
        }
    }
    sort_by_modified_desc(&mut apps);
    apps
}

/// AppleBlox's configured custom Roblox bundle, when it points at a `.app`.
#[must_use]
pub fn appleblox_custom_app() -> Option<PathBuf> {
    let raw = fs::read_to_string(crate::appleblox_config_path()).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let custom = value.get("installation")?.get("custom_path")?.as_str()?;
    let custom = custom.trim();
    if custom.is_empty() || custom.contains('\0') {
        return None;
    }
    let path = PathBuf::from(shellexpand_home(custom));
    (path.extension().and_then(|value| value.to_str()) == Some("app")).then_some(path)
}

fn shellexpand_home(value: &str) -> String {
    match value.strip_prefix("~/") {
        Some(rest) => user_home().join(rest).to_string_lossy().into_owned(),
        None => value.to_owned(),
    }
}

/// AppleBlox's `cache/mods/Resources` snapshot, if its mod cycle created one.
#[must_use]
pub fn appleblox_mod_backup_resource_dirs() -> Vec<PathBuf> {
    let data_dir = std::env::var_os("APPLEBLOX_DATA_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(crate::appleblox_data_dir);
    let backup = if data_dir == crate::appleblox_data_dir() {
        data_dir.join("cache").join("mods").join("Resources")
    } else {
        data_dir.join("cache").join("mods").join("Resources")
    };
    if is_roblox_resources_dir(&backup) {
        vec![backup]
    } else {
        Vec::new()
    }
}

/// Froststrap's complete per-version `Resources` snapshots.
#[must_use]
pub fn froststrap_mod_backup_resource_dirs() -> Vec<PathBuf> {
    let root = crate::froststrap_versions_dir()
        .parent()
        .map_or_else(
            || crate::froststrap_versions_dir(),
            |parent| parent.to_path_buf(),
        )
        .join("ModBackup");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut backups: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("version-") {
            continue;
        }
        let path = entry.path();
        if is_roblox_resources_dir(&path) {
            backups.push(path);
        }
    }
    sort_by_modified_desc(&mut backups);
    backups
}

/// Resources snapshots that bootstrapper code (AppleBlox, Froststrap) restores
/// over the live install, so Fleasion must keep them patched too.
#[must_use]
pub fn find_bootstrapper_restore_resource_dirs() -> Vec<PathBuf> {
    let mut dirs = appleblox_mod_backup_resource_dirs();
    dirs.extend(froststrap_mod_backup_resource_dirs());
    dirs
}

/// Roblox's installer bundle inside a Player app, when it carries its own
/// `ssl/cacert.pem`. Roblox creates this copy for updates, so it must receive
/// the same local CA as the live Player bundle.
#[must_use]
pub fn installer_resource_dirs(resources: &Path) -> Vec<PathBuf> {
    if resources.file_name().and_then(|name| name.to_str()) != Some("Resources") {
        return Vec::new();
    }
    let Some(contents) = resources.parent() else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let explicit = contents
        .join("MacOS")
        .join("RobloxPlayerInstaller.app")
        .join("Contents")
        .join("Resources");
    push_installer_resources(&mut found, &mut seen, resources, &explicit);

    let macos = contents.join("MacOS");
    if let Ok(entries) = fs::read_dir(&macos) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if path.extension().and_then(|value| value.to_str()) != Some("app")
                || !name.to_ascii_lowercase().contains("installer")
            {
                continue;
            }
            push_installer_resources(
                &mut found,
                &mut seen,
                resources,
                &path.join("Contents").join("Resources"),
            );
        }
    }

    push_installer_resources(
        &mut found,
        &mut seen,
        resources,
        &resources.join("Installer"),
    );
    found
}

fn push_installer_resources(
    found: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    primary: &Path,
    candidate: &Path,
) {
    if !candidate.join("ssl").join("cacert.pem").is_file() {
        return;
    }
    let key = candidate
        .canonicalize()
        .unwrap_or_else(|_| candidate.to_path_buf())
        .to_string_lossy()
        .to_lowercase();
    let primary_key = primary
        .canonicalize()
        .unwrap_or_else(|_| primary.to_path_buf())
        .to_string_lossy()
        .to_lowercase();
    if key != primary_key && seen.insert(key) {
        found.push(candidate.to_path_buf());
    }
}

/// Whether `path` is a bootstrapper restore snapshot rather than a live install.
///
/// AppleBlox keeps one under `~/Library/Application Support/AppleBlox/cache/mods/
/// Resources` and Froststrap one per version under `.../Froststrap/ModBackup/`.
/// Both are patched like an install because the bootstrapper copies them back
/// over the live app, but the log names them apart from a real install.
#[must_use]
pub fn is_restore_snapshot_dir(path: &Path) -> bool {
    let appleblox = path.file_name().and_then(|name| name.to_str()) == Some("Resources")
        && path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("mods");
    let froststrap = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("version-"))
        && path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("ModBackup");
    appleblox || froststrap
}

/// True when `path` holds a Roblox install's resources (`ssl/cacert.pem` or
/// `content/`), the check Python uses before trusting a candidate.
#[must_use]
pub fn is_roblox_resources_dir(path: &Path) -> bool {
    path.join("ssl").join("cacert.pem").is_file() || path.join("content").is_dir()
}

/// Player resource roots from the standard bundles, AppleBlox, Froststrap and a
/// running player, exactly like `find_roblox_resource_dirs`.
#[must_use]
pub fn find_roblox_resource_dirs(include_studio: bool) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut apps = player_app_candidates();
    if let Some(custom) = appleblox_custom_app() {
        apps.push(custom);
    }
    apps.extend(froststrap_player_apps());

    for app in apps {
        let executable = app_executable(&app, ROBLOX_PROCESS);
        let resources = crate::resources_dir(&app);
        if executable.is_file() && resources.is_dir() {
            push_unique(&mut found, &mut seen, &resources);
        }
    }

    if include_studio {
        for app in studio_app_candidates() {
            let executable = app_executable(&app, ROBLOX_STUDIO_PROCESS);
            let resources = crate::resources_dir(&app);
            if executable.is_file() && resources.is_dir() {
                push_unique(&mut found, &mut seen, &resources);
            }
        }
    }

    if let Some(executable) = running_player_executable() {
        if let Some(resources) = resource_root_from_executable(&executable) {
            push_unique(&mut found, &mut seen, &resources);
        }
    }
    if include_studio {
        if let Some(executable) = running_process_executable(ROBLOX_STUDIO_PROCESS) {
            if let Some(resources) = resource_root_from_executable(&executable) {
                push_unique(&mut found, &mut seen, &resources);
            }
        }
    }

    found
}

/// Directories Fleasion manages: discovered installs, previously saved ones and
/// bootstrapper snapshots. Discovered installs are persisted for later runs;
/// transient snapshots never are.
#[must_use]
pub fn find_managed_resource_dirs() -> Vec<PathBuf> {
    let store = RobloxDirStore::new();
    find_managed_resource_dirs_with(&store)
}

/// Same as [`find_managed_resource_dirs`] with an explicit directory store.
#[must_use]
pub fn find_managed_resource_dirs_with(store: &RobloxDirStore) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut discovered: Vec<PathBuf> = Vec::new();
    for candidate in find_roblox_resource_dirs(false) {
        push_unique(&mut found, &mut seen, &candidate);
        discovered.push(candidate);
    }
    for saved in store.load() {
        if let Some(normalised) = normalise_resource_dir(&saved) {
            push_unique(&mut found, &mut seen, &normalised);
        }
    }

    let mut to_save: Vec<PathBuf> = Vec::new();
    for path in discovered.iter().chain(store.load().iter()) {
        if let Some(normalised) = normalise_resource_dir(path) {
            to_save.push(normalised);
        }
    }
    let _ = store.save(&to_save);

    for snapshot in find_bootstrapper_restore_resource_dirs() {
        if !is_roblox_studio_resource_dir(&snapshot) {
            push_unique(&mut found, &mut seen, &snapshot);
        }
    }
    found
}

/// Normalise a path that may point at an app bundle, an executable, a `MacOS`
/// folder, a `Resources` folder or a resources root itself.
#[must_use]
pub fn normalise_resource_dir(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().to_string_lossy().contains('\0') {
        return None;
    }
    if path.file_name().and_then(|name| name.to_str()) == Some(ROBLOX_PROCESS) {
        let resources = path.parent()?.parent()?.join("Resources");
        return resources.is_dir().then_some(resources);
    }
    if path.extension().and_then(|value| value.to_str()) == Some("app") {
        let resources = crate::resources_dir(path);
        let executable = app_executable(path, ROBLOX_PROCESS);
        return (resources.is_dir() && executable.is_file()).then_some(resources);
    }
    if path.file_name().and_then(|name| name.to_str()) == Some("MacOS") {
        let resources = path.parent()?.join("Resources");
        return resources.is_dir().then_some(resources);
    }
    if path.file_name().and_then(|name| name.to_str()) == Some("Resources") && path.is_dir() {
        return Some(path.to_path_buf());
    }
    if is_roblox_resources_dir(path) && path.is_dir() {
        return Some(path.to_path_buf());
    }
    None
}

/// True when `path` is a Roblox **Studio** resources root, which is excluded
/// from every managed-file operation.
#[must_use]
pub fn is_roblox_studio_resource_dir(path: &Path) -> bool {
    if path.as_os_str().to_string_lossy().contains('\0') {
        return false;
    }
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if resolved.file_name().and_then(|name| name.to_str()) == Some("RobloxStudio.app") {
        return true;
    }
    if resolved.file_name().and_then(|name| name.to_str()) == Some("Resources") {
        return resolved
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("RobloxStudio.app");
    }
    false
}

/// Resource root for a player executable (`.../Contents/MacOS/RobloxPlayer`).
#[must_use]
pub fn resource_root_from_executable(executable: &Path) -> Option<PathBuf> {
    let macos_dir = executable.parent()?;
    let resources = macos_dir.parent()?.join("Resources");
    (macos_dir.file_name().and_then(|name| name.to_str()) == Some("MacOS") && resources.is_dir())
        .then_some(resources)
}

/// Executable of a running Roblox player, via `pgrep` + `ps`.
#[must_use]
pub fn running_player_executable() -> Option<PathBuf> {
    running_process_executable(ROBLOX_PROCESS)
}

/// Executable of a running process by exact name.
#[must_use]
pub fn running_process_executable(name: &str) -> Option<PathBuf> {
    for pid in process_ids(name) {
        if let Some(executable) = process_command(pid) {
            if executable.is_file() {
                return Some(executable);
            }
        }
    }
    None
}

/// Whether Roblox Player is currently running.
#[must_use]
pub fn is_roblox_running() -> bool {
    !process_ids(ROBLOX_PROCESS).is_empty()
}

/// Whether Roblox Studio is currently running.
#[must_use]
pub fn is_roblox_studio_running() -> bool {
    !process_ids(ROBLOX_STUDIO_PROCESS).is_empty()
}

pub(crate) fn process_ids(name: &str) -> Vec<u32> {
    let mut command = Command::new("pgrep");
    command.arg("-x").arg(name);
    let Ok(output) = commands::poll(&mut command) else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

pub(crate) fn process_command(pid: u32) -> Option<PathBuf> {
    let mut command = Command::new("ps");
    command.args(["-p", &pid.to_string(), "-o", "comm="]);
    let output = commands::poll(&mut command).ok()?;
    let value = String::from_utf8_lossy(&output.stdout);
    let value = value.trim();
    (!value.is_empty()).then(|| PathBuf::from(value))
}

fn app_executable(app: &Path, name: &str) -> PathBuf {
    app.join("Contents").join("MacOS").join(name)
}

fn push_unique(found: &mut Vec<PathBuf>, seen: &mut HashSet<String>, path: &Path) {
    if is_roblox_studio_resource_dir(path) {
        return;
    }
    let key = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_lowercase();
    if seen.insert(key) {
        found.push(path.to_path_buf());
    }
}

fn sort_by_modified_desc(paths: &mut [PathBuf]) {
    paths.sort_by_key(|path| {
        std::cmp::Reverse(
            fs::metadata(path)
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos()),
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn install(root: &Path, app_name: &str, executable: &str) -> PathBuf {
        let app = root.join(app_name);
        let resources = crate::resources_dir(&app);
        fs::create_dir_all(&resources).expect("resources");
        fs::create_dir_all(resources.join("ssl")).expect("ssl");
        fs::write(resources.join("ssl").join("cacert.pem"), "bundle").expect("cacert");
        fs::create_dir_all(app.join("Contents").join("MacOS")).expect("macos");
        fs::write(app_executable(&app, executable), "binary").expect("exe");
        resources
    }

    #[test]
    fn normalises_bundles_executables_and_resource_roots() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path(), "Roblox.app", ROBLOX_PROCESS);
        let app = dir.path().join("Roblox.app");

        assert_eq!(
            normalise_resource_dir(&app).as_deref(),
            Some(resources.as_path())
        );
        assert_eq!(
            normalise_resource_dir(&resources).as_deref(),
            Some(resources.as_path())
        );
        assert_eq!(
            normalise_resource_dir(&app.join("Contents").join("MacOS")).as_deref(),
            Some(resources.as_path())
        );
        assert_eq!(
            normalise_resource_dir(&app_executable(&app, ROBLOX_PROCESS)).as_deref(),
            Some(resources.as_path())
        );
        assert_eq!(normalise_resource_dir(&dir.path().join("nope")), None);
    }

    #[test]
    fn studio_resources_are_detected_and_excluded() {
        let dir = tempfile::tempdir().expect("temp");
        let studio = install(dir.path(), "RobloxStudio.app", ROBLOX_STUDIO_PROCESS);
        assert!(is_roblox_studio_resource_dir(&studio));
        assert!(!is_roblox_studio_resource_dir(
            &dir.path().join("Roblox.app")
        ));

        let mut found: Vec<PathBuf> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        push_unique(&mut found, &mut seen, &studio);
        assert!(found.is_empty(), "Studio must never enter the managed set");
    }

    #[test]
    fn restore_snapshots_are_told_apart_from_installs() {
        let appleblox =
            PathBuf::from("/x/Library/Application Support/AppleBlox/cache/mods/Resources");
        let froststrap =
            PathBuf::from("/x/Library/Application Support/Froststrap/ModBackup/version-abc");
        let install = PathBuf::from("/Applications/Roblox.app/Contents/Resources");

        assert!(is_restore_snapshot_dir(&appleblox));
        assert!(is_restore_snapshot_dir(&froststrap));
        assert!(!is_restore_snapshot_dir(&install));
        assert!(!is_restore_snapshot_dir(&PathBuf::from(
            "/x/ModBackup/not-a-version"
        )));
    }

    #[test]
    fn bootstrapper_snapshots_require_roblox_content() {
        let dir = tempfile::tempdir().expect("temp");
        let backup = dir.path().join("ModBackup").join("version-abc");
        fs::create_dir_all(backup.join("ssl")).expect("ssl");
        fs::write(backup.join("ssl").join("cacert.pem"), "bundle").expect("cacert");
        assert!(is_roblox_resources_dir(&backup));

        let empty = dir.path().join("ModBackup").join("version-empty");
        fs::create_dir_all(&empty).expect("empty");
        assert!(!is_roblox_resources_dir(&empty));
    }

    #[test]
    fn installer_bundle_resources_are_discovered() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path(), "Roblox.app", ROBLOX_PROCESS);
        let installer = resources
            .parent()
            .expect("contents")
            .join("MacOS")
            .join("RobloxPlayerInstaller.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(installer.join("ssl")).expect("installer ssl");
        fs::write(installer.join("ssl").join("cacert.pem"), "bundle").expect("cacert");

        assert_eq!(installer_resource_dirs(&resources), vec![installer]);
    }

    #[test]
    fn saved_dirs_are_merged_and_persisted() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path(), "Roblox.app", ROBLOX_PROCESS);
        let store = RobloxDirStore::at_file(dir.path().join("roblox_dirs.json"));
        store.save(&[resources.clone()]).expect("save");

        let merged = find_managed_resource_dirs_with(&store);
        assert!(merged.iter().any(|path| path == &resources));
        assert!(store.load().iter().any(|path| path == &resources));
    }

    #[test]
    fn resource_root_requires_a_macos_executable_directory() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path(), "Roblox.app", ROBLOX_PROCESS);
        let executable = dir
            .path()
            .join("Roblox.app")
            .join("Contents")
            .join("MacOS")
            .join(ROBLOX_PROCESS);
        assert_eq!(
            resource_root_from_executable(&executable).as_deref(),
            Some(resources.as_path())
        );
        assert_eq!(resource_root_from_executable(&dir.path().join("x")), None);
    }
}
