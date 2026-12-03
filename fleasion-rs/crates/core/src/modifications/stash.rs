//! Stable per-install names for the modification stash.
//!
//! Ports `modifications/stash_paths.py`. Two installs can both end in
//! `Resources` (for example a normal Roblox install and a bootstrapper
//! snapshot), so the stash key is the app name plus a digest of the resolved
//! resource path.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn digest(value: &str) -> String {
    let hash = Sha256::digest(value.as_bytes());
    hash.iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sanitise(label: &str) -> String {
    let mut cleaned = String::with_capacity(label.len());
    let mut last_dash = false;
    for character in label.chars() {
        let allowed = character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-');
        if allowed {
            cleaned.push(character);
            last_dash = false;
        } else if !last_dash {
            cleaned.push('-');
            last_dash = true;
        }
    }
    let cleaned = cleaned.trim_matches('-');
    if cleaned.is_empty() {
        "Resources".to_owned()
    } else {
        cleaned.to_owned()
    }
}

fn is_app_resource_dir(resource_dir: &Path) -> bool {
    resource_dir
        .file_name()
        .is_some_and(|name| name == "Resources")
        && resource_dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "Contents")
        && resource_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::extension)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
}

/// Return a stable per-install key for the modification stash.
#[must_use]
pub fn resource_stash_key(resource_dir: &Path) -> String {
    let resolved = resource_dir
        .canonicalize()
        .unwrap_or_else(|_| resource_dir.to_path_buf());

    let label = if is_app_resource_dir(resource_dir) {
        resource_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_stem)
            .map(|stem| stem.to_string_lossy().into_owned())
    } else if resource_dir
        .file_name()
        .is_some_and(|name| name != "Resources")
    {
        resource_dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    } else {
        resource_dir
            .parent()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
    };
    let label = sanitise(&label.unwrap_or_else(|| "Resources".to_owned()));

    format!("Resources-{label}-{}", digest(&resolved.to_string_lossy()))
}

/// Move an unambiguous legacy shared `Resources` stash to its hashed key.
///
/// Python only does this for macOS. A failed move leaves the legacy copy in
/// place; it is never deleted, because it may be the only original.
pub fn migrate_legacy_macos_stash(stash_dir: &Path, roblox_dirs: &[PathBuf]) {
    let legacy = stash_dir.join("Resources");
    if !legacy.is_dir() {
        return;
    }
    let Some(primary) = roblox_dirs
        .iter()
        .find(|path| path.file_name().is_some_and(|name| name == "Resources"))
    else {
        return;
    };
    let destination = resource_stash_dir(stash_dir, primary);
    if destination.exists() {
        return;
    }
    if let Some(parent) = destination.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::rename(&legacy, &destination).or_else(|_| copy_directory(&legacy, &destination));
}

fn copy_directory(source: &Path, destination: &Path) -> std::io::Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_directory(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Return the per-install stash directory.
#[must_use]
pub fn resource_stash_dir(stash_dir: &Path, resource_dir: &Path) -> PathBuf {
    stash_dir.join(resource_stash_key(resource_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_installs_are_keyed_by_app_and_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = dir.path().join("Roblox.app/Contents/Resources");
        let second = dir.path().join("Other.app/Contents/Resources");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();

        let first_key = resource_stash_key(&first);
        assert!(first_key.starts_with("Resources-Roblox-"));
        assert!(second_key_differs(&first_key, &second));
        assert_eq!(first_key, resource_stash_key(&first));
    }

    fn second_key_differs(first: &str, second: &Path) -> bool {
        resource_stash_key(second) != first
    }

    #[test]
    fn legacy_stash_is_moved_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let stash = dir.path().join("ModOriginals");
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        fs::create_dir_all(stash.join("Resources")).unwrap();
        fs::write(stash.join("Resources/old.bin"), b"original").unwrap();

        migrate_legacy_macos_stash(&stash, std::slice::from_ref(&resources));
        assert!(!stash.join("Resources").exists());
        let destination = resource_stash_dir(&stash, &resources);
        assert_eq!(
            fs::read(destination.join("old.bin")).unwrap(),
            b"original".to_vec()
        );
    }

    #[test]
    fn existing_destination_keeps_the_legacy_copy() {
        let dir = tempfile::tempdir().expect("temp dir");
        let stash = dir.path().join("ModOriginals");
        let resources = dir.path().join("Roblox.app/Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        fs::create_dir_all(stash.join("Resources")).unwrap();
        let destination = resource_stash_dir(&stash, &resources);
        fs::create_dir_all(&destination).unwrap();

        migrate_legacy_macos_stash(&stash, std::slice::from_ref(&resources));
        assert!(stash.join("Resources").is_dir());
    }
}
