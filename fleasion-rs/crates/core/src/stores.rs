//! Small JSON stores that live next to the settings, ported from
//! `modifications/fflag_profiles.py` and `utils/roblox_dirs.py`.
//!
//! Both formats matter for compatibility: existing profile files must load, and
//! existing `roblox_dirs.json` files must be read without losing entries.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::settings::normalize_custom_fflags;
use crate::storage::{write_json, JsonObject, StorageError};

/// Problems with a named FastFlag profile, with the Python messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Empty name.
    EmptyName,
    /// Name contains a reserved character or is `.`/`..`.
    InvalidName,
    /// File is gone.
    Missing,
    /// File is not valid JSON.
    InvalidJson,
    /// Root value is not an object.
    NotAnObject,
    /// A value is not a string, number or boolean.
    BadValue,
    /// A profile with the new name already exists.
    NameTaken,
    /// The file operation failed.
    Io(String),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::EmptyName => "Profile name cannot be empty.",
            Self::InvalidName => "Profile name contains an invalid character.",
            Self::Missing => "Profile no longer exists.",
            Self::InvalidJson => "Profile is not valid JSON.",
            Self::NotAnObject => "Profile JSON must contain FastFlag name/value pairs.",
            Self::BadValue => "Each FastFlag value must be a string, number, or boolean.",
            Self::NameTaken => "A profile with that name already exists.",
            Self::Io(error) => error.as_str(),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ProfileError {}

/// Named custom-FastFlag profile files (`FastFlagProfiles/*.json`).
#[derive(Debug, Clone)]
pub struct FastFlagProfileStore {
    directory: PathBuf,
}

impl FastFlagProfileStore {
    /// Store in the application's profile folder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            directory: crate::paths::fastflag_profiles_dir(),
        }
    }

    /// Store in a specific directory.
    #[must_use]
    pub fn in_directory(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Directory holding the profile files.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Strip a `.json` suffix and validate the name.
    pub fn normalise_name(name: &str) -> Result<String, ProfileError> {
        let mut name = name.trim().to_owned();
        if name.to_lowercase().ends_with(".json") {
            name = name[..name.len() - 5].trim().to_owned();
        }
        if name.is_empty() {
            return Err(ProfileError::EmptyName);
        }
        if name == "." || name == ".." || name.chars().any(|c| "\\/:*?\"<>|".contains(c)) {
            return Err(ProfileError::InvalidName);
        }
        Ok(name)
    }

    fn path_for(&self, name: &str) -> Result<PathBuf, ProfileError> {
        Ok(self
            .directory
            .join(format!("{}.json", Self::normalise_name(name)?)))
    }

    /// Profile names on disk, sorted case-insensitively.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.directory) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
            .filter_map(|path| {
                path.file_stem()
                    .map(|value| value.to_string_lossy().into_owned())
            })
            .collect();
        names.sort_by_key(|name| name.to_lowercase());
        names
    }

    /// Write one profile and return its file stem.
    pub fn save(&self, name: &str, flags: &Value) -> Result<String, ProfileError> {
        let path = self.path_for(name)?;
        fs::create_dir_all(&self.directory).map_err(|error| ProfileError::Io(error.to_string()))?;
        let normalised = normalize_custom_fflags(Some(flags));
        let mut bytes = serde_json::to_vec_pretty(&Value::Object(normalised))
            .map_err(|error| ProfileError::Io(error.to_string()))?;
        bytes.push(b'\n');
        fs::write(&path, bytes).map_err(|error| ProfileError::Io(error.to_string()))?;
        Ok(path
            .file_stem()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default())
    }

    /// Read one profile, rejecting values FastFlags cannot represent.
    pub fn load(&self, name: &str) -> Result<JsonObject, ProfileError> {
        let path = self.path_for(name)?;
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ProfileError::Missing);
            }
            Err(error) => return Err(ProfileError::Io(error.to_string())),
        };
        let value: Value = serde_json::from_str(&text).map_err(|_| ProfileError::InvalidJson)?;
        let map = value.as_object().ok_or(ProfileError::NotAnObject)?;
        let flags = normalize_custom_fflags(Some(&value));
        if flags.len() != map.len() {
            return Err(ProfileError::BadValue);
        }
        Ok(flags)
    }

    /// Delete one profile.
    pub fn delete(&self, name: &str) -> Result<(), ProfileError> {
        let path = self.path_for(name)?;
        fs::remove_file(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ProfileError::Missing
            } else {
                ProfileError::Io(error.to_string())
            }
        })
    }

    /// Rename one profile, refusing to overwrite another.
    pub fn rename(&self, old_name: &str, new_name: &str) -> Result<String, ProfileError> {
        let old_path = self.path_for(old_name)?;
        let new_path = self.path_for(new_name)?;
        if new_path.exists() && new_path != old_path {
            return Err(ProfileError::NameTaken);
        }
        fs::rename(&old_path, &new_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ProfileError::Missing
            } else {
                ProfileError::Io(error.to_string())
            }
        })?;
        Ok(new_path
            .file_stem()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default())
    }
}

impl Default for FastFlagProfileStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Saved Roblox resource directories (`roblox_dirs.json`).
#[derive(Debug, Clone)]
pub struct RobloxDirStore {
    path: PathBuf,
}

impl RobloxDirStore {
    /// Store at the application's usual path.
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: crate::paths::roblox_dirs_file(),
        }
    }

    /// Store at a specific file path.
    #[must_use]
    pub fn at_file(path: PathBuf) -> Self {
        Self { path }
    }

    /// File this store reads and writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the saved directories, dropping duplicates and bad entries.
    #[must_use]
    pub fn load(&self) -> Vec<PathBuf> {
        let Ok(raw) = fs::read(&self.path) else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
            return Vec::new();
        };
        let Some(items) = value.get("roblox_dirs").and_then(Value::as_array) else {
            return Vec::new();
        };

        let mut loaded: Vec<PathBuf> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for item in items {
            let Some(text) = item.as_str() else {
                continue;
            };
            let path = PathBuf::from(text);
            let key = path.to_string_lossy().to_lowercase();
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            loaded.push(path);
        }
        loaded
    }

    /// Persist the directories, de-duplicated case-insensitively.
    pub fn save(&self, directories: &[PathBuf]) -> Result<(), StorageError> {
        let mut serialised: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for path in directories {
            let key = path.to_string_lossy().to_lowercase();
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            serialised.push(path.to_string_lossy().into_owned());
        }
        write_json(&self.path, &json!({ "roblox_dirs": serialised }))
    }
}

impl Default for RobloxDirStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{FastFlagProfileStore, ProfileError, RobloxDirStore};
    use crate::storage::tempdir::TempDir;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn profiles_write_sorted_pretty_json_with_trailing_newline() {
        let dir = TempDir::new("profiles");
        let store = FastFlagProfileStore::in_directory(dir.path().to_path_buf());
        let flags = json!({"FFlagB": true, "FFlagA": "x", "FIntC": 7});
        assert_eq!(
            store.save("My Profile", &flags).expect("save"),
            "My Profile"
        );

        let text = fs::read_to_string(dir.path().join("My Profile.json")).expect("read");
        assert_eq!(
            text,
            "{\n  \"FFlagB\": \"True\",\n  \"FFlagA\": \"x\",\n  \"FIntC\": \"7\"\n}\n"
        );
        assert_eq!(store.list(), vec!["My Profile".to_owned()]);
    }

    #[test]
    fn profile_names_reject_unsafe_values() {
        assert_eq!(
            FastFlagProfileStore::normalise_name("  "),
            Err(ProfileError::EmptyName)
        );
        assert_eq!(
            FastFlagProfileStore::normalise_name(".."),
            Err(ProfileError::InvalidName)
        );
        assert_eq!(
            FastFlagProfileStore::normalise_name("a/b"),
            Err(ProfileError::InvalidName)
        );
        assert_eq!(
            FastFlagProfileStore::normalise_name(" Named.JSON ").expect("name"),
            "Named"
        );
    }

    #[test]
    fn profile_load_reports_missing_invalid_and_bad_values() {
        let dir = TempDir::new("profile-errors");
        let store = FastFlagProfileStore::in_directory(dir.path().to_path_buf());
        assert_eq!(store.load("absent"), Err(ProfileError::Missing));

        fs::write(dir.path().join("Bad.json"), "{not json").expect("seed");
        assert_eq!(store.load("Bad"), Err(ProfileError::InvalidJson));

        fs::write(dir.path().join("List.json"), "[1]").expect("seed");
        assert_eq!(store.load("List"), Err(ProfileError::NotAnObject));

        fs::write(dir.path().join("Values.json"), r#"{"flag": [1]}"#).expect("seed");
        assert_eq!(store.load("Values"), Err(ProfileError::BadValue));

        fs::write(dir.path().join("Good.json"), r#"{"flag": true}"#).expect("seed");
        assert_eq!(
            store.load("Good").expect("load").get("flag"),
            Some(&json!("True"))
        );
    }

    #[test]
    fn profile_rename_and_delete_handle_collisions() {
        let dir = TempDir::new("profile-rename");
        let store = FastFlagProfileStore::in_directory(dir.path().to_path_buf());
        store.save("One", &json!({"FFlagA": true})).expect("save");
        store.save("Two", &json!({"FFlagB": true})).expect("save");

        assert_eq!(store.rename("One", "Two"), Err(ProfileError::NameTaken));
        assert_eq!(store.rename("One", "Three").expect("rename"), "Three");
        assert_eq!(store.rename("Absent", "Four"), Err(ProfileError::Missing));
        store.delete("Three").expect("delete");
        assert_eq!(store.delete("Three"), Err(ProfileError::Missing));
    }

    #[test]
    fn roblox_dirs_round_trip_and_ignore_duplicates() {
        let dir = TempDir::new("roblox-dirs");
        let path = dir.path().join("roblox_dirs.json");
        let store = RobloxDirStore::at_file(path.clone());

        let first = PathBuf::from("/Applications/Roblox.app/Contents/Resources");
        let second = PathBuf::from("/Users/me/Froststrap/Versions/x/Resources");
        store
            .save(&[first.clone(), second.clone(), first.clone()])
            .expect("save");

        let text = fs::read_to_string(&path).expect("read");
        assert_eq!(
            text,
            "{\n  \"roblox_dirs\": [\n    \"/Applications/Roblox.app/Contents/Resources\",\n    \"/Users/me/Froststrap/Versions/x/Resources\"\n  ]\n}"
        );
        assert_eq!(store.load(), vec![first, second]);
    }

    #[test]
    fn roblox_dirs_tolerate_broken_files() {
        let dir = TempDir::new("roblox-dirs-bad");
        let path = dir.path().join("roblox_dirs.json");

        fs::write(&path, "not json").expect("seed");
        assert!(RobloxDirStore::at_file(path.clone()).load().is_empty());

        fs::write(&path, r#"{"roblox_dirs": "nope"}"#).expect("seed");
        assert!(RobloxDirStore::at_file(path).load().is_empty());
    }
}
