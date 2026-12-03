//! `ClientSettings/ClientAppSettings.json`: the FastFlags Roblox reads at
//! startup.
//!
//! Roblox otherwise verifies TLS against its own embedded CA list, so a patched
//! `ssl/cacert.pem` is ignored and the client fails with
//! `HttpError: TlsVerificationFail` while downloading critical settings. The
//! Python build ships the same override: `DFFlagHttpUseEmbeddedCaCerts=False`
//! plus `DFIntSecondsBetweenDynamicVariableReloading=0`, written into every
//! install's startup settings (see the FastFlags section of `README.md` and
//! `DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG` in
//! `src/fleasion/proxy/addons/custom_fflags.py`).
//!
//! The file is merged, never replaced: flags the user or a launcher already set
//! stay exactly as they were. Python also merges into the AppleBlox
//! `Contents/MacOS/ClientSettings/ClientAppSettings.json` that AppleBlox
//! regenerates on each launch (`reassert_macos_bootstrapper_flags`); that file
//! is upgraded in place only when it already exists.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::backup::BackupStore;
use crate::fsutil;

/// FastFlag that makes Roblox trust the patched `ssl/cacert.pem` bundle.
pub const EMBEDDED_CA_FLAG: &str = "DFFlagHttpUseEmbeddedCaCerts";
/// Flag that keeps dynamically loaded variables from overriding the startup
/// settings, ported from `DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG`.
pub const DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG: &str =
    "DFIntSecondsBetweenDynamicVariableReloading";

/// The exact values Fleasion forces into every startup settings file.
#[must_use]
pub fn forced_flags() -> [(&'static str, &'static str); 2] {
    [
        (EMBEDDED_CA_FLAG, "False"),
        (DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG, "0"),
    ]
}

/// What can go wrong while writing startup settings.
#[derive(Debug)]
pub enum SettingsError {
    /// A file operation failed.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// The backup store failed.
    Backup {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } | Self::Backup { path, source } => {
                write!(f, "failed to update {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for SettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::Backup { source, .. } => Some(source),
        }
    }
}

/// One file touched by a patch pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagChange {
    /// Settings file.
    pub path: PathBuf,
    /// Whether the file was rewritten.
    pub changed: bool,
    /// Whether Fleasion created the file.
    pub created: bool,
}

/// Startup settings files for one install.
///
/// The AppleBlox launch-time copy is only returned when it already exists, the
/// same condition Python uses before merging into it.
#[must_use]
pub fn settings_paths(resources: &Path) -> Vec<PathBuf> {
    let mut paths = vec![resources
        .join("ClientSettings")
        .join("ClientAppSettings.json")];

    let is_app_bundle = resources.file_name().and_then(|name| name.to_str()) == Some("Resources")
        && resources
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("Contents")
        && resources
            .parent()
            .and_then(Path::parent)
            .and_then(Path::extension)
            .and_then(|extension| extension.to_str())
            == Some("app");
    if is_app_bundle {
        if let Some(contents) = resources.parent() {
            let appleblox = contents
                .join("MacOS")
                .join("ClientSettings")
                .join("ClientAppSettings.json");
            if appleblox.is_file() {
                paths.push(appleblox);
            }
        }
    }
    paths
}

/// Force the certificate FastFlags into every startup settings file.
pub fn force_ca_flags(
    resources: &Path,
    backups: &BackupStore,
) -> Result<Vec<FlagChange>, SettingsError> {
    let flags = forced_flags();
    let mut changes = Vec::new();

    for path in settings_paths(resources) {
        let existing_exists = path.is_file();
        let existing = if existing_exists {
            fs::read_to_string(&path).unwrap_or_default()
        } else {
            String::new()
        };
        let mut object = serde_json::from_str::<Value>(&existing)
            .ok()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();

        let before = Value::Object(object.clone());
        for (name, value) in flags {
            object.insert(name.to_owned(), Value::String(value.to_owned()));
        }
        let after = Value::Object(object.clone());
        if existing_exists && before == after {
            changes.push(FlagChange {
                path,
                changed: false,
                created: false,
            });
            continue;
        }

        backups
            .ensure_backup(&path)
            .map_err(|error| SettingsError::Backup {
                path: path.clone(),
                source: error,
            })?;

        let serialised = serde_json::to_vec_pretty(&after).map_err(|error| SettingsError::Io {
            path: path.clone(),
            source: io::Error::other(error),
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| SettingsError::Io {
                path: path.clone(),
                source: error,
            })?;
        }
        fsutil::write_preserving_mode(&path, &serialised).map_err(|error| SettingsError::Io {
            path: path.clone(),
            source: error,
        })?;
        changes.push(FlagChange {
            path,
            changed: true,
            created: !existing_exists,
        });
    }
    Ok(changes)
}

/// Restore startup settings from their backups, deleting files Fleasion created.
///
/// Returns the paths that were restored.
pub fn restore_ca_flags(
    resources: &Path,
    backups: &BackupStore,
) -> Result<Vec<PathBuf>, SettingsError> {
    let mut restored = Vec::new();
    for path in settings_paths(resources) {
        let restored_this = backups
            .restore(&path)
            .map_err(|error| SettingsError::Backup {
                path: path.clone(),
                source: error,
            })?;
        if restored_this {
            restored.push(path);
        }
    }
    Ok(restored)
}

/// Whether `path` currently carries both forced flags with the right values.
#[must_use]
pub fn has_forced_flags(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    forced_flags().iter().all(|(name, expected)| {
        object
            .get(*name)
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(expected))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_settings_with_the_certificate_flags() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let resources = dir
            .path()
            .join("Roblox.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(&resources).expect("resources");

        let changes = force_ca_flags(&resources, &backups).expect("force");
        assert_eq!(changes.len(), 1);
        assert!(changes[0].changed && changes[0].created);

        let path = &changes[0].path;
        assert!(has_forced_flags(path));
        let value: Value =
            serde_json::from_str(&fs::read_to_string(path).expect("read")).expect("json");
        assert_eq!(value[EMBEDDED_CA_FLAG], Value::String("False".to_owned()));
        assert_eq!(
            value[DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG],
            Value::String("0".to_owned())
        );
    }

    #[test]
    fn merges_without_dropping_existing_flags_and_is_idempotent() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let resources = dir.path().join("Resources");
        fs::create_dir_all(resources.join("ClientSettings")).expect("clientsettings");
        let path = resources
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        fs::write(
            &path,
            "{\"FFlagUser\":\"True\",\"DFFlagHttpUseEmbeddedCaCerts\":\"True\"}",
        )
        .expect("seed");

        let first = force_ca_flags(&resources, &backups).expect("force");
        assert!(first[0].changed);
        let value: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(value["FFlagUser"], Value::String("True".to_owned()));
        assert_eq!(value[EMBEDDED_CA_FLAG], Value::String("False".to_owned()));

        let second = force_ca_flags(&resources, &backups).expect("force again");
        assert!(!second[0].changed, "an already patched file is left alone");
    }

    #[test]
    fn restore_deletes_a_created_file_and_restores_a_patched_one() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let resources = dir.path().join("Resources");
        fs::create_dir_all(&resources).expect("resources");

        force_ca_flags(&resources, &backups).expect("force");
        let created = resources
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        assert!(created.is_file());
        assert!(
            restore_ca_flags(&resources, &backups)
                .expect("restore")
                .len()
                == 1
        );
        assert!(!created.exists(), "a file Fleasion created is removed");

        fs::create_dir_all(created.parent().expect("parent")).expect("dir");
        let original = "{\"FFlagUser\":\"True\"}";
        fs::write(&created, original).expect("seed");
        force_ca_flags(&resources, &backups).expect("force");
        restore_ca_flags(&resources, &backups).expect("restore");
        assert_eq!(fs::read_to_string(&created).expect("read"), original);
    }

    #[test]
    fn appleblox_launch_settings_are_only_upgraded_when_present() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let app = dir.path().join("Roblox.app");
        let resources = app.join("Contents").join("Resources");
        fs::create_dir_all(resources.join("ClientSettings")).expect("resources");

        assert_eq!(settings_paths(&resources).len(), 1);

        let launch = app
            .join("Contents")
            .join("MacOS")
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        fs::create_dir_all(launch.parent().expect("parent")).expect("macos");
        fs::write(&launch, "{\"FFlagBootstrapper\":\"True\"}").expect("seed");

        let paths = settings_paths(&resources);
        assert_eq!(paths.len(), 2);
        let changes = force_ca_flags(&resources, &backups).expect("force");
        assert_eq!(changes.len(), 2);
        assert!(has_forced_flags(&launch));
        let value: Value =
            serde_json::from_str(&fs::read_to_string(&launch).expect("read")).expect("json");
        assert_eq!(value["FFlagBootstrapper"], Value::String("True".to_owned()));
    }
}
