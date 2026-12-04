//! `ClientSettings/ClientAppSettings.json`: the FastFlags Roblox reads at
//! startup.
//!
//! `DFIntSecondsBetweenDynamicVariableReloading=0` mirrors Python's
//! `DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG`, which is added to every ClientSettings
//! response and startup file.
//!
//! `DFFlagHttpUseEmbeddedCaCerts=False` is a deliberate Rust-only difference:
//! Python preserves the upstream value because it patches `ssl/cacert.pem`
//! *and* trusts the CA in the login keychain. This port keeps writing `False`
//! (as `README.md` documents) because the proxy CA is now trusted in that
//! keychain too (`platform_macos::keychain`), so the system store Roblox then
//! uses contains our root; without that trust the client fails with
//! `HttpError: TlsVerificationFail` while downloading critical settings.
//!
//! The file is merged, never replaced: flags the user or a launcher already set
//! stay exactly as they were.
//!
//! Two files per install, the same pair `fflag_manager.client_settings_targets_
//! for_resource_dir` writes:
//!
//! * `<Resources>/ClientSettings/ClientAppSettings.json`, which Roblox reads for
//!   its normal startup settings;
//! * `<Contents>/MacOS/ClientSettings/ClientAppSettings.json`, which AppleBlox
//!   deletes and recreates immediately before it starts Roblox and which Roblox
//!   reads early in startup. It is created when missing, because otherwise the
//!   forced flag never reaches that location on a machine without AppleBlox, and
//!   re-asserted during the launch window by [`crate::launch_guard`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fleasion_core::flog;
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
    /// Value re-read from disk after the write.
    pub value: Option<String>,
    /// Whether the re-read value is exactly `False`.
    pub verified: bool,
}

/// One startup settings file, held in the resources root or in the bundle's
/// `MacOS` folder. Both are written, created if missing.
///
/// `fflag_manager.client_settings_targets_for_resource_dir` returns the same two
/// paths for a macOS app bundle, and `_write_client_settings_target` creates the
/// parent directory before writing.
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
            paths.push(
                contents
                    .join("MacOS")
                    .join("ClientSettings")
                    .join("ClientAppSettings.json"),
            );
        }
    }
    paths
}

/// Force the certificate FastFlags into every startup settings file.
pub fn force_ca_flags(
    resources: &Path,
    backups: &BackupStore,
) -> Result<Vec<FlagChange>, SettingsError> {
    let mut changes = Vec::new();
    for path in settings_paths(resources) {
        changes.push(force_ca_flags_in(&path, backups)?);
    }
    Ok(changes)
}

/// Force the flags into one startup settings file and log the result.
///
/// The per-file entry point exists for the launch guard, which re-asserts only
/// the files a bootstrapper just rewrote.
pub fn force_ca_flags_in(path: &Path, backups: &BackupStore) -> Result<FlagChange, SettingsError> {
    let change = write_forced_flags(path, backups)?;
    log_change(&change);
    Ok(change)
}

/// Merge the flags into one file without logging.
fn write_forced_flags(path: &Path, backups: &BackupStore) -> Result<FlagChange, SettingsError> {
    let flags = forced_flags();
    let existing_exists = path.is_file();
    let existing = if existing_exists {
        fs::read_to_string(path).unwrap_or_default()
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
        return Ok(flag_change(path.to_path_buf(), false, false));
    }

    backups
        .ensure_backup(path)
        .map_err(|error| SettingsError::Backup {
            path: path.to_path_buf(),
            source: error,
        })?;

    let serialised = serde_json::to_vec_pretty(&after).map_err(|error| SettingsError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(error),
    })?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| SettingsError::Io {
            path: path.to_path_buf(),
            source: error,
        })?;
    }
    fsutil::write_preserving_mode(path, &serialised).map_err(|error| SettingsError::Io {
        path: path.to_path_buf(),
        source: error,
    })?;
    Ok(flag_change(path.to_path_buf(), true, !existing_exists))
}

fn log_change(change: &FlagChange) {
    flog!(
        info,
        Fflag,
        "{} {} ({})",
        if change.changed {
            "Wrote startup flags to"
        } else {
            "Startup flags already current in"
        },
        change.path.display(),
        if change.created {
            "created"
        } else {
            "existing"
        }
    );
    if let Some(value) = &change.value {
        flog!(
            info,
            Fflag,
            "{EMBEDDED_CA_FLAG} in {}: {value} (verified={})",
            change.path.display(),
            change.verified
        );
    }
}

/// Cheap change detector for a settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsSignature {
    /// Modification time in nanoseconds since the Unix epoch.
    pub modified_ns: u128,
    /// File size in bytes.
    pub size: u64,
}

/// Signature of `path`, or `None` when it does not exist.
#[must_use]
pub fn signature(path: &Path) -> Option<SettingsSignature> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(SettingsSignature {
        modified_ns: modified.as_nanos(),
        size: meta.len(),
    })
}

fn flag_change(path: PathBuf, changed: bool, created: bool) -> FlagChange {
    let value = flag_value(&path, EMBEDDED_CA_FLAG);
    let verified = value
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("False"));
    FlagChange {
        path,
        changed,
        created,
        value,
        verified,
    }
}

/// Read one startup flag as a string from `path`.
#[must_use]
pub fn flag_value(path: &Path, name: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let value = serde_json::from_str::<Value>(&text).ok()?;
    value
        .as_object()?
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Whether `path` currently carries one flag with the expected value.
#[must_use]
pub fn has_flag(path: &Path, name: &str, expected: &str) -> bool {
    flag_value(path, name)
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case(expected))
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

/// Whether `path` carries the certificate flag with the exact value.
#[must_use]
pub fn has_ca_flag(path: &Path) -> bool {
    has_flag(path, EMBEDDED_CA_FLAG, "False")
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
        assert_eq!(changes.len(), 2, "resources and MacOS startup files");
        assert!(changes[0].changed && changes[0].created);
        assert!(changes[1].changed && changes[1].created);

        let path = &changes[0].path;
        assert!(has_forced_flags(path));
        assert!(changes[0].verified);
        assert_eq!(changes[0].value.as_deref(), Some("False"));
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
        assert!(second[0].verified);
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
    fn both_startup_settings_files_are_written_and_created() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let app = dir.path().join("Roblox.app");
        let resources = app.join("Contents").join("Resources");
        fs::create_dir_all(resources.join("ClientSettings")).expect("resources");

        let launch = app
            .join("Contents")
            .join("MacOS")
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        fs::create_dir_all(launch.parent().expect("parent")).expect("macos");
        fs::write(&launch, "{\"FFlagBootstrapper\":\"True\"}").expect("seed");

        assert_eq!(settings_paths(&resources).len(), 2);
        let changes = force_ca_flags(&resources, &backups).expect("force");
        assert_eq!(changes.len(), 2);
        assert!(has_forced_flags(&launch));
        assert!(changes[1].verified);
        let value: Value =
            serde_json::from_str(&fs::read_to_string(&launch).expect("read")).expect("json");
        assert_eq!(value["FFlagBootstrapper"], Value::String("True".to_owned()));
    }

    #[test]
    fn a_missing_launch_settings_file_is_created() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let app = dir.path().join("Roblox.app");
        let resources = app.join("Contents").join("Resources");
        fs::create_dir_all(&resources).expect("resources");

        let launch = app
            .join("Contents")
            .join("MacOS")
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        assert!(!launch.exists());

        let changes = force_ca_flags(&resources, &backups).expect("force");
        assert_eq!(changes.len(), 2);
        assert!(changes[1].created, "the MacOS startup file is created");
        assert!(has_forced_flags(&launch));

        // Restoring removes the file Fleasion created there and the original
        // resources file is deleted as well.
        restore_ca_flags(&resources, &backups).expect("restore");
        assert!(!launch.exists());
    }

    #[test]
    fn a_rewritten_file_is_noticed_by_its_signature() {
        let dir = tempfile::tempdir().expect("temp");
        let backups = BackupStore::at(dir.path().join("backups"));
        let resources = dir.path().join("Resources");
        fs::create_dir_all(&resources).expect("resources");
        force_ca_flags(&resources, &backups).expect("force");

        let path = resources
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        let first = signature(&path).expect("signature");
        assert_eq!(signature(&path), Some(first));

        fs::write(&path, "{}").expect("rewrite");
        assert_ne!(signature(&path), Some(first));
        assert_eq!(signature(&dir.path().join("missing.json")), None);
    }
}
