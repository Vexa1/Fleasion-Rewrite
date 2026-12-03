//! Untouched copies of the Roblox files Fleasion rewrites.
//!
//! Python stashes originals next to the modifications it makes (see
//! `stash_paths.py`) and restores them on demand. The macOS port keeps one
//! copy per original file under `<config>/roblox_backups`, keyed by a digest of
//! the original path, plus a small record saying whether the file existed at
//! all — so a file Fleasion created can be removed again instead of restored.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fleasion_core::paths::roblox_backup_dir;
use sha2::{Digest as _, Sha256};

use crate::fsutil;

/// Recorded state of one backed-up file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    /// Path the backup belongs to.
    pub path: PathBuf,
    /// Whether the file existed before Fleasion touched it.
    pub existed: bool,
}

/// Store of original Roblox file contents.
#[derive(Debug, Clone)]
pub struct BackupStore {
    root: PathBuf,
}

impl BackupStore {
    /// Store in the application data folder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: roblox_backup_dir(),
        }
    }

    /// Store under an explicit directory.
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// Directory holding the backups.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether a usable original is already recorded for `path`.
    #[must_use]
    pub fn has_backup(&self, path: &Path) -> bool {
        match self.read_record(path) {
            Ok(Some(record)) => !record.existed || self.data_path(path).is_file(),
            _ => false,
        }
    }

    /// Copy `path` aside once, before its first modification.
    ///
    /// Returns `true` when a new record was created. A missing file is recorded
    /// as "did not exist" so [`Self::restore`] can delete it later.
    pub fn ensure_backup(&self, path: &Path) -> io::Result<bool> {
        if self.has_backup(path) {
            return Ok(false);
        }
        fs::create_dir_all(&self.root)?;

        let existed = path.exists();
        if existed {
            let contents = fs::read(path)?;
            fsutil::write_atomic(&self.data_path(path), &contents)?;
        }
        let record = serde_json::json!({
            "path": path.to_string_lossy(),
            "existed": existed,
        });
        fsutil::write_atomic(
            &self.record_path(path),
            serde_json::to_vec_pretty(&record)?.as_slice(),
        )?;
        Ok(true)
    }

    /// Replace a recorded original with the file's current bytes.
    ///
    /// A Roblox update can replace a file Fleasion backed up earlier. The new
    /// upstream file is the original that [`Self::restore`] must put back, so
    /// the record and its data are refreshed before the next patch.
    pub fn refresh_backup(&self, path: &Path) -> io::Result<bool> {
        fs::create_dir_all(&self.root)?;
        let existed = path.exists();
        if existed {
            let contents = fs::read(path)?;
            fsutil::write_atomic(&self.data_path(path), &contents)?;
        } else {
            let _ = fs::remove_file(self.data_path(path));
        }
        let record = serde_json::json!({
            "path": path.to_string_lossy(),
            "existed": existed,
        });
        fsutil::write_atomic(
            &self.record_path(path),
            serde_json::to_vec_pretty(&record)?.as_slice(),
        )?;
        Ok(true)
    }

    /// Put a file back the way it was, or delete it when Fleasion created it.
    ///
    /// Returns `true` when something was restored.
    pub fn restore(&self, path: &Path) -> io::Result<bool> {
        let Some(record) = self.read_record(path)? else {
            return Ok(false);
        };

        if record.existed {
            let contents = fs::read(self.data_path(path))?;
            fsutil::write_preserving_mode(path, &contents)?;
        } else if path.exists() {
            fsutil::clear_write_barriers(path);
            let _ = fsutil::make_writable(path);
            fs::remove_file(path)?;
        }

        let _ = fs::remove_file(self.data_path(path));
        let _ = fs::remove_file(self.record_path(path));
        Ok(true)
    }

    /// Recorded state for `path`, when one exists.
    pub fn read_record(&self, path: &Path) -> io::Result<Option<BackupRecord>> {
        let raw = match fs::read(self.record_path(path)) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(None);
        };
        let existed = value
            .get("existed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        Ok(Some(BackupRecord {
            path: path.to_path_buf(),
            existed,
        }))
    }

    /// Path of the stored original bytes.
    #[must_use]
    pub fn data_path(&self, path: &Path) -> PathBuf {
        self.root.join(format!("{}.backup", self.key(path)))
    }

    /// Path of the JSON record.
    #[must_use]
    pub fn record_path(&self, path: &Path) -> PathBuf {
        self.root.join(format!("{}.json", self.key(path)))
    }

    fn key(&self, path: &Path) -> String {
        let mut hasher = Sha256::new();
        hasher.update(path.to_string_lossy().as_bytes());
        let digest = hasher.finalize();
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl Default for BackupStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_up_once_and_restores_the_original() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("cacert.pem");
        fs::write(&file, "original").expect("write");
        let store = BackupStore::at(dir.path().join("backups"));

        assert!(store.ensure_backup(&file).expect("backup"));
        assert!(!store.ensure_backup(&file).expect("already backed up"));
        fs::write(&file, "patched").expect("overwrite");

        assert!(store.restore(&file).expect("restore"));
        assert_eq!(fs::read_to_string(&file).expect("read"), "original");
        assert!(!store.has_backup(&file));
    }

    #[test]
    fn refresh_replaces_a_stale_original_after_an_upstream_update() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("cacert.pem");
        fs::write(&file, "first upstream").expect("write");
        let store = BackupStore::at(dir.path().join("backups"));

        store.ensure_backup(&file).expect("backup");
        fs::write(&file, "updated upstream").expect("update");
        store.refresh_backup(&file).expect("refresh");
        fs::write(&file, "patched").expect("patch");

        assert!(store.restore(&file).expect("restore"));
        assert_eq!(fs::read_to_string(&file).expect("read"), "updated upstream");
    }

    #[test]
    fn restores_absence_and_deletes_created_files() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("ClientAppSettings.json");
        let store = BackupStore::at(dir.path().join("backups"));

        assert!(store.ensure_backup(&file).expect("backup"));
        fs::write(&file, "{}").expect("create");
        assert!(store.restore(&file).expect("restore"));
        assert!(!file.exists());
    }

    #[test]
    fn restores_after_the_target_became_read_only() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("cacert.pem");
        fs::write(&file, "original").expect("write");
        let store = BackupStore::at(dir.path().join("backups"));
        store.ensure_backup(&file).expect("backup");
        fs::write(&file, "patched").expect("overwrite");
        fsutil::make_read_only(&file).expect("read only");

        assert!(store.restore(&file).expect("restore"));
        assert_eq!(fs::read_to_string(&file).expect("read"), "original");
    }
}
