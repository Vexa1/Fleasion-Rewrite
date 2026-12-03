//! macOS Roblox cache clearing, ported from `platform_macos.delete_cache`.
//!
//! Deleting Roblox's caches makes it re-download assets through Fleasion, so a
//! replacement actually takes effect. Fleasion's own reusable downloads
//! (`cache/predownloaded`, `cache/fflag_browser.json`) are preserved, because
//! clearing them would throw away work the user cannot get back offline.
//!
//! Process handling stays behind [`RobloxProcessControl`] so this module is
//! testable without Roblox and platform code keeps owning `pgrep`/`kill`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::paths::{roblox_gdk_storage_db, roblox_storage_db};

/// Suffixes of the SQLite sidecar files that accompany `rbx-storage.db`.
pub const STORAGE_DB_SIDECARS: [&str; 2] = ["-wal", "-shm"];

/// Cached FastFlag catalog kept across cache clears.
pub const FFLAG_CATALOG_FILENAME: &str = "fflag_browser.json";

/// How long to wait for Roblox to exit after termination (`wait_for_roblox_exit`).
pub const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Paths cleared by [`clear_roblox_cache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RobloxCachePaths {
    /// `~/Library/Roblox/rbx-storage.db`.
    pub storage_db: PathBuf,
    /// `~/Library/RobloxPCGDK/rbx-storage.db`.
    pub storage_db_gdk: PathBuf,
    /// `~/Library/Roblox/rbx-storage`.
    pub storage_folder: PathBuf,
    /// Fleasion's own `<config>/cache` directory.
    pub app_cache_dir: PathBuf,
    /// Entries inside [`Self::app_cache_dir`] that survive the clear.
    pub preserved: Vec<PathBuf>,
}

impl RobloxCachePaths {
    /// Standard macOS locations for the current user.
    #[must_use]
    pub fn macos_default() -> Self {
        let storage_db = roblox_storage_db();
        let storage_folder = storage_db
            .parent()
            .map(|parent| parent.join("rbx-storage"))
            .unwrap_or_else(|| PathBuf::from("rbx-storage"));
        let app_cache_dir = crate::config_dir().join("cache");
        let preserved = vec![
            app_cache_dir.join("predownloaded"),
            app_cache_dir.join(FFLAG_CATALOG_FILENAME),
        ];
        Self {
            storage_db,
            storage_db_gdk: roblox_gdk_storage_db(),
            storage_folder,
            app_cache_dir,
            preserved,
        }
    }

    /// Explicit paths, for tests and non-standard installs.
    #[must_use]
    pub fn new(
        storage_db: PathBuf,
        storage_db_gdk: PathBuf,
        storage_folder: PathBuf,
        app_cache_dir: PathBuf,
    ) -> Self {
        let preserved = vec![
            app_cache_dir.join("predownloaded"),
            app_cache_dir.join(FFLAG_CATALOG_FILENAME),
        ];
        Self {
            storage_db,
            storage_db_gdk,
            storage_folder,
            app_cache_dir,
            preserved,
        }
    }
}

/// Roblox process state needed before the caches can be deleted.
pub trait RobloxProcessControl {
    /// Whether a Roblox Player is running.
    fn is_running(&self) -> bool;

    /// Ask Roblox to terminate.
    fn terminate(&mut self);

    /// Wait up to `timeout` for the last Player process to exit.
    fn wait_for_exit(&mut self, timeout: Duration) -> bool;
}

/// Delete Roblox's caches and Fleasion's converted-object cache.
///
/// Returns Python's human-readable progress messages. Nothing is deleted while
/// Roblox is still running: termination is retried and the clear is aborted if
/// the process does not exit.
pub fn clear_roblox_cache(
    paths: &RobloxCachePaths,
    process: &mut dyn RobloxProcessControl,
) -> Vec<String> {
    let mut messages = Vec::new();
    if process.is_running() {
        messages.push("Roblox is running, terminating...".to_owned());
        process.terminate();
        if process.wait_for_exit(EXIT_TIMEOUT) {
            messages.push("Roblox terminated successfully".to_owned());
        } else {
            messages.push("Roblox termination timed out".to_owned());
            messages.push("Cache deletion aborted".to_owned());
            return messages;
        }
    } else {
        messages.push("Roblox was closed".to_owned());
    }

    delete_path(&paths.storage_db, &mut messages, "Storage database");
    for suffix in STORAGE_DB_SIDECARS {
        let mut sidecar = paths.storage_db.clone().into_os_string();
        sidecar.push(suffix);
        let sidecar = PathBuf::from(sidecar);
        if sidecar.exists() {
            let label = format!("Storage database {suffix}");
            delete_path(&sidecar, &mut messages, &label);
        }
    }
    if paths.storage_db_gdk.parent().is_some_and(Path::exists) {
        delete_path(
            &paths.storage_db_gdk,
            &mut messages,
            "Storage database (GDK)",
        );
    }
    delete_path(&paths.storage_folder, &mut messages, "Storage folder");

    if paths.app_cache_dir.exists() {
        match delete_app_cache_contents(paths) {
            Ok(()) => messages.push("Fleasion obj cache deleted successfully".to_owned()),
            Err(error) => {
                messages.push(delete_failure_message("obj cache", &error));
            }
        }
    }

    messages
}

/// Delete every entry in the app cache except the preserved ones.
fn delete_app_cache_contents(paths: &RobloxCachePaths) -> std::io::Result<()> {
    for child in fs::read_dir(&paths.app_cache_dir)? {
        let child = child?;
        let path = child.path();
        if paths.preserved.iter().any(|kept| kept == &path) {
            continue;
        }
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn delete_path(path: &Path, messages: &mut Vec<String>, label: &str) {
    if !path.exists() {
        messages.push(format!("{label} not found"));
        return;
    }
    let result = if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match result {
        Ok(()) => messages.push(format!("{label} deleted successfully")),
        Err(error) => messages.push(delete_failure_message(label, &error)),
    }
}

fn delete_failure_message(label: &str, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "Failed to delete {}: permission denied",
            label.to_lowercase()
        )
    } else {
        format!("Failed to delete {}: {error}", label.to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProcess {
        running: bool,
        exits: bool,
        terminated: bool,
    }

    impl RobloxProcessControl for FakeProcess {
        fn is_running(&self) -> bool {
            self.running
        }

        fn terminate(&mut self) {
            self.terminated = true;
            self.running = false;
            if !self.exits {
                self.running = true;
            }
        }

        fn wait_for_exit(&mut self, _timeout: Duration) -> bool {
            self.exits
        }
    }

    fn seed(dir: &Path) -> RobloxCachePaths {
        let roblox = dir.join("Library/Roblox");
        let cache = dir.join("config/cache");
        fs::create_dir_all(&roblox).unwrap();
        fs::create_dir_all(roblox.join("rbx-storage")).unwrap();
        fs::create_dir_all(cache.join("predownloaded")).unwrap();
        fs::write(cache.join(FFLAG_CATALOG_FILENAME), b"{}").unwrap();
        fs::create_dir_all(cache.join("orm_cdn_cache")).unwrap();
        fs::write(cache.join("stray.dat"), b"x").unwrap();
        fs::write(roblox.join("rbx-storage.db"), b"db").unwrap();
        fs::write(roblox.join("rbx-storage.db-wal"), b"wal").unwrap();
        fs::write(roblox.join("rbx-storage.db-shm"), b"shm").unwrap();

        let paths = RobloxCachePaths::new(
            roblox.join("rbx-storage.db"),
            dir.join("Library/RobloxPCGDK/rbx-storage.db"),
            roblox.join("rbx-storage"),
            cache.clone(),
        );
        paths
    }

    #[test]
    fn deletes_roblox_caches_and_preserves_fleasion_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let paths = seed(dir.path());
        let mut process = FakeProcess {
            running: false,
            exits: true,
            terminated: false,
        };
        let messages = clear_roblox_cache(&paths, &mut process);

        assert_eq!(messages[0], "Roblox was closed");
        assert!(messages.contains(&"Storage database deleted successfully".to_owned()));
        assert!(messages.contains(&"Storage database -wal deleted successfully".to_owned()));
        assert!(messages.contains(&"Storage database -shm deleted successfully".to_owned()));
        assert!(messages.contains(&"Storage folder deleted successfully".to_owned()));
        assert!(messages.contains(&"Fleasion obj cache deleted successfully".to_owned()));
        // Python says nothing about GDK when its folder does not exist.
        assert!(!messages.iter().any(|message| message.contains("GDK")));

        assert!(!paths.storage_db.exists());
        assert!(!paths.storage_folder.exists());
        assert!(paths.app_cache_dir.join("predownloaded").is_dir());
        assert!(paths.app_cache_dir.join(FFLAG_CATALOG_FILENAME).is_file());
        assert!(!paths.app_cache_dir.join("orm_cdn_cache").exists());
        assert!(!paths.app_cache_dir.join("stray.dat").exists());
        assert!(!process.terminated);
    }

    #[test]
    fn running_roblox_is_terminated_first() {
        let dir = tempfile::tempdir().unwrap();
        let paths = seed(dir.path());
        let mut process = FakeProcess {
            running: true,
            exits: true,
            terminated: false,
        };
        let messages = clear_roblox_cache(&paths, &mut process);
        assert_eq!(messages[0], "Roblox is running, terminating...");
        assert_eq!(messages[1], "Roblox terminated successfully");
        assert!(process.terminated);
        assert!(!paths.storage_db.exists());
    }

    #[test]
    fn failed_termination_aborts_before_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let paths = seed(dir.path());
        let mut process = FakeProcess {
            running: true,
            exits: false,
            terminated: false,
        };
        let messages = clear_roblox_cache(&paths, &mut process);
        assert_eq!(
            messages,
            vec![
                "Roblox is running, terminating...",
                "Roblox termination timed out",
                "Cache deletion aborted",
            ]
        );
        assert!(paths.storage_db.exists());
        assert!(paths.storage_folder.exists());
    }

    #[test]
    fn gdk_storage_is_removed_when_its_folder_exists() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = seed(dir.path());
        let gdk = dir.path().join("Library/RobloxPCGDK");
        fs::create_dir_all(&gdk).unwrap();
        fs::write(gdk.join("rbx-storage.db"), b"gdk").unwrap();
        paths.storage_db_gdk = gdk.join("rbx-storage.db");

        let mut process = FakeProcess {
            running: false,
            exits: true,
            terminated: false,
        };
        let messages = clear_roblox_cache(&paths, &mut process);
        assert!(messages.contains(&"Storage database (GDK) deleted successfully".to_owned()));
        assert!(!paths.storage_db_gdk.exists());
    }
}
