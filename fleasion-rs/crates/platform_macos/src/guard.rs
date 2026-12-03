//! Read-only guard for the Roblox files Fleasion manages.
//!
//! Ported from `ModificationManager._protect_managed_files_locked`,
//! `_clear_managed_file_read_only_locked` and the `read_only_modes.json` state
//! file in `src/fleasion/modifications/manager.py`. While Fleasion is open the
//! files it owns are held read-only, so a launcher or a second tool cannot
//! quietly replace them; the exact original mode of every file is recorded and
//! put back when the guard is released, including after a crash, because the
//! record is kept on disk.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fleasion_core::paths::read_only_modes_file;
use serde_json::Value;

use crate::fsutil;

/// Tracks which managed files Fleasion made read-only and how they looked.
#[derive(Debug)]
pub struct ReadOnlyGuard {
    state_file: PathBuf,
    modes: Mutex<BTreeMap<PathBuf, u32>>,
}

impl ReadOnlyGuard {
    /// Guard using the application's persisted state file.
    #[must_use]
    pub fn new() -> Self {
        Self::at_file(read_only_modes_file())
    }

    /// Guard using an explicit state file, for tests and helpers.
    #[must_use]
    pub fn at_file(state_file: PathBuf) -> Self {
        let modes = load_modes(&state_file);
        Self {
            state_file,
            modes: Mutex::new(modes),
        }
    }

    /// State file holding the recorded modes.
    #[must_use]
    pub fn state_file(&self) -> &Path {
        &self.state_file
    }

    /// Number of files currently recorded (including ones restored by a
    /// previous crash and not yet re-protected).
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.lock().len()
    }

    /// Whether `path` is recorded as guarded.
    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        self.lock().contains_key(path)
    }

    /// Record each path's current mode and clear its owner-write bit.
    ///
    /// Returns how many files became read-only in this call.
    pub fn protect(&self, paths: &[PathBuf]) -> usize {
        let mut modes = self.lock();
        let mut newly_protected = 0;
        let mut changed = false;

        for path in paths {
            if !path.is_file() {
                continue;
            }
            let Ok(mode) = fsutil::mode_of(path) else {
                continue;
            };
            if !modes.contains_key(path) {
                modes.insert(path.clone(), mode);
                changed = true;
                newly_protected += 1;
            }
            if fsutil::make_read_only(path).unwrap_or(false) {
                changed = true;
            }
        }

        if changed {
            let _ = save_modes(&self.state_file, &modes);
        }
        newly_protected
    }

    /// Temporarily allow writes without forgetting the recorded modes.
    pub fn unlock(&self, paths: &[PathBuf]) -> usize {
        // Serialise with `protect`: a background re-apply pass must not put the
        // read-only bit back between this unlock and the caller's write.
        let _modes = self.lock();
        let mut unlocked = 0;
        for path in paths {
            if path.exists() && fsutil::make_writable(path).unwrap_or(false) {
                unlocked += 1;
            }
        }
        unlocked
    }

    /// Run `action` with `paths` writable while holding the guard lock.
    ///
    /// The lock is held across the write, so a concurrent watcher pass cannot
    /// re-apply the read-only bits mid-write and make it fail with `EACCES`.
    /// Recorded modes are re-applied read-only afterwards, exactly as `protect`
    /// would leave them.
    pub fn with_writable<T>(&self, paths: &[PathBuf], action: impl FnOnce() -> T) -> T {
        let modes = self.lock();
        for path in paths {
            if path.is_file() {
                fsutil::clear_write_barriers(path);
                let _ = fsutil::make_writable(path);
            }
        }
        let result = action();
        for path in paths {
            if !path.is_file() {
                continue;
            }
            if let Some(mode) = modes.get(path).copied() {
                let _ = fsutil::set_mode(path, mode & !0o200);
            } else {
                let _ = fsutil::make_read_only(path);
            }
        }
        result
    }

    /// Put the recorded mode back and stop tracking these paths.
    pub fn release(&self, paths: &[PathBuf]) -> usize {
        let mut modes = self.lock();
        let mut released = 0;
        for path in paths {
            let Some(mode) = modes.remove(path) else {
                continue;
            };
            if path.exists() {
                fsutil::clear_write_barriers(path);
                let _ = fsutil::set_mode(path, mode);
                released += 1;
            }
        }
        let _ = save_modes(&self.state_file, &modes);
        released
    }

    /// Restore every guarded file, as on application exit.
    pub fn restore_all(&self) -> usize {
        let paths: Vec<PathBuf> = {
            let modes = self.lock();
            modes.keys().cloned().collect()
        };
        self.release(&paths)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<PathBuf, u32>> {
        self.modes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for ReadOnlyGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        self.restore_all();
    }
}

fn load_modes(state_file: &Path) -> BTreeMap<PathBuf, u32> {
    let Ok(raw) = fs::read(state_file) else {
        return BTreeMap::new();
    };
    let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
        return BTreeMap::new();
    };
    let Some(object) = value.as_object() else {
        return BTreeMap::new();
    };
    let mut modes = BTreeMap::new();
    for (path, mode) in object {
        let Some(mode) = mode.as_u64().and_then(|value| u32::try_from(value).ok()) else {
            continue;
        };
        modes.insert(PathBuf::from(path), mode);
    }
    modes
}

fn save_modes(state_file: &Path, modes: &BTreeMap<PathBuf, u32>) -> io::Result<()> {
    if modes.is_empty() {
        return match fs::remove_file(state_file) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
    }
    let mut object = serde_json::Map::new();
    for (path, mode) in modes {
        object.insert(path.to_string_lossy().into_owned(), Value::from(*mode));
    }
    let serialised = serde_json::to_vec_pretty(&Value::Object(object)).map_err(io::Error::other)?;
    fsutil::write_atomic(state_file, &serialised)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guarded_file(dir: &Path) -> PathBuf {
        let path = dir.join("cacert.pem");
        fs::write(&path, "bundle").expect("write");
        fsutil::set_mode(&path, 0o644).expect("mode");
        path
    }

    #[test]
    fn protects_and_restores_the_exact_mode() {
        let dir = tempfile::tempdir().expect("temp");
        let file = guarded_file(dir.path());
        let guard = ReadOnlyGuard::at_file(dir.path().join("read_only_modes.json"));

        assert_eq!(guard.protect(std::slice::from_ref(&file)), 1);
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o200, 0);
        assert!(guard.is_protected(&file));

        assert_eq!(guard.restore_all(), 1);
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o777, 0o644);
        assert_eq!(guard.tracked(), 0);
        assert!(!guard.state_file().exists());
    }

    #[test]
    fn persisted_modes_survive_a_restart() {
        let dir = tempfile::tempdir().expect("temp");
        let file = guarded_file(dir.path());
        let state = dir.path().join("read_only_modes.json");
        {
            let guard = ReadOnlyGuard::at_file(state.clone());
            guard.protect(std::slice::from_ref(&file));
            std::mem::forget(guard);
        }
        assert!(state.is_file());

        let reopened = ReadOnlyGuard::at_file(state);
        assert_eq!(reopened.tracked(), 1);
        assert_eq!(reopened.restore_all(), 1);
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o777, 0o644);
    }

    #[test]
    fn with_writable_writes_and_leaves_the_files_read_only() {
        let dir = tempfile::tempdir().expect("temp");
        let file = guarded_file(dir.path());
        let guard = ReadOnlyGuard::at_file(dir.path().join("modes.json"));
        guard.protect(std::slice::from_ref(&file));

        guard.with_writable(std::slice::from_ref(&file), || {
            fs::write(&file, "patched").expect("write inside the window");
        });

        assert_eq!(fs::read_to_string(&file).expect("read"), "patched");
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o200, 0);
        assert!(guard.is_protected(&file));
    }

    #[test]
    fn unlock_allows_a_write_without_forgetting_the_guard() {
        let dir = tempfile::tempdir().expect("temp");
        let file = guarded_file(dir.path());
        let guard = ReadOnlyGuard::at_file(dir.path().join("modes.json"));
        guard.protect(std::slice::from_ref(&file));

        assert_eq!(guard.unlock(std::slice::from_ref(&file)), 1);
        fs::write(&file, "patched").expect("write");
        assert!(guard.is_protected(&file));
        assert_eq!(guard.restore_all(), 1);
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o777, 0o644);
    }

    #[test]
    fn drop_restores_permissions_on_exit() {
        let dir = tempfile::tempdir().expect("temp");
        let file = guarded_file(dir.path());
        {
            let guard = ReadOnlyGuard::at_file(dir.path().join("modes.json"));
            guard.protect(std::slice::from_ref(&file));
            assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o200, 0);
        }
        assert_eq!(fsutil::mode_of(&file).expect("mode") & 0o777, 0o644);
    }
}
