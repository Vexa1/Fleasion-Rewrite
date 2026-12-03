//! Live refresh of the `configs/` folder.
//!
//! Ports `config/folder_watcher.py` without Qt: a polling watcher notices
//! config files copied in while Fleasion runs, waits one second for each file
//! to stop changing (editors write through temporary files), then imports it.
//! It also invalidates the replacement cache whenever the asset tree below
//! `configs/` changes, which is what makes a newly dropped `/Folder/file.ext`
//! asset resolve without a restart.
//!
//! The supported asset layout is the same one the config manager resolves:
//! one to ten folders below `configs/`, then the file name.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::configs::{ConfigFileStatus, ConfigManager, ImportError};
use crate::replacement::MAX_CONFIG_ASSET_FOLDER_DEPTH;

/// How long a new file must stay unchanged before it is inspected.
pub const IMPORT_STABILITY_DELAY: Duration = Duration::from_secs(1);

/// Why an externally copied config was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFailure {
    /// A different config already uses the destination name.
    Collision,
    /// Renaming the file failed.
    Io,
    /// The file is not valid JSON.
    Invalid,
    /// The file could not be read.
    Unreadable,
}

/// Something the watcher noticed during a poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigWatchEvent {
    /// A new config was adopted into `configs/`.
    Imported {
        /// File name the user dropped in.
        source: String,
        /// Name it now has in `configs/`.
        destination: String,
    },
    /// A candidate could not be imported.
    ImportFailure {
        /// Offending file name.
        name: String,
        /// Reason shown in the GUI warning.
        reason: ImportFailure,
    },
    /// A file below the watched asset folders changed.
    AssetsChanged,
}

/// Ignore hidden non-JSON files and editor atomic-save artifacts.
#[must_use]
pub fn is_ignored_name(name: &str) -> bool {
    if !name.starts_with('.') {
        return false;
    }
    if name.to_ascii_lowercase().starts_with(".goutputstream-") {
        return true;
    }
    !name.to_ascii_lowercase().ends_with(".json")
}

/// Return the directories a recursive watcher should cover (depth <= 10).
#[must_use]
pub fn watched_directories(folder: &Path) -> BTreeSet<PathBuf> {
    let mut watched = BTreeSet::from([folder.to_path_buf()]);
    let mut stack = vec![(folder.to_path_buf(), 0usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth >= MAX_CONFIG_ASSET_FOLDER_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let path = entry.path();
            watched.insert(path.clone());
            stack.push((path, depth + 1));
        }
    }
    watched
}

type AssetSnapshot = BTreeMap<PathBuf, (u128, u64)>;

fn asset_snapshot(folder: &Path) -> AssetSnapshot {
    let mut snapshot = AssetSnapshot::new();
    let mut stack = vec![(folder.to_path_buf(), 0usize)];
    while let Some((current, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if file_type.is_dir() {
                if depth < MAX_CONFIG_ASSET_FOLDER_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |elapsed| elapsed.as_nanos());
            snapshot.insert(path, (modified, metadata.len()));
        }
    }
    snapshot
}

/// Poll-based replacement for Qt's `QFileSystemWatcher`.
///
/// Call [`ConfigWatcher::poll`] on a timer (the GUI uses 500 ms). Files that
/// appear are imported after [`IMPORT_STABILITY_DELAY`]; any asset change
/// invalidates the replacement cache and reports [`ConfigWatchEvent::AssetsChanged`].
#[derive(Debug)]
pub struct ConfigWatcher {
    folder: PathBuf,
    known: BTreeSet<String>,
    ignored: BTreeSet<String>,
    pending: BTreeMap<String, Instant>,
    stability: Duration,
    assets: AssetSnapshot,
    stopped: bool,
}

impl ConfigWatcher {
    /// Start watching a `configs/` folder.
    ///
    /// Files already present are considered known, matching Python: only
    /// configurations that appear after startup are imported.
    #[must_use]
    pub fn new(folder: PathBuf) -> Self {
        let folder = if folder.is_dir() {
            folder
        } else {
            let _ = fs::create_dir_all(&folder);
            folder
        };
        let known = root_names(&folder);
        let assets = asset_snapshot(&folder);
        Self {
            folder,
            known,
            ignored: BTreeSet::new(),
            pending: BTreeMap::new(),
            stability: IMPORT_STABILITY_DELAY,
            assets,
            stopped: false,
        }
    }

    /// Start watching the `configs/` folder of an existing manager.
    #[must_use]
    pub fn for_manager(manager: &ConfigManager) -> Self {
        Self::new(manager.configs_dir().to_path_buf())
    }

    /// Directory being watched.
    #[must_use]
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Override the stability window (tests use a zero window).
    pub fn set_stability(&mut self, stability: Duration) {
        self.stability = stability;
    }

    /// Mark a config written by this process as known, so it is not imported
    /// again when the poll notices the new file.
    pub fn note_local_config(&mut self, name: &str) {
        let file = if name.ends_with(".json") {
            name.to_owned()
        } else {
            format!("{name}.json")
        };
        self.known.insert(file.clone());
        self.pending.remove(&file);
    }

    /// Stop watching; later polls return nothing.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.pending.clear();
    }

    /// Whether the watcher has been stopped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn refresh_asset_cache(
        &mut self,
        manager: &mut ConfigManager,
        events: &mut Vec<ConfigWatchEvent>,
    ) {
        let current = asset_snapshot(&self.folder);
        if current != self.assets {
            self.assets = current;
            manager.invalidate_replacements_cache();
            events.push(ConfigWatchEvent::AssetsChanged);
        }
    }

    /// Inspect new files and import those that have settled.
    pub fn poll(&mut self, manager: &mut ConfigManager) -> Vec<ConfigWatchEvent> {
        if self.stopped {
            return Vec::new();
        }
        let mut events = Vec::new();
        self.refresh_asset_cache(manager, &mut events);

        let files = root_files(&self.folder);
        let current_names: BTreeSet<String> = files.keys().cloned().collect();
        self.ignored.retain(|name| current_names.contains(name));
        self.pending.retain(|name, _| current_names.contains(name));

        let new_names: Vec<String> = current_names
            .difference(&self.known)
            .filter(|name| !self.ignored.contains(*name))
            .cloned()
            .collect();
        self.known = current_names;
        for name in new_names {
            self.pending.insert(name, Instant::now());
        }

        let now = Instant::now();
        let ready: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, first_seen)| now.duration_since(**first_seen) >= self.stability)
            .map(|(name, _)| name.clone())
            .collect();

        for name in ready {
            self.pending.remove(&name);
            let Some(path) = files.get(&name) else {
                continue;
            };
            match manager.inspect_config_file(path).status {
                ConfigFileStatus::Valid => match manager.import_config_file(path) {
                    Ok(destination) => {
                        self.known.insert(
                            destination
                                .file_name()
                                .map(|value| value.to_string_lossy().into_owned())
                                .unwrap_or_else(|| name.clone()),
                        );
                        manager.invalidate_replacements_cache();
                        events.push(ConfigWatchEvent::Imported {
                            source: name,
                            destination: destination
                                .file_name()
                                .map(|value| value.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        });
                    }
                    Err(error) => {
                        let reason = match error {
                            ImportError::Exists(_) => ImportFailure::Collision,
                            ImportError::Io(_) | ImportError::Invalid(_) => ImportFailure::Io,
                        };
                        events.push(ConfigWatchEvent::ImportFailure { name, reason });
                    }
                },
                ConfigFileStatus::Invalid => events.push(ConfigWatchEvent::ImportFailure {
                    name,
                    reason: ImportFailure::Invalid,
                }),
                ConfigFileStatus::Unreadable => events.push(ConfigWatchEvent::ImportFailure {
                    name,
                    reason: ImportFailure::Unreadable,
                }),
                // Binary files are ignored after the delayed check.
                ConfigFileStatus::Binary => {
                    self.ignored.insert(name);
                }
            }
        }

        events
    }

    /// Run the watcher on a background thread.
    ///
    /// The manager is shared with the GUI (which also mutates it), so the
    /// thread locks it for each poll. Stop it with [`WatchHandle::stop`].
    pub fn spawn<F>(
        mut self,
        manager: Arc<Mutex<ConfigManager>>,
        interval: Duration,
        mut on_events: F,
    ) -> WatchHandle
    where
        F: FnMut(Vec<ConfigWatchEvent>) + Send + 'static,
    {
        let running = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&running);
        let handle = std::thread::Builder::new()
            .name("config-watcher".to_owned())
            .spawn(move || {
                while flag.load(Ordering::Relaxed) && !self.stopped {
                    {
                        let Ok(mut manager) = manager.lock() else {
                            break;
                        };
                        let events = self.poll(&mut manager);
                        if !events.is_empty() {
                            on_events(events);
                        }
                    }
                    std::thread::sleep(interval);
                }
            })
            .ok();
        WatchHandle { running, handle }
    }
}

/// Handle to a background watcher thread.
#[derive(Debug)]
pub struct WatchHandle {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WatchHandle {
    /// Ask the watcher to stop and join it.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn root_files(folder: &Path) -> BTreeMap<String, PathBuf> {
    let mut files = BTreeMap::new();
    let Ok(entries) = fs::read_dir(folder) else {
        return files;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_ignored_name(&name) {
            continue;
        }
        files.insert(name, entry.path());
    }
    files
}

fn root_names(folder: &Path) -> BTreeSet<String> {
    root_files(folder).into_keys().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configs::ConfigManager;

    fn manager(dir: &Path) -> ConfigManager {
        ConfigManager::open_in(dir.join("config")).expect("manager")
    }

    #[test]
    fn ignored_names_match_python() {
        assert!(is_ignored_name(".goutputstream-abc"));
        assert!(!is_ignored_name(".hidden.json"));
        assert!(is_ignored_name(".DS_Store"));
        assert!(!is_ignored_name("config.json"));
        assert!(!is_ignored_name("notes.txt"));
    }

    #[test]
    fn watched_directories_stop_at_ten_levels() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("configs");
        let mut current = root.clone();
        for index in 0..12 {
            current = current.join(format!("level{index}"));
            fs::create_dir_all(&current).unwrap();
        }
        let watched = watched_directories(&root);
        assert_eq!(watched.len(), MAX_CONFIG_ASSET_FOLDER_DEPTH + 1);
        assert!(watched.contains(&root));
        assert!(!watched.contains(&current));
    }

    #[test]
    fn new_configs_are_imported_after_the_stability_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        let mut watcher = ConfigWatcher::new(folder.clone());
        watcher.set_stability(Duration::ZERO);

        let candidate = folder.join("shared.json");
        fs::write(
            &candidate,
            br#"{"replacement_rules":[{"asset_id":"123","mode":"replace"}]}"#,
        )
        .unwrap();

        let events = watcher.poll(&mut manager);
        assert!(events.iter().any(|event| matches!(
            event,
            ConfigWatchEvent::Imported { source, .. } if source == "shared.json"
        )));
        assert!(manager.config_names().contains(&"shared".to_owned()));
        assert!(watcher.poll(&mut manager).is_empty(), "imports happen once");
    }

    #[test]
    fn invalid_and_binary_candidates_warn_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        let mut watcher = ConfigWatcher::new(folder.clone());
        watcher.set_stability(Duration::ZERO);

        fs::write(folder.join("broken.json"), b"not json").unwrap();
        fs::write(folder.join("binary.json"), [0xFFu8; 32]).unwrap();

        let first = watcher.poll(&mut manager);
        let failures: Vec<&ConfigWatchEvent> = first
            .iter()
            .filter(|event| matches!(event, ConfigWatchEvent::ImportFailure { .. }))
            .collect();
        assert_eq!(failures.len(), 1);
        assert!(matches!(
            failures[0],
            ConfigWatchEvent::ImportFailure { name, reason: ImportFailure::Invalid }
                if name == "broken.json"
        ));
        assert!(!first
            .iter()
            .any(|event| matches!(event, ConfigWatchEvent::Imported { .. })));
        assert!(!watcher
            .poll(&mut manager)
            .iter()
            .any(|event| matches!(event, ConfigWatchEvent::ImportFailure { .. })));
    }

    #[test]
    fn asset_changes_invalidate_the_replacement_cache() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        let mut watcher = ConfigWatcher::new(folder.clone());

        fs::create_dir_all(folder.join("StickObj")).unwrap();
        fs::write(folder.join("StickObj/stick.obj"), b"v 0 0 0").unwrap();

        let events = watcher.poll(&mut manager);
        assert_eq!(events, vec![ConfigWatchEvent::AssetsChanged]);
        assert!(watcher.poll(&mut manager).is_empty());
    }

    #[test]
    fn files_present_at_startup_are_not_imported() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        fs::write(folder.join("existing.json"), br#"{"replacement_rules":[]}"#).unwrap();

        let mut watcher = ConfigWatcher::new(folder);
        watcher.set_stability(Duration::ZERO);
        let events = watcher.poll(&mut manager);
        assert!(!events
            .iter()
            .any(|event| matches!(event, ConfigWatchEvent::Imported { .. })));
    }

    #[test]
    fn locally_written_configs_are_not_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        let mut watcher = ConfigWatcher::new(folder.clone());
        watcher.set_stability(Duration::ZERO);
        watcher.note_local_config("local");

        fs::write(folder.join("local.json"), br#"{"replacement_rules":[]}"#).unwrap();
        let events = watcher.poll(&mut manager);
        assert!(!events
            .iter()
            .any(|event| matches!(event, ConfigWatchEvent::Imported { .. })));
    }

    #[test]
    fn portable_asset_paths_are_shared_through_configs() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let folder = manager.configs_dir().to_path_buf();
        fs::create_dir_all(folder.join("StickObj")).unwrap();
        fs::write(folder.join("StickObj/stick.obj"), b"v 0 0 0").unwrap();
        assert_eq!(
            manager.resolve_local_replacement_path("/StickObj/stick.obj"),
            folder.join("StickObj/stick.obj")
        );
        assert_eq!(
            manager.local_replacement_path_for_storage(&folder.join("StickObj/stick.obj")),
            "/StickObj/stick.obj"
        );
    }
}
