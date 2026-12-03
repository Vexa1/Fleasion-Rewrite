//! Shared foundations for the Fleasion Rust port.
//!
//! Everything that is platform independent lives here: application identity,
//! the on-disk layout under the user's application-support directory, the
//! settings store, replacement configuration profiles and the small JSON stores
//! that sit beside them.
//!
//! The file formats are the ones the Python application writes
//! (`src/fleasion/config/manager.py` and friends), so an existing Fleasion
//! installation keeps its settings, profiles, FastFlag profiles and Roblox
//! directories when it switches to this binary.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub mod accounts;
pub mod appearance;
pub mod asset_types;
pub mod cache;
pub mod config_watch;
pub mod configs;
pub mod fflags;
pub mod logging;
pub mod modifications;
pub mod paths;
pub mod replacement;
pub mod settings;
pub mod storage;
pub mod stores;

pub use accounts::{
    build_app_launch_uri, build_follow_launch_uri, build_place_launch_uri,
    build_private_server_launch_uri, build_roblox_player_uri, cookie_shape_valid, decrypt_token,
    encrypt_token, extract_job_id, parse_game_link, refresh_authenticated_launch_uri, Account,
    AccountStore, AccountsError, AuthClient, BrowserLogin, CookieValidation, FernetKey,
    ImportOutcome, LaunchIds, LaunchMode, PlaceRequest, PlayerUriOptions,
};
pub use asset_types::{asset_type_id, asset_type_name, ASSET_TYPES};
pub use cache::{CacheManager, CacheStats, NameResolver};
pub use config_watch::{ConfigWatchEvent, ConfigWatcher, ImportFailure};
pub use configs::{ConfigFileStatus, ConfigManager};
pub use logging::{Component, Level, Logger, Record};
pub use modifications::{ModificationError, ModificationManager};
pub use replacement::{
    FilteredRoute, ReplacementFilter, ReplacementKey, ReplacementMaps, ReplacementMode,
};
pub use settings::{Settings, SettingsLoadError, SettingsSaveError};
pub use storage::{JsonObject, StorageError};

/// Product name used for user-facing strings and launcher entries.
pub const APP_NAME: &str = "Fleasion";

/// Version reported by the binary; mirrors the Python project version.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Directory name inside the user's application-support folder.
///
/// macOS: `~/Library/Application Support/FleasionNT`, matching `APP_NAME` plus
/// the `FleasionNT` suffix the Python build uses.
pub const DATA_DIR_NAME: &str = "FleasionNT";

/// Environment variable that overrides the user's home directory
/// (`FLEASION_USER_HOME` in the Python implementation).
pub const USER_HOME_ENV: &str = "FLEASION_USER_HOME";

/// Resolve the interactive user's home directory.
///
/// `FLEASION_USER_HOME` wins so a privileged helper can act for the logged-in
/// user instead of root.
#[must_use]
pub fn user_home() -> PathBuf {
    home_from(|name| std::env::var_os(name))
}

fn home_from<F>(env: F) -> PathBuf
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    match env(USER_HOME_ENV) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => match env("HOME") {
            Some(value) if !value.is_empty() => PathBuf::from(value),
            _ => PathBuf::from("/"),
        },
    }
}

/// macOS application-support root (`~/Library/Application Support`).
#[must_use]
pub fn application_support_dir() -> PathBuf {
    user_home().join("Library").join("Application Support")
}

/// Process-wide `--fleasion-user-localappdata=` override.
static LOCAL_APPDATA_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

/// Set the local application-data root used for `FleasionNT`.
///
/// This mirrors the hidden `--fleasion-user-localappdata=` argument in
/// `utils/paths.py`; it must be called before any path is resolved. Returns the
/// already-installed path if an override was set earlier.
pub fn set_local_appdata_override(path: impl Into<PathBuf>) -> Result<(), PathBuf> {
    LOCAL_APPDATA_OVERRIDE.set(path.into())
}

/// The active local application-data root.
#[must_use]
pub fn local_appdata_dir() -> PathBuf {
    LOCAL_APPDATA_OVERRIDE
        .get()
        .cloned()
        .unwrap_or_else(application_support_dir)
}

/// Fleasion's configuration directory.
#[must_use]
pub fn config_dir() -> PathBuf {
    local_appdata_dir().join(DATA_DIR_NAME)
}

/// `<config>/FleasionNT`, the prefix the cache manager appends to the config
/// directory. Kept explicit because the Python code stores assets two levels
/// below the config folder.
#[must_use]
pub fn legacy_data_prefix(config: &Path) -> PathBuf {
    config.join(DATA_DIR_NAME)
}

/// Asset cache directory (`CacheManager.cache_dir` in Python).
#[must_use]
pub fn cache_dir(config: &Path) -> PathBuf {
    legacy_data_prefix(config).join("Cache")
}

/// Asset export directory (`CacheManager.export_dir` in Python).
#[must_use]
pub fn exports_dir(config: &Path) -> PathBuf {
    legacy_data_prefix(config).join("Exports")
}

#[cfg(test)]
mod tests {
    use super::{cache_dir, config_dir, exports_dir, home_from};
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn sample_config() -> PathBuf {
        PathBuf::from("/Users/test/Library/Application Support/FleasionNT")
    }

    #[test]
    fn cache_and_exports_match_python_layout() {
        let config = sample_config();
        assert_eq!(cache_dir(&config), config.join("FleasionNT").join("Cache"));
        assert_eq!(
            exports_dir(&config),
            config.join("FleasionNT").join("Exports")
        );
    }

    #[test]
    fn config_dir_ends_with_data_dir_name() {
        assert!(config_dir().ends_with("FleasionNT"));
    }

    #[test]
    fn fleasion_user_home_wins_over_home() {
        let home = home_from(|name| match name {
            "FLEASION_USER_HOME" => Some(OsString::from("/Users/target")),
            "HOME" => Some(OsString::from("/Users/root")),
            _ => None,
        });
        assert_eq!(home, PathBuf::from("/Users/target"));

        let fallback = home_from(|name| match name {
            "HOME" => Some(OsString::from("/Users/me")),
            _ => None,
        });
        assert_eq!(fallback, PathBuf::from("/Users/me"));
    }
}
