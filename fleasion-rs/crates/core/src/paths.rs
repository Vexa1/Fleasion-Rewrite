//! On-disk layout, ported from `src/fleasion/utils/paths.py`.
//!
//! macOS base: `~/Library/Application Support/FleasionNT`, because that is what
//! the Python application uses (`APP_NAME` is `Fleasion`, the directory suffix
//! is `FleasionNT`). Every other path is derived from it exactly as in Python.

use std::path::{Path, PathBuf};

use crate::{
    application_support_dir, cache_dir, config_dir, exports_dir, legacy_data_prefix, user_home,
};

/// Directory that holds replacement configuration profiles.
#[must_use]
pub fn configs_dir() -> PathBuf {
    config_dir().join("configs")
}

/// `settings.json`.
#[must_use]
pub fn settings_file() -> PathBuf {
    config_dir().join("settings.json")
}

/// Named custom FastFlag profiles.
#[must_use]
pub fn fastflag_profiles_dir() -> PathBuf {
    config_dir().join("FastFlagProfiles")
}

/// Log directory and file.
#[must_use]
pub fn logs_dir() -> PathBuf {
    config_dir().join("logs")
}

#[must_use]
pub fn log_file() -> PathBuf {
    logs_dir().join("fleasion.log")
}

/// Per-session dashboard logs (`~/Library/Application Support/Fleasion/logs`).
///
/// These are the files the Logs view copies and saves to, one
/// `fleasion-<timestamp>.log` per session, newest five kept.
#[must_use]
pub fn session_logs_dir() -> PathBuf {
    application_support_dir().join("Fleasion").join("logs")
}

/// Generated CA certificate and key.
#[must_use]
pub fn proxy_ca_dir() -> PathBuf {
    config_dir().join("proxy_ca")
}

/// Preserved Proxy-tab traffic.
#[must_use]
pub fn proxy_traffic_file() -> PathBuf {
    config_dir().join("proxy_traffic.json")
}

/// Community preset downloads.
#[must_use]
pub fn prejsons_dir() -> PathBuf {
    config_dir().join("PreJsons")
}

#[must_use]
pub fn prejsons_originals_dir() -> PathBuf {
    prejsons_dir().join("originals")
}

#[must_use]
pub fn prejsons_replacements_dir() -> PathBuf {
    prejsons_dir().join("replacements")
}

/// Modification entries and their original-file stash.
#[must_use]
pub fn modifications_json() -> PathBuf {
    config_dir().join("modifications.json")
}

#[must_use]
pub fn mod_originals_dir() -> PathBuf {
    config_dir().join("ModOriginals")
}

#[must_use]
pub fn mod_cache_dir() -> PathBuf {
    config_dir().join("ModCache")
}

/// Exact original file modes for the opt-in read-only guard.
#[must_use]
pub fn read_only_modes_file() -> PathBuf {
    config_dir().join("read_only_modes.json")
}

/// Cached Roblox FastFlag catalog.
#[must_use]
pub fn fflag_browser_file() -> PathBuf {
    config_dir().join("fflag_browser.json")
}

/// Saved Roblox resource directories.
#[must_use]
pub fn roblox_dirs_file() -> PathBuf {
    config_dir().join("roblox_dirs.json")
}

/// Untouched copies of Roblox files Fleasion rewrites (`ssl/cacert.pem`,
/// `ClientSettings/ClientAppSettings.json`).
#[must_use]
pub fn roblox_backup_dir() -> PathBuf {
    config_dir().join("roblox_backups")
}

/// Encrypted account list and its Fernet key.
#[must_use]
pub fn accounts_file() -> PathBuf {
    config_dir().join("accounts.json")
}

#[must_use]
pub fn accounts_key_file() -> PathBuf {
    config_dir().join("accounts.key")
}

/// Shared secret for the macOS proxy helper control port.
#[must_use]
pub fn helper_token_file() -> PathBuf {
    config_dir().join("proxy-helper.token")
}

/// Managed Rosemary runtime and its isolated prefix.
#[must_use]
pub fn rosemary_runtime_dir() -> PathBuf {
    config_dir().join("runtimes").join("rosemary")
}

#[must_use]
pub fn rosemary_prefix_dir() -> PathBuf {
    rosemary_runtime_dir().join("prefix")
}

/// Asset cache and export directories (double `FleasionNT`, as in Python).
#[must_use]
pub fn asset_cache_dir() -> PathBuf {
    cache_dir(&config_dir())
}

#[must_use]
pub fn asset_exports_dir() -> PathBuf {
    exports_dir(&config_dir())
}

/// Fleasion's scratch cache (`APP_CACHE_DIR` in Python), holding converted
/// objects, predownloaded replacements and the FastFlag catalog.
#[must_use]
pub fn app_cache_dir() -> PathBuf {
    config_dir().join("cache")
}

/// Path of a configuration profile by name.
#[must_use]
pub fn config_file(name: &str) -> PathBuf {
    configs_dir().join(format!("{name}.json"))
}

/// A normalised path prefix used by the modification stash on shared roots.
#[must_use]
pub fn data_prefix(config: &Path) -> PathBuf {
    legacy_data_prefix(config)
}

/// Roblox player logs on macOS.
#[must_use]
pub fn roblox_log_dir() -> PathBuf {
    user_home().join("Library").join("Logs").join("Roblox")
}

/// Roblox's asset database on macOS.
#[must_use]
pub fn roblox_storage_db() -> PathBuf {
    user_home()
        .join("Library")
        .join("Roblox")
        .join("rbx-storage.db")
}

/// Roblox's GDK asset database on macOS.
#[must_use]
pub fn roblox_gdk_storage_db() -> PathBuf {
    user_home()
        .join("Library")
        .join("RobloxPCGDK")
        .join("rbx-storage.db")
}

/// AppleScript-visible application support root.
#[must_use]
pub fn support_root() -> PathBuf {
    application_support_dir()
}

#[cfg(test)]
mod tests {
    use super::{config_file, configs_dir, settings_file};
    use crate::config_dir;

    #[test]
    fn paths_are_derived_from_the_config_dir() {
        assert_eq!(settings_file(), config_dir().join("settings.json"));
        assert_eq!(configs_dir(), config_dir().join("configs"));
        assert_eq!(config_file("Default"), configs_dir().join("Default.json"));
    }

    #[test]
    fn session_logs_live_under_the_literal_fleasion_folder() {
        assert_eq!(
            super::session_logs_dir(),
            crate::application_support_dir()
                .join("Fleasion")
                .join("logs")
        );
    }
}
