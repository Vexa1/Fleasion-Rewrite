//! macOS integration layer.
//!
//! Mirrors `src/fleasion/utils/platform_macos.py`: Roblox install discovery,
//! the privileged helper daemon, env-proxy relaunches, managed Rosemary
//! launches, autostart and the app bundle. This module currently carries the
//! path layout that every later feature builds on.

use std::path::PathBuf;

use fleasion_core::{application_support_dir, config_dir, user_home};

pub mod autostart;
pub mod backup;
pub mod cache_clean;
pub mod cert_bundle;
pub mod client_settings;
pub mod commands;
pub mod diagnostics;
pub mod direct_launch;
pub mod discovery;
pub mod env_lifecycle;
pub mod env_proxy;
pub mod fsutil;
pub mod guard;
pub mod keychain;
pub mod launcher_app;
pub mod links;
pub mod patcher;
pub mod reset;
pub mod roblox_status;
pub mod root_helper;
pub mod rosemary;
pub mod self_test;
pub mod single_instance;
pub mod system_proxy;
pub mod update_check;

pub use autostart::{
    autostart_status, disable_autostart, enable_autostart, launch_agent_path, launch_agent_payload,
    read_stored_launch_info, render_plist, sync_autostart, LaunchInfo, LaunchMode, PlistValue,
};
pub use backup::BackupStore;
pub use cache_clean::delete_cache;
pub use cert_bundle::{BundleHealth, BundleState, CaPatch};
pub use client_settings::{forced_flags, EMBEDDED_CA_FLAG};
pub use diagnostics::log_trust_chain;
pub use diagnostics::{
    app_version_from_plist, ca_audit, certificate_facts, roblox_log_lines, system_report,
};
pub use direct_launch::{
    redact_launch_argument, terminate_roblox_processes, LaunchError, ProcessCleanup,
    RobloxLaunchReport, RobloxLaunchRequest, RobloxProcess, ROBLOX_PLAYER_BINARY,
    ROBLOX_PROCESS_NAMES,
};
pub use env_lifecycle::{
    EnvProxyError, EnvProxyLauncher, LaunchOutcome, LaunchSkip, LaunchTiming, ShutdownOutcome,
    UriLaunchOutcome,
};
pub use env_proxy::{
    default_env_proxy_url, env_proxy_url, open_arguments, proxy_environment, wait_for_local_proxy,
    EnvProxyBackend, SystemBackend, RELAUNCH_MARKER_ENV,
};
pub use guard::ReadOnlyGuard;
pub use keychain::{install_trust, login_keychain, strip_trust, TrustReport};
pub use launcher_app::{
    create_launcher_app, remove_launcher_app, sync_desktop_integration, BundleOutcome,
    LauncherCommand,
};
pub use links::{is_roblox_uri, roblox_uri_from_args, RobloxLaunchUri};
pub use patcher::{
    outcome_lines, ApplyOutcome, InstallOutcome, PatchLogLevel, PatchLogLine, RestoreOutcome,
    RobloxPatcher, StripOutcome, Watcher,
};
pub use reset::{reset_certificates, CertificateReset};
pub use roblox_status::{inspect_roblox_proxy, parse_proxy_environment, RobloxProxyStatus};
pub use root_helper::{
    clean_hosts_leftovers, hosts_leftover_count, install_helper, strip_hosts_leftovers,
    uninstall_helper, HelperClient, HelperConfig, HelperIdentity, HelperPaths, HelperServer,
};
pub use rosemary::{
    managed_launch_plan, managed_prefix_directory, rosemary_environment, PinnedBuild,
};
pub mod launch_diagnostics;
pub mod launch_guard;

pub use launch_guard::LaunchSettingsGuard;

pub use self_test::{
    run_ca_self_test, CaSelfTest, CheckResult, HostCheck, LAUNCH_CRITICAL_HOSTS, SELF_TEST_HOST,
};
pub use single_instance::{
    claim, claim_at, other_fleasion_pids, run_restart_handoff_parent, send_command, ControlCommand,
    ControlServer, ControlServerThread, RestartHandoffError, SingleInstanceLock,
};
pub use system_proxy::{
    recover_pending, watch_system_proxy, CommandRunner, NetworksetupRunner, ProxySetting,
    RestoreReport, ServiceSnapshot, SystemProxyError, SystemProxySession, SystemProxySnapshot,
};
pub use update_check::{ReleaseCandidate, UpdateError, UpdateResolver, Version};

/// Process name of the Roblox player on macOS.
pub const ROBLOX_PROCESS: &str = "RobloxPlayer";

/// Process name of Roblox Studio, which is never intercepted in env-proxy mode.
pub const ROBLOX_STUDIO_PROCESS: &str = "RobloxStudio";

/// Roblox application bundle.
pub const ROBLOX_APP: &str = "/Applications/Roblox.app";

/// The `Fleasion.app` launcher written by desktop integration.
#[must_use]
pub fn launcher_app_path() -> PathBuf {
    user_home().join("Applications").join("Fleasion.app")
}

/// Per-user LaunchAgent that starts Fleasion at login.
#[must_use]
pub fn autostart_plist_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("LaunchAgents")
        .join("com.fleasion.autostart.plist")
}

/// Roblox's asset cache database for the native player.
#[must_use]
pub fn storage_db_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("Roblox")
        .join("rbx-storage.db")
}

/// Roblox's asset cache database for the Microsoft Store (GDK) build.
#[must_use]
pub fn gdk_storage_db_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("RobloxPCGDK")
        .join("rbx-storage.db")
}

/// Roblox player logs, used to detect updater decisions.
#[must_use]
pub fn roblox_log_dir() -> PathBuf {
    user_home().join("Library").join("Logs").join("Roblox")
}

/// Froststrap's managed Roblox versions.
#[must_use]
pub fn froststrap_versions_dir() -> PathBuf {
    application_support_dir()
        .join("Froststrap")
        .join("Versions")
}

/// AppleBlox data directory.
#[must_use]
pub fn appleblox_data_dir() -> PathBuf {
    application_support_dir().join("AppleBlox")
}

/// AppleBlox's Roblox configuration file.
#[must_use]
pub fn appleblox_config_path() -> PathBuf {
    appleblox_data_dir().join("config").join("roblox.json")
}

/// Root of a Roblox app bundle's resources, where mods and the CA bundle live.
#[must_use]
pub fn resources_dir(app: &std::path::Path) -> PathBuf {
    app.join("Contents").join("Resources")
}

/// Roblox's CA bundle that receives Fleasion's CA certificate.
#[must_use]
pub fn cacert_path(app: &std::path::Path) -> PathBuf {
    resources_dir(app).join("ssl").join("cacert.pem")
}

/// ClientSettings file read early in startup, used for FastFlags.
#[must_use]
pub fn client_app_settings_path(app: &std::path::Path) -> PathBuf {
    resources_dir(app)
        .join("ClientSettings")
        .join("ClientAppSettings.json")
}

/// Fleasion's configuration directory on macOS.
#[must_use]
pub fn fleasion_config_dir() -> PathBuf {
    config_dir()
}
