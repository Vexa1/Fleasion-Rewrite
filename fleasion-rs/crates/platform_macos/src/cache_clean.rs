//! Roblox cache clearing for the tray/menu "Clear Cache" action.
//!
//! The deletion rules (storage database, WAL/SHM sidecars, GDK database,
//! `rbx-storage` folder and Fleasion's converted-object cache) live in
//! `fleasion_core::cache`. This module only adapts the macOS process backend so
//! the Player is stopped before those files are removed.

use std::time::Duration;

use fleasion_core::cache::roblox_cache::{
    clear_roblox_cache, RobloxCachePaths, RobloxProcessControl,
};

use crate::env_proxy::{EnvProxyBackend, SystemBackend};

struct SystemProcess(SystemBackend);

impl RobloxProcessControl for SystemProcess {
    fn is_running(&self) -> bool {
        self.0.is_player_running()
    }

    fn terminate(&mut self) {
        self.0.terminate_player();
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> bool {
        self.0.wait_for_player_exit(timeout)
    }
}

/// Delete Roblox's local cache, terminating the Player first when needed.
///
/// Returns Python's progress/error messages in order.
#[must_use]
pub fn delete_cache() -> Vec<String> {
    let mut process = SystemProcess(SystemBackend);
    clear_roblox_cache(&RobloxCachePaths::macos_default(), &mut process)
}
