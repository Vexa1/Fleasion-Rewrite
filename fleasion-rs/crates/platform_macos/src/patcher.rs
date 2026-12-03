//! Keeps every Roblox install patched for as long as Fleasion is open.
//!
//! Order of operations per install, matching the Python proxy startup:
//!
//! 1. install the local CA into `ssl/cacert.pem`;
//! 2. force `DFFlagHttpUseEmbeddedCaCerts=False` into the startup settings, or
//!    the patched bundle is ignored and Roblox fails with `TlsVerificationFail`;
//! 3. hold both files read-only while Fleasion runs.
//!
//! [`RobloxPatcher::start_watcher`] repeats the whole pass on an interval, so a
//! Roblox update that replaces `cacert.pem`, rewrites the settings file or adds
//! a new version folder is repaired without a restart. The pass is idempotent:
//! an already correct bundle is never rewritten.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fleasion_core::paths::read_only_modes_file;
use fleasion_core::stores::RobloxDirStore;

use crate::backup::BackupStore;
use crate::cert_bundle::{self, BundleState};
use crate::client_settings;
use crate::discovery;
use crate::guard::ReadOnlyGuard;

/// Outcome for one install.
#[derive(Debug, Clone)]
pub struct InstallOutcome {
    /// Resource root that was patched.
    pub resources: PathBuf,
    /// Whether `ssl/cacert.pem` changed.
    pub cacert_changed: bool,
    /// Whether a startup settings file changed.
    pub settings_changed: bool,
    /// Bundle health after the pass.
    pub bundle: Option<BundleState>,
    /// First error seen for this install, if any.
    pub error: Option<String>,
}

impl InstallOutcome {
    /// Whether this install is fully patched.
    #[must_use]
    pub fn patched(&self) -> bool {
        self.error.is_none() && self.bundle.as_ref().is_some_and(BundleState::healthy)
    }
}

/// Outcome of a whole pass.
#[derive(Debug, Clone, Default)]
pub struct ApplyOutcome {
    /// Installs seen in this pass.
    pub installs: Vec<InstallOutcome>,
}

impl ApplyOutcome {
    /// Number of installs that are fully patched.
    #[must_use]
    pub fn patched(&self) -> usize {
        self.installs
            .iter()
            .filter(|install| install.patched())
            .count()
    }

    /// Number of installs with an error or an unhealthy bundle.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.installs.len() - self.patched()
    }

    /// Whether anything was written or repaired in this pass.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.installs
            .iter()
            .any(|install| install.cacert_changed || install.settings_changed)
    }
}

/// Applies the CA bundle and certificate FastFlags to Roblox installs.
#[derive(Debug)]
pub struct RobloxPatcher {
    ca_pem: String,
    backups: BackupStore,
    guard: ReadOnlyGuard,
    dirs: RobloxDirStore,
    fixed_dirs: Option<Vec<PathBuf>>,
    last_outcome: Mutex<Option<ApplyOutcome>>,
}

impl RobloxPatcher {
    /// Patcher for all discoverable installs, using the application's state.
    #[must_use]
    pub fn new(ca_pem: impl Into<String>) -> Self {
        Self::with_paths(
            ca_pem,
            None,
            fleasion_core::paths::roblox_backup_dir(),
            read_only_modes_file(),
        )
    }

    /// Patcher restricted to an explicit set of resource roots.
    #[must_use]
    pub fn for_dirs(ca_pem: impl Into<String>, dirs: Vec<PathBuf>) -> Self {
        Self::with_paths(
            ca_pem,
            Some(dirs),
            fleasion_core::paths::roblox_backup_dir(),
            read_only_modes_file(),
        )
    }

    /// Patcher with every path injected, for helpers and tests.
    #[must_use]
    pub fn with_paths(
        ca_pem: impl Into<String>,
        dirs: Option<Vec<PathBuf>>,
        backup_root: PathBuf,
        state_file: PathBuf,
    ) -> Self {
        Self {
            ca_pem: ca_pem.into(),
            backups: BackupStore::at(backup_root),
            guard: ReadOnlyGuard::at_file(state_file),
            dirs: RobloxDirStore::new(),
            fixed_dirs: dirs,
            last_outcome: Mutex::new(None),
        }
    }

    /// CA certificate this patcher installs.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Resource roots this pass would patch.
    #[must_use]
    pub fn resource_dirs(&self) -> Vec<PathBuf> {
        match &self.fixed_dirs {
            Some(dirs) => dirs.clone(),
            None => discovery::find_managed_resource_dirs_with(&self.dirs),
        }
    }

    /// Outcome of the most recent pass, if one ran.
    #[must_use]
    pub fn last_outcome(&self) -> Option<ApplyOutcome> {
        self.last_outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Patch every discovered install, re-scanning for new version folders.
    pub fn apply(&self) -> ApplyOutcome {
        let outcome = self.apply_to_dirs(&self.resource_dirs());
        *self
            .last_outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome.clone());
        outcome
    }

    /// Patch an explicit list of resource roots.
    pub fn apply_to_dirs(&self, dirs: &[PathBuf]) -> ApplyOutcome {
        let installs = dirs
            .iter()
            .filter(|dir| !discovery::is_roblox_studio_resource_dir(dir))
            .map(|dir| self.apply_to(dir))
            .collect();
        ApplyOutcome { installs }
    }

    /// Patch one install.
    pub fn apply_to(&self, resources: &Path) -> InstallOutcome {
        let cacert = resources.join("ssl").join("cacert.pem");
        let mut outcome = InstallOutcome {
            resources: resources.to_path_buf(),
            cacert_changed: false,
            settings_changed: false,
            bundle: None,
            error: None,
        };

        match cert_bundle::ensure_ca(&cacert, &self.ca_pem, &self.backups) {
            Ok(patch) => {
                outcome.cacert_changed = patch.changed;
                outcome.bundle = Some(patch.state);
            }
            Err(error) => outcome.error = Some(error.to_string()),
        }

        match client_settings::force_ca_flags(resources, &self.backups) {
            Ok(changes) => outcome.settings_changed = changes.iter().any(|change| change.changed),
            Err(error) => {
                if outcome.error.is_none() {
                    outcome.error = Some(error.to_string());
                }
            }
        }

        self.guard.protect(&self.managed_files(resources));
        outcome
    }

    /// Files Fleasion holds read-only for one install.
    #[must_use]
    pub fn managed_files(&self, resources: &Path) -> Vec<PathBuf> {
        let mut files = vec![resources.join("ssl").join("cacert.pem")];
        files.extend(client_settings::settings_paths(resources));
        files
    }

    /// Strip the CA, restore the startup settings and release every guard.
    ///
    /// Returns the number of installs that were touched.
    pub fn restore(&self) -> usize {
        let mut restored = 0;
        for resources in self.resource_dirs() {
            let mut touched = false;
            let cacert = resources.join("ssl").join("cacert.pem");
            if cert_bundle::restore(&cacert).unwrap_or(false) {
                touched = true;
            }
            if let Ok(paths) = client_settings::restore_ca_flags(&resources, &self.backups) {
                touched |= !paths.is_empty();
            }
            if touched {
                restored += 1;
            }
        }
        self.guard.restore_all();
        restored
    }

    /// Start a background pass that re-applies the patches on an interval.
    ///
    /// The first pass runs immediately. Dropping the returned [`Watcher`] (or
    /// calling [`Watcher::stop`]) stops it and restores file permissions.
    #[must_use]
    pub fn start_watcher(self: &Arc<Self>, interval: Duration) -> Watcher {
        let stop = Arc::new(AtomicBool::new(false));
        self.apply();

        let patcher = Arc::clone(self);
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let slice = Duration::from_millis(200);
            while !flag.load(Ordering::Relaxed) {
                let mut waited = Duration::ZERO;
                while waited < interval {
                    if flag.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(slice.min(interval - waited));
                    waited += slice.min(interval - waited);
                }
                if flag.load(Ordering::Relaxed) {
                    return;
                }
                patcher.apply();
            }
        });

        Watcher {
            stop,
            handle: Some(handle),
        }
    }

    /// Unlock the managed files for an in-place write, then re-protect them.
    ///
    /// Callers that rewrite a Roblox file themselves should bracket the write
    /// with this so the guard's recorded modes stay accurate.
    pub fn with_files_unlocked<T>(&self, resources: &Path, action: impl FnOnce() -> T) -> T {
        let files = self.managed_files(resources);
        self.guard.unlock(&files);
        let result = action();
        self.guard.protect(&files);
        result
    }

    /// Whether a managed file is currently guarded.
    #[must_use]
    pub fn is_guarded(&self, path: &Path) -> bool {
        self.guard.is_protected(path)
    }
}

/// Background re-apply loop; stops and joins on drop.
#[derive(Debug)]
pub struct Watcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Watcher {
    /// Ask the loop to finish and wait for it.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Whether the loop is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert_bundle::BundleHealth;
    use crate::fsutil;
    use std::fs;

    fn ca_pem(tag: &str) -> String {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.path().join(tag))
            .expect("certificate authority");
        ca.certificate_pem().to_owned()
    }

    fn bundle(tag: &str) -> String {
        let dir = tempfile::tempdir().expect("temp");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.path().join(tag))
            .expect("certificate authority");
        let mut text = String::new();
        for host in ["assetdelivery.roblox.com", "apis.roblox.com"] {
            text.push_str(ca.leaf_for_host(host).expect("leaf").certificate_pem());
        }
        text.push_str(&"x".repeat(cert_bundle::MIN_HEALTHY_SIZE_BYTES as usize));
        text
    }

    fn install(dir: &Path) -> PathBuf {
        let resources = dir.join("Roblox.app").join("Contents").join("Resources");
        fs::create_dir_all(resources.join("ssl")).expect("ssl");
        fs::write(resources.join("ssl").join("cacert.pem"), bundle("install")).expect("cacert");
        resources
    }

    fn patcher(dir: &Path, ca: String, resources: Vec<PathBuf>) -> Arc<RobloxPatcher> {
        Arc::new(RobloxPatcher::with_paths(
            ca,
            Some(resources),
            dir.join("backups"),
            dir.join("read_only_modes.json"),
        ))
    }

    #[test]
    fn patches_ca_and_flags_then_guards_the_files() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let ca = ca_pem("ca");
        let patcher = patcher(dir.path(), ca.clone(), vec![resources.clone()]);

        let outcome = patcher.apply();
        assert_eq!(outcome.installs.len(), 1);
        assert!(outcome.installs[0].patched(), "{:?}", outcome.installs[0]);

        let cacert = resources.join("ssl").join("cacert.pem");
        let state = cert_bundle::bundle_state(&cacert, &ca).expect("state");
        assert_eq!(state.health, BundleHealth::Healthy);

        let settings = resources
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        assert!(client_settings::has_forced_flags(&settings));

        assert_eq!(fsutil::mode_of(&cacert).expect("mode") & 0o200, 0);
        assert!(patcher.is_guarded(&cacert));
        assert!(patcher.is_guarded(&settings));
    }

    #[test]
    fn second_pass_writes_nothing() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let patcher = patcher(dir.path(), ca_pem("ca"), vec![resources]);

        let first = patcher.apply();
        assert!(first.changed());
        let second = patcher.apply();
        assert!(!second.changed(), "a patched install must stay untouched");
        assert!(second.installs[0].patched());
    }

    #[test]
    fn reapply_repairs_a_roblox_update() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let ca = ca_pem("ca");
        let patcher = patcher(dir.path(), ca.clone(), vec![resources.clone()]);
        patcher.apply();

        // A Roblox update replaces the bundle and wipes the flags.
        let cacert = resources.join("ssl").join("cacert.pem");
        fsutil::make_writable(&cacert).expect("writable");
        fs::write(&cacert, bundle("updated")).expect("replace bundle");
        fs::remove_file(
            resources
                .join("ClientSettings")
                .join("ClientAppSettings.json"),
        )
        .expect("remove settings");

        let repaired = patcher.apply();
        assert!(repaired.changed());
        let state = cert_bundle::bundle_state(&cacert, &ca).expect("state");
        assert_eq!(state.health, BundleHealth::Healthy);
        assert!(client_settings::has_forced_flags(
            &resources
                .join("ClientSettings")
                .join("ClientAppSettings.json")
        ));
    }

    #[test]
    fn watcher_reapplies_without_a_restart() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let ca = ca_pem("ca");
        let patcher = patcher(dir.path(), ca.clone(), vec![resources.clone()]);
        let mut watcher = patcher.start_watcher(Duration::from_millis(50));

        let cacert = resources.join("ssl").join("cacert.pem");
        fsutil::make_writable(&cacert).expect("writable");
        fs::write(&cacert, bundle("roblox-update")).expect("replace bundle");
        assert!(!cert_bundle::contains_current_ca(
            &fs::read_to_string(&cacert).expect("read"),
            &ca
        ));

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let text = fs::read_to_string(&cacert).unwrap_or_default();
            if cert_bundle::contains_current_ca(&text, &ca) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        watcher.stop();

        let text = fs::read_to_string(&cacert).expect("read");
        assert!(cert_bundle::contains_current_ca(&text, &ca));
        assert!(!watcher.is_running());
    }

    #[test]
    fn restore_removes_the_ca_flags_and_read_only_state() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let ca = ca_pem("ca");
        let patcher = patcher(dir.path(), ca.clone(), vec![resources.clone()]);
        patcher.apply();

        let cacert = resources.join("ssl").join("cacert.pem");
        let settings = resources
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        assert_eq!(patcher.restore(), 1);

        let text = fs::read_to_string(&cacert).expect("read");
        assert!(!cert_bundle::contains_current_ca(&text, &ca));
        assert!(!settings.exists(), "settings Fleasion created are removed");
        assert_eq!(fsutil::mode_of(&cacert).expect("mode") & 0o777, 0o644);
        assert!(!patcher.is_guarded(&cacert));
    }

    #[test]
    fn studio_installs_are_never_patched() {
        let dir = tempfile::tempdir().expect("temp");
        let studio = dir
            .path()
            .join("RobloxStudio.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(studio.join("ssl")).expect("ssl");
        fs::write(studio.join("ssl").join("cacert.pem"), bundle("studio")).expect("cacert");

        let patcher = patcher(dir.path(), ca_pem("ca"), vec![studio.clone()]);
        let outcome = patcher.apply();
        assert!(outcome.installs.is_empty());
        assert!(!studio.join("ClientSettings").exists());
    }
}
