//! Keeps the forced FastFlags in place while a Roblox launch starts.
//!
//! Port of `MacBootstrapperBridge._reconcile_launch_settings` and the launch
//! guard around it. AppleBlox deletes and recreates
//! `Contents/MacOS/ClientSettings` immediately before it starts Roblox, and
//! Froststrap restores its `Resources` snapshot at the same moment, so the
//! settings file the last patch pass wrote can be gone before the Player reads
//! its early-startup flags. The 10 s background pass in [`crate::patcher`]
//! cannot catch that, so this guard stats the managed settings files every
//! [`SETTINGS_POLL_INTERVAL`] (`_SETTINGS_POLL_INTERVAL_MS`) for one launch
//! window, writes the flags back, and stops one second after the Player process
//! appears (`_POST_LAUNCH_GUARD_SECONDS`) or when the window closes.
//!
//! The chicken-and-egg rule this protects: `DFFlagHttpUseEmbeddedCaCerts`
//! decides which CA store Roblox's HTTP stack trusts, but the flag has to be
//! read from disk before any request exists. Delivering it only through the
//! ClientSettings response would be circular, so it is written here — into the
//! files Roblox reads at startup — and into the response as well, exactly like
//! Python's startup-settings seeding plus its response modifier.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fleasion_core::flog;

use crate::client_settings::SettingsSignature;
use crate::discovery;
use crate::patcher::RobloxPatcher;

/// How often the managed settings files are stat-checked, matching
/// `MacBootstrapperBridge._SETTINGS_POLL_INTERVAL_MS`.
pub const SETTINGS_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// How long one launch window stays open, matching
/// `_LAUNCH_GUARD_TIMEOUT_SECONDS`.
pub const LAUNCH_GUARD_WINDOW: Duration = Duration::from_secs(30);

/// How long polling continues after the Player process appears, matching
/// `_POST_LAUNCH_GUARD_SECONDS`.
pub const AFTER_PLAYER_SEEN: Duration = Duration::from_secs(1);

/// How often the Player process is looked for; each check spawns `pgrep`, so it
/// cannot run at the 25 ms settings interval.
const PLAYER_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Restores the forced startup flags after a bootstrapper rewrites them.
///
/// Dropping the guard stops the thread, so a finished launch cannot leave a
/// poller behind.
#[derive(Debug)]
pub struct LaunchSettingsGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LaunchSettingsGuard {
    /// Start the guard for one launch window.
    ///
    /// The settings-file list is captured once here: re-running discovery every
    /// 25 ms would spawn `pgrep`/`ps` forty times a second.
    #[must_use]
    pub fn start(patcher: Arc<RobloxPatcher>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let files = patcher.settings_files();
        // Signatures are captured before the thread starts, so a rewrite that
        // lands between the patch pass and the first tick is still noticed.
        let known: HashMap<_, _> = files
            .iter()
            .map(|path| (path.clone(), crate::client_settings::signature(path)))
            .collect();
        flog!(
            info,
            Fflag,
            "Launch settings guard started: watching {} file(s) every {} ms for up to {} s",
            files.len(),
            SETTINGS_POLL_INTERVAL.as_millis(),
            LAUNCH_GUARD_WINDOW.as_secs()
        );
        let handle = thread::Builder::new()
            .name("fleasion-launch-settings".to_owned())
            .spawn(move || run(&patcher, &files, known, &flag))
            .ok();
        Self { stop, handle }
    }

    /// Ask the guard to finish and wait for the thread.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Whether the guard thread is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }
}

impl Drop for LaunchSettingsGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(
    patcher: &Arc<RobloxPatcher>,
    files: &[std::path::PathBuf],
    mut known: HashMap<std::path::PathBuf, Option<SettingsSignature>>,
    stop: &Arc<AtomicBool>,
) {
    let started = Instant::now();
    let mut player_seen: Option<Instant> = None;
    let mut next_player_check = Instant::now();
    let mut rewritten = 0_usize;

    while !stop.load(Ordering::Relaxed) {
        let changes = patcher.reassert_settings_files(files, &mut known);
        for change in &changes {
            rewritten += usize::from(change.changed);
            flog!(
                info,
                Fflag,
                "Bootstrapper rewrite repaired: {} ({}; verified={})",
                change.path.display(),
                if change.created {
                    "created"
                } else if change.changed {
                    "rewritten"
                } else {
                    "already current"
                },
                change.verified
            );
        }

        if player_seen.is_none() && Instant::now() >= next_player_check {
            if discovery::is_roblox_running() {
                player_seen = Some(Instant::now());
                flog!(
                    info,
                    Launch,
                    "Roblox Player started; the launch settings guard keeps watching for {} ms",
                    AFTER_PLAYER_SEEN.as_millis()
                );
            }
            next_player_check = Instant::now() + PLAYER_POLL_INTERVAL;
        }
        if player_seen.is_some_and(|at| at.elapsed() >= AFTER_PLAYER_SEEN) {
            break;
        }
        if started.elapsed() >= LAUNCH_GUARD_WINDOW {
            break;
        }
        thread::sleep(SETTINGS_POLL_INTERVAL);
    }

    flog!(
        info,
        Fflag,
        "Launch settings guard finished after {} ms ({} file(s) rewritten, {} watched)",
        started.elapsed().as_millis(),
        rewritten,
        files.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::BackupStore;
    use crate::cert_bundle;
    use crate::client_settings;
    use std::fs;
    use std::path::PathBuf;

    fn install(dir: &std::path::Path) -> PathBuf {
        let resources = dir.join("Roblox.app").join("Contents").join("Resources");
        fs::create_dir_all(resources.join("ssl")).expect("ssl");
        let mut bundle = String::new();
        for host in ["assetdelivery.roblox.com", "apis.roblox.com"] {
            let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.join("ca"))
                .expect("certificate authority");
            bundle.push_str(ca.leaf_for_host(host).expect("leaf").certificate_pem());
        }
        bundle.push_str(&"x".repeat(cert_bundle::MIN_HEALTHY_SIZE_BYTES as usize));
        fs::write(resources.join("ssl").join("cacert.pem"), bundle).expect("cacert");
        resources
    }

    #[test]
    fn the_guard_window_and_poll_match_the_python_bridge() {
        assert_eq!(SETTINGS_POLL_INTERVAL, Duration::from_millis(25));
        assert_eq!(LAUNCH_GUARD_WINDOW, Duration::from_secs(30));
        assert_eq!(AFTER_PLAYER_SEEN, Duration::from_secs(1));
    }

    #[test]
    fn a_guard_restores_a_rewritten_file_and_stops() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = install(dir.path());
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(dir.path().join("ca"))
            .expect("certificate authority");
        let patcher = Arc::new(RobloxPatcher::with_paths(
            ca.certificate_pem().to_owned(),
            Some(vec![resources.clone()]),
            dir.path().join("backups"),
            dir.path().join("read_only_modes.json"),
        ));
        patcher.apply();

        let mut guard = LaunchSettingsGuard::start(Arc::clone(&patcher));
        let launch = resources
            .parent()
            .expect("contents")
            .join("MacOS")
            .join("ClientSettings")
            .join("ClientAppSettings.json");
        // AppleBlox's rewrite: the file loses our flags. A real rewrite deletes
        // and recreates the file, so the read-only guard does not apply to it.
        // The guard may already have repaired the file by the time this returns,
        // so only the end state is asserted; the write itself did succeed.
        crate::fsutil::make_writable(&launch).expect("writable");
        fs::write(&launch, "{\"FFlagBootstrapper\":\"True\"}").expect("rewrite");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !client_settings::has_forced_flags(&launch) {
            thread::sleep(Duration::from_millis(10));
        }
        guard.stop();

        assert!(
            client_settings::has_forced_flags(&launch),
            "the guard must put the flag back: {:?}",
            fs::read_to_string(&launch)
        );
        assert!(!guard.is_running());
        let _ = BackupStore::at(dir.path().join("unused"));
    }
}
