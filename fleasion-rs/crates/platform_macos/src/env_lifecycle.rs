//! Env Proxy Player lifecycle: launch, URI/teleport handling, close on exit.
//!
//! Port of `fleasion.proxy.env_lifecycle.EnvProxyLifecycleController` plus the
//! macOS launcher callbacks in `fleasion.app.roblox_launch`:
//!
//! * every launch patches `cacert.pem` for the install being started, stops a
//!   running Player, then reopens the bundle with the proxy environment;
//! * the Player process Fleasion started is *owned*: only that exact process is
//!   ever closed, and the sampled down edge of an intentional relaunch is
//!   classified as expected so it is not mistaken for a crash;
//! * a `roblox-player:` URI arriving while an owned Player is already running
//!   is a subplace teleport: the running Player already has the proxy
//!   environment and handles the join in-process, so nothing is stopped or
//!   replayed (Python's `_macos_uri_interception_armed` refuses in that state);
//! * CA health is monitored after launch and repaired with at most
//!   [`MAX_CA_REPAIRS`] relaunches, because Roblox can rewrite the bundle while
//!   it starts and a running process keeps the bundle it read at startup.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::cert_bundle;
use crate::env_proxy::{self, EnvProxyBackend};
use crate::launch_diagnostics;
use crate::links::{self, RobloxLaunchUri};
use crate::patcher::RobloxPatcher;

/// Relaunches allowed when Roblox keeps replacing the CA bundle.
pub const MAX_CA_REPAIRS: u32 = 2;

/// Timings for one launch. Defaults match the Python waits.
#[derive(Debug, Clone)]
pub struct LaunchTiming {
    /// How long to wait for the local proxy to accept connections.
    pub proxy_ready: Duration,
    /// How long to wait for the Player process to appear after `open`.
    pub player_start: Duration,
    /// How long to wait for the old Player to exit after termination.
    pub player_exit: Duration,
    /// How long the CA bundle must stay healthy after launch.
    pub ca_settle: Duration,
    /// Poll interval used while waiting.
    pub poll: Duration,
}

impl Default for LaunchTiming {
    fn default() -> Self {
        Self {
            proxy_ready: Duration::from_secs(10),
            player_start: Duration::from_secs(15),
            player_exit: Duration::from_secs(10),
            ca_settle: Duration::from_secs(10),
            poll: Duration::from_millis(500),
        }
    }
}

/// Why a launch did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchSkip {
    /// The loopback proxy was not accepting connections.
    ProxyNotReady,
    /// No Roblox Player bundle could be found.
    NoPlayerApp,
    /// The previous Player refused to exit, so a relaunch would stack.
    ExistingPlayerStillRunning,
    /// `open` failed or the Player never appeared.
    LaunchFailed,
    /// The launcher was cancelled or shut down mid-flight.
    Cancelled,
}

/// Result of one launch attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchOutcome {
    /// The Player was launched through the env proxy.
    Launched {
        /// Bundle that was launched.
        app: PathBuf,
        /// CA repair relaunches performed after launch.
        repairs: u32,
        /// Whether a launch URI was handed to the Player.
        had_target: bool,
    },
    /// A launch for this window was already handled.
    AlreadyHandled,
    /// An already-running Player was adopted (no synthetic relaunch).
    Adopted {
        /// Bundle of the adopted Player.
        app: PathBuf,
    },
    /// The launch was skipped.
    Skipped(LaunchSkip),
}

/// How a Roblox URI was handled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriLaunchOutcome {
    /// The URI was replayed through a fresh env-proxied launch.
    Relaunched(LaunchOutcome),
    /// An owned Player is running and keeps the URI (subplace teleport).
    OwnedPlayerKept,
}

/// Result of the exit hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// Fleasion never owned a Player process.
    NotOwned,
    /// The close-on-exit option is off; the Player was left running.
    Kept,
    /// The owned Player exited and a different process is now running.
    LeftReplacement,
    /// The owned Player was closed.
    Closed,
    /// The owned Player did not exit in time.
    CloseFailed,
}

/// Failures that stop a launch.
#[derive(Debug)]
pub enum EnvProxyError {
    /// The target was not a Roblox URI.
    InvalidTarget(String),
    /// The Player bundle has no `Contents/Resources`.
    NoResourceRoot(PathBuf),
    /// Preparing `cacert.pem` or the startup flags failed.
    Certificate(String),
    /// The bundle stayed unhealthy after the repair budget.
    CaUnhealthy {
        /// Bundle path that stayed bad.
        path: PathBuf,
        /// Last health reason.
        reason: String,
    },
}

impl std::fmt::Display for EnvProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(target) => write!(f, "not a Roblox launch URI: {target}"),
            Self::NoResourceRoot(app) => {
                write!(f, "no Contents/Resources in {}", app.display())
            }
            Self::Certificate(message) => write!(f, "Roblox CA preparation failed: {message}"),
            Self::CaUnhealthy { path, reason } => {
                write!(
                    f,
                    "cacert.pem stayed unhealthy ({reason}): {}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for EnvProxyError {}

#[derive(Default)]
struct LaunchState {
    owned: Option<String>,
    intentional: Option<(Instant, Option<Instant>)>,
    shutting_down: bool,
}

/// Owns the Env Proxy launch state for one Fleasion session.
pub struct EnvProxyLauncher {
    backend: Arc<dyn EnvProxyBackend>,
    patcher: Arc<RobloxPatcher>,
    proxy_url: String,
    timing: LaunchTiming,
    state: Mutex<LaunchState>,
    busy: Mutex<bool>,
    claim: Mutex<Option<Instant>>,
    cancel: AtomicBool,
}

impl std::fmt::Debug for EnvProxyLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvProxyLauncher")
            .field("proxy_url", &self.proxy_url)
            .field("timing", &self.timing)
            .field("owns_player", &self.owns_player())
            .finish()
    }
}

impl EnvProxyLauncher {
    /// Build a launcher for one proxy URL and patcher.
    #[must_use]
    pub fn new(
        backend: Arc<dyn EnvProxyBackend>,
        patcher: Arc<RobloxPatcher>,
        proxy_url: impl Into<String>,
    ) -> Self {
        Self {
            backend,
            patcher,
            proxy_url: proxy_url.into(),
            timing: LaunchTiming::default(),
            state: Mutex::new(LaunchState::default()),
            busy: Mutex::new(false),
            claim: Mutex::new(None),
            cancel: AtomicBool::new(false),
        }
    }

    /// Replace the default Python timings (tests use short waits).
    #[must_use]
    pub fn with_timing(mut self, timing: LaunchTiming) -> Self {
        self.timing = timing;
        self
    }

    /// Proxy URL Roblox is pointed at.
    #[must_use]
    pub fn proxy_url(&self) -> &str {
        &self.proxy_url
    }

    /// Whether Fleasion started (and therefore owns) the running Player.
    #[must_use]
    pub fn owns_player(&self) -> bool {
        self.lock_state().owned.is_some()
    }

    /// Whether a launch or adoption is in progress.
    #[must_use]
    pub fn operation_in_progress(&self) -> bool {
        *self.lock_busy()
    }

    /// Stop accepting new launch work (application exit or restart).
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Classify a sampled Player down edge against the intentional relaunch
    /// window. Consumes the window when it matches, exactly like Python.
    #[must_use]
    pub fn intentional_exit_observed(&self, observed_at: Instant) -> bool {
        let mut state = self.lock_state();
        let Some((started_at, finished_at)) = state.intentional else {
            return false;
        };
        let intentional =
            started_at <= observed_at && finished_at.is_none_or(|end| observed_at <= end);
        if intentional {
            state.intentional = None;
        }
        intentional
    }

    /// The Player went away without Fleasion asking it to.
    pub fn note_unexpected_exit(&self) {
        self.lock_state().owned = None;
    }

    /// Launch the Player through the env proxy, optionally replaying a URI.
    pub fn launch(&self, target: Option<&str>) -> Result<LaunchOutcome, EnvProxyError> {
        if let Some(target) = target {
            if !links::is_roblox_uri(target) {
                return Err(EnvProxyError::InvalidTarget(target.to_owned()));
            }
        }
        let Some(_operation) = self.begin_operation() else {
            return Ok(LaunchOutcome::AlreadyHandled);
        };
        if self.stopped() {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::Cancelled));
        }
        if !env_proxy::wait_for_local_proxy(&self.proxy_url, self.timing.proxy_ready) {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::ProxyNotReady));
        }
        let Some(app) = self.backend.player_app() else {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::NoPlayerApp));
        };
        let resources =
            resources_for_app(&app).ok_or_else(|| EnvProxyError::NoResourceRoot(app.clone()))?;
        self.patch(&resources)?;
        // Record what Roblox will see, after this pass wrote it and before the
        // Player starts, so the log shows whether trust preceded the first fetch
        launch_diagnostics::log(&self.patcher);
        // A launch URI is reason enough to override the single-relaunch window.
        if !self.claim_relaunch(target.is_some()) {
            return Ok(LaunchOutcome::AlreadyHandled);
        }

        let mut skip = None;
        self.with_intentional_window(|| {
            if self.backend.is_player_running() {
                self.backend.terminate_player();
                if !self.backend.wait_for_player_exit(self.timing.player_exit) {
                    skip = Some(LaunchSkip::ExistingPlayerStillRunning);
                    return;
                }
            }
            if self.stopped() {
                skip = Some(LaunchSkip::Cancelled);
                return;
            }
            if !self
                .backend
                .open_player_with_env(&app, &self.proxy_url, target)
            {
                skip = Some(LaunchSkip::LaunchFailed);
            }
        });
        if let Some(skip) = skip {
            return Ok(LaunchOutcome::Skipped(skip));
        }
        if !self.backend.wait_for_player_start(self.timing.player_start) {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::LaunchFailed));
        }
        self.assign_ownership();
        let repairs = self.repair_until_healthy(&resources, &app)?;
        Ok(LaunchOutcome::Launched {
            app,
            repairs,
            had_target: target.is_some(),
        })
    }

    /// Handle a `roblox:` / `roblox-player:` link.
    ///
    /// When Fleasion already owns a Player, the link is a subplace teleport:
    /// that Player inherited the proxy environment and processes the join
    /// itself, so stopping it would only lose the teleport.
    pub fn handle_uri_launch(&self, uri: &str) -> Result<UriLaunchOutcome, EnvProxyError> {
        let parsed = RobloxLaunchUri::parse(uri)
            .ok_or_else(|| EnvProxyError::InvalidTarget(uri.to_owned()))?;
        if self.owns_player() && self.owned_player_is_current() {
            return Ok(UriLaunchOutcome::OwnedPlayerKept);
        }
        Ok(UriLaunchOutcome::Relaunched(
            self.launch(Some(parsed.raw()))?,
        ))
    }

    /// Adopt a Player that was started outside Fleasion (Dock, Finder, package
    /// activation) by preparing its CA and taking exit ownership.
    pub fn handle_detected_launch(&self) -> Result<LaunchOutcome, EnvProxyError> {
        let Some(_operation) = self.begin_operation() else {
            return Ok(LaunchOutcome::AlreadyHandled);
        };
        if self.stopped() {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::Cancelled));
        }
        let Some(app) = self.backend.player_app() else {
            return Ok(LaunchOutcome::Skipped(LaunchSkip::NoPlayerApp));
        };
        let resources =
            resources_for_app(&app).ok_or_else(|| EnvProxyError::NoResourceRoot(app.clone()))?;
        self.patch(&resources)?;
        if self.owns_player() {
            return Ok(LaunchOutcome::AlreadyHandled);
        }
        self.assign_ownership();
        Ok(LaunchOutcome::Adopted { app })
    }

    /// Application exit: close the owned Player only when the user asked for it.
    pub fn shutdown(&self, close_player: bool) -> ShutdownOutcome {
        self.mark_shutting_down();
        let Some(owned) = self.lock_state().owned.clone() else {
            return ShutdownOutcome::NotOwned;
        };
        if !close_player {
            return ShutdownOutcome::Kept;
        }
        if let Some(current) = self.backend.player_identity() {
            if current != owned {
                return ShutdownOutcome::LeftReplacement;
            }
        }
        if self.terminate_owned() {
            ShutdownOutcome::Closed
        } else {
            ShutdownOutcome::CloseFailed
        }
    }

    /// Quit for a restart: cancel work, leave the Player running, and report
    /// whether the next session can adopt it.
    pub fn preserve_for_restart(&self) -> bool {
        self.mark_shutting_down();
        self.owned_player_is_current()
    }

    /// The identity Fleasion currently owns, if any.
    #[must_use]
    pub fn owned_identity(&self) -> Option<String> {
        self.lock_state().owned.clone()
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.lock_state().shutting_down
    }

    fn owned_player_is_current(&self) -> bool {
        let owned = self.lock_state().owned.clone();
        match owned {
            Some(owned) => self.backend.player_identity().as_deref() == Some(owned.as_str()),
            None => false,
        }
    }

    fn mark_shutting_down(&self) {
        self.lock_state().shutting_down = true;
        self.cancel.store(true, Ordering::SeqCst);
    }

    fn assign_ownership(&self) {
        let identity = self.backend.player_identity();
        self.lock_state().owned = identity;
    }

    fn terminate_owned(&self) -> bool {
        self.backend.terminate_player();
        let exited = self.backend.wait_for_player_exit(self.timing.player_exit);
        if exited {
            self.lock_state().owned = None;
        }
        exited
    }

    fn patch(&self, resources: &Path) -> Result<(), EnvProxyError> {
        let outcome = self.patcher.apply_to(resources);
        if outcome.patched() {
            Ok(())
        } else {
            Err(EnvProxyError::Certificate(
                outcome
                    .error
                    .or_else(|| outcome.bundle.map(|state| state.health.reason().to_owned()))
                    .unwrap_or_else(|| "unknown error".to_owned()),
            ))
        }
    }

    fn mark_intentional(&self) {
        self.lock_state().intentional = Some((Instant::now(), None));
    }

    fn finish_intentional(&self) {
        let mut state = self.lock_state();
        if let Some((started_at, _)) = state.intentional {
            state.intentional = Some((started_at, Some(Instant::now())));
        }
    }

    fn with_intentional_window<T>(&self, body: impl FnOnce() -> T) -> T {
        self.mark_intentional();
        let result = body();
        self.finish_intentional();
        result
    }

    fn claim_relaunch(&self, force: bool) -> bool {
        let now = Instant::now();
        let mut claim = self.claim.lock().unwrap_or_else(PoisonError::into_inner);
        if !force {
            if let Some(previous) = *claim {
                if now.duration_since(previous) < env_proxy::RELAUNCH_TTL {
                    return false;
                }
            }
        }
        *claim = Some(now);
        true
    }

    fn repair_until_healthy(&self, resources: &Path, app: &Path) -> Result<u32, EnvProxyError> {
        let cacert = resources.join("ssl").join("cacert.pem");
        let mut repairs = 0;
        loop {
            match self.wait_for_health(&cacert) {
                Health::Healthy | Health::Stopped => return Ok(repairs),
                Health::Unhealthy(reason) => {
                    if repairs >= MAX_CA_REPAIRS {
                        let _ = self.terminate_owned();
                        return Err(EnvProxyError::CaUnhealthy {
                            path: cacert,
                            reason,
                        });
                    }
                    repairs += 1;
                    self.patch(resources)?;
                    let mut relaunched = true;
                    self.with_intentional_window(|| {
                        self.backend.terminate_player();
                        if !self.backend.wait_for_player_exit(self.timing.player_exit) {
                            relaunched = false;
                            return;
                        }
                        // The launch URI was single-use; only the initial
                        // launch ever carries it, as in Python.
                        relaunched = self
                            .backend
                            .open_player_with_env(app, &self.proxy_url, None);
                    });
                    if !relaunched {
                        return Err(EnvProxyError::Certificate(
                            "CA repair relaunch failed".to_owned(),
                        ));
                    }
                    if !self.backend.wait_for_player_start(self.timing.player_start) {
                        return Err(EnvProxyError::Certificate(
                            "Player did not restart after a CA repair".to_owned(),
                        ));
                    }
                    self.assign_ownership();
                }
            }
        }
    }

    fn wait_for_health(&self, cacert: &Path) -> Health {
        let deadline = Instant::now() + self.timing.ca_settle;
        loop {
            if self.stopped() {
                return Health::Stopped;
            }
            let last = match cert_bundle::bundle_state(cacert, self.patcher.ca_pem()) {
                Ok(state) if state.healthy() => return Health::Healthy,
                Ok(state) => state.health.reason().to_owned(),
                Err(error) => error.to_string(),
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Health::Unhealthy(last);
            }
            std::thread::sleep(self.timing.poll.min(remaining));
        }
    }

    fn begin_operation(&self) -> Option<OperationGuard<'_>> {
        let mut busy = self.lock_busy();
        if *busy {
            return None;
        }
        *busy = true;
        Some(OperationGuard { busy: &self.busy })
    }

    fn lock_state(&self) -> MutexGuard<'_, LaunchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_busy(&self) -> MutexGuard<'_, bool> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct OperationGuard<'a> {
    busy: &'a Mutex<bool>,
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        *self.busy.lock().unwrap_or_else(PoisonError::into_inner) = false;
    }
}

enum Health {
    Healthy,
    Unhealthy(String),
    Stopped,
}

/// `Contents/Resources` of a Player bundle.
fn resources_for_app(app: &Path) -> Option<PathBuf> {
    let resources = app.join("Contents").join("Resources");
    resources.is_dir().then_some(resources)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use fleasion_proxy::ca::CertificateAuthority;

    use super::*;
    use crate::env_proxy::open_arguments;
    use crate::fsutil;

    struct Scripted {
        running: bool,
        identity: Option<String>,
        app: Option<PathBuf>,
        opens: Vec<Vec<String>>,
        terminate_calls: usize,
        open_succeeds: bool,
        start_succeeds: bool,
        on_open: Option<Box<dyn Fn() + Send>>,
    }

    #[derive(Clone, Default)]
    struct ScriptedBackend {
        inner: Arc<Mutex<Scripted>>,
    }

    impl Default for Scripted {
        fn default() -> Self {
            Self {
                running: false,
                identity: None,
                app: None,
                opens: Vec::new(),
                terminate_calls: 0,
                open_succeeds: true,
                start_succeeds: true,
                on_open: None,
            }
        }
    }

    impl ScriptedBackend {
        fn with_app(app: PathBuf) -> Self {
            let backend = Self::default();
            backend.inner.lock().expect("lock").app = Some(app);
            backend
        }

        fn set_running(&self, pid: u32, executable: &str) {
            let mut inner = self.inner.lock().expect("lock");
            inner.running = true;
            inner.identity = Some(format!("{pid}:{executable}"));
        }

        fn opens(&self) -> Vec<Vec<String>> {
            self.inner.lock().expect("lock").opens.clone()
        }

        fn terminate_calls(&self) -> usize {
            self.inner.lock().expect("lock").terminate_calls
        }

        fn set_identity(&self, identity: Option<String>) {
            self.inner.lock().expect("lock").identity = identity;
        }

        fn set_on_open(&self, callback: impl Fn() + Send + 'static) {
            self.inner.lock().expect("lock").on_open = Some(Box::new(callback));
        }
    }

    impl EnvProxyBackend for ScriptedBackend {
        fn is_player_running(&self) -> bool {
            self.inner.lock().expect("lock").running
        }

        fn player_identity(&self) -> Option<String> {
            let inner = self.inner.lock().expect("lock");
            inner.running.then(|| inner.identity.clone()).flatten()
        }

        fn player_app(&self) -> Option<PathBuf> {
            self.inner.lock().expect("lock").app.clone()
        }

        fn terminate_player(&self) -> bool {
            let mut inner = self.inner.lock().expect("lock");
            inner.terminate_calls += 1;
            inner.running = false;
            inner.identity = None;
            true
        }

        fn wait_for_player_exit(&self, _timeout: Duration) -> bool {
            !self.inner.lock().expect("lock").running
        }

        fn open_player_with_env(&self, app: &Path, proxy_url: &str, target: Option<&str>) -> bool {
            let mut inner = self.inner.lock().expect("lock");
            inner.opens.push(open_arguments(app, proxy_url, target));
            if inner.open_succeeds && inner.start_succeeds {
                inner.running = true;
                inner.identity = Some(format!("42:{}", app.display()));
            }
            let succeeds = inner.open_succeeds;
            if let Some(callback) = inner.on_open.take() {
                callback();
            }
            succeeds
        }

        fn wait_for_player_start(&self, _timeout: Duration) -> bool {
            let inner = self.inner.lock().expect("lock");
            inner.start_succeeds && inner.running
        }
    }

    fn fast_timing() -> LaunchTiming {
        LaunchTiming {
            proxy_ready: Duration::from_millis(150),
            player_start: Duration::from_millis(100),
            player_exit: Duration::from_millis(100),
            ca_settle: Duration::from_millis(200),
            poll: Duration::from_millis(20),
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        app: PathBuf,
        resources: PathBuf,
        launcher: Arc<EnvProxyLauncher>,
        backend: ScriptedBackend,
        _proxy: std::net::TcpListener,
        url: String,
        cacert: PathBuf,
    }

    /// A bundle shaped like Roblox's own: enough unrelated certificate blocks
    /// to pass the size and count checks, none of them Fleasion's. The filler
    /// blocks do not parse as certificates, which is exactly what keeps them
    /// out of Fleasion's CA detection.
    fn filler_bundle() -> String {
        let mut bundle = String::new();
        for _ in 0..4 {
            bundle.push_str("-----BEGIN CERTIFICATE-----\n");
            bundle.push_str(&"A".repeat(1_600));
            bundle.push_str("\n-----END CERTIFICATE-----\n");
        }
        bundle
    }

    fn seed_bundle(ca_pem: &str, cacert: &Path) {
        std::fs::create_dir_all(cacert.parent().expect("ssl")).expect("ssl dir");
        std::fs::write(cacert, format!("{}{ca_pem}", filler_bundle())).expect("cacert");
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Roblox.app");
        let macos = app.join("Contents").join("MacOS");
        let resources = app.join("Contents").join("Resources");
        std::fs::create_dir_all(&macos).expect("macos dir");
        std::fs::create_dir_all(&resources).expect("resources dir");
        std::fs::write(macos.join("RobloxPlayer"), b"").expect("exe");

        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        seed_bundle(
            ca.certificate_pem(),
            &resources.join("ssl").join("cacert.pem"),
        );
        let patcher = RobloxPatcher::with_paths(
            ca.certificate_pem(),
            Some(vec![resources.clone()]),
            dir.path().join("backups"),
            dir.path().join("read_only_modes.json"),
        );
        let backend = ScriptedBackend::with_app(app.clone());
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy listener");
        let url = format!(
            "http://127.0.0.1:{}",
            proxy.local_addr().expect("addr").port()
        );
        let launcher = Arc::new(
            EnvProxyLauncher::new(Arc::new(backend.clone()), Arc::new(patcher), url.clone())
                .with_timing(fast_timing()),
        );

        Fixture {
            cacert: resources.join("ssl").join("cacert.pem"),
            _dir: dir,
            app,
            resources: resources.clone(),
            launcher,
            backend,
            _proxy: proxy,
            url,
        }
    }

    #[test]
    fn launch_points_the_player_at_the_env_proxy() {
        let fixture = fixture();
        let target =
            "roblox-player:1+launchmode:play+gameinfo:ABC+placelauncherurl:https%3A%2F%2Fx";
        let outcome = fixture.launcher.launch(Some(target)).expect("launch");
        assert_eq!(
            outcome,
            LaunchOutcome::Launched {
                app: fixture.app.clone(),
                repairs: 0,
                had_target: true,
            }
        );
        let opens = fixture.backend.opens();
        assert_eq!(opens.len(), 1);
        assert_eq!(
            opens[0],
            open_arguments(&fixture.app, &fixture.url, Some(target))
        );
        let arguments = &opens[0];
        assert!(arguments
            .iter()
            .any(|argument| argument == &format!("HTTPS_PROXY={}", fixture.url)));
        assert_eq!(arguments.last().map(String::as_str), Some(target));
        assert!(fixture.launcher.owns_player());
        assert_eq!(
            fixture.launcher.owned_identity(),
            fixture.backend.player_identity(),
            "ownership must follow the launched process"
        );
    }

    #[test]
    fn launch_stops_a_running_player_before_relaunching() {
        let fixture = fixture();
        fixture
            .backend
            .set_running(7, "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer");
        let outcome = fixture.launcher.launch(None).expect("launch");
        assert!(matches!(
            outcome,
            LaunchOutcome::Launched { repairs: 0, .. }
        ));
        assert_eq!(fixture.backend.terminate_calls(), 1);
        assert_eq!(fixture.backend.opens().len(), 1);
    }

    #[test]
    fn launch_skips_when_the_proxy_is_not_listening() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Roblox.app");
        std::fs::create_dir_all(app.join("Contents").join("MacOS")).expect("macos");
        std::fs::create_dir_all(app.join("Contents").join("Resources")).expect("resources");
        std::fs::write(app.join("Contents").join("MacOS").join("RobloxPlayer"), b"").expect("exe");
        let ca = CertificateAuthority::ensure(dir.path().join("ca")).expect("ca");
        seed_bundle(
            ca.certificate_pem(),
            &app.join("Contents")
                .join("Resources")
                .join("ssl")
                .join("cacert.pem"),
        );
        let patcher = RobloxPatcher::with_paths(
            ca.certificate_pem(),
            Some(vec![app.join("Contents").join("Resources")]),
            dir.path().join("backups"),
            dir.path().join("state.json"),
        );
        let backend = ScriptedBackend::with_app(app);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let launcher = EnvProxyLauncher::new(
            Arc::new(backend.clone()),
            Arc::new(patcher),
            format!("http://127.0.0.1:{port}"),
        )
        .with_timing(fast_timing());

        assert_eq!(
            launcher.launch(None).expect("launch"),
            LaunchOutcome::Skipped(LaunchSkip::ProxyNotReady)
        );
        assert!(backend.opens().is_empty());
    }

    #[test]
    fn launch_without_a_player_app_is_skipped() {
        let fixture = fixture();
        fixture.backend.inner.lock().expect("lock").app = None;
        assert_eq!(
            fixture.launcher.launch(None).expect("launch"),
            LaunchOutcome::Skipped(LaunchSkip::NoPlayerApp)
        );
        assert!(fixture.backend.opens().is_empty());
    }

    #[test]
    fn uri_launch_is_kept_by_an_owned_player() {
        let fixture = fixture();
        fixture.launcher.launch(None).expect("launch");
        let opens_before = fixture.backend.opens().len();
        let terminates_before = fixture.backend.terminate_calls();

        let teleport =
            "roblox-player:1+launchmode:play+gameinfo:TELEPORT+placelauncherurl:https%3A%2F%2Fx";
        assert_eq!(
            fixture.launcher.handle_uri_launch(teleport).expect("uri"),
            UriLaunchOutcome::OwnedPlayerKept
        );
        assert_eq!(fixture.backend.opens().len(), opens_before);
        assert_eq!(fixture.backend.terminate_calls(), terminates_before);
        assert!(fixture.launcher.owns_player());
    }

    #[test]
    fn uri_launch_relaunches_when_no_player_is_owned() {
        let fixture = fixture();
        fixture
            .backend
            .set_running(7, "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer");
        let uri = "roblox-player:1+launchmode:play+gameinfo:XYZ+placelauncherurl:https%3A%2F%2Fx";
        let outcome = fixture.launcher.handle_uri_launch(uri).expect("uri");
        assert_eq!(
            outcome,
            UriLaunchOutcome::Relaunched(LaunchOutcome::Launched {
                app: fixture.app.clone(),
                repairs: 0,
                had_target: true,
            })
        );
        assert_eq!(fixture.backend.terminate_calls(), 1);
        let opens = fixture.backend.opens();
        assert_eq!(opens.len(), 1);
        assert_eq!(opens[0].last().map(String::as_str), Some(uri));
    }

    #[test]
    fn non_roblox_uri_is_rejected() {
        let fixture = fixture();
        let error = fixture
            .launcher
            .handle_uri_launch("https://www.roblox.com/games/1")
            .expect_err("rejected");
        assert!(matches!(error, EnvProxyError::InvalidTarget(_)));
        assert!(fixture.backend.opens().is_empty());
    }

    #[test]
    fn only_one_plain_relaunch_is_allowed_per_window() {
        let fixture = fixture();
        assert!(matches!(
            fixture.launcher.launch(None).expect("first"),
            LaunchOutcome::Launched { .. }
        ));
        assert_eq!(
            fixture.launcher.launch(None).expect("second"),
            LaunchOutcome::AlreadyHandled
        );
    }

    #[test]
    fn intentional_exit_is_classified_once() {
        let fixture = fixture();
        fixture.backend.set_running(7, "/old");
        let launcher = Arc::clone(&fixture.launcher);
        let observations = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&observations);
        // Sample twice while the relaunch window is open: the first sample is
        // the intentional exit, the window is consumed after it.
        fixture.backend.set_on_open(move || {
            let at = Instant::now();
            if launcher.intentional_exit_observed(at) {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            if launcher.intentional_exit_observed(at) {
                counter.fetch_add(100, Ordering::SeqCst);
            }
        });
        fixture.launcher.launch(None).expect("launch");
        assert_eq!(
            observations.load(Ordering::SeqCst),
            1,
            "the window must classify exactly one down edge"
        );
        assert!(!fixture.launcher.intentional_exit_observed(Instant::now()));
    }

    #[test]
    fn shutdown_keeps_the_player_when_the_option_is_off() {
        let fixture = fixture();
        fixture.launcher.launch(None).expect("launch");
        assert_eq!(fixture.launcher.shutdown(false), ShutdownOutcome::Kept);
        assert!(fixture.backend.is_player_running());
        assert!(fixture.launcher.preserve_for_restart());
    }

    #[test]
    fn shutdown_closes_the_owned_player() {
        let fixture = fixture();
        fixture.launcher.launch(None).expect("launch");
        assert_eq!(fixture.launcher.shutdown(true), ShutdownOutcome::Closed);
        assert!(!fixture.backend.is_player_running());
        assert!(!fixture.launcher.owns_player());
    }

    #[test]
    fn shutdown_leaves_a_replacement_player_alone() {
        let fixture = fixture();
        fixture.launcher.launch(None).expect("launch");
        fixture.backend.set_identity(Some(
            "99:/Applications/Roblox.app/Contents/MacOS/RobloxPlayer".to_owned(),
        ));
        let terminates_before = fixture.backend.terminate_calls();
        assert_eq!(
            fixture.launcher.shutdown(true),
            ShutdownOutcome::LeftReplacement
        );
        assert_eq!(fixture.backend.terminate_calls(), terminates_before);
        assert!(fixture.backend.is_player_running());
    }

    #[test]
    fn shutdown_without_ownership_does_nothing() {
        let fixture = fixture();
        assert_eq!(fixture.launcher.shutdown(true), ShutdownOutcome::NotOwned);
        assert_eq!(fixture.backend.terminate_calls(), 0);
    }

    #[test]
    fn ca_repair_relaunches_without_the_spent_ticket() {
        let fixture = fixture();
        let cacert = fixture.cacert.clone();
        let corruptions = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&corruptions);
        fixture.backend.set_on_open(move || {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                // Roblox replaced the bundle with its own, which dropped our CA.
                let _ = fsutil::make_writable(&cacert);
                std::fs::write(&cacert, filler_bundle()).expect("replace bundle");
            }
        });

        let target =
            "roblox-player:1+launchmode:play+gameinfo:TICKET+placelauncherurl:https%3A%2F%2Fx";
        let outcome = fixture.launcher.launch(Some(target)).expect("launch");
        assert_eq!(
            outcome,
            LaunchOutcome::Launched {
                app: fixture.app.clone(),
                repairs: 1,
                had_target: true,
            }
        );
        let opens = fixture.backend.opens();
        assert_eq!(opens.len(), 2, "repair must relaunch exactly once");
        assert_eq!(
            opens[1].last().map(String::as_str),
            Some(fixture.app.display().to_string().as_str()),
            "repair relaunch must not replay the single-use ticket"
        );
        assert_eq!(corruptions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn patch_failure_aborts_before_any_launch() {
        let fixture = fixture();
        // A regular file where the ssl directory belongs makes the CA patch fail.
        std::fs::remove_dir_all(fixture.resources.join("ssl")).expect("remove ssl");
        std::fs::write(fixture.resources.join("ssl"), b"not a directory").expect("block ssl");
        let error = fixture.launcher.launch(None).expect_err("must fail");
        assert!(matches!(error, EnvProxyError::Certificate(_)));
        assert!(fixture.backend.opens().is_empty());
    }

    #[test]
    fn detected_launch_is_adopted_without_a_relaunch() {
        let fixture = fixture();
        fixture
            .backend
            .set_running(7, "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer");
        let outcome = fixture.launcher.handle_detected_launch().expect("adopt");
        assert_eq!(
            outcome,
            LaunchOutcome::Adopted {
                app: fixture.app.clone()
            }
        );
        assert!(fixture.backend.opens().is_empty());
        assert_eq!(fixture.backend.terminate_calls(), 0);
        assert!(fixture.launcher.owns_player());
    }
}
