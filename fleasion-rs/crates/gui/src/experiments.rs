//! The Experiments card on the Proxy tab: one certificate flag per launch.
//!
//! The card runs the trial plan from
//! [`fleasion_core::modifications::experiments`] on the user's Mac:
//!
//! 1. quit Roblox, snapshot the `ClientAppSettings.json` files Fleasion patches,
//! 2. write the base flags plus exactly one trial flag into every file,
//! 3. launch through the same Env Proxy launcher the Launch button uses,
//! 4. wait [`core::WAIT_SECONDS`], re-writing the flag set every
//!    [`REWRITE_INTERVAL`] because the CA patch and the launch guard re-assert
//!    the base flags during a launch,
//! 5. read the newest `*_Player_*_last.log` and the session log the proxy writes
//!    to, then put the settings files back exactly as they were and quit Roblox.
//!
//! The run stops at the first flag set that makes a request arrive on the
//! settings CDN or that removes `TlsVerificationFail`. Everything here is
//! best-effort evidence, not a proof: the Player reads its startup flags very
//! early, so a trial can lose the race against the launcher's own write.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui;
use fleasion_core::modifications::experiments as core;

pub use core::{Evidence, Outcome, Plan, Run, Trial};

/// How long one trial waits for the Player to reach the settings host.
pub const WAIT: Duration = Duration::from_secs(core::WAIT_SECONDS as u64);
/// How often a trial rewrites its flag set during the wait.
pub const REWRITE_INTERVAL: Duration = Duration::from_millis(250);

/// The warning the card and the confirmation show, verbatim.
pub const WARNING: &str =
    "Setting custom FastFlags outside Roblox's allowlist is against Roblox's \
rules and can get your account banned. Only the flags Fleasion already writes are known to be \
accepted locally; the trials also quit Roblox before every run.";

/// What the last run was about, so a copied report can describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMeta {
    /// Player executable that was launched.
    pub player: String,
    /// Whether the run was limited to allowlisted flags.
    pub allowlisted_only: bool,
    /// One line about the plan.
    pub plan_note: String,
}

/// Everything one experiment run needs from the app.
#[derive(Debug, Clone)]
pub struct ExperimentRequest {
    /// Flag sets to run, in order.
    pub trials: Vec<Trial>,
    /// Whether only allowlisted flags were trialled.
    pub allowlisted_only: bool,
    /// One line about the plan.
    pub plan_note: String,
    /// `ClientAppSettings.json` files to write and restore.
    pub settings_paths: Vec<PathBuf>,
    /// Player executable, for the report.
    pub player: String,
    /// Session log the proxy writes its request lines to.
    pub log_path: Option<PathBuf>,
    /// Env proxy URL the Player is pointed at.
    pub proxy_url: String,
}

/// Shared state between the UI and the runner thread.
#[derive(Debug, Clone, Default)]
struct Shared {
    running: Arc<AtomicBool>,
    rows: Arc<Mutex<Vec<Run>>>,
    status: Arc<Mutex<String>>,
    stopped: Arc<Mutex<Option<String>>>,
    report: Arc<Mutex<Option<ReportMeta>>>,
}

/// The Experiments card state. Not macOS-gated, so the card still explains
/// itself on other platforms.
#[derive(Debug, Default)]
pub struct Experiments {
    /// The account-ban acknowledgement; the run button is disabled without it.
    pub acknowledged: bool,
    /// Default: the safest test, with no flag outside Roblox's allowlist.
    pub allowlisted_only: bool,
    /// Whether the confirmation dialog was already accepted in this session.
    pub confirmed_once: bool,
    /// Whether the confirmation dialog is open.
    pub show_confirm: bool,
    shared: Shared,
}

impl Experiments {
    /// A card whose first run still needs the confirmation dialog.
    #[must_use]
    pub fn new() -> Self {
        Self {
            acknowledged: false,
            allowlisted_only: true,
            confirmed_once: false,
            show_confirm: false,
            shared: Shared::default(),
        }
    }

    /// Whether a run is in flight.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.shared.running.load(Ordering::SeqCst)
    }

    /// One line about the runner's current step.
    #[must_use]
    pub fn status_line(&self) -> String {
        match self.shared.status.lock() {
            Ok(status) => status.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Finished trials, in order.
    #[must_use]
    pub fn rows(&self) -> Vec<Run> {
        match self.shared.rows.lock() {
            Ok(rows) => rows.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Why the run stopped, when it stopped early.
    #[must_use]
    pub fn stopped_line(&self) -> Option<String> {
        match self.shared.stopped.lock() {
            Ok(stopped) => stopped.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The "TLS experiments" block of the copied diagnostic report.
    #[must_use]
    pub fn report_lines(&self) -> Vec<String> {
        let meta = match self.shared.report.lock() {
            Ok(report) => report.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let Some(meta) = meta else {
            return vec!["No TLS experiment has run in this session.".to_owned()];
        };
        core::report_lines(
            &meta.player,
            meta.allowlisted_only,
            &meta.plan_note,
            &self.rows(),
            self.stopped_line().as_deref(),
        )
    }

    /// Start the run on a worker thread.
    ///
    /// The confirmation dialog only gates the first run of a session; the
    /// acknowledgement checkbox gates every run, in the UI.
    pub fn start(&mut self, request: ExperimentRequest) {
        if self.is_running() {
            return;
        }
        let meta = ReportMeta {
            player: request.player.clone(),
            allowlisted_only: request.allowlisted_only,
            plan_note: request.plan_note.clone(),
        };
        {
            let mut rows = self.lock_rows();
            rows.clear();
        }
        {
            let mut stopped = self.lock_stopped();
            stopped.take();
        }
        {
            let mut report = self.lock_report();
            *report = Some(meta);
        }
        *self.lock_status() = format!("Starting {} run(s)…", request.trials.len());
        self.shared.running.store(true, Ordering::SeqCst);

        let shared = self.shared.clone();
        let spawned = std::thread::Builder::new()
            .name("fleasion-tls-experiments".to_owned())
            .spawn(move || {
                runner::run_all(request, &shared);
                shared.running.store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawned {
            *self.lock_status() = format!("The experiment worker could not start: {error}");
            self.shared.running.store(false, Ordering::SeqCst);
        }
    }

    fn lock_rows(&self) -> std::sync::MutexGuard<'_, Vec<Run>> {
        match self.shared.rows.lock() {
            Ok(rows) => rows,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_status(&self) -> std::sync::MutexGuard<'_, String> {
        match self.shared.status.lock() {
            Ok(status) => status,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_stopped(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        match self.shared.stopped.lock() {
            Ok(stopped) => stopped,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_report(&self) -> std::sync::MutexGuard<'_, Option<ReportMeta>> {
        match self.shared.report.lock() {
            Ok(report) => report,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// What the card asks the app to do after a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing this frame.
    None,
    /// Start the run the card just confirmed.
    Start,
    /// Copy the diagnostic report, experiments included.
    CopyReport,
}

impl Experiments {
    /// Colour for one verdict in the results table.
    #[must_use]
    pub fn outcome_color(outcome: Outcome) -> egui::Color32 {
        match outcome {
            Outcome::ReachedCdn | Outcome::NoVerificationFail => crate::theme::SUCCESS,
            Outcome::TlsVerificationFail => crate::theme::WARNING,
            Outcome::Inconclusive => crate::theme::MUTED,
        }
    }

    /// Draw the card body and report what to do next.
    pub fn ui(&mut self, ui: &mut egui::Ui, plan_note: Option<&str>, can_start: bool) -> Action {
        let mut action = Action::None;

        egui::Frame::new()
            .fill(crate::theme::ERROR_BG)
            .inner_margin(egui::Margin::symmetric(10, 8))
            .corner_radius(crate::theme::RADIUS)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(WARNING)
                        .color(crate::theme::ERROR_TEXT)
                        .strong(),
                );
            });
        ui.add_space(crate::theme::SPACE);

        ui.checkbox(
            &mut self.acknowledged,
            "I understand these flags break Roblox's rules and may get my account banned",
        )
        .on_hover_text(
            "FastFlags outside Roblox's allowlist are not supported by Roblox; using them is at \
             your own risk.",
        );
        ui.checkbox(
            &mut self.allowlisted_only,
            "Only allowlisted flags (default, safest test)",
        )
        .on_hover_text(
            "Runs only flags Roblox reads from ClientAppSettings.json, and the baseline with no \
             experimental flag when none qualify.",
        );

        if let Some(note) = plan_note {
            ui.label(egui::RichText::new(note).weak());
        } else {
            ui.label(
                egui::RichText::new(
                    "The certificate flags come from the Roblox binary scan; it has not finished \
                     yet.",
                )
                .weak(),
            );
        }

        ui.add_space(crate::theme::SPACE);
        ui.horizontal_wrapped(|ui| {
            let label = if self.is_running() {
                "Running…"
            } else {
                "Run TLS experiments"
            };
            let enabled = can_start && self.acknowledged && !self.is_running();
            if ui
                .add_enabled(enabled, crate::theme::primary_button(label))
                .on_hover_text(if self.acknowledged {
                    "Writes one certificate flag per launch, quits Roblox in between and restores \
                     the settings files afterwards."
                } else {
                    "Tick the acknowledgement above first."
                })
                .clicked()
            {
                if self.confirmed_once {
                    action = Action::Start;
                } else {
                    self.show_confirm = true;
                }
            }
            if ui
                .add(crate::theme::secondary_button("Copy diagnostic report"))
                .on_hover_text("The copied report includes the experiment results.")
                .clicked()
            {
                action = Action::CopyReport;
            }
        });

        let status = self.status_line();
        if !status.is_empty() {
            ui.label(egui::RichText::new(status).weak());
            if self.is_running() {
                ui.ctx().request_repaint_after(Duration::from_millis(250));
            }
        }
        if let Some(stopped) = self.stopped_line() {
            ui.label(
                egui::RichText::new(format!("Stopped: {stopped}"))
                    .color(crate::theme::SUCCESS)
                    .strong(),
            );
        }

        ui.add_space(crate::theme::SPACE);
        self.results_table(ui);

        if self.show_confirm {
            action = self.confirm_dialog(ui.ctx()).unwrap_or(action);
        }
        action
    }

    fn results_table(&self, ui: &mut egui::Ui) {
        let rows = self.rows();
        if rows.is_empty() {
            crate::theme::empty_state(
                ui,
                "No TLS experiment has run yet. Run one to see which flag set lets Roblox reach the \
                 settings host.",
            );
            return;
        }
        egui::ScrollArea::horizontal()
            .id_salt("experiment_results")
            .show(ui, |ui| {
                let widths = crate::theme::table_header(
                    ui,
                    "experiments",
                    &["Flag set", "Result", "Evidence"],
                    &[300.0, 190.0, 520.0],
                );
                for (index, row) in rows.iter().enumerate() {
                    crate::theme::table_row(ui, &widths, index % 2 == 1, false, |ui, widths| {
                        crate::theme::cell_wrapped(ui, widths[0], |ui| {
                            ui.label(egui::RichText::new(&row.label).monospace());
                        });
                        crate::theme::cell_wrapped(ui, widths[1], |ui| {
                            ui.label(
                                egui::RichText::new(row.outcome.label())
                                    .color(Self::outcome_color(row.outcome))
                                    .strong(),
                            );
                        });
                        crate::theme::cell_wrapped(ui, widths[2], |ui| {
                            ui.label(core::summary(&row.evidence));
                        });
                    });
                }
            });
    }

    /// Ask before the first run of the session.
    fn confirm_dialog(&mut self, ctx: &egui::Context) -> Option<Action> {
        let mut action = None;
        let mut open = true;
        egui::Window::new("Run TLS experiments?")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(egui::RichText::new(WARNING).color(crate::theme::ERROR_TEXT));
                ui.add_space(crate::theme::SPACE);
                ui.label(
                    "Fleasion will quit Roblox, write one certificate flag into every \
                     ClientAppSettings.json it patches, launch the Player through the Env Proxy, \
                     wait up to 12 seconds, then restore the files. Repeat until a flag set works \
                     or the list is exhausted.",
                );
                ui.add_space(crate::theme::SPACE);
                ui.horizontal(|ui| {
                    if ui
                        .add(crate::theme::primary_button("Run experiments"))
                        .clicked()
                    {
                        action = Some(Action::Start);
                    }
                    if ui.button("Cancel").clicked() {
                        action = Some(Action::None);
                    }
                });
            });
        if action.is_some() || !open {
            self.show_confirm = false;
            if action == Some(Action::Start) {
                self.confirmed_once = true;
            }
        }
        action
    }
}

/// File handling and the launch loop, one trial at a time.
mod runner {
    #[cfg(target_os = "macos")]
    use super::{core, Run, Trial, REWRITE_INTERVAL, WAIT};
    use super::{ExperimentRequest, Shared};
    #[cfg(target_os = "macos")]
    use std::path::PathBuf;
    #[cfg(target_os = "macos")]
    use std::time::Instant;

    /// One settings file before the trial touched it.
    #[cfg(target_os = "macos")]
    struct Snapshot {
        path: PathBuf,
        contents: Option<Vec<u8>>,
    }

    /// Run every trial in order, stopping at the first one that works.
    pub fn run_all(request: ExperimentRequest, shared: &Shared) {
        if request.settings_paths.is_empty() {
            set_status(
                shared,
                "No Roblox ClientSettings/ClientAppSettings.json location was found, so no \
                 experiment could be written.",
            );
            return;
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = &request;
            set_status(
                shared,
                "TLS experiments launch Roblox and read its logs, which this build cannot do on \
                 this platform.",
            );
        }

        #[cfg(target_os = "macos")]
        {
            let total = request.trials.len();
            for (index, trial) in request.trials.iter().enumerate() {
                set_status(
                    shared,
                    &format!(
                        "Run {}/{total}: {} (quit Roblox, write the flag, launch, wait {} s)…",
                        index + 1,
                        trial.label(),
                        core::WAIT_SECONDS
                    ),
                );
                let run = run_one(&request, trial);
                let outcome = run.outcome;
                let requests = run.evidence.cdn_requests;
                let evidence = core::summary(&run.evidence);
                let label = run.label.clone();
                if let Ok(mut rows) = shared.rows.lock() {
                    rows.push(run);
                }
                fleasion_core::flog!(
                    info,
                    Cert,
                    "TLS experiment {}/{}: {label} -> {} ({evidence})",
                    index + 1,
                    total,
                    outcome.label()
                );
                if !outcome.stops_the_run() {
                    continue;
                }
                let reason = match outcome {
                    core::Outcome::ReachedCdn => format!(
                        "{label} made {requests} request(s) arrive on {}",
                        core::HANDSHAKE_HOST
                    ),
                    _ => format!(
                        "{label} removed {} from the Player log",
                        core::FAILURE_LITERAL
                    ),
                };
                if let Ok(mut stopped) = shared.stopped.lock() {
                    *stopped = Some(reason.clone());
                }
                set_status(
                    shared,
                    &format!("Stopped after {} of {total}: {reason}.", index + 1),
                );
                fleasion_core::flog!(info, Cert, "TLS experiments stopped: {reason}");
                return;
            }
            set_status(
                shared,
                &format!(
                    "Finished all {total} flag set(s); none of them changed the result. The settings \
                     files were restored."
                ),
            );
        }
    }

    /// One trial: quit Roblox, write the set, launch, wait, read, restore.
    #[cfg(target_os = "macos")]
    fn run_one(request: &ExperimentRequest, trial: &Trial) -> Run {
        use std::time::{Duration, SystemTime};

        let started = SystemTime::now();
        let proxy_offset = request.log_path.as_deref().map_or(0, file_len);

        terminate_player();
        let snapshots = snapshot(&request.settings_paths);
        let flags = flag_set(trial);
        write_set(&request.settings_paths, &flags);

        let (sender, receiver) = std::sync::mpsc::channel();
        let url = request.proxy_url.clone();
        let launched = std::thread::Builder::new()
            .name("fleasion-experiment-launch".to_owned())
            .spawn(move || {
                let _ = sender.send(launch_trial(&url));
            });

        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            // The launcher patches the base flags again while it starts the
            // Player, so the trial's own value is re-asserted until the wait is
            // over: the same trick the launch guard uses for the base flags.
            write_set(&request.settings_paths, &flags);
            std::thread::sleep(REWRITE_INTERVAL);
        }
        let alive = player_alive();
        let log = newest_player_log_since(started);
        let proxy_tail = request
            .log_path
            .as_deref()
            .map_or_else(String::new, |path| tail(path, proxy_offset));
        let evidence = core::Evidence {
            player_log: log.as_ref().map(|(path, _text)| path.display().to_string()),
            tls_verification_fail: log
                .as_ref()
                .is_some_and(|(_path, text)| text.contains(core::FAILURE_LITERAL)),
            cdn_requests: proxy_tail.matches(core::HANDSHAKE_HOST).count(),
            player_alive: alive,
        };

        // The files go back before the next trial writes its own set, and after
        // the last one, so an interrupted run never leaves a trial flag behind.
        restore(&snapshots);
        terminate_player();

        if let Ok(handle) = launched {
            let _ = handle.join();
        }
        match receiver.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(text)) => fleasion_core::flog!(info, Launch, "Experiment launch: {text}"),
            Ok(Err(error)) => {
                fleasion_core::flog!(warn, Launch, "Experiment launch failed: {error}")
            }
            Err(_) => fleasion_core::flog!(warn, Launch, "Experiment launch did not report back"),
        }

        Run {
            label: trial.label(),
            outcome: core::classify(&evidence),
            evidence,
        }
    }

    /// The base flags plus exactly one trial flag.
    #[cfg(target_os = "macos")]
    fn flag_set(trial: &Trial) -> Vec<(String, String)> {
        let mut set: Vec<(String, String)> = fleasion_platform_macos::forced_flags()
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        if let Some(flag) = &trial.flag {
            set.retain(|(name, _value)| name != flag);
            set.push((flag.clone(), trial.value.clone()));
        }
        set
    }

    /// Write the set into every settings file, keeping the rest of each file.
    #[cfg(target_os = "macos")]
    fn write_set(paths: &[PathBuf], flags: &[(String, String)]) {
        for path in paths {
            if let Err(error) = merge_flags(path, flags) {
                fleasion_core::flog!(
                    warn,
                    Fflag,
                    "Experiment could not write {}: {error}",
                    path.display()
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn merge_flags(path: &std::path::Path, flags: &[(String, String)]) -> std::io::Result<()> {
        let mut object = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        for (name, value) in flags {
            object.insert(name.clone(), serde_json::Value::String(value.clone()));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(
            path,
            serde_json::to_vec_pretty(&serde_json::Value::Object(object))?,
        )
    }

    #[cfg(target_os = "macos")]
    fn snapshot(paths: &[PathBuf]) -> Vec<Snapshot> {
        paths
            .iter()
            .map(|path| Snapshot {
                path: path.clone(),
                contents: std::fs::read(path).ok(),
            })
            .collect()
    }

    /// Put every file back byte for byte, deleting the ones Fleasion created.
    #[cfg(target_os = "macos")]
    fn restore(snapshots: &[Snapshot]) {
        for snapshot in snapshots {
            match &snapshot.contents {
                Some(contents) => {
                    let _ = std::fs::write(&snapshot.path, contents);
                }
                None => {
                    let _ = std::fs::remove_file(&snapshot.path);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn terminate_player() {
        let _ = fleasion_platform_macos::terminate_roblox_processes();
    }

    #[cfg(target_os = "macos")]
    fn player_alive() -> bool {
        matches!(
            fleasion_platform_macos::roblox_status::scan_player_processes(),
            fleasion_platform_macos::roblox_status::PlayerScan::Running(_)
        )
    }

    /// The Player log written by this trial, never an older session's.
    #[cfg(target_os = "macos")]
    fn newest_player_log_since(started: std::time::SystemTime) -> Option<(PathBuf, String)> {
        use std::time::Duration;

        let (path, text) = fleasion_platform_macos::diagnostics::newest_player_log()?;
        let modified = std::fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()?;
        // A coarse timestamp can round down, so two seconds of slack keep a log
        // this launch just wrote from being discarded.
        (modified + Duration::from_secs(2) >= started).then_some((path, text))
    }

    /// Everything the session log gained since `offset`.
    #[cfg(target_os = "macos")]
    fn tail(path: &std::path::Path, offset: u64) -> String {
        let bytes = std::fs::read(path).unwrap_or_default();
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        String::from_utf8_lossy(&bytes[start..]).into_owned()
    }

    #[cfg(target_os = "macos")]
    fn file_len(path: &std::path::Path) -> u64 {
        std::fs::metadata(path).map_or(0, |meta| meta.len())
    }

    /// Launch the Player through the same Env Proxy path as the Launch button.
    #[cfg(target_os = "macos")]
    fn launch_trial(proxy_url: &str) -> Result<String, String> {
        use std::sync::Arc;

        use fleasion_platform_macos::{
            EnvProxyLauncher, LaunchOutcome, RobloxPatcher, SystemBackend,
        };
        use fleasion_proxy::ca::CertificateAuthority;

        let ca = CertificateAuthority::ensure_default().map_err(|error| error.to_string())?;
        let launcher = EnvProxyLauncher::new(
            Arc::new(SystemBackend),
            Arc::new(RobloxPatcher::new(ca.certificate_pem().to_owned())),
            proxy_url.to_owned(),
        );
        match launcher.launch(None) {
            Ok(LaunchOutcome::Launched { app, repairs, .. }) => Ok(format!(
                "launched {}{}",
                app.display(),
                if repairs > 0 {
                    format!(" ({repairs} CA repair(s))")
                } else {
                    String::new()
                }
            )),
            Ok(outcome) => Err(format!("the launch did not start a Player: {outcome:?}")),
            Err(error) => Err(error.to_string()),
        }
    }

    fn set_status(shared: &Shared, message: &str) {
        if let Ok(mut status) = shared.status.lock() {
            *status = message.to_owned();
        }
    }
}
