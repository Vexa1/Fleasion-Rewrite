//! One-flag-at-a-time TLS trials built from the binary scan.
//!
//! [`super::roblox_security`] finds the certificate-related FastFlag names that
//! are registered in the installed Player binary. This module turns those names
//! into a run plan: one flag per launch, on top of the flags Fleasion already
//! writes, so a single launch can be attributed to a single flag.
//!
//! Two facts decide what a plan is worth:
//!
//! - Roblox only reads a small allowlist of flags from a local
//!   `ClientAppSettings.json`; anything else in that file is ignored. The list
//!   here is the one `modifications/fflag_manager.py` writes (`PRESET_FLAGS` and
//!   `EXTRA_FLAGS`), so a trial outside it is expected to change nothing. The
//!   plan says so instead of letting a null result look like evidence.
//! - Only boolean flags (`FFlag…`/`DFFlag…`) are trialled. An integer or string
//!   registration cannot be exercised by turning it on, so it is reported as
//!   skipped rather than guessed at a value.
//!
//! Nothing here touches the disk or a process: the GUI owns the launches and
//! the file writes, and this module only classifies what they produced.

use std::fmt::Write as _;

/// Flag that decides which CA store Roblox's HTTP stack trusts.
pub const EMBEDDED_CA_FLAG: &str = "DFFlagHttpUseEmbeddedCaCerts";

/// Name fragments a candidate must contain, from the experiment's brief.
///
/// The scan already filters on a wider list that includes `Http`; this narrower
/// list is what the trials are allowed to spend a launch on.
pub const CANDIDATE_TERMS: [&str; 9] = [
    "Cert", "Ca", "Pin", "Verify", "Ssl", "Tls", "Embedded", "Trust", "Curl",
];

/// The flags Roblox accepts from a local `ClientAppSettings.json`.
///
/// Taken verbatim from `modifications/fflag_manager.py` (`PRESET_FLAGS` plus
/// `EXTRA_FLAGS`), which mirrors Fishstrap's `FastFlagManager.cs`. Every other
/// name is ignored by the local file; it can only arrive through the proxy's
/// ClientSettings response.
pub const LOCAL_ALLOWLIST: [&str; 20] = [
    "FFlagHandleAltEnterFullscreenManually",
    "DFFlagDisableDPIScale",
    "FIntDebugForceMSAASamples",
    "DFIntDebugFRMQualityLevelOverride",
    "FFlagDebugGraphicsDisableDirect3D11",
    "FFlagDebugGraphicsPreferD3D11",
    "FFlagDebugGraphicsPreferVulkan",
    "FFlagDebugGraphicsPreferOpenGL",
    "DFIntCSGLevelOfDetailSwitchingDistanceStatic",
    "DFIntCSGLevelOfDetailSwitchingDistance",
    "DFIntCSGLevelOfDetailSwitchingDistanceL12",
    "DFIntCSGLevelOfDetailSwitchingDistanceL23",
    "DFIntCSGLevelOfDetailSwitchingDistanceL34",
    "DFFlagTextureQualityOverrideEnabled",
    "DFIntTextureQualityOverride",
    "FFlagDebugSkyGray",
    "DFFlagDebugPauseVoxelizer",
    "FIntFRMMaxGrassDistance",
    "FIntFRMMinGrassDistance",
    "FIntGrassMovementReducedMotionFactor",
];

/// Host whose request proves the TLS handshake let Roblox through.
pub const HANDSHAKE_HOST: &str = "clientsettingscdn.roblox.com";

/// Literal Roblox prints when its own verification rejects a certificate.
pub const FAILURE_LITERAL: &str = "TlsVerificationFail";

/// Seconds one trial waits before it reads the logs.
pub const WAIT_SECONDS: u32 = 12;

/// Whether a name is one of the flags Roblox reads from a local settings file.
#[must_use]
pub fn is_local_allowlisted(name: &str) -> bool {
    LOCAL_ALLOWLIST
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
}

/// Whether a name is a boolean flag, the only kind a trial can switch on.
#[must_use]
pub fn is_boolean_flag(name: &str) -> bool {
    name.starts_with("FFlag") || name.starts_with("DFFlag")
}

/// Whether a scanned name is a candidate for a trial.
#[must_use]
pub fn is_candidate(name: &str) -> bool {
    CANDIDATE_TERMS.iter().any(|term| name.contains(term))
}

/// One experiment: the flag set written on top of the base flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial {
    /// Flag to add, or `None` for the baseline that changes nothing.
    pub flag: Option<String>,
    /// Value written for `flag`.
    pub value: String,
}

impl Trial {
    /// The flag set as one column, e.g. `DFFlagTls13=True`.
    #[must_use]
    pub fn label(&self) -> String {
        match &self.flag {
            Some(flag) => format!("{flag}={}", self.value),
            None => "baseline (Launch flags only)".to_owned(),
        }
    }

    /// Whether Roblox will read this trial's flag from the local file.
    #[must_use]
    pub fn is_allowlisted(&self) -> bool {
        self.flag
            .as_deref()
            .is_none_or(|flag| is_local_allowlisted(flag))
    }
}

/// The trial that adds no flag: the flags Launch Roblox already writes.
#[must_use]
pub fn baseline() -> Trial {
    Trial {
        flag: None,
        value: String::new(),
    }
}

/// What a run would try, and what it had to leave out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Flag sets to run in order, never empty.
    pub trials: Vec<Trial>,
    /// Whether the only trial is the baseline.
    pub baseline_only: bool,
    /// Candidates skipped because they are not boolean flags.
    pub skipped_non_boolean: Vec<String>,
}

impl Plan {
    /// How many trials are expected to be ignored by Roblox's local allowlist.
    #[must_use]
    pub fn outside_allowlist(&self) -> usize {
        self.trials
            .iter()
            .filter(|trial| !trial.is_allowlisted())
            .count()
    }

    /// One sentence about the plan, for the card and the report.
    #[must_use]
    pub fn note(&self) -> String {
        let mut note = if self.baseline_only {
            format!(
                "No scanned certificate flag can be trialled, so this run uses only the flags Launch \
                 Roblox already writes ({WAIT_SECONDS} s, then quit)."
            )
        } else {
            format!(
                "{} flag set(s), one launch each, {WAIT_SECONDS} s per launch, Roblox quit in between.",
                self.trials.len()
            )
        };
        let outside = self.outside_allowlist();
        if outside > 0 {
            let _ = write!(
                note,
                " {outside} of them are not on Roblox's local allowlist, so Roblox is expected to \
                 ignore them from ClientAppSettings.json."
            );
        }
        if !self.skipped_non_boolean.is_empty() {
            let _ = write!(
                note,
                " Skipped (not boolean): {}.",
                self.skipped_non_boolean.join(", ")
            );
        }
        note
    }
}

/// Build the run plan for the scanned names.
///
/// `EmbeddedCaCerts` variants come first because they are the flags that decide
/// which CA store the HTTP stack trusts; everything else follows in name order.
/// With `allowlisted_only`, only allowlisted flags are trialled, and a plan with
/// nothing left falls back to the baseline instead of an empty run.
#[must_use]
pub fn plan(flags: &[String], allowlisted_only: bool) -> Plan {
    let mut candidates: Vec<String> = flags
        .iter()
        .filter(|name| is_candidate(name))
        .cloned()
        .collect();
    candidates.sort();
    candidates.dedup();
    candidates.sort_by_key(|name| !name.contains("EmbeddedCaCerts"));

    let mut plan = Plan::default();
    for name in candidates {
        if !is_boolean_flag(&name) {
            plan.skipped_non_boolean.push(name);
            continue;
        }
        let trial = Trial {
            flag: Some(name),
            value: "True".to_owned(),
        };
        if allowlisted_only && !trial.is_allowlisted() {
            continue;
        }
        plan.trials.push(trial);
    }
    if plan.trials.is_empty() {
        plan.baseline_only = true;
        plan.trials.push(baseline());
    }
    plan
}

/// What one launch produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    /// Newest Player log the trial could read, as a path.
    pub player_log: Option<String>,
    /// Whether that log prints [`FAILURE_LITERAL`].
    pub tls_verification_fail: bool,
    /// Requests that reached [`HANDSHAKE_HOST`] during the trial.
    pub cdn_requests: usize,
    /// Whether a Player process was still running at the end of the wait.
    pub player_alive: bool,
}

/// The one-line verdict of a trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A request reached the settings CDN, so the handshake was accepted.
    ReachedCdn,
    /// The Player ran and its log has no `TlsVerificationFail`.
    NoVerificationFail,
    /// The Player log still reports a rejected certificate.
    TlsVerificationFail,
    /// Nothing usable was recorded (no new Player log and no request).
    Inconclusive,
}

impl Outcome {
    /// Short label for the results table and the report.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ReachedCdn => "STOP: request reached",
            Self::NoVerificationFail => "STOP: no TLS failure",
            Self::TlsVerificationFail => "TLS verification failed",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// Whether this verdict ends the run.
    #[must_use]
    pub fn stops_the_run(self) -> bool {
        matches!(self, Self::ReachedCdn | Self::NoVerificationFail)
    }

    /// Whether the trial is worth reporting as a success.
    #[must_use]
    pub fn is_success(self) -> bool {
        self.stops_the_run()
    }
}

/// Classify one trial's evidence.
///
/// A request on the settings CDN is proof that the handshake was accepted, so it
/// wins even when another host still failed. A missing Player log is not
/// evidence that verification passed, so it reads as
/// [`Outcome::Inconclusive`] unless a request arrived.
#[must_use]
pub fn classify(evidence: &Evidence) -> Outcome {
    if evidence.cdn_requests > 0 {
        return Outcome::ReachedCdn;
    }
    if evidence.player_log.is_none() {
        return Outcome::Inconclusive;
    }
    if evidence.tls_verification_fail {
        Outcome::TlsVerificationFail
    } else {
        Outcome::NoVerificationFail
    }
}

/// The evidence column: what was and was not seen, in one line.
#[must_use]
pub fn summary(evidence: &Evidence) -> String {
    let mut parts = Vec::new();
    parts.push(if evidence.tls_verification_fail {
        format!("{FAILURE_LITERAL} in the Player log")
    } else {
        format!("no {FAILURE_LITERAL}")
    });
    if evidence.cdn_requests == 0 {
        parts.push(format!("no request on {HANDSHAKE_HOST}"));
    } else {
        parts.push(format!(
            "{} request(s) on {HANDSHAKE_HOST}",
            evidence.cdn_requests
        ));
    }
    parts.push(if evidence.player_alive {
        format!("Player alive after {WAIT_SECONDS} s")
    } else {
        format!("Player not running after {WAIT_SECONDS} s")
    });
    if evidence.player_log.is_none() {
        parts.push("no new Player log".to_owned());
    }
    parts.join("; ")
}

/// One finished trial, for the results table and the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// Flag set that was written.
    pub label: String,
    /// Verdict.
    pub outcome: Outcome,
    /// What it was based on.
    pub evidence: Evidence,
}

/// Lines for the copied diagnostic report.
///
/// Kept short and self-contained: the same block also goes to the log, and the
/// report is pasted into support requests.
#[must_use]
pub fn report_lines(
    player: &str,
    allowlisted_only: bool,
    plan_note: &str,
    runs: &[Run],
    stopped: Option<&str>,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("Player: {player}"));
    lines.push(format!(
        "Only allowlisted flags: {}",
        if allowlisted_only { "yes" } else { "no" }
    ));
    lines.push(format!("Plan: {plan_note}"));
    if runs.is_empty() {
        lines.push("No experiment run has finished.".to_owned());
        return lines;
    }
    for (index, run) in runs.iter().enumerate() {
        lines.push(format!(
            "{}. {} -> {}: {}",
            index + 1,
            run.label,
            run.outcome.label(),
            summary(&run.evidence)
        ));
        if let Some(path) = &run.evidence.player_log {
            lines.push(format!("   Player log: {path}"));
        }
    }
    match stopped {
        Some(reason) => lines.push(format!("Stopped early: {reason}")),
        None => lines.push("No flag set stopped the run.".to_owned()),
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn candidates_are_filtered_and_embedded_ca_comes_first() {
        let scan = names(&[
            "DFFlagHttpUseEmbeddedCaCerts",
            "FFlagDebugInspectTraffic",
            "DFFlagTls13ForClient",
            "FFlagEnableCertPinning",
            "DFIntCurlTimeout",
        ]);
        let plan = plan(&scan, false);
        assert_eq!(
            plan.trials.len(),
            3,
            "the Http and DFInt names are not trialled"
        );
        assert_eq!(
            plan.trials[0].flag.as_deref(),
            Some("DFFlagHttpUseEmbeddedCaCerts")
        );
        assert_eq!(plan.trials[0].value, "True");
        assert_eq!(plan.skipped_non_boolean, names(&["DFIntCurlTimeout"]));
        assert!(!plan.baseline_only);
    }

    #[test]
    fn the_local_allowlist_is_the_python_preset_and_extra_names() {
        assert!(is_local_allowlisted("FFlagDebugSkyGray"));
        assert!(is_local_allowlisted("DFIntTextureQualityOverride"));
        assert!(!is_local_allowlisted("DFFlagHttpUseEmbeddedCaCerts"));
        assert!(!is_local_allowlisted("FFlagTls13ForClient"));
        assert_eq!(LOCAL_ALLOWLIST.len(), 20);
    }

    #[test]
    fn allowlisted_only_falls_back_to_the_baseline() {
        let scan = names(&["DFFlagHttpUseEmbeddedCaCerts", "FFlagEnableCertPinning"]);
        let plan = plan(&scan, true);
        assert!(plan.baseline_only);
        assert_eq!(plan.trials.len(), 1);
        assert!(plan.trials[0].flag.is_none());
        assert_eq!(plan.outside_allowlist(), 0);
        assert!(plan.note().contains("No scanned certificate flag"));
    }

    #[test]
    fn every_candidate_outside_the_allowlist_is_counted() {
        let scan = names(&["DFFlagHttpUseEmbeddedCaCerts", "FFlagEnableCertPinning"]);
        let plan = plan(&scan, false);
        assert_eq!(plan.trials.len(), 2);
        assert_eq!(plan.outside_allowlist(), 2);
        assert!(plan
            .note()
            .contains("2 of them are not on Roblox's local allowlist"));
    }

    #[test]
    fn a_request_on_the_settings_host_stops_the_run() {
        let evidence = Evidence {
            player_log: Some("/logs/a_Player_1_last.log".to_owned()),
            tls_verification_fail: true,
            cdn_requests: 2,
            player_alive: true,
        };
        assert_eq!(classify(&evidence), Outcome::ReachedCdn);
        assert!(classify(&evidence).stops_the_run());
        assert!(summary(&evidence).contains("2 request(s) on clientsettingscdn.roblox.com"));
    }

    #[test]
    fn a_missing_player_log_is_inconclusive_not_a_pass() {
        let evidence = Evidence {
            player_log: None,
            tls_verification_fail: false,
            cdn_requests: 0,
            player_alive: false,
        };
        assert_eq!(classify(&evidence), Outcome::Inconclusive);
        assert!(!classify(&evidence).stops_the_run());
        assert!(summary(&evidence).contains("no new Player log"));
    }

    #[test]
    fn a_clean_log_without_a_request_still_stops_the_run() {
        let evidence = Evidence {
            player_log: Some("/logs/a_Player_1_last.log".to_owned()),
            tls_verification_fail: false,
            cdn_requests: 0,
            player_alive: true,
        };
        assert_eq!(classify(&evidence), Outcome::NoVerificationFail);
        assert!(classify(&evidence).stops_the_run());
    }

    #[test]
    fn report_lines_carry_every_run_and_the_stop_reason() {
        let runs = vec![
            Run {
                label: "baseline (Launch flags only)".to_owned(),
                outcome: Outcome::TlsVerificationFail,
                evidence: Evidence {
                    player_log: Some("/logs/one_Player_1_last.log".to_owned()),
                    tls_verification_fail: true,
                    cdn_requests: 0,
                    player_alive: false,
                },
            },
            Run {
                label: "DFFlagHttpUseEmbeddedCaCerts=True".to_owned(),
                outcome: Outcome::ReachedCdn,
                evidence: Evidence {
                    player_log: Some("/logs/two_Player_2_last.log".to_owned()),
                    tls_verification_fail: false,
                    cdn_requests: 1,
                    player_alive: true,
                },
            },
        ];
        let lines = report_lines(
            "/Applications/Roblox.app/Contents/MacOS/RobloxPlayer",
            false,
            "2 flag set(s)",
            &runs,
            Some("DFFlagHttpUseEmbeddedCaCerts=True reached clientsettingscdn.roblox.com"),
        );
        let text = lines.join("\n");
        assert!(text.contains("Player: /Applications/Roblox.app"));
        assert!(text.contains("1. baseline (Launch flags only) -> TLS verification failed"));
        assert!(text.contains("2. DFFlagHttpUseEmbeddedCaCerts=True -> STOP: request reached"));
        assert!(text.contains("Stopped early: DFFlagHttpUseEmbeddedCaCerts=True"));
        assert!(text.contains("Player log: /logs/two_Player_2_last.log"));
    }
}
