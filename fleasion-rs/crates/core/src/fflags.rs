//! FastFlag name handling and the custom-FastFlag risk gate.
//!
//! Ports `utils/fflag_resolution.py`'s name resolution (prefix qualification
//! and unprefixed expansion) and the one-time confirmation rule the
//! modifications tab enforces before custom FastFlags can be enabled.
//!
//! The Python resolver also reads installed-client scans to pick the exact
//! prefix for an unprefixed name. Static binary scanning is not ported yet, so
//! callers that have a list of known names can pass it in; without one the
//! Python fallback applies and every client prefix is generated.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{json, Value};

use crate::settings::{Settings, SettingsSaveError};
use crate::storage::JsonObject;

/// Prefixes Roblox uses for typed client settings.
pub const CLIENT_FFLAG_PREFIXES: [&str; 10] = [
    "DFFlag", "DFInt", "DFLog", "DFString", "DFFloat", "FFlag", "FInt", "FLog", "FString", "FFloat",
];

/// Every qualifier a stored name may already carry.
pub const QUALIFIED_PREFIXES: [&str; 15] = [
    "DFFlag", "DFInt", "DFLog", "DFString", "DFFloat", "FFlag", "FInt", "FLog", "FString",
    "FFloat", "SFFlag", "SFInt", "SFLog", "SFString", "SFFloat",
];

/// Companion flag that shortens Roblox's dynamic-variable reload interval.
pub const DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG: &str =
    "DFIntSecondsBetweenDynamicVariableReloading";

/// Value sent for [`DYNAMIC_VARIABLE_RELOAD_INTERVAL_FLAG`].
pub const DYNAMIC_VARIABLE_RELOAD_INTERVAL_SECONDS: &str = "0";

/// Seconds the risk dialog stays disabled before it can be accepted.
pub const CUSTOM_FLAG_CONFIRM_DELAY: Duration = Duration::from_secs(15);

/// A FastFlag set that keeps Python's insertion order.
///
/// `dict` order is significant: it is the order flags are written into
/// `applicationSettings` and `ClientAppSettings.json`.
pub type FlagSet = Vec<(String, String)>;

/// Return the prefix of a fully qualified client FastFlag, if present.
#[must_use]
pub fn full_prefix(name: &str) -> Option<&'static str> {
    QUALIFIED_PREFIXES
        .iter()
        .copied()
        .find(|prefix| name.starts_with(prefix) && name.len() > prefix.len())
}

/// Resolve a literal full name, known suffix matches, or all candidates.
#[must_use]
pub fn qualified_matches(name: &str, known_names: Option<&BTreeSet<String>>) -> Vec<String> {
    if full_prefix(name).is_some() || !name.is_ascii() || !is_identifier(name) {
        return vec![name.to_owned()];
    }
    let candidates: Vec<String> = CLIENT_FFLAG_PREFIXES
        .iter()
        .map(|prefix| format!("{prefix}{name}"))
        .collect();
    if let Some(known) = known_names {
        let matched: Vec<String> = candidates
            .into_iter()
            .filter(|candidate| known.contains(candidate))
            .collect();
        if !matched.is_empty() {
            return matched;
        }
        // Python falls back to the full candidate list when none matched.
        return CLIENT_FFLAG_PREFIXES
            .iter()
            .map(|prefix| format!("{prefix}{name}"))
            .collect();
    }
    candidates
}

/// Expand unprefixed names and let explicitly qualified names win collisions.
#[must_use]
pub fn expand_unprefixed_fflags(
    flags: &[(String, String)],
    known_names: Option<&BTreeSet<String>>,
) -> FlagSet {
    if flags.iter().all(|(name, _)| full_prefix(name).is_some()) {
        return flags.to_vec();
    }
    let mut expanded = FlagSet::new();
    for (name, value) in flags {
        if full_prefix(name).is_some() {
            continue;
        }
        for candidate in qualified_matches(name, known_names) {
            set_flag(&mut expanded, &candidate, value);
        }
    }
    for (name, value) in flags {
        if full_prefix(name).is_some() {
            set_flag(&mut expanded, name, value);
        }
    }
    expanded
}

/// Insert or replace one flag without moving its position.
pub fn set_flag(flags: &mut FlagSet, name: &str, value: &str) {
    if let Some(existing) = flags.iter_mut().find(|(key, _)| key == name) {
        existing.1 = value.to_owned();
    } else {
        flags.push((name.to_owned(), value.to_owned()));
    }
}

/// Return a flag's value.
#[must_use]
pub fn get_flag<'a>(flags: &'a FlagSet, name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Return whether an ASCII identifier is a valid unprefixed flag name.
#[must_use]
pub fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

/// Return the string representation Roblox uses for a FastFlag value.
#[must_use]
pub fn normalize_flag_value(value: &Value) -> Option<String> {
    match value {
        Value::Bool(flag) => Some(if *flag { "True" } else { "False" }.to_owned()),
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Validate and normalize a stored custom FastFlag mapping.
#[must_use]
pub fn normalize_custom_flags(source: &JsonObject) -> FlagSet {
    let mut normalized = FlagSet::new();
    for (raw_name, raw_value) in source {
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        if let Some(value) = normalize_flag_value(raw_value) {
            set_flag(&mut normalized, name, &value);
        }
    }
    normalized
}

/// A signature for a delivered override set (sorted name/value pairs).
#[must_use]
pub fn flag_signature(flags: &FlagSet) -> Vec<(String, String)> {
    let mut signature = flags.clone();
    signature.sort();
    signature
}

/// Whether every pair is present with that exact value.
#[must_use]
pub fn carries_signature(flags: &FlagSet, signature: &[(String, String)]) -> bool {
    signature.iter().all(|(name, value)| {
        flags
            .iter()
            .any(|(key, candidate)| key == name && candidate == value)
    })
}

/// Why enabling custom FastFlags is waiting on the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomFlagConfirmationRequired {
    /// Seconds the GUI should keep the confirm button disabled.
    pub seconds_remaining: u64,
}

impl std::fmt::Display for CustomFlagConfirmationRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "custom FastFlags need the risk warning accepted first ({}s)",
            self.seconds_remaining
        )
    }
}

impl std::error::Error for CustomFlagConfirmationRequired {}

/// Enforce the one-time custom-FastFlag warning.
///
/// Mirrors `ModificationsTab._on_enabled_toggled`: disabling is always
/// allowed, while enabling requires `custom_fflags_warning_accepted`. The GUI
/// shows the deliberately slow dialog and calls [`accept_custom_flag_risk`]
/// when the user confirms.
pub fn request_custom_flags_enabled(
    settings: &mut Settings,
    enabled: bool,
) -> Result<(), CustomFlagConfirmationRequired> {
    if enabled && !settings.custom_fflags_warning_accepted() {
        return Err(CustomFlagConfirmationRequired {
            seconds_remaining: CUSTOM_FLAG_CONFIRM_DELAY.as_secs(),
        });
    }
    // The caller persists the toggle with `set_custom_fflags_enabled`.
    Ok(())
}

/// Record that the user accepted the custom-FastFlag risk.
pub fn accept_custom_flag_risk(settings: &mut Settings) -> Result<(), SettingsSaveError> {
    settings.set_custom_fflags_warning_accepted(true)
}

/// Keys the proxy rewrites in a ClientSettings document.
#[must_use]
pub fn client_settings_object() -> Value {
    json!({ "applicationSettings": JsonObject::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> JsonObject {
        let mut flags = JsonObject::new();
        flags.insert("DFFlagKeep".to_owned(), Value::Bool(true));
        flags.insert("Name".to_owned(), Value::from(12));
        flags.insert("Float".to_owned(), Value::from(1.5));
        flags.insert("Skipped".to_owned(), Value::Array(Vec::new()));
        flags
    }

    #[test]
    fn full_prefix_requires_a_suffix() {
        assert_eq!(full_prefix("FFlagExample"), Some("FFlag"));
        assert_eq!(full_prefix("SFFlagExample"), Some("SFFlag"));
        assert_eq!(full_prefix("FFlag"), None);
        assert_eq!(full_prefix("Example"), None);
    }

    #[test]
    fn normalize_custom_flags_matches_python_values() {
        let flags = normalize_custom_flags(&set());
        assert_eq!(get_flag(&flags, "DFFlagKeep"), Some("True"));
        assert_eq!(get_flag(&flags, "Name"), Some("12"));
        assert_eq!(get_flag(&flags, "Float"), Some("1.5"));
        assert_eq!(get_flag(&flags, "Skipped"), None);
    }

    #[test]
    fn unprefixed_names_expand_and_explicit_names_win_collisions() {
        let flags = vec![
            ("Name".to_owned(), "1".to_owned()),
            ("FFlagName".to_owned(), "2".to_owned()),
        ];
        let expanded = expand_unprefixed_fflags(&flags, None);
        assert_eq!(get_flag(&expanded, "FFlagName"), Some("2"));
        assert_eq!(get_flag(&expanded, "DFFlagName"), Some("1"));
        assert_eq!(expanded.len(), CLIENT_FFLAG_PREFIXES.len());
    }

    #[test]
    fn known_names_limit_expansion() {
        let known = BTreeSet::from(["FFlagName".to_owned()]);
        let flags = expand_unprefixed_fflags(&[("Name".to_owned(), "1".to_owned())], Some(&known));
        assert_eq!(flags, vec![("FFlagName".to_owned(), "1".to_owned())]);
    }

    #[test]
    fn risk_gate_blocks_enabling_until_accepted() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut settings = Settings::defaults_at(dir.path().join("settings.json"));
        assert!(
            request_custom_flags_enabled(&mut settings, false).is_ok(),
            "disabling never needs confirmation"
        );
        let blocked = request_custom_flags_enabled(&mut settings, true).unwrap_err();
        assert_eq!(blocked.seconds_remaining, 15);
        accept_custom_flag_risk(&mut settings).unwrap();
        assert!(request_custom_flags_enabled(&mut settings, true).is_ok());
    }

    #[test]
    fn signature_checks_all_pairs() {
        let flags = vec![
            ("B".to_owned(), "2".to_owned()),
            ("A".to_owned(), "1".to_owned()),
        ];
        let signature = flag_signature(&flags);
        assert_eq!(signature[0].0, "A");
        assert!(carries_signature(&flags, &signature));
        assert!(!carries_signature(
            &flags,
            &[("A".to_owned(), "9".to_owned())]
        ));
    }
}
