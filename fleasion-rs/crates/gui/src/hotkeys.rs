//! Global FastFlag hotkeys on macOS.
//!
//! Python's scan-code backends are Windows/Linux-only; this module stores a
//! macOS binding as `{platform:"macos", code:"KeyF", modifiers:<mask>}` and
//! registers it with `global-hotkey` (Carbon `RegisterEventHotKey`). The same
//! targets as Python are supported:
//!
//! * custom FastFlags (`custom_fflag_keybinds`),
//! * FastFlag folders (`custom_fflag_folder_keybinds`),
//! * named flag actions (`custom_fflag_actions[*].keybind`).
//!
//! Bindings are only active while `custom_fflags_enabled` is on. Duplicate
//! physical shortcuts are resolved deterministically: the target whose name
//! sorts first owns the shortcut and the other is reported in the UI.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::Sender;

use eframe::egui;
use fleasion_core::Settings;
use serde_json::{json, Value};

use crate::events::AppEvent;

/// Shift modifier bit, matching Python's keybind mask.
pub const MOD_SHIFT: u8 = 0x01;
/// Control modifier bit.
pub const MOD_CTRL: u8 = 0x02;
/// Option/Alt modifier bit.
pub const MOD_ALT: u8 = 0x04;
/// Command/Super modifier bit.
pub const MOD_SUPER: u8 = 0x08;
/// Every supported modifier.
pub const MODIFIER_MASK: u8 = MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_SUPER;

/// The setting a hotkey toggles.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HotkeyTarget {
    /// One custom FastFlag.
    Flag(String),
    /// One custom FastFlag folder.
    Folder(String),
    /// One named action.
    Action(String),
}

impl HotkeyTarget {
    /// Stable key used for ordering and logging.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Flag(name) => format!("flag:{name}"),
            Self::Folder(name) => format!("folder:{name}"),
            Self::Action(name) => format!("action:{name}"),
        }
    }

    /// Human-readable kind.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Flag(_) => "flag",
            Self::Folder(_) => "folder",
            Self::Action(_) => "action",
        }
    }

    /// Target name without its prefix.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Flag(name) | Self::Folder(name) | Self::Action(name) => name,
        }
    }
}

/// One macOS key combination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HotkeyBinding {
    /// `keyboard-types` code name, e.g. `KeyF`, `Digit1`, `F5`.
    pub code: String,
    /// Modifier mask (`MOD_*`).
    pub modifiers: u8,
}

impl HotkeyBinding {
    /// Validate and build a binding.
    pub fn new(code: impl Into<String>, modifiers: u8) -> Option<Self> {
        let code = code.into();
        if code.is_empty()
            || code.len() > 32
            || !code
                .chars()
                .all(|character| character.is_ascii_alphanumeric())
            || modifiers & !MODIFIER_MASK != 0
        {
            return None;
        }
        Some(Self { code, modifiers })
    }

    /// JSON form stored in `settings.json`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "platform": "macos",
            "code": self.code,
            "modifiers": self.modifiers,
        })
    }

    /// Read a stored binding, ignoring Windows/Linux scan-code bindings.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.get("platform").and_then(Value::as_str) != Some("macos") {
            return None;
        }
        let code = object.get("code").and_then(Value::as_str)?;
        let modifiers = object
            .get("modifiers")
            .map_or(Some(0), |value| value.as_u64())
            .and_then(|value| u8::try_from(value).ok())?;
        Self::new(code, modifiers)
    }

    /// Human-readable label (`Ctrl+Shift+F`).
    #[must_use]
    pub fn label(&self) -> String {
        let mut label = String::new();
        if self.modifiers & MOD_CTRL != 0 {
            label.push_str("Ctrl+");
        }
        if self.modifiers & MOD_SHIFT != 0 {
            label.push_str("Shift+");
        }
        if self.modifiers & MOD_ALT != 0 {
            label.push_str("Option+");
        }
        if self.modifiers & MOD_SUPER != 0 {
            label.push_str("Cmd+");
        }
        label.push_str(&code_label(&self.code));
        label
    }
}

fn code_label(code: &str) -> String {
    match code {
        "Minus" => "-".to_owned(),
        "Equal" => "=".to_owned(),
        "BracketLeft" => "[".to_owned(),
        "BracketRight" => "]".to_owned(),
        "Backslash" => "\\".to_owned(),
        "Semicolon" => ";".to_owned(),
        "Quote" => "'".to_owned(),
        "Comma" => ",".to_owned(),
        "Period" => ".".to_owned(),
        "Slash" => "/".to_owned(),
        "Backquote" => "`".to_owned(),
        "Space" => "Space".to_owned(),
        "ArrowUp" => "↑".to_owned(),
        "ArrowDown" => "↓".to_owned(),
        "ArrowLeft" => "←".to_owned(),
        "ArrowRight" => "→".to_owned(),
        other => other
            .strip_prefix("Key")
            .or_else(|| other.strip_prefix("Digit"))
            .unwrap_or(other)
            .to_owned(),
    }
}

/// Convert an egui key press into a stored code name.
#[must_use]
pub fn egui_key_code(key: egui::Key) -> Option<&'static str> {
    use egui::Key;
    Some(match key {
        Key::ArrowDown => "ArrowDown",
        Key::ArrowLeft => "ArrowLeft",
        Key::ArrowRight => "ArrowRight",
        Key::ArrowUp => "ArrowUp",
        Key::Escape => "Escape",
        Key::Tab => "Tab",
        Key::Backspace => "Backspace",
        Key::Enter => "Enter",
        Key::Space => "Space",
        Key::Insert => "Insert",
        Key::Delete => "Delete",
        Key::Home => "Home",
        Key::End => "End",
        Key::PageUp => "PageUp",
        Key::PageDown => "PageDown",
        Key::Colon => "Semicolon",
        Key::Comma => "Comma",
        Key::Backslash => "Backslash",
        Key::Slash => "Slash",
        Key::Pipe => "Backslash",
        Key::Questionmark => "Slash",
        Key::Exclamationmark => "Digit1",
        Key::OpenBracket => "BracketLeft",
        Key::CloseBracket => "BracketRight",
        Key::OpenCurlyBracket => "BracketLeft",
        Key::CloseCurlyBracket => "BracketRight",
        Key::Backtick => "Backquote",
        Key::Minus => "Minus",
        Key::Period => "Period",
        Key::Plus => "Equal",
        Key::Equals => "Equal",
        Key::Semicolon => "Semicolon",
        Key::Quote => "Quote",
        Key::Num0 => "Digit0",
        Key::Num1 => "Digit1",
        Key::Num2 => "Digit2",
        Key::Num3 => "Digit3",
        Key::Num4 => "Digit4",
        Key::Num5 => "Digit5",
        Key::Num6 => "Digit6",
        Key::Num7 => "Digit7",
        Key::Num8 => "Digit8",
        Key::Num9 => "Digit9",
        Key::A => "KeyA",
        Key::B => "KeyB",
        Key::C => "KeyC",
        Key::D => "KeyD",
        Key::E => "KeyE",
        Key::F => "KeyF",
        Key::G => "KeyG",
        Key::H => "KeyH",
        Key::I => "KeyI",
        Key::J => "KeyJ",
        Key::K => "KeyK",
        Key::L => "KeyL",
        Key::M => "KeyM",
        Key::N => "KeyN",
        Key::O => "KeyO",
        Key::P => "KeyP",
        Key::Q => "KeyQ",
        Key::R => "KeyR",
        Key::S => "KeyS",
        Key::T => "KeyT",
        Key::U => "KeyU",
        Key::V => "KeyV",
        Key::W => "KeyW",
        Key::X => "KeyX",
        Key::Y => "KeyY",
        Key::Z => "KeyZ",
        Key::F1 => "F1",
        Key::F2 => "F2",
        Key::F3 => "F3",
        Key::F4 => "F4",
        Key::F5 => "F5",
        Key::F6 => "F6",
        Key::F7 => "F7",
        Key::F8 => "F8",
        Key::F9 => "F9",
        Key::F10 => "F10",
        Key::F11 => "F11",
        Key::F12 => "F12",
        Key::F13 => "F13",
        Key::F14 => "F14",
        Key::F15 => "F15",
        Key::F16 => "F16",
        Key::F17 => "F17",
        Key::F18 => "F18",
        Key::F19 => "F19",
        Key::F20 => "F20",
        _ => return None,
    })
}

/// Modifier mask for the current egui state.
#[must_use]
pub fn modifiers_mask(modifiers: &egui::Modifiers) -> u8 {
    let mut mask = 0;
    if modifiers.shift {
        mask |= MOD_SHIFT;
    }
    if modifiers.ctrl {
        mask |= MOD_CTRL;
    }
    if modifiers.alt {
        mask |= MOD_ALT;
    }
    if modifiers.mac_cmd || modifiers.command {
        mask |= MOD_SUPER;
    }
    mask
}

fn binding_object(settings: &Settings, key: &str, name: &str) -> Option<HotkeyBinding> {
    settings
        .get(key)
        .and_then(Value::as_object)
        .and_then(|object| object.get(name))
        .and_then(HotkeyBinding::from_value)
}

/// Current binding for one target.
#[must_use]
pub fn binding_for(settings: &Settings, target: &HotkeyTarget) -> Option<HotkeyBinding> {
    match target {
        HotkeyTarget::Flag(name) => binding_object(settings, "custom_fflag_keybinds", name),
        HotkeyTarget::Folder(name) => {
            binding_object(settings, "custom_fflag_folder_keybinds", name)
        }
        HotkeyTarget::Action(name) => settings
            .custom_fflag_actions()
            .get(name)
            .and_then(Value::as_object)
            .and_then(|action| action.get("keybind"))
            .and_then(HotkeyBinding::from_value),
    }
}

/// Every configurable target, including ones without a binding.
#[must_use]
pub fn targets(settings: &Settings) -> Vec<HotkeyTarget> {
    let mut targets: Vec<HotkeyTarget> = settings
        .custom_fflags()
        .keys()
        .map(|name| HotkeyTarget::Flag(name.clone()))
        .collect();
    targets.extend(
        settings
            .custom_fflag_folders()
            .keys()
            .map(|name| HotkeyTarget::Folder(name.clone())),
    );
    targets.extend(
        settings
            .custom_fflag_actions()
            .keys()
            .map(|name| HotkeyTarget::Action(name.clone())),
    );
    targets
}

/// Store or clear one binding.
pub fn set_binding(
    settings: &mut Settings,
    target: &HotkeyTarget,
    binding: Option<&HotkeyBinding>,
) -> Result<(), String> {
    match target {
        HotkeyTarget::Flag(_) | HotkeyTarget::Folder(_) => {
            let (key, name) = match target {
                HotkeyTarget::Flag(name) => ("custom_fflag_keybinds", name),
                HotkeyTarget::Folder(name) => ("custom_fflag_folder_keybinds", name),
                HotkeyTarget::Action(_) => unreachable!(),
            };
            let mut binds = settings
                .get(key)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            match binding {
                Some(binding) => {
                    binds.insert(name.clone(), binding.to_value());
                }
                None => {
                    binds.remove(name);
                }
            }
            let value = Value::Object(binds);
            let result = if key == "custom_fflag_keybinds" {
                settings.set_custom_fflag_keybinds(&value)
            } else {
                settings.set_custom_fflag_folder_keybinds(&value)
            };
            result.map_err(|error| error.to_string())
        }
        HotkeyTarget::Action(name) => {
            let mut actions = settings.custom_fflag_actions();
            let Some(action) = actions.get_mut(name).and_then(Value::as_object_mut) else {
                return Err(format!("Action {name:?} no longer exists."));
            };
            match binding {
                Some(binding) => {
                    action.insert("keybind".to_owned(), binding.to_value());
                }
                None => {
                    action.remove("keybind");
                }
            }
            settings
                .set_custom_fflag_actions(&Value::Object(actions))
                .map_err(|error| error.to_string())
        }
    }
}

/// Apply a hotkey target to settings; returns a log line.
pub fn apply_target(settings: &mut Settings, target: &HotkeyTarget) -> Result<String, String> {
    if !settings.custom_fflags_enabled() {
        return Err("Custom FastFlags are disabled.".to_owned());
    }
    match target {
        HotkeyTarget::Flag(name) => {
            let flags = settings.custom_fflags();
            if !flags.contains_key(name) {
                return Err(format!("Flag {name:?} no longer exists."));
            }
            let mut disabled = settings.custom_fflag_disabled();
            let was_disabled = disabled.iter().any(|item| item == name);
            if was_disabled {
                disabled.retain(|item| item != name);
            } else {
                disabled.push(name.clone());
            }
            disabled.sort();
            settings
                .set_custom_fflag_disabled(&json!(disabled))
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Hotkey turned flag {name} {}.",
                if was_disabled { "on" } else { "off" }
            ))
        }
        HotkeyTarget::Folder(name) => {
            if !settings.custom_fflag_folders().contains_key(name) {
                return Err(format!("Folder {name:?} no longer exists."));
            }
            let mut disabled = settings.custom_fflag_disabled_folders();
            let was_disabled = disabled.iter().any(|item| item == name);
            if was_disabled {
                disabled.retain(|item| item != name);
            } else {
                disabled.push(name.clone());
            }
            disabled.sort();
            settings
                .set_custom_fflag_disabled_folders(&json!(disabled))
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Hotkey turned folder {name} {}.",
                if was_disabled { "on" } else { "off" }
            ))
        }
        HotkeyTarget::Action(name) => {
            let actions = settings.custom_fflag_actions();
            let Some(action) = actions.get(name).and_then(Value::as_object) else {
                return Err(format!("Action {name:?} no longer exists."));
            };
            let Some(action_flags) = action.get("flags").and_then(Value::as_object) else {
                return Err(format!("Action {name:?} has no flags."));
            };
            if action_flags.is_empty() {
                return Err(format!("Action {name:?} has no flags."));
            }
            let mut flags = settings.custom_fflags();
            for (flag, value) in action_flags {
                flags.insert(flag.clone(), value.clone());
            }
            settings
                .set_custom_fflags(&Value::Object(flags))
                .map_err(|error| error.to_string())?;
            Ok(format!("Hotkey applied action {name}."))
        }
    }
}

/// Resolve exact duplicate shortcuts, keeping the lexicographically first
/// target so registration is deterministic.
#[must_use]
pub fn resolve_duplicates(
    entries: Vec<(HotkeyTarget, HotkeyBinding)>,
) -> (Vec<(HotkeyTarget, HotkeyBinding)>, Vec<String>) {
    let mut grouped: BTreeMap<(String, u8), Vec<(HotkeyTarget, HotkeyBinding)>> = BTreeMap::new();
    for (target, binding) in entries {
        grouped
            .entry((binding.code.clone(), binding.modifiers))
            .or_default()
            .push((target, binding));
    }
    let mut kept = Vec::new();
    let mut conflicts = Vec::new();
    for ((_, _), mut group) in grouped {
        group.sort_by(|left, right| left.0.key().cmp(&right.0.key()));
        let (target, binding) = group.remove(0);
        kept.push((target, binding));
        conflicts.extend(
            group
                .into_iter()
                .map(|(target, _)| format!("{} shares a hotkey", target.key())),
        );
    }
    kept.sort_by(|left, right| left.0.key().cmp(&right.0.key()));
    (kept, conflicts)
}

/// All active bindings, in registration order.
#[must_use]
pub fn active_bindings(settings: &Settings) -> Vec<(HotkeyTarget, HotkeyBinding)> {
    if !settings.custom_fflags_enabled() {
        return Vec::new();
    }
    targets(settings)
        .into_iter()
        .filter_map(|target| binding_for(settings, &target).map(|binding| (target, binding)))
        .collect()
}

/// Global hotkey manager and its id → target map.
pub struct HotkeyController {
    #[cfg(target_os = "macos")]
    backend: Option<macos::Backend>,
    #[cfg(target_os = "macos")]
    last_error: Option<String>,
    mapping: HashMap<u32, HotkeyTarget>,
    conflicts: Vec<String>,
}

impl Default for HotkeyController {
    fn default() -> Self {
        Self::new()
    }
}

impl HotkeyController {
    /// Create the controller. The macOS manager itself is created on the first
    /// sync, after the event loop is running.
    #[must_use]
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            backend: None,
            #[cfg(target_os = "macos")]
            last_error: None,
            mapping: HashMap::new(),
            conflicts: Vec::new(),
        }
    }

    /// Register all current bindings, unregistering the previous set first.
    pub fn sync(&mut self, settings: &Settings) {
        let (entries, conflicts) = resolve_duplicates(active_bindings(settings));
        self.conflicts = conflicts;
        #[cfg(target_os = "macos")]
        {
            if self.backend.is_none() {
                match macos::Backend::new() {
                    Ok(backend) => self.backend = Some(backend),
                    Err(error) => {
                        self.last_error = Some(error);
                        self.mapping.clear();
                        return;
                    }
                }
            }
            if let Some(backend) = self.backend.as_mut() {
                let (mapping, error) = backend.register(&entries);
                self.mapping = mapping;
                self.last_error = error;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (entries, settings);
            self.mapping.clear();
        }
    }

    /// Unregister every shortcut (used while the user records a new one).
    pub fn suspend(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(backend) = self.backend.as_mut() {
            backend.register(&[]);
        }
        self.mapping.clear();
    }

    /// Target for a fired hotkey id.
    #[must_use]
    pub fn target(&self, id: u32) -> Option<&HotkeyTarget> {
        self.mapping.get(&id)
    }

    /// Registration or manager error.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        #[cfg(target_os = "macos")]
        {
            return self.last_error.as_deref();
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// Duplicate shortcuts found during the last sync.
    #[must_use]
    pub fn conflicts(&self) -> &[String] {
        &self.conflicts
    }
}

/// Install the global hotkey callback once, at startup.
pub fn install_handler(sender: Sender<AppEvent>, ctx: egui::Context) {
    #[cfg(target_os = "macos")]
    {
        global_hotkey::GlobalHotKeyEvent::set_event_handler(Some(
            move |event: global_hotkey::GlobalHotKeyEvent| {
                if event.state == global_hotkey::HotKeyState::Pressed {
                    let _ = sender.send(AppEvent::Hotkey(event.id));
                    ctx.request_repaint();
                }
            },
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (sender, ctx);
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::HashMap;

    use global_hotkey::hotkey::{Code, HotKey, Modifiers};
    use global_hotkey::GlobalHotKeyManager;

    use super::{HotkeyBinding, HotkeyTarget, MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER};

    pub struct Backend {
        manager: GlobalHotKeyManager,
        registered: Vec<HotKey>,
    }

    impl Backend {
        pub fn new() -> Result<Self, String> {
            let manager = GlobalHotKeyManager::new()
                .map_err(|error| format!("Could not create the global hotkey manager: {error}"))?;
            Ok(Self {
                manager,
                registered: Vec::new(),
            })
        }

        fn modifier_bits(mask: u8) -> Modifiers {
            let mut modifiers = Modifiers::empty();
            if mask & MOD_SHIFT != 0 {
                modifiers |= Modifiers::SHIFT;
            }
            if mask & MOD_CTRL != 0 {
                modifiers |= Modifiers::CONTROL;
            }
            if mask & MOD_ALT != 0 {
                modifiers |= Modifiers::ALT;
            }
            if mask & MOD_SUPER != 0 {
                modifiers |= Modifiers::SUPER;
            }
            modifiers
        }

        pub fn register(
            &mut self,
            entries: &[(HotkeyTarget, HotkeyBinding)],
        ) -> (HashMap<u32, HotkeyTarget>, Option<String>) {
            for hotkey in self.registered.drain(..) {
                let _ = self.manager.unregister(hotkey);
            }
            let mut mapping = HashMap::new();
            let mut failures = Vec::new();
            for (target, binding) in entries {
                let code: Code = match binding.code.parse() {
                    Ok(code) => code,
                    Err(_) => {
                        failures.push(format!(
                            "{} uses unknown key code {:?}",
                            target.key(),
                            binding.code
                        ));
                        continue;
                    }
                };
                let hotkey = HotKey::new(Some(Self::modifier_bits(binding.modifiers)), code);
                match self.manager.register(hotkey) {
                    Ok(()) => {
                        mapping.insert(hotkey.id(), target.clone());
                        self.registered.push(hotkey);
                    }
                    Err(error) => failures.push(format!(
                        "{} ({}) could not be registered: {error}",
                        target.key(),
                        binding.label()
                    )),
                }
            }
            let error = if failures.is_empty() {
                None
            } else {
                Some(failures.join("\n"))
            };
            (mapping, error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleasion_core::settings::Settings;
    use serde_json::Map;

    fn settings() -> Settings {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fleasion-hotkeys-{}-{id}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Settings::defaults_at(path)
    }

    #[test]
    fn mac_bindings_round_trip_and_reject_other_platforms() {
        let binding = HotkeyBinding::new("KeyF", MOD_CTRL | MOD_SHIFT).expect("binding");
        assert_eq!(binding.label(), "Ctrl+Shift+F");
        let value = binding.to_value();
        assert_eq!(HotkeyBinding::from_value(&value), Some(binding));
        assert!(HotkeyBinding::from_value(&json!({
            "platform": "windows",
            "scan_code": 33,
            "modifiers": 2
        }))
        .is_none());
        assert!(HotkeyBinding::new("", 0).is_none());
        assert!(HotkeyBinding::new("KeyF", 0x10).is_none());
    }

    #[test]
    fn egui_keys_map_to_keyboard_codes() {
        assert_eq!(egui_key_code(egui::Key::F), Some("KeyF"));
        assert_eq!(egui_key_code(egui::Key::Num4), Some("Digit4"));
        assert_eq!(egui_key_code(egui::Key::F12), Some("F12"));
        assert_eq!(egui_key_code(egui::Key::ArrowUp), Some("ArrowUp"));
        assert_eq!(egui_key_code(egui::Key::Copy), None);
    }

    #[test]
    fn duplicate_shortcuts_keep_the_first_target() {
        let entries = vec![
            (
                HotkeyTarget::Flag("ZFlag".to_owned()),
                HotkeyBinding::new("KeyF", MOD_ALT).unwrap(),
            ),
            (
                HotkeyTarget::Flag("AFlag".to_owned()),
                HotkeyBinding::new("KeyF", MOD_ALT).unwrap(),
            ),
        ];
        let (kept, conflicts) = resolve_duplicates(entries);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, HotkeyTarget::Flag("AFlag".to_owned()));
        assert_eq!(conflicts.len(), 1);
    }

    #[test]
    fn applying_a_flag_toggles_the_disabled_list() {
        let mut settings = settings();
        let mut flags = Map::new();
        flags.insert("FFlagTest".to_owned(), json!("true"));
        settings.set_custom_fflags(&Value::Object(flags)).unwrap();
        settings.set_custom_fflags_enabled(true).unwrap();
        let target = HotkeyTarget::Flag("FFlagTest".to_owned());
        apply_target(&mut settings, &target).expect("disable");
        assert_eq!(settings.custom_fflag_disabled(), vec!["FFlagTest"]);
        apply_target(&mut settings, &target).expect("enable");
        assert!(settings.custom_fflag_disabled().is_empty());
    }

    #[test]
    fn applying_an_action_merges_its_flags() {
        let mut settings = settings();
        let mut actions = Map::new();
        actions.insert(
            "Night".to_owned(),
            json!({"flags": {"FFlagNight": "true"}, "keybind": {"platform": "macos", "code": "KeyN", "modifiers": 2}}),
        );
        settings
            .set_custom_fflag_actions(&Value::Object(actions))
            .unwrap();
        settings.set_custom_fflags_enabled(true).unwrap();
        let target = HotkeyTarget::Action("Night".to_owned());
        apply_target(&mut settings, &target).expect("apply");
        assert_eq!(
            settings.custom_fflags().get("FFlagNight"),
            Some(&json!("true"))
        );
        assert_eq!(
            binding_for(&settings, &target),
            Some(HotkeyBinding::new("KeyN", MOD_CTRL).unwrap())
        );
    }

    #[test]
    fn setting_and_clearing_a_binding_updates_settings() {
        let mut settings = settings();
        let mut flags = Map::new();
        flags.insert("FFlagTest".to_owned(), json!("true"));
        settings.set_custom_fflags(&Value::Object(flags)).unwrap();
        let target = HotkeyTarget::Flag("FFlagTest".to_owned());
        let binding = HotkeyBinding::new("KeyG", MOD_SUPER).unwrap();
        set_binding(&mut settings, &target, Some(&binding)).unwrap();
        assert_eq!(binding_for(&settings, &target), Some(binding));
        set_binding(&mut settings, &target, None).unwrap();
        assert_eq!(binding_for(&settings, &target), None);
    }
}
