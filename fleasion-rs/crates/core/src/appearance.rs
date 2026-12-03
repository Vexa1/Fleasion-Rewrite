//! Appearance and language values, ported from `appearance/catalog.py`,
//! `appearance/choices.py` and `localization.py`.
//!
//! These are the normalisers the settings layer applies when it reads a value
//! back, so an unknown theme or accent in an existing settings file resolves to
//! the same fallback the Python application uses.

/// Widget style: `Fusion` or `Glass`.
pub const STYLES: [&str; 2] = ["Fusion", "Glass"];

/// What the Glass style paints behind its tint.
pub const BACKDROPS: [&str; 4] = ["flat", "ambient", "desktop", "wallpaper"];

/// Glass tint over the backdrop.
pub const DEFAULT_OPACITY: f64 = 0.85;
/// Lowest accepted glass opacity.
pub const MIN_OPACITY: f64 = 0.2;
/// Highest accepted glass opacity.
pub const MAX_OPACITY: f64 = 1.0;
/// Default backdrop.
pub const DEFAULT_BACKDROP: &str = "flat";

/// Theme names accepted in `color_mode`.
pub const COLOR_MODES: [&str; 15] = [
    "System",
    "Dark",
    "Light",
    "Charcoal",
    "Midnight",
    "Sweet",
    "Nord",
    "Catppuccin",
    "Dracula",
    "Forest",
    "OLED",
    "Paper",
    "Sand",
    "Latte",
    "HighContrast",
];

/// macOS keeps the desktop theme, unlike Windows which defaults to Fleasion's dark palette.
pub const DEFAULT_COLOR_MODE: &str = "System";

/// Accent names accepted in `accent_color` (plus any `#rrggbb` value).
pub const ACCENT_NAMES: [&str; 18] = [
    "Theme", "System", "Violet", "Iris", "Ice", "Blue", "Sky", "Teal", "Mint", "Green", "Amber",
    "Peach", "Coral", "Signal", "Sweet", "Rose", "Mono", "Custom",
];

/// Accent used when nothing else is selected.
pub const DEFAULT_ACCENT: &str = "Theme";
/// Accent used when neither theme nor platform provides one.
pub const FALLBACK_ACCENT: &str = "Ice";
/// Default custom accent colour.
pub const DEFAULT_CUSTOM_ACCENT: &str = "#a17dff";

/// Validate a saved theme name, falling back to `System`.
#[must_use]
pub fn color_mode(value: Option<&serde_json::Value>) -> &'static str {
    let Some(text) = value.and_then(serde_json::Value::as_str) else {
        return "System";
    };
    COLOR_MODES
        .iter()
        .find(|mode| **mode == text)
        .copied()
        .unwrap_or("System")
}

/// Validate a saved accent: a choice name or a custom `#rrggbb` colour.
#[must_use]
pub fn accent_name(value: Option<&serde_json::Value>) -> String {
    let Some(text) = value.and_then(serde_json::Value::as_str) else {
        return DEFAULT_ACCENT.to_owned();
    };
    if ACCENT_NAMES.contains(&text) {
        return text.to_owned();
    }
    if is_hex_color(text) {
        return text.to_ascii_lowercase();
    }
    DEFAULT_ACCENT.to_owned()
}

fn is_hex_color(text: &str) -> bool {
    text.len() == 7
        && text.starts_with('#')
        && text[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `Glass` only when explicitly selected, otherwise `Fusion`.
#[must_use]
pub fn appearance_style(value: Option<&serde_json::Value>) -> &'static str {
    match value.and_then(serde_json::Value::as_str) {
        Some("Glass") => "Glass",
        _ => "Fusion",
    }
}

/// Known backdrop or the `flat` default.
#[must_use]
pub fn backdrop(value: Option<&serde_json::Value>) -> &'static str {
    match value.and_then(serde_json::Value::as_str) {
        Some("ambient") => "ambient",
        Some("desktop") => "desktop",
        Some("wallpaper") => "wallpaper",
        _ => DEFAULT_BACKDROP,
    }
}

/// Clamp an opacity into the supported range.
#[must_use]
pub fn clamp_opacity(value: f64) -> f64 {
    value.clamp(MIN_OPACITY, MAX_OPACITY)
}

/// Language codes the application ships translations for.
pub const LANGUAGES: [&str; 14] = [
    "en", "ar", "es", "pt", "ru", "kk", "tr", "de", "nl", "fr", "fil", "zh", "pl", "vi",
];

/// Language aliases mapped to their canonical code.
pub const LANGUAGE_ALIASES: [(&str, &str); 8] = [
    ("tl", "fil"),
    ("tl-ph", "fil"),
    ("pt-br", "pt"),
    ("zh-cn", "zh"),
    ("zh-hans", "zh"),
    ("zh-hans-cn", "zh"),
    ("zh-hans-sg", "zh"),
    ("zh-sg", "zh"),
];

/// Fallback language.
pub const DEFAULT_LANGUAGE: &str = "en";

/// Normalise a saved language value, falling back to English.
#[must_use]
pub fn normalize_language(value: &str) -> String {
    let normalised = value.trim().replace('_', "-").to_lowercase();
    if LANGUAGES.contains(&normalised.as_str()) {
        return normalised;
    }
    if let Some((_, alias)) = LANGUAGE_ALIASES
        .iter()
        .find(|(name, _)| *name == normalised)
    {
        return (*alias).to_owned();
    }
    let base = normalised.split('-').next().unwrap_or_default();
    if base == "pt" || base == "zh" {
        return DEFAULT_LANGUAGE.to_owned();
    }
    if LANGUAGES.contains(&base) {
        return base.to_owned();
    }
    DEFAULT_LANGUAGE.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{accent_name, clamp_opacity, color_mode, normalize_language};
    use serde_json::json;

    #[test]
    fn unknown_theme_and_accent_fall_back() {
        assert_eq!(color_mode(Some(&json!("Dracula"))), "Dracula");
        assert_eq!(color_mode(Some(&json!("Nope"))), "System");
        assert_eq!(accent_name(Some(&json!("#AABBCC"))), "#aabbcc");
        assert_eq!(accent_name(Some(&json!("nonsense"))), "Theme");
        assert_eq!(accent_name(Some(&json!("#12345"))), "Theme");
    }

    #[test]
    fn language_aliases_match_python() {
        assert_eq!(normalize_language("pt_BR"), "pt");
        assert_eq!(normalize_language("zh-CN"), "zh");
        assert_eq!(normalize_language("tl"), "fil");
        assert_eq!(normalize_language("pt-PT"), "en");
        assert_eq!(normalize_language("xx"), "en");
    }

    #[test]
    fn opacity_is_clamped() {
        assert!((clamp_opacity(0.0) - 0.2).abs() < f64::EPSILON);
        assert!((clamp_opacity(4.0) - 1.0).abs() < f64::EPSILON);
    }
}
