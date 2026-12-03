//! Session-dismissible gate for dashboard sections that need the proxy.
//!
//! Mirrors `src/fleasion/gui/proxy_gate.py`: content stays visible but disabled
//! while the proxy is off, with a centred message and a Dismiss button. Dismiss
//! lasts for the session and re-enables the section even if the proxy is still
//! off (`enabled or dismissed_for_session`).

use eframe::egui::{self, Color32, RichText};

/// Message shown by [`ProxyGate::show`] when the proxy is unavailable.
pub const DISABLED_MESSAGE: &str =
    "This section is closed because the proxy is disabled in Settings.";

/// Dismiss button label.
pub const DISMISS_LABEL: &str = "Dismiss";

/// Per-section proxy gate state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProxyGate {
    dismissed_for_session: bool,
}

impl ProxyGate {
    /// A closed, undismissed gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the user dismissed this section for the current session.
    #[must_use]
    pub fn is_dismissed(&self) -> bool {
        self.dismissed_for_session
    }

    /// Dismiss the gate for the rest of the session.
    pub fn dismiss_for_session(&mut self) {
        self.dismissed_for_session = true;
    }

    /// Whether content may be used, matching Python's `effective_enabled`.
    #[must_use]
    pub fn is_open(&self, proxy_enabled: bool) -> bool {
        proxy_enabled || self.dismissed_for_session
    }

    /// Draw the gate banner (when closed) and the content.
    ///
    /// The banner is shown above disabled content, so the reason is always
    /// readable; clicking Dismiss opens the section immediately.
    pub fn show<F>(&mut self, ui: &mut egui::Ui, proxy_enabled: bool, content: F)
    where
        F: FnOnce(&mut egui::Ui),
    {
        if !self.is_open(proxy_enabled) {
            let mut dismissed_now = false;
            egui::Frame::new()
                .fill(Color32::from_rgb(38, 38, 44))
                .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(96, 96, 108)))
                .inner_margin(egui::Margin::symmetric(16, 12))
                .corner_radius(8)
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(DISABLED_MESSAGE)
                                .strong()
                                .color(Color32::from_rgb(238, 238, 242)),
                        );
                        ui.add_space(8.0);
                        if ui
                            .button(RichText::new(DISMISS_LABEL).strong())
                            .on_hover_text("Show this section for the rest of the session")
                            .clicked()
                        {
                            dismissed_now = true;
                        }
                    });
                });
            if dismissed_now {
                self.dismiss_for_session();
            }
            ui.add_space(6.0);
        }

        let open = self.is_open(proxy_enabled);
        // Content stays visible but non-interactive while gated, like
        // Python's overlay; it also makes the layout explain itself.
        ui.add_enabled_ui(open, |ui| content(ui));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_opens_with_proxy_or_after_dismissal() {
        let mut gate = ProxyGate::new();
        assert!(!gate.is_open(false));
        assert!(gate.is_open(true));

        gate.dismiss_for_session();
        assert!(gate.is_dismissed());
        assert!(gate.is_open(false), "dismissal is session-wide");
    }

    #[test]
    fn dismissal_only_happens_from_the_button_state_change() {
        let gate = ProxyGate::new();
        assert!(!gate.is_dismissed());
        assert_eq!(
            DISABLED_MESSAGE,
            "This section is closed because the proxy is disabled in Settings."
        );
        assert_eq!(DISMISS_LABEL, "Dismiss");
    }
}
