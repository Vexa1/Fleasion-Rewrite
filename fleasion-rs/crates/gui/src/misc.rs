//! Miscellaneous and Subplace Joiner tabs.
//!
//! Mirrors `gui/rando_stuff_tab.py` and `gui/subplace_joiner_tab.py`: the same
//! collapsible sections, rows, labels and footer text, in the same order.
//! Utilities this port does not have (reserved-server rejoin, multi-instance
//! launching, the account manager, the username spoofer, the R6/R15 converter,
//! the subplace blacklist and the place search) keep their controls, disabled,
//! with the build note, so nothing from the Qt UI silently disappears.

use eframe::egui::{self, RichText};
use fleasion_core::Settings;
use serde_json::Value;

use crate::gate::ProxyGate;
use crate::modifications::section_header;
use crate::theme;

const NOT_AVAILABLE: &str = "Not available in this build";
const MULTI_INSTANCE_NOTE: &str =
    "Multi-instance launching depends on a Windows Roblox singleton event.";

/// What a tab asks the dashboard to do after drawing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TabAction {
    /// Nothing.
    #[default]
    None,
    /// Show the dashboard's clear-cache confirmation.
    ClearCache,
}

/// Miscellaneous tab state.
pub struct MiscState {
    place_id: String,
    access_code: String,
    game_link: String,
    subplace_id: String,
    job_id: String,
    follow_user: String,
    others_name: String,
    self_name: String,
    expanded: std::collections::BTreeMap<&'static str, bool>,
}

impl MiscState {
    /// Build the tab, seeding the read-only spoofed names from the settings.
    #[must_use]
    pub fn new(settings: &Settings) -> Self {
        let spoofer = settings.username_spoofer();
        let text = |key: &str| {
            spoofer
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            place_id: String::new(),
            access_code: String::new(),
            game_link: String::new(),
            subplace_id: String::new(),
            job_id: String::new(),
            follow_user: String::new(),
            others_name: text("others_name"),
            self_name: text("self_name"),
            expanded: std::collections::BTreeMap::new(),
        }
    }

    fn open(&mut self, id: &'static str, default: bool) -> bool {
        *self.expanded.entry(id).or_insert(default)
    }

    /// Draw the tab.
    pub fn ui(&mut self, ui: &mut egui::Ui, gate: &mut ProxyGate, enabled: bool) {
        egui::ScrollArea::vertical()
            .id_salt("misc_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut expanded = self.open("rejoin", true);
                section_header(ui, "Reserved Server Rejoin", &mut expanded, None, "");
                self.expanded.insert("rejoin", expanded);
                if expanded {
                    gate.show(ui, enabled, |ui| self.rejoin_ui(ui));
                }

                let mut expanded = self.open("multi_instance", true);
                section_header(ui, "Multi-Instance", &mut expanded, None, "");
                self.expanded.insert("multi_instance", expanded);
                if expanded {
                    let mut on = false;
                    ui.add_enabled(
                        false,
                        egui::Checkbox::new(&mut on, "Enable Multi-Instance launching"),
                    )
                    .on_disabled_hover_text(MULTI_INSTANCE_NOTE);
                }

                let mut expanded = self.open("accounts", true);
                section_header(ui, "Account Manager", &mut expanded, None, "");
                self.expanded.insert("accounts", expanded);
                if expanded {
                    self.accounts_ui(ui);
                }

                let mut expanded = self.open("spoofer", true);
                section_header(
                    ui,
                    "Username Spoofer (CLIENT SIDED, ONLY YOU SEE IT)",
                    &mut expanded,
                    None,
                    "",
                );
                self.expanded.insert("spoofer", expanded);
                if expanded {
                    gate.show(ui, enabled, |ui| self.spoofer_ui(ui));
                }

                let mut expanded = self.open("converter", true);
                section_header(ui, "R6 ↔ R15 Animation Converter", &mut expanded, None, "");
                self.expanded.insert("converter", expanded);
                if expanded {
                    self.converter_ui(ui);
                }

                let mut expanded = self.open("blacklist", true);
                section_header(ui, "Subplace Blacklist", &mut expanded, None, "");
                self.expanded.insert("blacklist", expanded);
                if expanded {
                    self.blacklist_ui(ui);
                }
            });
    }

    fn rejoin_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(false, egui::Button::new("Rejoin Reserved Server"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.add_enabled(false, egui::Button::new("?"))
                .on_disabled_hover_text("What is a reserved server?");
        });
        egui::Grid::new("rejoin_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("placeID:");
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.place_id)
                        .hint_text("Reserved server placeID")
                        .desired_width(280.0),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.end_row();
                ui.label("accessCode:");
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.access_code)
                        .hint_text("Reserved server accessCode")
                        .desired_width(280.0),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.end_row();
            });
        ui.label(RichText::new("Timer: —").weak());
    }

    fn accounts_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_top(|ui| {
            egui::Frame::new()
                .fill(theme::TABLE_HEADER)
                .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                .corner_radius(theme::RADIUS)
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_width(200.0);
                    ui.set_min_height(150.0);
                    ui.label(RichText::new("No accounts").weak());
                });
            ui.vertical(|ui| {
                ui.label(RichText::new("Selected: (none)").weak());
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.game_link)
                        .hint_text("Game link, e.g. https://www.roblox.com/games/123/Name or …?privateServerLinkCode=AbCd…")
                        .desired_width(f32::INFINITY),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.subplace_id)
                        .hint_text("Subplace ID: (Optional)")
                        .desired_width(f32::INFINITY),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.job_id)
                        .hint_text("JobId: (Optional)")
                        .desired_width(f32::INFINITY),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut self.follow_user)
                            .hint_text("Follow: username, profile link or user ID")
                            .desired_width(240.0),
                    )
                    .on_disabled_hover_text(NOT_AVAILABLE);
                    ui.add_enabled(false, egui::Button::new("Follow"))
                        .on_disabled_hover_text(NOT_AVAILABLE);
                });
                ui.horizontal_wrapped(|ui| {
                    for label in [
                        "Add Account",
                        "Import Browser Login",
                        "Launch",
                        "Use for Fleasion launches",
                    ] {
                        ui.add_enabled(false, egui::Button::new(label))
                            .on_disabled_hover_text(NOT_AVAILABLE);
                    }
                });
            });
        });
    }

    fn spoofer_ui(&mut self, ui: &mut egui::Ui) {
        let mut save = false;
        ui.add_enabled(
            false,
            egui::Checkbox::new(&mut save, "Save Username Spoofer Settings"),
        )
        .on_disabled_hover_text(NOT_AVAILABLE);
        egui::Grid::new("spoofer_grid")
            .num_columns(4)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Everyone Else:");
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.others_name)
                        .hint_text("Spoofed username")
                        .desired_width(220.0),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                let mut apply = false;
                ui.add_enabled(false, egui::Checkbox::new(&mut apply, "Apply Ingame"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                let mut verified = false;
                ui.add_enabled(false, egui::Checkbox::new(&mut verified, "Verified"))
                    .on_disabled_hover_text("Force other profiles to show as verified");
                ui.end_row();

                ui.label("Your Username:");
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.self_name)
                        .hint_text("Spoofed username")
                        .desired_width(220.0),
                )
                .on_disabled_hover_text(NOT_AVAILABLE);
                let mut apply = false;
                ui.add_enabled(false, egui::Checkbox::new(&mut apply, "Apply Ingame"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                let mut verified = false;
                ui.add_enabled(false, egui::Checkbox::new(&mut verified, "Verified"))
                    .on_disabled_hover_text("Force your own profile to show as verified");
                ui.end_row();
            });
        let mut creator = false;
        ui.add_enabled(
            false,
            egui::Checkbox::new(&mut creator, "Make Yourself Game Creator"),
        )
        .on_disabled_hover_text("Force gamejoin creator metadata to use your account");
    }

    fn converter_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(false, egui::Button::new("Import .rbxmx / .rbxm…"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.label(RichText::new("No file loaded").weak());
        });
        ui.label(RichText::new("Detected rig: —").weak());
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(false, egui::Button::new("Convert R6 → R15"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.add_enabled(false, egui::Button::new("Convert R15 → R6"))
                .on_disabled_hover_text(NOT_AVAILABLE);
        });
    }

    fn blacklist_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(false, egui::Button::new("Blacklist Subplaces..."))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.add_enabled(false, egui::Button::new("Unblock For 5s"))
                .on_disabled_hover_text(NOT_AVAILABLE);
        });
        let mut block = true;
        ui.add_enabled(false, egui::RadioButton::new(block, "Block Subplace"))
            .on_disabled_hover_text(NOT_AVAILABLE);
        block = false;
        ui.add_enabled(
            false,
            egui::RadioButton::new(block, "Infinitely Stall Subplace"),
        )
        .on_disabled_hover_text(NOT_AVAILABLE);
        ui.label(
            RichText::new(
                "Subplace blocking is not enforced by this port's proxy yet, so these controls \
                 stay disabled.",
            )
            .small()
            .weak(),
        );
    }
}

/// Subplace Joiner tab state.
pub struct SubplaceState {
    place_id: String,
    filter: String,
    sort: usize,
}

impl Default for SubplaceState {
    fn default() -> Self {
        Self {
            place_id: String::new(),
            filter: String::new(),
            sort: 0,
        }
    }
}

const SORT_OPTIONS: [&str; 6] = [
    "PlaceID ↑",
    "PlaceID ↓",
    "Created ↑",
    "Created ↓",
    "Updated ↑",
    "Updated ↓",
];

impl SubplaceState {
    /// Draw the tab.
    pub fn ui(&mut self, ui: &mut egui::Ui, gate: &mut ProxyGate, enabled: bool) -> TabAction {
        let mut action = TabAction::None;
        gate.show(ui, enabled, |ui| {
            egui::Frame::new()
                .fill(theme::PANEL)
                .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                .corner_radius(theme::RADIUS)
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("PlaceID:");
                        ui.add_enabled(
                            false,
                            egui::TextEdit::singleline(&mut self.place_id)
                                .hint_text("Place ID to search")
                                .desired_width(240.0),
                        )
                        .on_disabled_hover_text(NOT_AVAILABLE);
                        ui.add_enabled(false, egui::Button::new("Search"))
                            .on_disabled_hover_text(NOT_AVAILABLE);
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Search:");
                        ui.add_enabled(
                            false,
                            egui::TextEdit::singleline(&mut self.filter)
                                .hint_text("Filter by name or ID")
                                .desired_width(240.0),
                        )
                        .on_disabled_hover_text(NOT_AVAILABLE);
                        ui.add_enabled(false, egui::Button::new("Favorite"))
                            .on_disabled_hover_text(NOT_AVAILABLE);
                        egui::ComboBox::from_id_salt("subplace_sort")
                            .selected_text(SORT_OPTIONS[self.sort.min(SORT_OPTIONS.len() - 1)])
                            .show_ui(ui, |ui| {
                                for (index, label) in SORT_OPTIONS.iter().enumerate() {
                                    ui.selectable_value(&mut self.sort, index, *label);
                                }
                            });
                    });
                });
            ui.add_space(theme::SPACE);
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(216.0);
                    ui.vertical_centered(|ui| {
                        ui.label("Recent PlaceIDs");
                    });
                    place_list(ui, "misc_subplace_recent", "No recent PlaceIDs");
                    ui.vertical_centered(|ui| {
                        ui.label("Favorited PlaceIDs");
                    });
                    place_list(ui, "misc_subplace_favorites", "No favorited PlaceIDs");
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width());
                    theme::empty_state(
                        ui,
                        "No places loaded. Place search and subplace listing are not available in \
                         this build.",
                    );
                });
            });
        });
        egui::TopBottomPanel::bottom("subplace_footer").show_inside(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Selected: (none)").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Clear Cache…").clicked() {
                        action = TabAction::ClearCache;
                    }
                });
            });
            ui.add_space(4.0);
        });
        action
    }
}

fn place_list(ui: &mut egui::Ui, id: &str, empty: &str) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(180.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(theme::TABLE_HEADER)
                .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                .corner_radius(theme::RADIUS)
                .inner_margin(egui::Margin::same(6))
                .show(ui, |ui| {
                    ui.set_width(200.0);
                    ui.set_min_height(60.0);
                    ui.label(RichText::new(empty).weak());
                });
        });
}
