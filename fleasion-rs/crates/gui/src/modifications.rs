//! Modifications tab: FastFlags and file modifications.
//!
//! Mirrors `gui/modifications_tab.py` section for section: the collapsible
//! `Fast Flags ⚠` block (with Python's deliberately slow risk confirmation and
//! its custom-flag table), then `Default Roblox Skyboxes`, `Textures`, `R6
//! Default Avatar Meshes`, `Sounds`, `Custom Font`, `Profile Pictures` and
//! `Custom Modifications`, and the `{n} applied • {m} detected` footer.
//!
//! Everything that needs a native file picker, FastFlag folders, saved FastFlag
//! profiles or the custom-action editor is shown disabled with the build note,
//! so no Python-only control silently disappears.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use eframe::egui::{self, RichText};
use fleasion_core::fflags::{accept_custom_flag_risk, request_custom_flags_enabled};
use fleasion_core::modifications::builtins::{
    self, BuiltinModification, AVATAR_MESHES, INDOOR_FACES, SKYBOX_FACES, SOUNDS, TEXTURES,
};
use fleasion_core::modifications::{
    entry_id, entry_target_path, new_entry, STATUS_APPLIED, STATUS_ERROR,
};
use fleasion_core::{ModificationManager, Settings};
use serde_json::{json, Map, Value};

const NOT_AVAILABLE: &str = "Not available in this build";
const FLAG_ROW_HEIGHT: f32 = 30.0;
const RISK_DELAY_SECONDS: f32 = 15.0;
const CUSTOM_FONT_TARGET: &str = r"content\fonts\CustomFont.ttf";

/// Python's warning banner for the custom FastFlag editor.
const CUSTOM_FLAG_WARNING: &str =
    "Non-Roblox-allowed FastFlags are bannable. Use at your own risk.";

/// What the tab asks the dashboard to do after drawing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModificationsAction {
    /// Nothing.
    #[default]
    None,
    /// Show the dashboard's clear-cache confirmation.
    ClearCache,
}

/// In-progress `Add Modification` form.
struct AddDraft {
    display_name: String,
    target_path: String,
    source: String,
    error: Option<String>,
}

/// The slow custom-FastFlag confirmation.
struct RiskPrompt {
    opened: std::time::Instant,
}

impl RiskPrompt {
    fn remaining(&self) -> f32 {
        (RISK_DELAY_SECONDS - self.opened.elapsed().as_secs_f32()).max(0.0)
    }
}

/// Modifications tab state.
pub struct ModificationsState {
    manager: Option<ModificationManager>,
    error: Option<String>,
    notice: Option<(bool, String)>,
    entries: Vec<Map<String, Value>>,
    dirty: bool,
    fast_flags_enabled: bool,
    fastflag_search: String,
    fastflag_sort: usize,
    fastflag_ascending: bool,
    value_edits: BTreeMap<String, String>,
    new_flag_name: String,
    new_flag_value: String,
    new_flag_open: bool,
    selected_flag: Option<String>,
    risk: Option<RiskPrompt>,
    json_text: Option<String>,
    add_draft: Option<AddDraft>,
    expanded: BTreeMap<&'static str, bool>,
}

impl ModificationsState {
    /// Open the modification store next to the other Fleasion config files.
    pub fn open() -> Result<Self, String> {
        let manager = ModificationManager::open_with_dirs(
            fleasion_core::config_dir(),
            roblox_resource_dirs(),
        )
        .map_err(|error| error.to_string())?;
        let fast_flags_enabled = manager.fast_flags_enabled();
        Ok(Self {
            manager: Some(manager),
            error: None,
            notice: None,
            entries: Vec::new(),
            dirty: true,
            fast_flags_enabled,
            fastflag_search: String::new(),
            fastflag_sort: 0,
            fastflag_ascending: true,
            value_edits: BTreeMap::new(),
            new_flag_name: String::new(),
            new_flag_value: String::new(),
            new_flag_open: false,
            selected_flag: None,
            risk: None,
            json_text: None,
            add_draft: None,
            expanded: BTreeMap::new(),
        })
    }

    /// Draw the tab.
    pub fn ui(&mut self, ui: &mut egui::Ui, settings: &mut Settings) -> ModificationsAction {
        let mut action = ModificationsAction::None;
        if self.dirty {
            self.reload_entries();
        }
        if let Some(error) = &self.error {
            ui.heading("Modifications");
            ui.colored_label(
                theme_error(),
                format!("Could not open modifications: {error}"),
            );
            return action;
        }
        self.notice_ui(ui);
        egui::ScrollArea::vertical()
            .id_salt("modifications_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.fast_flags_section(ui, settings);
                let mut dropped = dropped_file(ui);
                self.skybox_section(ui, &mut dropped);
                self.texture_section(ui, &mut dropped);
                self.mesh_section(ui, &mut dropped);
                self.sound_section(ui, &mut dropped);
                self.font_section(ui, &mut dropped);
                self.profile_picture_section(ui);
                self.custom_section(ui, &mut dropped);
            });
        self.footer(ui, &mut action);
        self.risk_window(ui.ctx(), settings);
        self.json_window(ui.ctx(), settings);
        self.add_window(ui.ctx());
        action
    }

    fn reload_entries(&mut self) {
        self.entries = self
            .manager
            .as_ref()
            .map(ModificationManager::entries)
            .unwrap_or_default();
        self.dirty = false;
    }

    fn entry_for(&self, target: &str) -> Option<Map<String, Value>> {
        self.entries
            .iter()
            .find(|entry| entry_target_path(entry).eq_ignore_ascii_case(target))
            .cloned()
    }

    fn notify(&mut self, error: bool, text: impl Into<String>) {
        self.notice = Some((error, text.into()));
    }

    fn notice_ui(&self, ui: &mut egui::Ui) {
        if let Some((error, text)) = &self.notice {
            let color = if *error {
                theme_error()
            } else {
                theme_success()
            };
            ui.colored_label(color, text);
        }
    }

    // ---------------------------------------------------------------- sections

    fn expanded(&self, id: &'static str, default: bool) -> bool {
        self.expanded.get(id).copied().unwrap_or(default)
    }

    fn set_expanded(&mut self, id: &'static str, value: bool) {
        self.expanded.insert(id, value);
    }

    fn fast_flags_section(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        let mut expanded = self.expanded("fast_flags", false);
        let mut toggle = self.fast_flags_enabled;
        section_header(
            ui,
            "Fast Flags ⚠",
            &mut expanded,
            Some(&mut toggle),
            "Enable allowlisted FastFlag presets",
        );
        if toggle != self.fast_flags_enabled {
            if let Some(manager) = self.manager.as_mut() {
                match manager.set_fast_flags_enabled(toggle) {
                    Ok(()) => self.fast_flags_enabled = toggle,
                    Err(error) => {
                        self.notify(true, format!("Could not save FastFlag presets: {error}"))
                    }
                }
            }
        }
        self.set_expanded("fast_flags", expanded);
        if !expanded {
            return;
        }
        ui.add_space(theme_space());
        ui.label(RichText::new("Custom FastFlags (LIVE EDITING)").strong());
        egui::Frame::new()
            .fill(egui::Color32::from_rgb(64, 28, 28))
            .stroke(egui::Stroke::new(
                1.0_f32,
                egui::Color32::from_rgb(120, 52, 52),
            ))
            .corner_radius(4)
            .inner_margin(egui::Margin::same(7))
            .show(ui, |ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(239, 143, 143),
                    "Non-Roblox-allowed FastFlags are bannable. Use at your own risk.",
                );
            });
        let _ = CUSTOM_FLAG_WARNING;

        let mut enabled = settings.custom_fflags_enabled();
        if ui
            .checkbox(&mut enabled, "Enable custom FastFlags")
            .changed()
        {
            if enabled {
                match request_custom_flags_enabled(settings, true) {
                    Ok(()) => self.persist_fast_flag_toggle(settings, true),
                    Err(_) => {
                        self.risk = Some(RiskPrompt {
                            opened: std::time::Instant::now(),
                        })
                    }
                }
            } else {
                self.persist_fast_flag_toggle(settings, false);
            }
        }

        let flags = settings.custom_fflags();
        let count = flags.len();
        if settings.custom_fflags_enabled() {
            ui.colored_label(
                theme_success(),
                format!(
                    "Active — {count} of {count} saved custom FastFlag(s) will override Roblox ClientSettings."
                ),
            );
        } else {
            ui.label(
                RichText::new(format!(
                    "Inactive — {count} custom FastFlag(s) saved. Re-enable to restore all overrides."
                ))
                .weak(),
            );
        }

        ui.add(
            egui::TextEdit::singleline(&mut self.fastflag_search)
                .hint_text("Search custom FastFlags…")
                .desired_width(f32::INFINITY),
        );
        self.flag_table(ui, settings, &flags);
        self.flag_buttons(ui, settings);
        ui.add_space(theme_space());
    }

    fn persist_fast_flag_toggle(&mut self, settings: &mut Settings, enabled: bool) {
        match settings.set_custom_fflags_enabled(enabled) {
            Ok(()) => self.notify(
                false,
                if enabled {
                    "Custom FastFlags enabled."
                } else {
                    "Custom FastFlags disabled."
                },
            ),
            Err(error) => self.notify(true, format!("Could not save custom FastFlags: {error}")),
        }
    }

    fn flag_table(
        &mut self,
        ui: &mut egui::Ui,
        settings: &mut Settings,
        flags: &Map<String, Value>,
    ) {
        let needle = self.fastflag_search.trim().to_ascii_lowercase();
        let mut names: Vec<&String> = flags.keys().collect();
        names.sort_by_key(|name| name.to_ascii_lowercase());
        if !needle.is_empty() {
            names.retain(|name| {
                name.to_ascii_lowercase().contains(&needle)
                    || flag_text(flags.get(*name))
                        .to_ascii_lowercase()
                        .contains(&needle)
            });
        }
        if self.fastflag_sort == 1 {
            names.sort_by_key(|name| flag_text(flags.get(*name)).to_ascii_lowercase());
        }
        if !self.fastflag_ascending {
            names.reverse();
        }
        if flags.is_empty() {
            ui.label(RichText::new("No custom FastFlags yet. Use Add New… below.").weak());
            return;
        }
        if names.is_empty() {
            ui.label(RichText::new("No custom FastFlags match this search.").weak());
            return;
        }
        let mut sort_column = self.fastflag_sort;
        let mut ascending = self.fastflag_ascending;
        let mut widths = Vec::new();
        ui.horizontal(|ui| {
            widths = crate::theme::sortable_table_header(
                ui,
                "fastflag_columns",
                &["Name", "Value"],
                &[320.0, 320.0],
                &mut sort_column,
                &mut ascending,
            );
        });
        if sort_column != self.fastflag_sort || ascending != self.fastflag_ascending {
            self.fastflag_sort = sort_column;
            self.fastflag_ascending = ascending;
        }

        let mut edits = std::mem::take(&mut self.value_edits);
        let mut changed: Vec<(String, String)> = Vec::new();
        let mut selected: Option<String> = self.selected_flag.clone();
        egui::ScrollArea::vertical()
            .id_salt("fastflag_rows")
            .max_height(360.0)
            .auto_shrink([false, true])
            .show_rows(ui, FLAG_ROW_HEIGHT, names.len(), |ui, range| {
                for position in range {
                    let name = names[position].clone();
                    let value = flag_text(flags.get(&name));
                    let is_selected = selected.as_deref() == Some(name.as_str());
                    let response = crate::theme::table_row(
                        ui,
                        &widths,
                        position % 2 == 1,
                        is_selected,
                        |ui, widths| {
                            crate::theme::cell(ui, widths[0], |ui| {
                                let label = egui::Label::new(RichText::new(&name).monospace())
                                    .truncate()
                                    .sense(egui::Sense::click());
                                if ui.add(label).on_hover_text(&name).clicked() {
                                    selected = Some(name.clone());
                                }
                            });
                            crate::theme::cell(ui, widths[1], |ui| {
                                let buffer =
                                    edits.entry(name.clone()).or_insert_with(|| value.clone());
                                let edit = ui.add(
                                    egui::TextEdit::singleline(buffer)
                                        .desired_width(widths[1] - 8.0)
                                        .font(egui::TextStyle::Monospace),
                                );
                                if edit.lost_focus() || edit.changed() {
                                    changed.push((name.clone(), buffer.clone()));
                                }
                            });
                        },
                    );
                    response.on_hover_text(&name);
                }
            });
        self.value_edits = edits;
        self.selected_flag = selected;
        for (name, text) in changed {
            if flag_text(flags.get(&name)) == text {
                continue;
            }
            let mut next = flags.clone();
            next.insert(name.clone(), parse_flag_value(&text));
            match settings.set_custom_fflags(&Value::Object(next)) {
                Ok(()) => self.notify(false, format!("Saved {name}.")),
                Err(error) => self.notify(true, format!("Could not save {name}: {error}")),
            }
        }
    }

    fn flag_buttons(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(false, egui::Button::new("Browse FastFlags…"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            if ui.button("Add New…").clicked() {
                self.new_flag_open = !self.new_flag_open;
            }
            ui.menu_button("Folders", |ui| {
                for label in [
                    "Create FastFlag Folder from Selected…",
                    "Move Selected FastFlags to Folder…",
                    "Remove Selected FastFlags from Folder…",
                ] {
                    ui.add_enabled(false, egui::Button::new(label))
                        .on_disabled_hover_text(NOT_AVAILABLE);
                }
            });
            ui.menu_button("JSON", |ui| {
                if ui.button("Import from Text…").clicked() {
                    self.json_text = Some(String::new());
                    ui.close();
                }
                ui.add_enabled(false, egui::Button::new("Import from File…"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
                ui.separator();
                if ui.button("Copy to Clipboard").clicked() {
                    let text =
                        serde_json::to_string_pretty(&Value::Object(settings.custom_fflags()))
                            .unwrap_or_default();
                    ui.ctx().copy_text(text);
                    self.notify(false, "Copied the custom FastFlags to the clipboard.");
                    ui.close();
                }
                ui.add_enabled(false, egui::Button::new("Export as File…"))
                    .on_disabled_hover_text(NOT_AVAILABLE);
            });
            ui.add_enabled(false, egui::Button::new("Profiles…"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            ui.add_enabled(false, egui::Button::new("Custom Actions…"))
                .on_disabled_hover_text(NOT_AVAILABLE);
            let selected = self.selected_flag.clone();
            if ui
                .add_enabled(selected.is_some(), egui::Button::new("Delete Selected"))
                .on_disabled_hover_text("Click a FastFlag name first")
                .clicked()
            {
                if let Some(name) = selected {
                    let mut next = settings.custom_fflags();
                    next.remove(&name);
                    match settings.set_custom_fflags(&Value::Object(next)) {
                        Ok(()) => {
                            self.selected_flag = None;
                            self.notify(false, format!("Deleted {name}."));
                        }
                        Err(error) => {
                            self.notify(true, format!("Could not delete {name}: {error}"))
                        }
                    }
                }
            }
        });
        if self.new_flag_open {
            ui.horizontal_wrapped(|ui| {
                ui.label("Name:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_flag_name)
                        .desired_width(220.0)
                        .hint_text("FFlagExample"),
                );
                ui.label("Value:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_flag_value)
                        .desired_width(160.0)
                        .hint_text("true"),
                );
                if ui.button("Add").clicked() {
                    let name = self.new_flag_name.trim().to_owned();
                    if name.is_empty() {
                        self.notify(true, "A FastFlag needs a name.");
                    } else {
                        let mut next = settings.custom_fflags();
                        next.insert(name.clone(), parse_flag_value(&self.new_flag_value));
                        match settings.set_custom_fflags(&Value::Object(next)) {
                            Ok(()) => {
                                self.new_flag_name.clear();
                                self.new_flag_value.clear();
                                self.notify(false, format!("Added {name}."));
                            }
                            Err(error) => {
                                self.notify(true, format!("Could not add {name}: {error}"))
                            }
                        }
                    }
                }
            });
        }
        ui.label(
            RichText::new(
                "FastFlag folders, saved profiles and custom actions are not available in this build.",
            )
            .small()
            .weak(),
        );
    }

    fn skybox_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("skyboxes", true);
        section_header(ui, "Default Roblox Skyboxes", &mut expanded, None, "");
        self.set_expanded("skyboxes", expanded);
        if !expanded {
            return;
        }
        ui.add_enabled(false, egui::Button::new("Apply to All Sky Faces…"))
            .on_disabled_hover_text(NOT_AVAILABLE);
        for builtin in &SKYBOX_FACES {
            self.builtin_row(ui, builtin, dropped);
        }
        ui.add_space(theme_space());
        ui.label(RichText::new("Indoor Skybox").italics().weak());
        for builtin in &INDOOR_FACES {
            self.builtin_row(ui, builtin, dropped);
        }
    }

    fn texture_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("textures", true);
        section_header(ui, "Textures", &mut expanded, None, "");
        self.set_expanded("textures", expanded);
        if !expanded {
            return;
        }
        for builtin in &TEXTURES {
            self.builtin_row(ui, builtin, dropped);
        }
    }

    fn mesh_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("meshes", true);
        section_header(ui, "R6 Default Avatar Meshes", &mut expanded, None, "");
        self.set_expanded("meshes", expanded);
        if !expanded {
            return;
        }
        for builtin in &AVATAR_MESHES {
            self.builtin_row(ui, builtin, dropped);
        }
        ui.add_enabled(false, egui::Button::new("+ Add Head Variant"))
            .on_disabled_hover_text(NOT_AVAILABLE);
    }

    fn sound_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("sounds", true);
        section_header(ui, "Sounds", &mut expanded, None, "");
        self.set_expanded("sounds", expanded);
        if !expanded {
            return;
        }
        for builtin in &SOUNDS {
            self.builtin_row(ui, builtin, dropped);
        }
    }

    fn font_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("font", true);
        section_header(ui, "Custom Font", &mut expanded, None, "");
        self.set_expanded("font", expanded);
        if !expanded {
            return;
        }
        let entry = self.entry_for(CUSTOM_FONT_TARGET);
        self.entry_row(ui, "Custom Font", CUSTOM_FONT_TARGET, entry, None, dropped);
        ui.label(
            RichText::new("Custom fonts are applied by the Qt build; this port reports them.")
                .small()
                .weak(),
        );
    }

    fn profile_picture_section(&mut self, ui: &mut egui::Ui) {
        let mut expanded = self.expanded("pfp", false);
        section_header(ui, "Profile Pictures", &mut expanded, None, "");
        self.set_expanded("pfp", expanded);
        if !expanded {
            return;
        }
        ui.label(
            RichText::new(
                "Override other players' profile pictures with a local image. Downloading \
                 headshots and importing/exporting the list are not available in this build.",
            )
            .weak(),
        );
        ui.horizontal_wrapped(|ui| {
            for label in [
                "Add me",
                "+ Add row",
                "Remove Selected",
                "Browse local image…",
                "Export…",
                "Import…",
            ] {
                ui.add_enabled(false, egui::Button::new(label))
                    .on_disabled_hover_text(NOT_AVAILABLE);
            }
        });
        ui.label(RichText::new("No profile picture overrides.").weak());
    }

    fn custom_section(&mut self, ui: &mut egui::Ui, dropped: &mut Option<PathBuf>) {
        let mut expanded = self.expanded("custom", true);
        section_header(ui, "Custom Modifications", &mut expanded, None, "");
        self.set_expanded("custom", expanded);
        if !expanded {
            return;
        }
        if ui.button("+ Add Modification").clicked() {
            self.add_draft = Some(AddDraft {
                display_name: String::new(),
                target_path: String::new(),
                source: String::new(),
                error: None,
            });
        }
        let known: BTreeSet<String> = known_targets();
        let custom: Vec<Map<String, Value>> = self
            .entries
            .iter()
            .filter(|entry| !known.contains(&entry_target_path(entry).to_ascii_lowercase()))
            .cloned()
            .collect();
        if custom.is_empty() {
            ui.label(RichText::new("No custom modifications yet.").weak());
            return;
        }
        for entry in custom {
            let name = entry
                .get("display_name")
                .and_then(Value::as_str)
                .unwrap_or("Custom modification")
                .to_owned();
            let target = entry_target_path(&entry).to_owned();
            self.entry_row(ui, &name, &target, Some(entry), None, dropped);
        }
    }

    fn footer(&mut self, ui: &mut egui::Ui, action: &mut ModificationsAction) {
        let applied = self
            .entries
            .iter()
            .filter(|entry| entry.get("status").and_then(Value::as_str) == Some(STATUS_APPLIED))
            .count();
        let dirs = self
            .manager
            .as_ref()
            .map_or(0, |manager| manager.roblox_dirs().len());
        egui::TopBottomPanel::bottom("modifications_footer").show_inside(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{applied} modification(s) applied • {dirs} Roblox installation(s) detected"
                    ))
                    .weak(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Clear Cache…").clicked() {
                        *action = ModificationsAction::ClearCache;
                    }
                });
            });
            if dirs == 0 {
                ui.colored_label(
                    theme_error(),
                    "No Roblox installation was found, so modifications cannot be applied.",
                );
            }
            ui.add_space(4.0);
        });
    }

    // ------------------------------------------------------------------- rows

    fn builtin_row(
        &mut self,
        ui: &mut egui::Ui,
        builtin: &BuiltinModification,
        dropped: &mut Option<PathBuf>,
    ) {
        let entry = self.entry_for(builtin.target_path);
        self.entry_row(
            ui,
            builtin_label(builtin),
            builtin.target_path,
            entry,
            builtin.bundled,
            dropped,
        );
    }

    fn entry_row(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        target: &str,
        entry: Option<Map<String, Value>>,
        bundled: Option<&str>,
        dropped: &mut Option<PathBuf>,
    ) {
        let status = entry
            .as_ref()
            .and_then(|entry| entry.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("not_set");
        let source = entry
            .as_ref()
            .and_then(|entry| entry.get("source_value"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let id = entry.as_ref().map(|entry| entry_id(entry).to_owned());

        let mut apply_requested = false;
        let mut reset_requested = false;
        let mut delete_requested = false;
        let mut drop_here = false;

        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(4, 3))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(label).strong());
                    ui.label(RichText::new(status_label(status)).color(status_color(status)));
                    ui.add_space(theme_space());
                    ui.label(
                        RichText::new(format_timestamp_free(target))
                            .monospace()
                            .weak(),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    let source_text = if source.is_empty() {
                        bundled.map_or_else(
                            || "No file selected".to_owned(),
                            |bundled| format!("Bundled: {bundled}"),
                        )
                    } else {
                        source.clone()
                    };
                    let drop_response = ui
                        .add(
                            egui::Label::new(
                                RichText::new(format!("Source: {source_text}"))
                                    .small()
                                    .weak(),
                            )
                            .sense(egui::Sense::hover()),
                        )
                        .on_hover_text("Drop a replacement file here");
                    if dropped.is_some() && drop_response.hovered() {
                        drop_here = true;
                    }
                    ui.add_enabled(false, egui::Button::new("Browse..."))
                        .on_disabled_hover_text("Drop a file onto this row to choose a source");
                    let has_source = !source.is_empty() || bundled.is_some();
                    if ui
                        .add_enabled(has_source || id.is_some(), egui::Button::new("Apply"))
                        .on_disabled_hover_text("Drop a replacement file onto this row first")
                        .clicked()
                    {
                        apply_requested = true;
                    }
                    if ui
                        .add_enabled(status != "not_set", egui::Button::new("Reset"))
                        .on_hover_text("Restore the original Roblox file")
                        .clicked()
                    {
                        reset_requested = true;
                    }
                    if bundled.is_none() && id.is_some() && ui.button("Delete").clicked() {
                        delete_requested = true;
                    }
                    if let Some(message) = entry
                        .as_ref()
                        .and_then(|entry| entry.get("error_message"))
                        .and_then(Value::as_str)
                    {
                        if !message.is_empty() {
                            ui.colored_label(theme_error(), message);
                        }
                    }
                });
            });
        ui.add_space(2.0);

        if let Some(path) = dropped.take() {
            if drop_here || apply_requested {
                self.apply_source(target, label, Some(path.display().to_string()), bundled);
                return;
            }
            *dropped = Some(path);
        }
        if apply_requested {
            let source = if source.is_empty() {
                None
            } else {
                Some(source.clone())
            };
            self.apply_source(target, label, source, bundled);
        } else if reset_requested {
            self.reset_entry(id.as_deref());
        } else if delete_requested {
            self.delete_entry(id.as_deref());
        }
    }

    fn apply_source(
        &mut self,
        target: &str,
        display_name: &str,
        source: Option<String>,
        bundled: Option<&str>,
    ) {
        let Some(manager) = self.manager.as_mut() else {
            return;
        };
        if manager.roblox_dirs().is_empty() {
            self.notify(
                true,
                "No Roblox installation was found, so nothing can be applied.",
            );
            return;
        }
        let mut entry = new_entry(display_name, target, None, None);
        if let Some(path) = &source {
            entry.insert("source_type".to_owned(), json!("local_file"));
            entry.insert("source_value".to_owned(), json!(path));
        } else if let Some(bundled) = bundled {
            entry.insert("source_type".to_owned(), json!("bundled"));
            entry.insert("source_value".to_owned(), json!(bundled));
        }
        if entry.get("source_type").is_none() {
            self.notify(true, "Drop a replacement file onto this row first.");
            return;
        }
        match manager.add_entry(entry) {
            Ok(_id) => {
                self.dirty = true;
                self.notify(false, format!("Applied {display_name}."));
            }
            Err(error) => {
                self.dirty = true;
                self.notify(true, format!("Failed to apply {display_name}: {error}"));
            }
        }
    }

    fn reset_entry(&mut self, id: Option<&str>) {
        let Some(manager) = self.manager.as_mut() else {
            return;
        };
        let Some(id) = id else {
            return;
        };
        match manager.clear_entry(id) {
            Ok(_) => {
                self.dirty = true;
                self.notify(false, "Restored the original Roblox file.");
            }
            Err(error) => self.notify(true, format!("Could not restore the original: {error}")),
        }
    }

    fn delete_entry(&mut self, id: Option<&str>) {
        let Some(manager) = self.manager.as_mut() else {
            return;
        };
        let Some(id) = id else {
            return;
        };
        match manager.remove_entry(id) {
            Ok(_) => {
                self.dirty = true;
                self.notify(false, "Deleted the modification.");
            }
            Err(error) => self.notify(true, format!("Could not delete the modification: {error}")),
        }
    }

    // ------------------------------------------------------------------ windows

    fn risk_window(&mut self, ctx: &egui::Context, settings: &mut Settings) {
        let Some(prompt) = &self.risk else {
            return;
        };
        let remaining = prompt.remaining();
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
        let mut open = true;
        let mut accepted = false;
        let mut cancelled = false;
        egui::Window::new("Are you sure?")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.set_min_width(520.0);
                ui.colored_label(
                    egui::Color32::from_rgb(239, 143, 143),
                    RichText::new("Custom FastFlags can get your Roblox account banned.")
                        .strong()
                        .size(15.0),
                );
                ui.label(
                    "Roblox only permits a small allowlist of local FastFlags. This feature \
                     bypasses that restriction by modifying Roblox's remote ClientSettings \
                     response. Fleasion cannot determine whether a flag is safe, and the Fleasion \
                     contributors accept no liability for account moderation, data loss, crashes, \
                     or other consequences.\n\nOnly continue if you understand the risk and accept \
                     full responsibility.",
                );
                ui.add_space(theme_space());
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                    let label = if remaining > 0.0 {
                        format!("I accept the risk ({}s)", remaining.ceil() as u32)
                    } else {
                        "I accept the risk — enable custom FastFlags".to_owned()
                    };
                    if ui
                        .add_enabled(remaining <= 0.0, egui::Button::new(label))
                        .clicked()
                    {
                        accepted = true;
                    }
                });
            });
        if accepted {
            match accept_custom_flag_risk(settings) {
                Ok(()) => self.persist_fast_flag_toggle(settings, true),
                Err(error) => {
                    self.notify(true, format!("Could not record the confirmation: {error}"))
                }
            }
            self.risk = None;
        } else if cancelled || !open {
            self.risk = None;
        }
    }

    fn json_window(&mut self, ctx: &egui::Context, settings: &mut Settings) {
        let Some(text) = self.json_text.as_mut() else {
            return;
        };
        let mut open = true;
        let mut import = false;
        egui::Window::new("Import FastFlags from text")
            .collapsible(false)
            .resizable(true)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label("Paste a JSON object of FastFlag names and values.");
                ui.add(
                    egui::TextEdit::multiline(text)
                        .code_editor()
                        .desired_rows(12)
                        .desired_width(520.0),
                );
                if ui.button("Import").clicked() {
                    import = true;
                }
            });
        if import {
            match serde_json::from_str::<Value>(text) {
                Ok(Value::Object(object)) => {
                    let mut next = settings.custom_fflags();
                    for (key, value) in object {
                        next.insert(key, value);
                    }
                    match settings.set_custom_fflags(&Value::Object(next)) {
                        Ok(()) => self.notify(false, "Imported the FastFlags."),
                        Err(error) => {
                            self.notify(true, format!("Could not save FastFlags: {error}"))
                        }
                    }
                }
                Ok(_) => self.notify(true, "That JSON is not an object of FastFlags."),
                Err(error) => self.notify(true, format!("Could not parse the JSON: {error}")),
            }
            self.json_text = None;
        } else if !open {
            self.json_text = None;
        }
    }

    fn add_window(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.add_draft.take() else {
            return;
        };
        let mut open = true;
        let mut create = false;
        let mut cancel = false;
        egui::Window::new("Add Modification")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                egui::Grid::new("add_modification_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Display name:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.display_name)
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("Target path:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.target_path)
                                .desired_width(320.0)
                                .hint_text(r"content\..."),
                        );
                        ui.end_row();
                        ui.label("Source:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.source)
                                .desired_width(320.0)
                                .hint_text("/path/to/replacement"),
                        );
                        ui.end_row();
                    });
                if let Some(error) = &draft.error {
                    ui.colored_label(theme_error(), error);
                }
                ui.add_space(theme_space());
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() {
                        create = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if create {
            let display_name = draft.display_name.trim().to_owned();
            let target = draft.target_path.trim().to_owned();
            let source = draft.source.trim().to_owned();
            if display_name.is_empty() || target.is_empty() || source.is_empty() {
                draft.error =
                    Some("A display name, target path and source are all required.".to_owned());
                self.add_draft = Some(draft);
            } else {
                self.apply_source(&target, &display_name, Some(source), None);
            }
        } else if !cancel && open {
            self.add_draft = Some(draft);
        }
    }
}

/// Resource directories of every detected Roblox install.
#[cfg(target_os = "macos")]
fn roblox_resource_dirs() -> Vec<PathBuf> {
    fleasion_platform_macos::diagnostics::roblox_player_executable()
        .and_then(|executable| {
            executable
                .parent()
                .and_then(std::path::Path::parent)
                .map(|contents| contents.join("Resources"))
        })
        .filter(|resources| resources.is_dir())
        .map_or_else(Vec::new, |resources| vec![resources])
}

fn theme_error() -> egui::Color32 {
    crate::theme::ERROR
}

fn theme_success() -> egui::Color32 {
    crate::theme::SUCCESS
}

fn theme_space() -> f32 {
    crate::theme::SPACE
}

/// No Roblox detection outside the macOS build.
#[cfg(not(target_os = "macos"))]
fn roblox_resource_dirs() -> Vec<PathBuf> {
    Vec::new()
}

/// The file the user dropped on the window this frame, if any.
fn dropped_file(ui: &egui::Ui) -> Option<PathBuf> {
    ui.ctx().input(|input| {
        input
            .raw
            .dropped_files
            .iter()
            .find_map(|file| file.path.clone())
    })
}

pub(crate) fn section_header(
    ui: &mut egui::Ui,
    title: &str,
    expanded: &mut bool,
    toggle: Option<&mut bool>,
    toggle_label: &str,
) {
    egui::Frame::new()
        .fill(crate::theme::TABLE_HEADER)
        .stroke(egui::Stroke::new(1.0_f32, crate::theme::BORDER))
        .corner_radius(crate::theme::RADIUS)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let arrow = if *expanded { "\u{25BE}" } else { "\u{25B8}" };
                if ui
                    .add(
                        egui::Button::new(RichText::new(format!("{arrow} {title}")).strong())
                            .frame(false),
                    )
                    .clicked()
                {
                    *expanded = !*expanded;
                }
                if let Some(value) = toggle {
                    ui.add_space(theme_space());
                    ui.checkbox(value, toggle_label);
                }
            });
        });
    if *expanded {
        ui.add_space(2.0);
    }
}

/// English label of a built-in row (the Qt app's translated names).
fn builtin_label(builtin: &BuiltinModification) -> &'static str {
    match builtin.label_key {
        "modifications.builtin.avatar.head" => "Head",
        "modifications.builtin.avatar.left_arm" => "Left Arm",
        "modifications.builtin.avatar.left_leg" => "Left Leg",
        "modifications.builtin.avatar.right_arm" => "Right Arm",
        "modifications.builtin.avatar.right_leg" => "Right Leg",
        "modifications.builtin.avatar.torso" => "Torso",
        "modifications.builtin.indoor.back" => "Indoor — Back",
        "modifications.builtin.indoor.down" => "Indoor — Down",
        "modifications.builtin.indoor.front" => "Indoor — Front",
        "modifications.builtin.indoor.left" => "Indoor — Left",
        "modifications.builtin.indoor.right" => "Indoor — Right",
        "modifications.builtin.indoor.up" => "Indoor — Up",
        "modifications.builtin.sky.back" => "Sky — Back",
        "modifications.builtin.sky.down" => "Sky — Down",
        "modifications.builtin.sky.front" => "Sky — Front",
        "modifications.builtin.sky.left" => "Sky — Left",
        "modifications.builtin.sky.right" => "Sky — Right",
        "modifications.builtin.sky.up" => "Sky — Up",
        "modifications.builtin.sound.explosion" => "Explosion",
        "modifications.builtin.sound.falling" => "Falling",
        "modifications.builtin.sound.footsteps_plastic" => "Footsteps (Plastic)",
        "modifications.builtin.sound.get_up" => "Get Up",
        "modifications.builtin.sound.jump" => "Jump",
        "modifications.builtin.sound.jump_land" => "Jump Land",
        "modifications.builtin.sound.oof" => "Oof",
        "modifications.builtin.sound.ouch" => "Ouch",
        "modifications.builtin.sound.swim" => "Swim",
        "modifications.builtin.sound.volume_slider" => "Volume Slider",
        "modifications.builtin.sound.water_impact" => "Water Impact",
        "modifications.builtin.texture.cursor_arrow" => "Cursor — Arrow",
        "modifications.builtin.texture.cursor_ibeam" => "Cursor — IBeam",
        "modifications.builtin.texture.cursor_pointing" => "Cursor — Pointing",
        "modifications.builtin.texture.hq_studs_detail" => "High Quality Studs — Detail",
        "modifications.builtin.texture.hq_studs_diffuse" => "High Quality Studs — Diffuse",
        "modifications.builtin.texture.hq_studs_normal" => "High Quality Studs — Normal",
        "modifications.builtin.texture.low_quality_studs" => "Low Quality Studs",
        "modifications.builtin.texture.moon" => "Moon",
        "modifications.builtin.texture.shiftlock_cursor" => "Shiftlock Cursor",
        "modifications.builtin.texture.sun" => "Sun",
        other => other,
    }
}

/// Every target path a built-in row owns, plus the custom font.
fn known_targets() -> BTreeSet<String> {
    let mut targets: BTreeSet<String> = builtins::all()
        .into_iter()
        .map(|builtin| builtin.target_path.to_ascii_lowercase())
        .collect();
    targets.insert(CUSTOM_FONT_TARGET.to_ascii_lowercase());
    targets
}

fn status_label(status: &str) -> &'static str {
    match status {
        STATUS_APPLIED => "Applied",
        STATUS_ERROR => "Failed to apply",
        "pending" => "Applying...",
        "orphaned_stash" => "Ext. Modified",
        _ => "Not Set",
    }
}

fn status_color(status: &str) -> egui::Color32 {
    match status {
        STATUS_APPLIED => crate::theme::SUCCESS,
        STATUS_ERROR => crate::theme::ERROR,
        "pending" | "orphaned_stash" => crate::theme::WARNING,
        _ => crate::theme::MUTED,
    }
}

/// Built-in rows keep their Windows-style target path; show it readable.
fn format_timestamp_free(target: &str) -> String {
    target.replace('\\', "/")
}

fn flag_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

/// Turn typed text back into the JSON value Roblox expects.
fn parse_flag_value(text: &str) -> Value {
    let trimmed = text.trim();
    match trimmed {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => {
            if let Ok(number) = trimmed.parse::<i64>() {
                json!(number)
            } else if let Ok(number) = trimmed.parse::<f64>() {
                json!(number)
            } else {
                json!(text)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_values_keep_their_json_type() {
        assert_eq!(parse_flag_value("true"), Value::Bool(true));
        assert_eq!(parse_flag_value(" 12 "), json!(12));
        assert_eq!(parse_flag_value("1.5"), json!(1.5));
        assert_eq!(parse_flag_value("hello"), json!("hello"));
        assert_eq!(flag_text(Some(&json!(false))), "false");
        assert_eq!(flag_text(Some(&json!(3))), "3");
        assert_eq!(flag_text(None), "");
    }

    #[test]
    fn status_labels_match_the_qt_app() {
        assert_eq!(status_label(STATUS_APPLIED), "Applied");
        assert_eq!(status_label(STATUS_ERROR), "Failed to apply");
        assert_eq!(status_label("pending"), "Applying...");
        assert_eq!(status_label("orphaned_stash"), "Ext. Modified");
        assert_eq!(status_label("not_set"), "Not Set");
    }

    #[test]
    fn every_builtin_row_has_a_label_and_a_known_target() {
        let known = known_targets();
        for builtin in builtins::all() {
            let label = builtin_label(builtin);
            assert!(!label.is_empty(), "{} has no label", builtin.key);
            assert!(
                !label.starts_with("modifications."),
                "{} fell back to its translation key",
                builtin.key
            );
            assert!(known.contains(&builtin.target_path.to_ascii_lowercase()));
        }
        assert!(known.contains(&CUSTOM_FONT_TARGET.to_ascii_lowercase()));
    }
}
