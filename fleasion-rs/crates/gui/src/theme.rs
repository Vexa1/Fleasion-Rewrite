//! One dark theme for the dashboard.
//!
//! Every colour, spacing value and font size the UI uses comes from here, so a
//! tab cannot drift into its own palette. The dashboard is dark only: [`install`]
//! sets a single dark style on the context.
//!
//! The palette and metrics are Fleasion's own dark theme from the Qt build
//! (`appearance/catalog.py`, `Palette(name="Dark")`), so both front ends are the
//! same greys: `window` is the page, `base` the recessed surface of inputs and
//! lists, `section` the fill of group boxes and `section_border` their hairline.
//! Qt fills buttons with the window colour and draws the plate itself; egui has
//! no style engine, so [`BUTTON_FILL`] is the plate Fusion's `Light` role would
//! blend for a raised button.
//!
//! The fonts stay the ones bundled with egui (Ubuntu-Light proportional, Hack
//! monospace, Noto emoji): they are already shipped in the binary, render well
//! on macOS and need no file access at start-up. Only their sizes and the
//! spacing around them are set here.
//!
//! Text is never clipped at the 860x560 minimum window: panels size to their
//! content, long labels wrap, table cells truncate inside a horizontal scroll
//! area, and the tab strip moves its summary to a second line when it would
//! otherwise run past the edge.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, RichText, Stroke, TextStyle, Vec2,
};

/// Window background (`palette(window)`), the page behind every tab.
pub const BACKGROUND: Color32 = Color32::from_rgb(0x32, 0x32, 0x32);
/// Recessed surface of inputs, lists and tables (`palette(base)`).
pub const PANEL: Color32 = Color32::from_rgb(0x24, 0x24, 0x24);
/// Fill of group boxes and section cards (`palette(alternate-base)` family).
pub const RAISED: Color32 = Color32::from_rgb(0x27, 0x27, 0x27);
/// Plate of a push button and of a raised chip.
pub const BUTTON_FILL: Color32 = Color32::from_rgb(0x3a, 0x3a, 0x3a);
/// Hovered plate of a push button.
pub const BUTTON_HOVER: Color32 = Color32::from_rgb(0x45, 0x45, 0x45);
/// Hairline around group boxes, inputs and inactive controls.
pub const BORDER: Color32 = Color32::from_rgb(0x3a, 0x3a, 0x3a);
/// Primary body text (`palette(window-text)`).
pub const TEXT: Color32 = Color32::from_rgb(0xf0, 0xf0, 0xf0);
/// Secondary text: help lines and the unfocused tab labels.
pub const MUTED: Color32 = Color32::from_rgb(0xb4, 0xb4, 0xb4);
/// Text of a disabled control (`palette(disabled, window-text)`).
pub const DISABLED_TEXT: Color32 = Color32::from_rgb(0x82, 0x82, 0x82);
/// The single accent: launch, selection, links (`palette(highlight)`).
pub const ACCENT: Color32 = Color32::from_rgb(0x30, 0x8c, 0xc6);
/// Accent blended toward the window, for fills that carry text.
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x2c, 0x68, 0x8d);
/// Success text.
pub const SUCCESS: Color32 = Color32::from_rgb(0x68, 0xc7, 0x7a);
/// Success background.
pub const SUCCESS_BG: Color32 = Color32::from_rgb(0x1e, 0x3a, 0x26);
/// Success text on [`SUCCESS_BG`].
pub const SUCCESS_TEXT: Color32 = Color32::from_rgb(0x7e, 0xce, 0x92);
/// Warning text.
pub const WARNING: Color32 = Color32::from_rgb(0xe2, 0xb2, 0x4f);
/// Warning background.
pub const WARNING_BG: Color32 = Color32::from_rgb(0x40, 0x36, 0x1c);
/// Warning text on [`WARNING_BG`].
pub const WARNING_TEXT: Color32 = Color32::from_rgb(0xee, 0xc2, 0x6c);
/// Error text and strokes.
pub const ERROR: Color32 = Color32::from_rgb(0xeb, 0x78, 0x78);
/// Error background.
pub const ERROR_BG: Color32 = Color32::from_rgb(0x40, 0x1c, 0x1c);
/// Error text on [`ERROR_BG`].
pub const ERROR_TEXT: Color32 = Color32::from_rgb(0xff, 0xcd, 0xcd);
/// Neutral pill background (`palette(alternate-base)`).
pub const MUTED_BG: Color32 = Color32::from_rgb(0x35, 0x35, 0x35);
/// Neutral pill text.
pub const MUTED_TEXT: Color32 = Color32::from_rgb(0xc6, 0xc6, 0xc6);
/// Fill of the Stop side of the Start/Stop toggle.
pub const DANGER_FILL: Color32 = Color32::from_rgb(0x5c, 0x30, 0x30);
/// Fill of the Start side of the Start/Stop toggle.
pub const START_FILL: Color32 = Color32::from_rgb(0x28, 0x4a, 0x32);
/// DEBUG log text.
pub const DEBUG_TEXT: Color32 = Color32::from_rgb(0x96, 0x96, 0x9c);

/// Fill behind a table's header row, `palette(midlight)`.
pub const TABLE_HEADER: Color32 = Color32::from_rgb(0x2a, 0x2a, 0x2a);
/// Fill of every second table row, `palette(alternate-base)`.
pub const TABLE_STRIPE: Color32 = Color32::from_rgb(0x35, 0x35, 0x35);
/// Narrowest a table column can be dragged.
pub const TABLE_MIN_COLUMN: f32 = 44.0;

/// Spacing grid, in points: Qt's default layout spacing is 6.
pub const SPACE: f32 = 8.0;
/// Corner radius of cards, inputs and pills.
pub const RADIUS: u8 = 6;
/// Corner radius of a push button, as Fusion rounds it.
pub const BUTTON_RADIUS: u8 = 4;

/// Font size of the window title (Qt's 10.5pt bold title).
pub const TITLE_SIZE: f32 = 17.0;
/// Font size of section headings.
pub const HEADING_SIZE: f32 = 15.0;
/// Font size of body text (Qt's 9pt control font at 96 dpi).
pub const BODY_SIZE: f32 = 13.0;
/// Font size of the small print under a heading.
pub const SMALL_SIZE: f32 = 11.0;
/// Font size of monospace text (the log).
pub const MONO_SIZE: f32 = 12.0;

/// Install the theme on a context. Call once, before the first frame.
pub fn install(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(HEADING_SIZE, FontFamily::Proportional),
        ),
        (
            TextStyle::Body,
            FontId::new(BODY_SIZE, FontFamily::Proportional),
        ),
        (
            TextStyle::Button,
            FontId::new(BODY_SIZE, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(SMALL_SIZE, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(MONO_SIZE, FontFamily::Monospace),
        ),
    ]
    .into();

    // Qt lays controls out on a 6pt grid with 11x4 button padding and 22pt rows.
    style.spacing.item_spacing = Vec2::new(6.0, 6.0);
    style.spacing.button_padding = Vec2::new(11.0, 4.0);
    style.spacing.interact_size.y = 22.0;
    style.spacing.menu_margin = Margin::same(4);
    style.spacing.window_margin = Margin::same(8);
    style.spacing.indent = 14.0;
    style.spacing.scroll.bar_width = 10.0;
    style.spacing.scroll.floating = false;

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BACKGROUND;
    visuals.window_fill = RAISED;
    visuals.extreme_bg_color = PANEL;
    visuals.faint_bg_color = TABLE_STRIPE;
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEXT);
    visuals.window_corner_radius = CornerRadius::same(RADIUS);
    visuals.menu_corner_radius = CornerRadius::same(BUTTON_RADIUS);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.window_shadow = egui::epaint::Shadow::NONE;
    visuals.popup_shadow = egui::epaint::Shadow::NONE;

    for widget in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
        &mut visuals.widgets.noninteractive,
    ] {
        widget.corner_radius = CornerRadius::same(BUTTON_RADIUS);
    }
    visuals.widgets.noninteractive.bg_fill = RAISED;
    visuals.widgets.noninteractive.weak_bg_fill = RAISED;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.inactive.bg_fill = BUTTON_FILL;
    visuals.widgets.inactive.weak_bg_fill = BUTTON_FILL;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.hovered.bg_fill = BUTTON_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BUTTON_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.active.bg_fill = ACCENT_DIM;
    visuals.widgets.active.weak_bg_fill = ACCENT_DIM;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.open.bg_fill = BUTTON_FILL;
    visuals.widgets.open.weak_bg_fill = BUTTON_FILL;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, BORDER);

    style.visuals = visuals;
    ctx.set_style(style);
}

/// Section heading with a thin separator under it.
pub fn heading(ui: &mut egui::Ui, text: &str) {
    ui.add_space(SPACE);
    ui.label(RichText::new(text).size(HEADING_SIZE).strong());
    ui.add(egui::Separator::default().spacing(4.0));
}

/// A rounded, padded card that groups related controls.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    egui::Frame::new()
        .fill(RAISED)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .inner_margin(Margin::same(10))
        .corner_radius(RADIUS)
        .show(ui, add)
}

/// Heading plus a card holding the section's content.
pub fn section<R>(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    heading(ui, title);
    card(ui, add).inner
}

/// Accent button for the one main action of a view.
pub fn primary_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).strong().color(Color32::WHITE))
        .fill(ACCENT)
        .corner_radius(BUTTON_RADIUS)
}

/// Neutral button for secondary actions.
pub fn secondary_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(TEXT))
        .fill(BUTTON_FILL)
        .corner_radius(BUTTON_RADIUS)
}

/// Red button for destructive actions.
pub fn danger_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(ERROR_TEXT))
        .fill(ERROR_BG)
        .corner_radius(BUTTON_RADIUS)
}

/// Soft colour for a log component tag.
#[must_use]
pub fn component_color(component: fleasion_core::logging::Component) -> Color32 {
    use fleasion_core::logging::Component;
    match component {
        Component::App => Color32::from_rgb(168, 174, 186),
        Component::Launch => Color32::from_rgb(140, 180, 230),
        Component::Proxy => Color32::from_rgb(130, 200, 180),
        Component::Tls => Color32::from_rgb(190, 165, 230),
        Component::Cert => Color32::from_rgb(225, 190, 140),
        Component::Keychain => Color32::from_rgb(200, 180, 140),
        Component::Fflag => Color32::from_rgb(225, 170, 205),
        Component::Scraper => Color32::from_rgb(150, 200, 225),
        Component::Helper => Color32::from_rgb(190, 190, 150),
    }
}

/// A muted message in a card where a list or table is empty.
pub fn empty_state(ui: &mut egui::Ui, message: &str) {
    egui::Frame::new()
        .fill(TABLE_HEADER)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(RADIUS)
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.label(RichText::new(message).weak());
        });
}

/// A file-system path on one line.
///
/// Paths are as long as the user's install is deep, so a path label truncates
/// at the width it is given and shows itself in full on hover. Without this a
/// single long directory widened the page past the window at the 860 px
/// minimum and the right of the page was clipped away.
pub fn path_label(ui: &mut egui::Ui, path: &str) {
    ui.add(egui::Label::new(path).truncate())
        .on_hover_text(path);
}

/// Draw a table header row and return the column widths it uses.
///
/// Widths are remembered per `id_salt`, so dragging a separator between two
/// header cells persists for the session; each drag trades width between the
/// column on its left and the column on its right. Wrap the header and its
/// rows in a horizontal [`egui::ScrollArea`] so wide tables never clip at the
/// minimum window size.
pub fn table_header(
    ui: &mut egui::Ui,
    id_salt: &str,
    headers: &[&str],
    defaults: &[f32],
) -> Vec<f32> {
    let id = ui.id().with(id_salt);
    let mut widths: Vec<f32> = ui.data_mut(|data| {
        let widths = data.get_temp_mut_or_insert_with(id, || defaults.to_vec());
        widths.clone()
    });
    if widths.len() != headers.len() {
        widths = defaults.to_vec();
    }
    egui::Frame::new()
        .fill(TABLE_HEADER)
        .corner_radius(RADIUS)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (index, header) in headers.iter().enumerate() {
                    let width = widths[index];
                    ui.allocate_ui_with_layout(
                        Vec2::new(width, ui.spacing().interact_size.y),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.add(egui::Label::new(RichText::new(*header).strong()).truncate());
                        },
                    );
                    if index + 1 < headers.len() {
                        let handle = ui.allocate_response(
                            Vec2::new(6.0, ui.spacing().interact_size.y),
                            egui::Sense::drag(),
                        );
                        ui.painter().vline(
                            handle.rect.center().x,
                            handle.rect.y_range(),
                            Stroke::new(1.0_f32, BORDER),
                        );
                        if handle.hovered() || handle.dragged() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        }
                        if handle.dragged() {
                            let delta = ui.input(|input| input.pointer.delta().x);
                            widths[index] = (widths[index] + delta).max(TABLE_MIN_COLUMN);
                            widths[index + 1] = (widths[index + 1] - delta).max(TABLE_MIN_COLUMN);
                        }
                    }
                }
            });
        });
    ui.data_mut(|data| data.insert_temp(id, widths.clone()));
    widths
}

/// Like [`table_header`], but every label sorts the table when clicked.
///
/// The active column shows an arrow; clicking a different column starts
/// ascending. Widths are remembered and dragged exactly like [`table_header`].
pub fn sortable_table_header(
    ui: &mut egui::Ui,
    id_salt: &str,
    headers: &[&str],
    defaults: &[f32],
    sort_column: &mut usize,
    sort_ascending: &mut bool,
) -> Vec<f32> {
    let id = ui.id().with(id_salt);
    let mut widths: Vec<f32> = ui.data_mut(|data| {
        let widths = data.get_temp_mut_or_insert_with(id, || defaults.to_vec());
        widths.clone()
    });
    if widths.len() != headers.len() {
        widths = defaults.to_vec();
    }
    egui::Frame::new()
        .fill(TABLE_HEADER)
        .corner_radius(RADIUS)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (index, header) in headers.iter().enumerate() {
                    let width = widths[index];
                    let mut clicked = false;
                    ui.allocate_ui_with_layout(
                        Vec2::new(width, ui.spacing().interact_size.y),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let text = if index == *sort_column {
                                if *sort_ascending {
                                    format!("{header} \u{25B2}")
                                } else {
                                    format!("{header} \u{25BC}")
                                }
                            } else {
                                (*header).to_owned()
                            };
                            let label = egui::Label::new(RichText::new(text).strong())
                                .truncate()
                                .sense(egui::Sense::click());
                            if ui.add(label).on_hover_text("Sort by this column").clicked() {
                                clicked = true;
                            }
                        },
                    );
                    if clicked {
                        if index == *sort_column {
                            *sort_ascending = !*sort_ascending;
                        } else {
                            *sort_column = index;
                            *sort_ascending = true;
                        }
                    }
                    if index + 1 < headers.len() {
                        let handle = ui.allocate_response(
                            Vec2::new(6.0, ui.spacing().interact_size.y),
                            egui::Sense::drag(),
                        );
                        ui.painter().vline(
                            handle.rect.center().x,
                            handle.rect.y_range(),
                            Stroke::new(1.0_f32, BORDER),
                        );
                        if handle.hovered() || handle.dragged() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        }
                        if handle.dragged() {
                            let delta = ui.input(|input| input.pointer.delta().x);
                            widths[index] = (widths[index] + delta).max(TABLE_MIN_COLUMN);
                            widths[index + 1] = (widths[index + 1] - delta).max(TABLE_MIN_COLUMN);
                        }
                    }
                }
            });
        });
    ui.data_mut(|data| data.insert_temp(id, widths.clone()));
    widths
}

/// One table row with zebra striping and an optional selected fill.
///
/// Returns the row's response so a caller can make the whole row clickable.
pub fn table_row(
    ui: &mut egui::Ui,
    widths: &[f32],
    striped: bool,
    selected: bool,
    add: impl FnOnce(&mut egui::Ui, &[f32]),
) -> egui::Response {
    let fill = if selected {
        ACCENT_DIM
    } else if striped {
        TABLE_STRIPE
    } else {
        Color32::TRANSPARENT
    };
    let response = egui::Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                add(ui, widths);
            });
        })
        .response;
    response.interact(egui::Sense::click())
}

/// One fixed-width, vertically centred table cell.
pub fn cell(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, ui.spacing().interact_size.y),
        egui::Layout::left_to_right(egui::Align::Center),
        add,
    );
}

/// A fixed-width cell that is allowed to grow taller than one line.
pub fn cell_wrapped(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 0.0),
        egui::Layout::top_down(egui::Align::Min),
        add,
    );
}

/// A pill with a coloured background, used for states.
pub fn pill<R>(
    ui: &mut egui::Ui,
    fill: Color32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(RADIUS)
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, add)
}
