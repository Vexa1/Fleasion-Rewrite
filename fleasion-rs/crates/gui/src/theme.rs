//! One dark theme for the dashboard.
//!
//! Every colour, spacing value and font size the UI uses comes from here, so a
//! tab cannot drift into its own palette. The dashboard was dark-only before
//! this module existed (egui's default dark visuals), so no light mode is added:
//! [`install`] sets a single dark style on the context.
//!
//! The fonts stay the ones bundled with egui (Ubuntu-Light proportional, Hack
//! monospace, Noto emoji): they are already shipped in the binary, render well
//! on macOS and need no file access at start-up. Only their sizes and the
//! spacing around them are set here.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, RichText, Stroke, TextStyle, Vec2,
};

/// Window background, the lowest surface.
pub const BACKGROUND: Color32 = Color32::from_rgb(18, 19, 23);
/// Panels that host content (top bars, log, page background).
pub const PANEL: Color32 = Color32::from_rgb(24, 26, 31);
/// Raised controls and cards.
pub const RAISED: Color32 = Color32::from_rgb(34, 37, 44);
/// Hairline around cards, inputs and inactive controls.
pub const BORDER: Color32 = Color32::from_rgb(48, 52, 60);
/// Primary body text.
pub const TEXT: Color32 = Color32::from_rgb(228, 231, 238);
/// Secondary text, help lines and disabled labels.
pub const MUTED: Color32 = Color32::from_rgb(168, 174, 186);
/// The single accent: launch, selection, links.
pub const ACCENT: Color32 = Color32::from_rgb(72, 132, 232);
/// Accent used behind text (selected tab).
pub const ACCENT_DIM: Color32 = Color32::from_rgb(52, 96, 168);
/// Success text.
pub const SUCCESS: Color32 = Color32::from_rgb(104, 199, 122);
/// Success background.
pub const SUCCESS_BG: Color32 = Color32::from_rgb(30, 58, 38);
/// Success text on [`SUCCESS_BG`].
pub const SUCCESS_TEXT: Color32 = Color32::from_rgb(126, 206, 146);
/// Warning text.
pub const WARNING: Color32 = Color32::from_rgb(226, 178, 79);
/// Warning background.
pub const WARNING_BG: Color32 = Color32::from_rgb(64, 54, 28);
/// Warning text on [`WARNING_BG`].
pub const WARNING_TEXT: Color32 = Color32::from_rgb(238, 194, 108);
/// Error text and strokes.
pub const ERROR: Color32 = Color32::from_rgb(235, 120, 120);
/// Error background.
pub const ERROR_BG: Color32 = Color32::from_rgb(64, 28, 28);
/// Error text on [`ERROR_BG`].
pub const ERROR_TEXT: Color32 = Color32::from_rgb(255, 205, 205);
/// Neutral pill background (stopped, unavailable).
pub const MUTED_BG: Color32 = Color32::from_rgb(52, 56, 63);
/// Neutral pill text.
pub const MUTED_TEXT: Color32 = Color32::from_rgb(198, 203, 212);
/// Fill of the Stop side of the Start/Stop toggle.
pub const DANGER_FILL: Color32 = Color32::from_rgb(92, 48, 48);
/// Fill of the Start side of the Start/Stop toggle.
pub const START_FILL: Color32 = Color32::from_rgb(40, 74, 50);
/// DEBUG log text.
pub const DEBUG_TEXT: Color32 = Color32::from_rgb(150, 150, 160);

/// Fill behind a table's header row, a step darker than the card.
pub const TABLE_HEADER: Color32 = Color32::from_rgb(28, 30, 36);
/// Fill of every second table row.
pub const TABLE_STRIPE: Color32 = Color32::from_rgb(40, 43, 51);
/// Narrowest a table column can be dragged.
pub const TABLE_MIN_COLUMN: f32 = 44.0;

/// Spacing grid, in points.
pub const SPACE: f32 = 8.0;
/// Corner radius of cards, buttons and pills.
pub const RADIUS: u8 = 6;

/// Font size of the window title.
pub const TITLE_SIZE: f32 = 20.0;
/// Font size of section headings.
pub const HEADING_SIZE: f32 = 16.0;
/// Font size of body text.
pub const BODY_SIZE: f32 = 13.0;
/// Font size of monospace text.
pub const MONO_SIZE: f32 = 12.0;

/// Install the theme on a context. Call once, before the first frame.
pub fn install(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(TITLE_SIZE, FontFamily::Proportional),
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
            FontId::new(BODY_SIZE - 2.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(MONO_SIZE, FontFamily::Monospace),
        ),
    ]
    .into();

    style.spacing.item_spacing = Vec2::new(SPACE, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.interact_size.y = 26.0;
    style.spacing.menu_margin = Margin::same(SPACE as i8);
    style.spacing.window_margin = Margin::same(SPACE as i8);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = PANEL;
    visuals.window_fill = RAISED;
    visuals.extreme_bg_color = BACKGROUND;
    visuals.faint_bg_color = Color32::from_rgb(28, 30, 36);
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT_DIM;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEXT);
    visuals.window_corner_radius = CornerRadius::same(RADIUS);
    visuals.menu_corner_radius = CornerRadius::same(RADIUS);

    for widget in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
        &mut visuals.widgets.noninteractive,
    ] {
        widget.corner_radius = CornerRadius::same(RADIUS);
        widget.bg_stroke = Stroke::new(1.0_f32, BORDER);
    }
    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.inactive.bg_fill = RAISED;
    visuals.widgets.inactive.weak_bg_fill = RAISED;
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 48, 57);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(44, 48, 57);
    visuals.widgets.active.bg_fill = ACCENT_DIM;
    visuals.widgets.active.weak_bg_fill = ACCENT_DIM;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, MUTED);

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
        .inner_margin(Margin::same(12))
        .corner_radius(RADIUS)
        .show(ui, add)
}

/// Heading plus a card holding the section's content.
pub fn section<R>(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    heading(ui, title);
    card(ui, add).inner
}

/// Accent button for the one main action of a view.
#[must_use]
pub fn primary_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).strong().color(Color32::WHITE))
        .fill(ACCENT)
        .corner_radius(RADIUS)
}

/// Neutral button for secondary actions.
#[must_use]
pub fn secondary_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(TEXT))
        .fill(RAISED)
        .corner_radius(RADIUS)
}

/// Red button for destructive actions.
#[must_use]
pub fn danger_button(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(ERROR_TEXT))
        .fill(ERROR_BG)
        .corner_radius(RADIUS)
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
