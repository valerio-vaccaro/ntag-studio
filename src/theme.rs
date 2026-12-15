//! Shared palette and graphical components.

use eframe::egui::*;

pub const BG: Color32 = Color32::from_rgb(16, 18, 24);
pub const SIDEBAR: Color32 = Color32::from_rgb(21, 24, 32);
pub const CARD: Color32 = Color32::from_rgb(27, 31, 41);
pub const FIELD: Color32 = Color32::from_rgb(17, 20, 27);
pub const BORDER: Color32 = Color32::from_rgb(46, 52, 67);
pub const TEXT: Color32 = Color32::from_rgb(228, 232, 241);
pub const MUTED: Color32 = Color32::from_rgb(149, 158, 178);
pub const ACCENT: Color32 = Color32::from_rgb(72, 207, 173);
pub const OK: Color32 = Color32::from_rgb(94, 214, 130);
pub const WARN: Color32 = Color32::from_rgb(242, 184, 84);
pub const DANGER: Color32 = Color32::from_rgb(242, 108, 108);
pub const INFO: Color32 = Color32::from_rgb(112, 172, 250);

pub fn apply(ctx: &Context) {
    ctx.set_theme(Theme::Dark);
    let mut v = Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = FIELD;
    v.override_text_color = None;
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    let w = &mut v.widgets;
    for (state, fill, border) in [
        (&mut w.noninteractive, CARD, BORDER),
        (&mut w.inactive, Color32::from_rgb(41, 47, 61), BORDER),
        (
            &mut w.hovered,
            Color32::from_rgb(52, 60, 77),
            ACCENT.gamma_multiply(0.6),
        ),
        (&mut w.active, Color32::from_rgb(60, 69, 88), ACCENT),
        (&mut w.open, Color32::from_rgb(45, 52, 67), BORDER),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0, border);
        state.fg_stroke = Stroke::new(1.0, TEXT);
        state.corner_radius = CornerRadius::same(8);
        state.expansion = 0.0;
    }
    // Background of check boxes and selectors: lighter than the card.
    v.widgets.inactive.bg_fill = Color32::from_rgb(72, 81, 103);
    v.widgets.hovered.bg_fill = Color32::from_rgb(90, 101, 127);
    ctx.set_visuals_of(Theme::Dark, v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.button_padding = vec2(12.0, 7.0);
        s.spacing.interact_size.y = 30.0;
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(12.0)),
            (TextStyle::Body, FontId::proportional(14.5)),
            (TextStyle::Button, FontId::proportional(14.5)),
            (TextStyle::Heading, FontId::proportional(24.0)),
            (TextStyle::Monospace, FontId::monospace(13.5)),
        ]
        .into();
    });
}

pub fn card<R>(ui: &mut Ui, title: &str, body: impl FnOnce(&mut Ui) -> R) -> R {
    let r = Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(12)
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title).size(16.0).strong());
                ui.add_space(2.0);
            }
            body(ui)
        });
    ui.add_space(4.0);
    r.inner
}

pub fn pill(ui: &mut Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(color.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(20)
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| ui.label(RichText::new(text).small().color(color)));
}

pub fn banner(ui: &mut Ui, color: Color32, body: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(10)
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui)
        });
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).small().color(MUTED)
}

pub fn filled(text: &str, color: Color32) -> Button<'_> {
    Button::new(RichText::new(text).strong().color(BG))
        .fill(color)
        .stroke(Stroke::NONE)
        .min_size(vec2(0.0, 36.0))
}

/// Coloured indicator (drawn: the font does not have the glyph).
pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}
