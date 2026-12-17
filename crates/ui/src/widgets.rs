//! Custom-drawn controls that give TrustAV its own quiet, native-looking
//! character instead of default egui widgets.

use egui::{
    Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Galley, Layout, Margin, Rect,
    Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2,
};
use std::sync::Arc;

use crate::icons::glyph;
use crate::theme::{self, Palette};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
    DangerGhost,
}

pub fn icon(ui: &mut Ui, name: &str, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter()
        .text(rect.center(), Align2::CENTER_CENTER, glyph(name).to_string(), theme::font_icon(size), color);
    resp
}

fn layout_text(ui: &Ui, text: &str, font: FontId, color: Color32) -> Arc<Galley> {
    ui.fonts(|f| f.layout_no_wrap(text.to_string(), font, color))
}

/// Custom button with optional leading icon. Height 34, radius 8, 4px grid.
pub fn button(ui: &mut Ui, p: &Palette, label: &str, icon_name: Option<&str>, kind: BtnKind, enabled: bool) -> Response {
    let text_color = match kind {
        BtnKind::Primary => p.primary_text,
        BtnKind::Secondary => p.text,
        BtnKind::Ghost => p.text_secondary,
        BtnKind::Danger => {
            if p.dark {
                Color32::from_rgb(0x1B, 0x10, 0x12)
            } else {
                Color32::WHITE
            }
        }
        BtnKind::DangerGhost => p.danger,
    };
    let color = if enabled { text_color } else { p.text_muted };
    let galley = layout_text(ui, label, theme::font_medium(14.0), color);
    let icon_w = if icon_name.is_some() { 18.0 + 8.0 } else { 0.0 };
    let h = 34.0;
    let pad_x = match kind {
        BtnKind::Ghost => 10.0,
        _ => 14.0,
    };
    let w = (pad_x * 2.0 + icon_w + galley.size().x).max(34.0).ceil();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), if enabled { Sense::click() } else { Sense::hover() });
    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();

    let (bg, stroke) = match kind {
        BtnKind::Primary => (
            if !enabled {
                p.border
            } else if pressed {
                p.primary_hover
            } else if hovered {
                p.primary_hover
            } else {
                p.primary_bg
            },
            Stroke::NONE,
        ),
        BtnKind::Secondary => (
            if !enabled {
                p.surface_alt
            } else if hovered {
                p.hover
            } else {
                p.surface
            },
            Stroke::new(1.0, if hovered && enabled { p.border_strong } else { p.border }),
        ),
        BtnKind::Ghost => (
            if hovered {
                p.hover
            } else {
                Color32::TRANSPARENT
            },
            Stroke::NONE,
        ),
        BtnKind::Danger => (
            if !enabled {
                p.border
            } else if hovered || pressed {
                if p.dark {
                    Color32::from_rgb(0xF0, 0x8E, 0x8E)
                } else {
                    Color32::from_rgb(0x98, 0x2C, 0x2C)
                }
            } else {
                p.danger
            },
            Stroke::NONE,
        ),
        BtnKind::DangerGhost => (
            if hovered {
                p.danger_bg
            } else {
                Color32::TRANSPARENT
            },
            Stroke::new(1.0, if hovered { p.danger } else { p.border }),
        ),
    };

    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(theme::CONTROL_RADIUS), bg);
    if stroke != Stroke::NONE {
        painter.rect_stroke(rect, CornerRadius::same(theme::CONTROL_RADIUS), stroke, StrokeKind::Inside);
    }
    let content_w = icon_w + galley.size().x;
    let mut x = rect.center().x - content_w / 2.0;
    if let Some(name) = icon_name {
        let icon_rect = Rect::from_min_size(egui::pos2(x, rect.center().y - 9.0), Vec2::splat(18.0));
        painter.text(icon_rect.center(), Align2::CENTER_CENTER, glyph(name).to_string(), theme::font_icon(18.0), color);
        x += 18.0 + 8.0;
    }
    painter.galley(egui::pos2(x, rect.center().y - galley.size().y / 2.0), galley, color);
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn icon_button(ui: &mut Ui, p: &Palette, name: &str, tooltip: &str, enabled: bool) -> Response {
    let size = 32.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), if enabled { Sense::click() } else { Sense::hover() });
    let hovered = enabled && resp.hovered();
    if hovered {
        ui.painter().rect_filled(rect, CornerRadius::same(theme::CONTROL_RADIUS), p.hover);
    }
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph(name).to_string(),
        theme::font_icon(18.0),
        if enabled { p.text_secondary } else { p.text_muted },
    );
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text(tooltip)
    } else {
        resp
    }
}

/// Compact switch, 40x22.
pub fn toggle(ui: &mut Ui, p: &Palette, value: &mut bool) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(40.0, 22.0), Sense::click());
    if resp.clicked() {
        *value = !*value;
        resp.mark_changed();
    }
    let t = if *value { 1.0 } else { 0.0 };
    let track = if *value {
        p.accent
    } else if p.dark {
        p.surface_alt
    } else {
        Color32::from_rgb(0xD3, 0xD9, 0xE1)
    };
    let tr = CornerRadius::same(11);
    ui.painter().rect_filled(rect, tr, track);
    if !*value {
        ui.painter().rect_stroke(rect, tr, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
    }
    let knob_x = rect.left() + 11.0 + (rect.width() - 22.0) * t;
    let knob = egui::pos2(knob_x, rect.center().y);
    ui.painter().circle_filled(knob, 8.0, if *value { Color32::WHITE } else if p.dark { p.text_secondary } else { Color32::WHITE });
    if !*value {
        ui.painter().circle_stroke(knob, 8.0, Stroke::new(1.0, p.border_strong));
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Custom checkbox with 18px box.
pub fn checkbox(ui: &mut Ui, p: &Palette, value: &mut bool, label: &str) -> Response {
    let galley = layout_text(ui, label, theme::font_regular(14.0), p.text);
    let h = 24.0;
    let w = 18.0 + 8.0 + galley.size().x;
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    if resp.clicked() {
        *value = !*value;
        resp.mark_changed();
    }
    let box_rect = Rect::from_center_size(egui::pos2(rect.left() + 9.0, rect.center().y), Vec2::splat(18.0));
    let cr = CornerRadius::same(4);
    if *value {
        ui.painter().rect_filled(box_rect, cr, p.accent);
        ui.painter().text(
            box_rect.center(),
            Align2::CENTER_CENTER,
            glyph("check").to_string(),
            theme::font_icon(13.0),
            if p.dark { Color32::from_rgb(0x0D, 0x14, 0x22) } else { Color32::WHITE },
        );
    } else {
        ui.painter().rect_filled(box_rect, cr, p.input_bg);
        ui.painter().rect_stroke(box_rect, cr, Stroke::new(1.0, if resp.hovered() { p.border_strong } else { p.border_strong }), StrokeKind::Inside);
    }
    ui.painter().galley(egui::pos2(rect.left() + 18.0 + 8.0, rect.center().y - galley.size().y / 2.0), galley, p.text);
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Card frame: surface fill, hairline border, 12px radius, 20px padding.
pub fn card(p: &Palette) -> Frame {
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
        .inner_margin(Margin::same(20))
}

pub fn card_compact(p: &Palette) -> Frame {
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
        .inner_margin(Margin::symmetric(16, 14))
}

/// Small quiet status badge (not a pill).
pub fn badge(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, icon_name: Option<&str>) -> Response {
    let galley = layout_text(ui, text, theme::font_medium(12.0), fg);
    let icon_w = if icon_name.is_some() { 14.0 + 5.0 } else { 0.0 };
    let w = galley.size().x + icon_w + 16.0;
    let h = 24.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let cr = CornerRadius::same(6);
    ui.painter().rect_filled(rect, cr, bg);
    let mut x = rect.left() + 8.0;
    if let Some(name) = icon_name {
        let r = Rect::from_min_size(egui::pos2(x, rect.center().y - 7.0), Vec2::splat(14.0));
        ui.painter().text(r.center(), Align2::CENTER_CENTER, glyph(name).to_string(), theme::font_icon(14.0), fg);
        x += 14.0 + 5.0;
    }
    ui.painter().galley(egui::pos2(x, rect.center().y - galley.size().y / 2.0), galley, fg);
    resp
}

/// Thin progress bar, height 6.
pub fn progress_bar(ui: &mut Ui, p: &Palette, fraction: f32, color: Color32) -> Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 6.0), Sense::hover());
    let cr = CornerRadius::same(3);
    ui.painter().rect_filled(rect, cr, if p.dark { p.surface_alt } else { Color32::from_rgb(0xE1, 0xE6, 0xEC) });
    let f = fraction.clamp(0.0, 1.0);
    if f > 0.001 {
        let filled = Rect::from_min_size(rect.min, Vec2::new((rect.width() * f).max(6.0), rect.height()));
        ui.painter().rect_filled(filled, cr, color);
    }
    resp
}

/// TrustAV's signature five-step confidence scale. Zones: steps 1–2 journal
/// (low), step 3 decision (medium), steps 4–5 quarantine (high).
pub fn confidence_scale(ui: &mut Ui, p: &Palette, confidence: u8) {
    let seg_w = 22.0;
    let gap = 4.0;
    let h = 5.0;
    let total_w = seg_w * 5.0 + gap * 4.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, h), Sense::hover());
    let conf = confidence.min(5) as usize;
    let zone_colors = [
        p.text_muted,
        p.text_muted,
        if p.dark { Color32::from_rgb(0xB4, 0xB0, 0xA2) } else { Color32::from_rgb(0x8A, 0x92, 0x9C) },
        p.warning,
        p.danger,
    ];
    // Steps 4-5 are both in the high-confidence zone; use warning for 4 and danger for 5.
    let colors = [p.text_muted, p.text_muted, p.text_secondary, p.warning, p.danger];
    let _ = zone_colors;
    for i in 0..5 {
        let r = Rect::from_min_size(
            egui::pos2(rect.left() + i as f32 * (seg_w + gap), rect.top()),
            Vec2::new(seg_w, h),
        );
        let active = i < conf;
        let color = if active {
            colors[i]
        } else if p.dark {
            p.border
        } else {
            Color32::from_rgb(0xDD, 0xE2, 0xE8)
        };
        ui.painter().rect_filled(r, CornerRadius::same(2), color);
    }
}

/// Inline notice box. Returns the response of an optional action button.
pub fn notice_box(
    ui: &mut Ui,
    p: &Palette,
    kind: NoticeKind,
    title: &str,
    text: &str,
    action: Option<(&str, &str)>,
) -> Option<Response> {
    let (fg, bg, icon_name) = match kind {
        NoticeKind::Info => (p.text_secondary, p.surface_alt, "info"),
        NoticeKind::Success => (p.success, p.success_bg, "circle-check"),
        NoticeKind::Warning => (p.warning, p.warning_bg, "triangle-alert"),
        NoticeKind::Danger => (p.danger, p.danger_bg, "octagon-alert"),
    };
    let mut action_resp = None;
    Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.25)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                icon(ui, icon_name, 18.0, fg);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).font(theme::font_medium(14.0)).color(p.text));
                    if !text.is_empty() {
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(RichText::new(text).font(theme::font_regular(13.0)).color(p.text_secondary)).wrap());
                    }
                });
                if let Some((label, action_icon)) = action {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let r = button(ui, p, label, Some(action_icon), BtnKind::Secondary, true);
                        action_resp = Some(r);
                    });
                }
            });
        });
    action_resp
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Success,
    Warning,
    Danger,
}

pub fn hline(ui: &mut Ui, p: &Palette) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().hline(rect.left()..=rect.right(), rect.center().y, Stroke::new(1.0, p.border));
}

pub fn page_header(ui: &mut Ui, p: &Palette, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).font(theme::font_semibold(24.0)).color(p.text));
    if !subtitle.is_empty() {
        ui.add_space(4.0);
        ui.label(RichText::new(subtitle).font(theme::font_regular(14.0)).color(p.text_secondary));
    }
    ui.add_space(20.0);
}

/// Section label inside a page (sentence case, quiet).
pub fn section_label(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).font(theme::font_medium(13.0)).color(p.text_secondary));
    ui.add_space(6.0);
}

pub fn empty_state(ui: &mut Ui, p: &Palette, icon_name: &str, title: &str, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(28.0);
        icon(ui, icon_name, 28.0, p.text_muted);
        ui.add_space(8.0);
        ui.label(RichText::new(title).font(theme::font_medium(15.0)).color(p.text));
        if !text.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(text).font(theme::font_regular(13.0)).color(p.text_secondary));
        }
        ui.add_space(28.0);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConfirmResult {
    None,
    Confirm,
    Cancel,
}

/// Centered modal confirmation dialog with dimmed backdrop.
pub fn confirm_dialog(
    ctx: &egui::Context,
    p: &Palette,
    title: &str,
    body: &[String],
    confirm_label: &str,
    danger: bool,
    icon_name: &str,
) -> ConfirmResult {
    let mut result = ConfirmResult::None;
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new("trustav_modal_dimmer"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, p.overlay);
        });
    let frame = Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(24));
    egui::Window::new("trustav_modal_dialog")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .movable(false)
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .min_width(460.0)
        .max_width(460.0)
        .frame(frame)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let fg = if danger { p.danger } else { p.accent };
                let bg = if danger { p.danger_bg } else { p.accent_soft };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                ui.painter().rect_filled(r, CornerRadius::same(10), bg);
                ui.painter().text(r.center(), Align2::CENTER_CENTER, glyph(icon_name).to_string(), theme::font_icon(18.0), fg);
                ui.add_space(4.0);
                ui.label(RichText::new(title).font(theme::font_semibold(17.0)).color(p.text));
            });
            ui.add_space(12.0);
            for line in body {
                ui.add(egui::Label::new(RichText::new(line).font(theme::font_regular(14.0)).color(p.text_secondary)).wrap());
                ui.add_space(4.0);
            }
            ui.add_space(14.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let kind = if danger { BtnKind::Danger } else { BtnKind::Primary };
                if button(ui, p, confirm_label, None, kind, true).clicked() {
                    result = ConfirmResult::Confirm;
                }
                ui.add_space(4.0);
                if button(ui, p, "Отмена", None, BtnKind::Secondary, true).clicked() {
                    result = ConfirmResult::Cancel;
                }
            });
        });
    if result == ConfirmResult::None && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        result = ConfirmResult::Cancel;
    }
    result
}

/// Full-width clickable list row with quiet hover/selected state.
pub fn row_frame<R>(
    ui: &mut Ui,
    p: &Palette,
    selected: bool,
    height: f32,
    clickable: bool,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let width = ui.available_width();
    let sense = if clickable { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    let bg = if selected {
        p.selection
    } else if clickable && resp.hovered() {
        p.hover
    } else {
        Color32::TRANSPARENT
    };
    if bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    }
    if selected {
        let bar = Rect::from_min_size(egui::pos2(rect.left(), rect.top() + 6.0), Vec2::new(2.0, rect.height() - 12.0));
        ui.painter().rect_filled(bar, CornerRadius::same(1), p.accent);
    }
    let content_rect = Rect::from_min_max(egui::pos2(rect.left() + 12.0, rect.top()), egui::pos2(rect.right() - 10.0, rect.bottom()));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(content_rect).layout(Layout::left_to_right(Align::Center)));
    let inner = add(&mut child);
    let resp = if clickable {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    };
    (resp, inner)
}
