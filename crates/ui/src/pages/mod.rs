pub mod autostart;
pub mod cleanup;
pub mod journal;
pub mod link;
pub mod network;
pub mod overview;
pub mod processes;
pub mod quarantine;
pub mod scan;
pub mod settings;

use trustav_core::model::Evidence;
use trustav_ipc::{FindingView, StateSnapshot};

use crate::theme::{self, Palette};
use crate::widgets;

/// Shared finding card used on the Scan page and in Journal details.
pub fn draw_finding_card(
    ui: &mut egui::Ui,
    p: &Palette,
    finding: &FindingView,
    mut on_quarantine: Option<&mut dyn FnMut()>,
    mut on_exclude: Option<&mut dyn FnMut()>,
    mut on_open_quarantine: Option<&mut dyn FnMut()>,
) {
    use egui::{RichText, Stroke};
    use trustav_core::Verdict;
    let vcolor = p.verdict_color(finding.verdict);
    let vbg = p.verdict_bg(finding.verdict);
    egui::Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(egui::CornerRadius::same(theme::CARD_RADIUS))
        .inner_margin(egui::Margin::same(18))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (icon_rect, _) = ui.allocate_exact_size(egui::Vec2::splat(34.0), egui::Sense::hover());
                ui.painter().rect_filled(icon_rect, egui::CornerRadius::same(9), vbg);
                let icon_name = match finding.verdict {
                    Verdict::Threat => "shield-alert",
                    Verdict::Suspicious => "triangle-alert",
                    Verdict::Notice => "info",
                    Verdict::Clean => "circle-check",
                };
                ui.painter().text(
                    icon_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    crate::icons::glyph(icon_name).to_string(),
                    theme::font_icon(18.0),
                    vcolor,
                );
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(&finding.display_name).font(theme::font_semibold(15.0)).color(p.text));
                    let path = crate::util::truncate_middle(&finding.path, 78);
                    ui.add(egui::Label::new(RichText::new(path).font(theme::font_mono(11.5)).color(p.text_secondary)))
                        .on_hover_text(&finding.path);
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                    ui.vertical(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            widgets::badge(ui, finding.verdict.label_ru(), vcolor, vbg, None);
                        });
                        ui.add_space(6.0);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}/5", finding.confidence))
                                    .font(theme::font_mono(11.5))
                                    .color(p.text_secondary),
                            );
                            ui.add_space(4.0);
                            widgets::confidence_scale(ui, p, finding.confidence);
                        });
                    });
                });
            });
            ui.add_space(10.0);
            // Metadata line.
            let mut meta: Vec<String> = Vec::new();
            meta.push(finding.file_type.clone());
            meta.push(crate::util::format_bytes(finding.size));
            if let Some(fam) = &finding.family {
                meta.push(format!("Семейство: {fam}"));
            }
            meta.push(crate::util::source_label(&finding.source).to_string());
            if let Some(h) = &finding.sha256 {
                meta.push(format!("SHA-256: {}", crate::util::truncate_middle(h, 20)));
            }
            ui.label(RichText::new(meta.join("  ·  ")).font(theme::font_regular(12.0)).color(p.text_muted));
            if let Some(sig) = &finding.signature {
                ui.add_space(2.0);
                let (sig_color, sig_text) = match sig.state {
                    trustav_platform::authenticode::SignatureState::Valid => {
                        (p.success, format!("{}: {}", sig.state_label_ru(), sig.publisher.clone().unwrap_or_else(|| "издатель из каталога".into())))
                    }
                    trustav_platform::authenticode::SignatureState::Invalid => (p.warning, sig.state_label_ru().to_string()),
                    _ => (p.text_muted, sig.state_label_ru().to_string()),
                };
                ui.label(RichText::new(sig_text).font(theme::font_regular(12.0)).color(sig_color));
            }
            if !finding.evidence.is_empty() {
                ui.add_space(10.0);
                draw_evidence(ui, p, &finding.evidence, vcolor);
            }
            if !finding.notes.is_empty() {
                ui.add_space(8.0);
                for note in &finding.notes {
                    ui.label(RichText::new(format!("· {note}")).font(theme::font_regular(12.5)).color(p.text_muted));
                }
            }
            // Footer actions.
            let mut any_action = false;
            if let Some(cb) = on_quarantine.as_deref_mut() {
                any_action = true;
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if widgets::button(ui, p, "Поместить в карантин", Some("archive"), widgets::BtnKind::Secondary, true).clicked() {
                        cb();
                    }
                    if let Some(ex) = on_exclude.as_deref_mut() {
                        if widgets::button(ui, p, "Исключить", Some("shield-off"), widgets::BtnKind::Ghost, true).clicked() {
                            ex();
                        }
                    }
                });
            } else if finding.quarantine_entry_id.is_some() {
                any_action = true;
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    widgets::badge(ui, "Файл помещён в карантин", p.success, p.success_bg, Some("archive"));
                    if let Some(cb) = on_open_quarantine.as_deref_mut() {
                        if widgets::button(ui, p, "Открыть карантин", Some("arrow-right"), widgets::BtnKind::Ghost, true).clicked() {
                            cb();
                        }
                    }
                });
            }
            let _ = any_action;
        });
}

pub fn draw_evidence(ui: &mut egui::Ui, p: &Palette, evidence: &[Evidence], fallback_color: egui::Color32) {
    use egui::RichText;
    for ev in evidence.iter().filter(|e| e.points > 0).take(7) {
        ui.horizontal_top(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::Vec2::new(14.0, 18.0), egui::Sense::hover());
            ui.painter().circle_filled(r.center(), 2.5, if ev.strong { p.danger } else { fallback_color.gamma_multiply(0.8) });
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&ev.title).font(theme::font_medium(13.0)).color(p.text));
                    if ev.points > 0 {
                        ui.label(RichText::new(format!("+{}", ev.points)).font(theme::font_mono(11.0)).color(p.text_muted));
                    }
                });
                ui.add(egui::Label::new(RichText::new(&ev.detail).font(theme::font_regular(12.5)).color(p.text_secondary)).wrap());
            });
        });
        ui.add_space(4.0);
    }
    for ev in evidence.iter().filter(|e| e.points < 0).take(2) {
        ui.horizontal_top(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::Vec2::new(14.0, 18.0), egui::Sense::hover());
            ui.painter().text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                crate::icons::glyph("badge-check").to_string(),
                theme::font_icon(13.0),
                p.success,
            );
            ui.label(RichText::new(format!("{} — {}", ev.title, ev.detail)).font(theme::font_regular(12.5)).color(p.text_secondary));
        });
    }
}

pub fn lock_state(ui: &mut egui::Ui, p: &Palette, state: Option<&StateSnapshot>, body: impl FnOnce(&mut egui::Ui, &StateSnapshot)) {
    match state {
        Some(s) => body(ui, s),
        None => {
            widgets::empty_state(ui, p, "plug", "Нет связи со службой", "Данные появятся после восстановления подключения");
        }
    }
}
