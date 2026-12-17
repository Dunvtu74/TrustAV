//! Journal page: filterable event history with a detail pane.

use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{call_timeout, Event, Request, Response};

use crate::app::TrustAvApp;
use crate::icons::glyph;
use crate::theme::{self, Palette};
use crate::util::format_ts;
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct JournalPage {
    events: Vec<Event>,
    selected: Option<i64>,
    filter: String,
    stale: bool,
    loaded: bool,
    error: Option<String>,
}

const FILTERS: [(&str, &str); 10] = [
    ("all", "Все"),
    ("detection", "Обнаружения"),
    ("scan", "Проверки"),
    ("quarantine", "Карантин"),
    ("cleanup", "Очистка"),
    ("update", "Обновления"),
    ("protection", "Защита"),
    ("schedule", "Расписание"),
    ("amsi", "Скрипты"),
    ("system", "Служба"),
];

impl JournalPage {
    pub fn mark_stale(&mut self) {
        self.stale = true;
    }

    pub fn on_open(&mut self) {
        self.stale = true;
    }

    fn ensure_loaded(&mut self, pipe: &str, service_ok: bool) {
        if !self.stale && self.loaded {
            return;
        }
        if !service_ok {
            return;
        }
        self.stale = false;
        let kind = if self.filter == "all" { None } else { Some(self.filter.clone()) };
        match call_timeout(pipe, &Request::ListEvents { kind, limit: 300 }, Duration::from_secs(6)) {
            Ok(Response::Events(list)) => {
                self.events = list;
                self.loaded = true;
                self.error = None;
                if let Some(sel) = self.selected {
                    if !self.events.iter().any(|e| e.id == sel) {
                        self.selected = self.events.first().map(|e| e.id);
                    }
                } else {
                    self.selected = self.events.first().map(|e| e.id);
                }
            }
            Ok(Response::Error { message }) => self.error = Some(message),
            Err(e) => self.error = Some(e.to_string()),
            _ => {}
        }
    }

    pub fn page_view(&mut self, ui: &mut Ui, p: &Palette, pipe: &str, service_ok: bool) {
        self.ensure_loaded(pipe, service_ok);
        ui.label(RichText::new("Журнал").font(theme::font_semibold(24.0)).color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new("Обнаружения, проверки, очистка и изменения защиты. Записи хранятся локально.").font(theme::font_regular(14.0)).color(p.text_secondary));
        ui.add_space(12.0);

        let mut new_filter: Option<String> = None;
        ui.horizontal_wrapped(|ui| {
            for (id, label) in FILTERS {
                let selected = self.filter == id || (id == "all" && self.filter.is_empty());
                let kind = if selected { BtnKind::Secondary } else { BtnKind::Ghost };
                let resp = widgets::button(ui, p, label, None, kind, true);
                if resp.clicked() && !selected {
                    new_filter = Some(id.to_string());
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::icon_button(ui, p, "refresh-cw", "Обновить журнал", true).clicked() {
                    self.stale = true;
                }
            });
        });
        if let Some(f) = new_filter {
            self.filter = if f == "all" { String::new() } else { f };
            self.selected = None;
            self.stale = true;
        }
        if let Some(err) = &self.error {
            ui.add_space(8.0);
            ui.label(RichText::new(err).font(theme::font_regular(13.0)).color(p.danger));
        }
        ui.add_space(10.0);

        let avail_h = ui.available_height().max(200.0);
        let left_w = ((ui.available_width() - 16.0) * 0.43).clamp(300.0, 460.0);
        ui.horizontal_top(|ui| {
            // Event list.
            ui.allocate_ui_with_layout(Vec2::new(left_w, avail_h), Layout::top_down(Align::LEFT), |ui| {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("journal_list").auto_shrink([false, true]).show(ui, |ui| {
                            if self.events.is_empty() {
                                widgets::empty_state(ui, p, "scroll-text", "Событий нет", "Здесь появятся обнаружения, проверки и изменения защиты");
                            }
                            let mut clicked: Option<i64> = None;
                            for ev in &self.events {
                                let selected = self.selected == Some(ev.id);
                                let (resp, _) = widgets::row_frame(ui, p, selected, 58.0, true, |ui| {
                                    let (icon_name, color) = journal_icon(ev, p);
                                    let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                                    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph(icon_name).to_string(), theme::font_icon(17.0), color);
                                    ui.add_space(2.0);
                                    ui.vertical(|ui| {
                                        ui.add_space(8.0);
                                        ui.add(egui::Label::new(RichText::new(&ev.title).font(theme::font_medium(13.0)).color(p.text)).truncate());
                                        ui.add_space(1.0);
                                        let detail = if ev.detail.chars().count() > 70 { format!("{}…", ev.detail.chars().take(70).collect::<String>()) } else { ev.detail.clone() };
                                        ui.add(egui::Label::new(RichText::new(detail).font(theme::font_regular(12.0)).color(p.text_secondary)).truncate());
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                                        ui.add_space(8.0);
                                        ui.label(RichText::new(format_ts(ev.ts, true)).font(theme::font_mono(10.0)).color(p.text_muted));
                                    });
                                });
                                if resp.clicked() {
                                    clicked = Some(ev.id);
                                }
                            }
                            if let Some(id) = clicked {
                                self.selected = Some(id);
                            }
                        });
                    });
            });
            ui.add_space(16.0);
            // Detail pane.
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail_h), Layout::top_down(Align::LEFT), |ui| {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("journal_detail").auto_shrink([false, true]).show(ui, |ui| {
                            let selected = self.selected.and_then(|id| self.events.iter().find(|e| e.id == id).cloned());
                            match selected {
                                None => {
                                    widgets::empty_state(ui, p, "scroll-text", "Выберите событие", "Слева — список событий, здесь появится подробность");
                                }
                                Some(ev) => {
                                    let (icon_name, color) = journal_icon(&ev, p);
                                    ui.horizontal(|ui| {
                                        let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph(icon_name).to_string(), theme::font_icon(20.0), color);
                                        ui.add_space(2.0);
                                        ui.add(egui::Label::new(RichText::new(&ev.title).font(theme::font_semibold(16.0)).color(p.text)).wrap());
                                    });
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(format!("{} · {}", format_ts(ev.ts, true), kind_label(&ev.kind))).font(theme::font_regular(12.5)).color(p.text_muted));
                                    ui.add_space(10.0);
                                    if !ev.detail.is_empty() {
                                        ui.add(egui::Label::new(RichText::new(&ev.detail).font(theme::font_regular(13.5)).color(p.text_secondary)).wrap());
                                    }
                                    if let Some(path) = &ev.path {
                                        ui.add_space(10.0);
                                        ui.label(RichText::new("Путь").font(theme::font_medium(12.0)).color(p.text_muted));
                                        ui.add_space(2.0);
                                        ui.add(egui::Label::new(RichText::new(path).font(theme::font_mono(11.5)).color(p.text_secondary)).wrap());
                                    }
                                    if let Some(finding) = &ev.finding {
                                        ui.add_space(14.0);
                                        ui.label(RichText::new("Карточка находки").font(theme::font_medium(12.5)).color(p.text_muted));
                                        ui.add_space(6.0);
                                        crate::pages::draw_finding_card(ui, p, finding, None, None, None);
                                    }
                                }
                            }
                        });
                    });
            });
        });
    }
}

impl TrustAvApp {
    pub fn page_journal(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe = self.pipe.clone();
        let ok = self.overview.is_some();
        self.journal_page.page_view(ui, p, &pipe, ok);
    }
}

fn journal_icon(ev: &Event, p: &Palette) -> (&'static str, egui::Color32) {
    match ev.severity.as_str() {
        "threat" => ("shield-alert", p.danger),
        "warning" => ("triangle-alert", p.warning),
        "success" => ("circle-check", p.success),
        _ => match ev.kind.as_str() {
            "update" => ("refresh-cw", p.text_secondary),
            "cleanup" => ("trash-2", p.text_secondary),
            "scan" => ("scan-search", p.text_secondary),
            "protection" => ("shield", p.text_secondary),
            "quarantine" => ("archive", p.text_secondary),
            "amsi" => ("terminal", p.text_secondary),
            "schedule" => ("calendar-days", p.text_secondary),
            _ => ("info", p.text_secondary),
        },
    }
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "detection" => "Обнаружение",
        "scan" => "Проверка",
        "quarantine" => "Карантин",
        "cleanup" => "Очистка",
        "update" => "Обновления",
        "protection" => "Защита",
        "schedule" => "Расписание",
        "system" => "Служба",
        "amsi" => "Скрипты",
        _ => "Событие",
    }
}
