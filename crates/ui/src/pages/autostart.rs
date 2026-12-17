//! Autostart page: reversible enable/disable for Run keys, Startup folders and
//! scheduled tasks. Local user entries are changed directly in the UI process;
//! machine entries require elevation and go through the service.

use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Stroke, Ui, Vec2};
use trustav_ipc::{call_timeout, Request, Response};
use trustav_platform::autostart::{set_enabled, AutostartEntry};
use trustav_platform::sys;

use crate::app::TrustAvApp;
use crate::theme::{self, Palette};
use crate::util::truncate_middle;
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct AutostartPage {
    entries: Vec<AutostartEntry>,
    loading: bool,
    rx: Option<Receiver<Result<Vec<AutostartEntry>, String>>>,
    error: Option<String>,
    notice: Option<String>,
    filter: String,
}

impl AutostartPage {
    pub fn on_open(&mut self) {
        self.error = None;
        self.load();
    }

    fn load(&mut self) {
        if self.rx.is_some() {
            return;
        }
        self.loading = true;
        let (tx, rx) = channel();
        self.rx = Some(rx);
        thread::spawn(move || {
            let res = std::panic::catch_unwind(|| trustav_platform::autostart::list_autostart())
                .map_err(|_| "Не удалось получить список автозагрузки".to_string());
            let _ = tx.send(res);
        });
    }

    fn poll(&mut self) {
        let msg = self.rx.as_ref().and_then(|rx| match rx.try_recv() {
            Ok(m) => Some(m),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("Поток загрузки завершился".into())),
        });
        if let Some(res) = msg {
            self.rx = None;
            self.loading = false;
            match res {
                Ok(list) => {
                    self.entries = list;
                    self.error = None;
                }
                Err(e) => self.error = Some(e),
            }
        }
    }

    pub fn page_view(&mut self, ui: &mut Ui, p: &Palette, pipe: &str, service_ok: bool) {
        self.poll();
        if self.rx.is_none() && self.entries.is_empty() && !self.loading {
            self.load();
        }

        egui::ScrollArea::vertical().id_salt("autostart_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new("Автозагрузка").font(theme::font_semibold(24.0)).color(p.text));
            ui.add_space(4.0);
            ui.label(RichText::new("Программы, которые запускаются вместе с Windows: реестр Run/RunOnce, папки автозагрузки и задачи планировщика вне Windows. Отключение обратимое.").font(theme::font_regular(14.0)).color(p.text_secondary));
            ui.add_space(12.0);

            if let Some(err) = self.error.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Ошибка", &err, None);
                ui.add_space(8.0);
            }
            if let Some(msg) = self.notice.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
                ui.add_space(8.0);
            }

            let mut new_filter: Option<String> = None;
            ui.horizontal_wrapped(|ui| {
                for (id, label) in [("all", "Все"), ("hkcu", "Пользователь · реестр"), ("hklm", "Система · реестр"), ("startup", "Папки автозагрузки"), ("task", "Планировщик задач")] {
                    let selected = self.filter == id || (id == "all" && self.filter.is_empty());
                    let kind = if selected { BtnKind::Secondary } else { BtnKind::Ghost };
                    if widgets::button(ui, p, label, None, kind, true).clicked() && !selected {
                        new_filter = Some(id.to_string());
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::icon_button(ui, p, "refresh-cw", "Обновить список", !self.loading).clicked() {
                        self.rx = None;
                        self.loading = false;
                        self.load();
                    }
                });
            });
            if let Some(f) = new_filter {
                self.filter = if f == "all" { String::new() } else { f };
            }
            ui.add_space(10.0);

            let visible: Vec<AutostartEntry> = self
                .entries
                .iter()
                .filter(|e| match self.filter.as_str() {
                    "" => true,
                    "hkcu" => e.scope == "hkcu",
                    "hklm" => e.scope == "hklm",
                    "startup" => e.scope.starts_with("startup"),
                    "task" => e.scope == "task",
                    other => e.scope == other,
                })
                .cloned()
                .collect();

            let elevated = sys::is_admin();
            let mut toggle: Option<(AutostartEntry, bool)> = None;

            egui::Frame::NONE
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                .inner_margin(egui::Margin::symmetric(18, 12))
                .show(ui, |ui| {
                    if self.loading && self.entries.is_empty() {
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new("Читаем автозагрузку и задачи планировщика…").font(theme::font_regular(13.0)).color(p.text_secondary));
                        });
                        ui.add_space(16.0);
                        return;
                    }
                    if visible.is_empty() {
                        widgets::empty_state(ui, p, "power", "Записей нет", "В выбранной категории автозагрузка пуста");
                        return;
                    }
                    // Header (same column widths as rows below)
                    let total_w = ui.available_width();
                    let toggle_col = 56.0;
                    let usable = (total_w - toggle_col - 12.0).max(300.0);
                    let w1 = usable * 0.28;
                    let w3 = usable * 0.24;
                    let w2 = usable - w1 - w3;
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(Vec2::new(w1, 18.0), Layout::left_to_right(Align::Center), |ui| {
                            ui.label(RichText::new("Название").font(theme::font_medium(11.5)).color(p.text_muted));
                        });
                        ui.allocate_ui_with_layout(Vec2::new(w2, 18.0), Layout::left_to_right(Align::Center), |ui| {
                            ui.label(RichText::new("Команда или путь").font(theme::font_medium(11.5)).color(p.text_muted));
                        });
                        ui.allocate_ui_with_layout(Vec2::new(w3, 18.0), Layout::left_to_right(Align::Center), |ui| {
                            ui.label(RichText::new("Источник").font(theme::font_medium(11.5)).color(p.text_muted));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("Вкл.").font(theme::font_medium(11.5)).color(p.text_muted));
                        });
                    });
                    ui.add_space(4.0);
                    widgets::hline(ui, p);
                    ui.add_space(4.0);
                    for e in &visible {
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(Vec2::new(w1, 44.0), Layout::top_down(Align::LEFT), |ui| {
                                ui.add_space(4.0);
                                ui.add(egui::Label::new(RichText::new(&e.name).font(theme::font_medium(13.0)).color(p.text)).truncate()).on_hover_text(&e.name);
                                ui.add_space(2.0);
                                let admin_note = if e.requires_admin { "нужны права администратора" } else { "без повышения прав" };
                                ui.label(RichText::new(admin_note).font(theme::font_regular(11.0)).color(if e.requires_admin { p.warning } else { p.text_muted }));
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w2, 44.0), Layout::top_down(Align::LEFT), |ui| {
                                ui.add_space(8.0);
                                let shown = truncate_middle(&e.command, 56);
                                ui.add(egui::Label::new(RichText::new(shown).font(theme::font_mono(11.0)).color(p.text_secondary)).truncate()).on_hover_text(&e.location);
                                if let Some(path) = &e.path {
                                    let exists = std::path::Path::new(path).exists();
                                    if !exists {
                                        ui.label(RichText::new("файл не найден").font(theme::font_regular(11.0)).color(p.text_muted));
                                    }
                                }
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w3, 44.0), Layout::top_down(Align::LEFT), |ui| {
                                ui.add_space(8.0);
                                ui.label(RichText::new(e.source_label()).font(theme::font_regular(12.0)).color(p.text_secondary));
                                if !e.enabled {
                                    ui.label(RichText::new("отключено в TrustAV").font(theme::font_regular(11.0)).color(p.warning));
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let mut enabled = e.enabled;
                                let mut resp = widgets::toggle(ui, p, &mut enabled);
                                if e.requires_admin && !elevated {
                                    resp = resp.on_hover_text("Для изменения системной записи запустите TrustAV от имени администратора");
                                }
                                if resp.changed() {
                                    toggle = Some((e.clone(), enabled));
                                }
                            });
                        });
                        ui.add_space(2.0);
                        widgets::hline(ui, p);
                        ui.add_space(2.0);
                    }
                    let _ = service_ok;
                });

            if let Some((entry, enabled)) = toggle {
                if entry.requires_admin {
                    if !elevated {
                        self.error = Some("Для изменения системной автозагрузки запустите TrustAV от имени администратора. Записи пользователя меняются без повышения прав.".into());
                        self.notice = None;
                    } else {
                        match call_timeout(
                            pipe,
                            &Request::AutostartSetMachine {
                                id: entry.id.clone(),
                                enabled,
                            },
                            Duration::from_secs(8),
                        ) {
                            Ok(Response::Ok) => {
                                self.notice = Some(format!("Запись «{}» {}", entry.name, if enabled { "включена" } else { "отключена" }));
                                self.error = None;
                                self.entries.clear();
                                self.loading = false;
                                self.rx = None;
                                self.load();
                            }
                            Ok(Response::Error { message }) => {
                                self.error = Some(message);
                                self.notice = None;
                            }
                            Ok(_) => self.error = Some("Неожиданный ответ службы".into()),
                            Err(e) => self.error = Some(e.to_string()),
                        }
                    }
                } else {
                    match set_enabled(&entry.id, enabled) {
                        Ok(()) => {
                            self.notice = Some(format!("Запись «{}» {}", entry.name, if enabled { "включена" } else { "отключена" }));
                            self.error = None;
                            self.entries.clear();
                            self.loading = false;
                            self.rx = None;
                            self.load();
                        }
                        Err(e) => {
                            self.error = Some(e);
                            self.notice = None;
                        }
                    }
                }
            }
            ui.add_space(10.0);
        });
    }
}

impl TrustAvApp {
    pub fn page_autostart(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe = self.pipe.clone();
        let ok = self.overview.is_some();
        self.autostart_page.page_view(ui, p, &pipe, ok);
    }
}

fn col_label(ui: &mut Ui, p: &Palette, text: &str, _frac: f32) {
    ui.label(RichText::new(text).font(theme::font_medium(11.5)).color(p.text_muted));
}
