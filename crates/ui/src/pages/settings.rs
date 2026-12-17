//! Settings page: protection toggles, schedule, exclusions, signed rule
//! updates and interface preferences.

use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Stroke, Ui};
use trustav_ipc::{
    call_timeout, Exclusion, Request, Response, ScheduleSettings, StateSnapshot, UpdateOutcome,
};
use trustav_platform::sys;

use crate::app::TrustAvApp;
use crate::theme::{self, Palette, ThemeMode};
use crate::util::{format_ts, source_label, weekday_name};
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct SettingsPage {
    exclusions_loaded: bool,
    exclusions: Vec<Exclusion>,
    remove_candidate: Option<Exclusion>,
    hash_input: String,
    error: Option<String>,
    notice: Option<String>,
    schedule_buf: Option<ScheduleSettings>,
    update_auto_buf: Option<bool>,
    update_url_buf: Option<String>,
    rules_busy: bool,
    rules_rx: Option<Receiver<Result<UpdateOutcome, String>>>,
    rules_result: Option<UpdateOutcome>,
}

impl SettingsPage {
    pub fn on_open(&mut self) {
        self.exclusions_loaded = false;
        self.schedule_buf = None;
        self.update_auto_buf = None;
        self.update_url_buf = None;
        self.error = None;
        self.notice = None;
        self.rules_result = None;
    }

    fn poll_rules(&mut self) {
        let msg = self.rules_rx.as_ref().and_then(|rx| match rx.try_recv() {
            Ok(m) => Some(m),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        });
        if let Some(res) = msg {
            self.rules_busy = false;
            self.rules_rx = None;
            match res {
                Ok(outcome) => self.rules_result = Some(outcome),
                Err(e) => self.error = Some(e),
            }
        }
    }

    fn reload_exclusions(&mut self, app: &TrustAvApp) {
        match app.request(&Request::ListExclusions) {
            Ok(Response::Exclusions(list)) => {
                self.exclusions = list;
                self.exclusions_loaded = true;
            }
            Ok(Response::Error { message }) => self.error = Some(message),
            Err(e) => self.error = Some(e),
            _ => {}
        }
    }
}

impl TrustAvApp {
    pub fn page_settings(&mut self, ui: &mut Ui, p: &Palette) {
        self.settings_page.poll_rules();
        let service_ok = self.overview.is_some();
        if !self.settings_page.exclusions_loaded && service_ok {
            let pipe = self.pipe.clone();
            match call_timeout(&pipe, &Request::ListExclusions, Duration::from_secs(6)) {
                Ok(Response::Exclusions(list)) => {
                    self.settings_page.exclusions = list;
                    self.settings_page.exclusions_loaded = true;
                }
                _ => {}
            }
        }
        let state_snap: Option<StateSnapshot> = self.state().cloned();
        if let Some(s) = &state_snap {
            if self.settings_page.schedule_buf.is_none() {
                self.settings_page.schedule_buf = Some(s.schedule.clone());
            }
            if self.settings_page.update_auto_buf.is_none() {
                self.settings_page.update_auto_buf = Some(s.update.auto_check);
                self.settings_page.update_url_buf = Some(s.update.custom_base_url.clone());
            }
        }

        egui::ScrollArea::vertical().id_salt("settings_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new("Настройки").font(theme::font_semibold(24.0)).color(p.text));
            ui.add_space(4.0);
            ui.label(RichText::new("Всё меняется сразу и сохраняется локально. Никакие данные не отправляются в интернет, кроме запроса подписанного пакета правил.").font(theme::font_regular(14.0)).color(p.text_secondary));
            ui.add_space(14.0);

            if let Some(err) = self.settings_page.error.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Ошибка", &err, None);
                ui.add_space(8.0);
            }
            if let Some(msg) = self.settings_page.notice.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
                ui.add_space(8.0);
            }

            // ---------------- Protection ----------------
            widgets::section_label(ui, p, "Защита");
            widgets::card(p).show(ui, |ui| {
                if let Some(s) = &state_snap {
                    let mut watcher = s.watcher_enabled;
                    let resp = settings_toggle_row(
                        ui,
                        p,
                        "Файловый монитор",
                        "Проверяет новые и изменённые файлы в Загрузках, на Рабочем столе, в Документах, Temp и автозагрузке",
                        &mut watcher,
                    );
                    if resp.changed() {
                        match self.request(&Request::SetWatcher { enabled: watcher }) {
                            Ok(_) => self.refresh_now(),
                            Err(e) => self.settings_page.error = Some(e),
                        }
                    }
                    ui.add_space(10.0);
                    widgets::hline(ui, p);
                    ui.add_space(10.0);
                    let paused = s.paused_until.is_some() || s.paused_until_reboot;
                    ui.horizontal_top(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Пауза защиты").font(theme::font_medium(14.0)).color(p.text));
                            ui.add_space(2.0);
                            ui.add(egui::Label::new(RichText::new("Временно отключает монитор и проверку скриптов. Проверки по требованию продолжают работать.").font(theme::font_regular(12.5)).color(p.text_secondary)).wrap());
                        });
                        ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                            let mut action: Option<&str> = None;
                            if paused {
                                if widgets::button(ui, p, "Возобновить", Some("play"), BtnKind::Primary, true).clicked() {
                                    action = Some("resume");
                                }
                            } else {
                                if widgets::button(ui, p, "До перезагрузки", None, BtnKind::Ghost, true).clicked() {
                                    action = Some("reboot");
                                }
                                if widgets::button(ui, p, "1 час", None, BtnKind::Secondary, true).clicked() {
                                    action = Some("1h");
                                }
                                if widgets::button(ui, p, "15 минут", None, BtnKind::Secondary, true).clicked() {
                                    action = Some("15m");
                                }
                            }
                            if let Some(mode) = action {
                                match self.request(&Request::SetPause { mode: mode.into() }) {
                                    Ok(_) => self.refresh_now(),
                                    Err(e) => self.settings_page.error = Some(e),
                                }
                            }
                        });
                    });
                    ui.add_space(10.0);
                    widgets::hline(ui, p);
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(egui::Vec2::splat(10.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, if s.amsi_registered { p.success } else { p.warning });
                        ui.label(RichText::new("Проверка скриптов (AMSI)").font(theme::font_medium(14.0)).color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(if s.amsi_registered { "Зарегистрирована" } else { "Не зарегистрирована" }).font(theme::font_regular(13.0)).color(if s.amsi_registered { p.success } else { p.warning }));
                        });
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new("Перехватывает содержимое PowerShell, Windows Script Host и макросов Office до выполнения. Устанавливается и удаляется вместе с TrustAV.").font(theme::font_regular(12.5)).color(p.text_secondary));
                } else {
                    ui.label(RichText::new("Служба недоступна — настройки защиты временно нельзя изменить.").font(theme::font_regular(13.0)).color(p.text_secondary));
                }
            });
            ui.add_space(16.0);

            // ---------------- Schedule ----------------
            widgets::section_label(ui, p, "Расписание проверок");
            let mut sched_opt = self.settings_page.schedule_buf.take();
            if let Some(sched) = sched_opt.as_mut() {
                let mut save_schedule = false;
                widgets::card(p).show(ui, |ui| {
                    let _ = settings_toggle_row(
                        ui,
                        p,
                        "Быстрая проверка по расписанию",
                        "Процессы, автозагрузка и свежие файлы в папках пользователя",
                        &mut sched.quick_enabled,
                    );
                    if sched.quick_enabled {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("День:").font(theme::font_regular(13.0)).color(p.text_secondary));
                            egui::ComboBox::from_id_salt("sched_q_day").selected_text(weekday_name(sched.quick_weekday)).width(150.0).show_ui(ui, |ui| {
                                for d in 1..=7u8 {
                                    ui.selectable_value(&mut sched.quick_weekday, d, weekday_name(d));
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(RichText::new("Время:").font(theme::font_regular(13.0)).color(p.text_secondary));
                            hour_minute_pickers(ui, p, "sched_q", &mut sched.quick_hour, &mut sched.quick_minute);
                        });
                    }
                    ui.add_space(10.0);
                    widgets::hline(ui, p);
                    ui.add_space(10.0);
                    let _ = settings_toggle_row(
                        ui,
                        p,
                        "Полная проверка по расписанию",
                        "Все локальные диски. Лучше запускать, когда компьютер простаивает",
                        &mut sched.full_enabled,
                    );
                    if sched.full_enabled {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("День месяца:").font(theme::font_regular(13.0)).color(p.text_secondary));
                            egui::ComboBox::from_id_salt("sched_f_day").selected_text(format!("{}-е число", sched.full_day)).width(120.0).show_ui(ui, |ui| {
                                for d in 1..=28u8 {
                                    ui.selectable_value(&mut sched.full_day, d, format!("{d}-е число"));
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(RichText::new("Время:").font(theme::font_regular(13.0)).color(p.text_secondary));
                            hour_minute_pickers(ui, p, "sched_f", &mut sched.full_hour, &mut sched.full_minute);
                        });
                    }
                    ui.add_space(10.0);
                    widgets::hline(ui, p);
                    ui.add_space(10.0);
                    let _ = settings_toggle_row(ui, p, "Только когда компьютер простаивает", "Не запускать проверку, если вы работаете за компьютером последние 5 минут", &mut sched.only_idle);
                    ui.add_space(8.0);
                    let _ = settings_toggle_row(ui, p, "Не запускать от батареи", "На ноутбуке проверка дождётся подключения к сети", &mut sched.skip_on_battery);
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if widgets::button(ui, p, "Сохранить расписание", Some("calendar-days"), BtnKind::Secondary, service_ok).clicked() {
                            save_schedule = true;
                        }
                        if self.is_paused() {
                            ui.label(RichText::new("Защита на паузе — плановые проверки не запустятся").font(theme::font_regular(12.0)).color(p.text_muted));
                        }
                    });
                });
                if save_schedule {
                    let schedule = sched.clone();
                    match self.request(&Request::SetSchedule { schedule }) {
                        Ok(_) => {
                            self.settings_page.notice = Some("Расписание сохранено".into());
                            self.settings_page.error = None;
                            self.refresh_now();
                        }
                        Err(e) => self.settings_page.error = Some(e),
                    }
                }
            } else {
                widgets::card(p).show(ui, |ui| {
                    ui.label(RichText::new("Служба недоступна — расписание временно нельзя изменить.").font(theme::font_regular(13.0)).color(p.text_secondary));
                });
            }
            self.settings_page.schedule_buf = sched_opt;
            ui.add_space(16.0);

            // ---------------- Exclusions ----------------
            widgets::section_label(ui, p, "Исключения");
            widgets::card(p).show(ui, |ui| {
                ui.label(RichText::new("Исключённые файлы и папки не проверяются ни вручную, ни монитором, ни по расписанию. Добавляйте сюда только то, в чём уверены.").font(theme::font_regular(12.5)).color(p.text_secondary));
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if widgets::button(ui, p, "Добавить файл…", Some("file-text"), BtnKind::Secondary, service_ok).clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_title("Исключить файл из проверок").pick_file() {
                            match self.request(&Request::AddExclusion { kind: "path".into(), value: path.to_string_lossy().to_string() }) {
                                Ok(_) => {
                                    self.settings_page.notice = Some("Файл добавлен в исключения".into());
                                    self.settings_page.error = None;
                                    self.refresh_now();
                                    if let Ok(Response::Exclusions(list)) = self.request(&Request::ListExclusions) {
                                        self.settings_page.exclusions = list;
                                    }
                                }
                                Err(e) => self.settings_page.error = Some(e),
                            }
                        }
                    }
                    if widgets::button(ui, p, "Добавить папку…", Some("folder"), BtnKind::Secondary, service_ok).clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_title("Исключить папку из проверок").pick_folder() {
                            match self.request(&Request::AddExclusion { kind: "path".into(), value: path.to_string_lossy().to_string() }) {
                                Ok(_) => {
                                    self.settings_page.notice = Some("Папка добавлена в исключения".into());
                                    self.settings_page.error = None;
                                    self.refresh_now();
                                    if let Ok(Response::Exclusions(list)) = self.request(&Request::ListExclusions) {
                                        self.settings_page.exclusions = list;
                                    }
                                }
                                Err(e) => self.settings_page.error = Some(e),
                            }
                        }
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 150.0).max(220.0);
                    ui.add_sized(
                        [w, 34.0],
                        egui::TextEdit::singleline(&mut self.settings_page.hash_input)
                            .font(theme::font_mono(12.0))
                            .hint_text("SHA-256 файла (64 шестнадцатеричных символа)")
                            .margin(egui::Margin::symmetric(10, 8)),
                    );
                    if widgets::button(ui, p, "Добавить хеш", Some("hash"), BtnKind::Secondary, service_ok).clicked() {
                        let h = self.settings_page.hash_input.trim().to_string();
                        match self.request(&Request::AddExclusion { kind: "sha256".into(), value: h }) {
                            Ok(_) => {
                                self.settings_page.hash_input.clear();
                                self.settings_page.notice = Some("Хеш добавлен в исключения".into());
                                self.settings_page.error = None;
                                if let Ok(Response::Exclusions(list)) = self.request(&Request::ListExclusions) {
                                    self.settings_page.exclusions = list;
                                }
                            }
                            Err(e) => self.settings_page.error = Some(e),
                        }
                    }
                });
                ui.add_space(8.0);
                if self.settings_page.exclusions.is_empty() {
                    ui.label(RichText::new("Исключений нет").font(theme::font_regular(13.0)).color(p.text_muted));
                } else {
                    let mut remove: Option<Exclusion> = None;
                    let exclusions = self.settings_page.exclusions.clone();
                    for ex in &exclusions {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, if ex.kind == "path" { "Путь" } else { "SHA-256" }, p.text_secondary, p.surface_alt, None);
                            ui.add_space(2.0);
                            let shown = crate::util::truncate_middle(&ex.value, 72);
                            ui.add(egui::Label::new(RichText::new(shown).font(theme::font_mono(11.5)).color(p.text)).truncate()).on_hover_text(format!("{}\nДобавлено {}", ex.value, format_ts(ex.created_at, true)));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::icon_button(ui, p, "trash-2", "Убрать исключение", service_ok).clicked() {
                                    remove = Some(ex.clone());
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                    if let Some(ex) = remove {
                        self.settings_page.remove_candidate = Some(ex);
                    }
                }
            });
            ui.add_space(16.0);

            // ---------------- Rule updates ----------------
            widgets::section_label(ui, p, "Обновления правил");
            let auto_default = state_snap.as_ref().map(|s| s.update.auto_check).unwrap_or(true);
            let url_default = state_snap.as_ref().map(|s| s.update.custom_base_url.clone()).unwrap_or_default();
            let mut auto_val = self.settings_page.update_auto_buf.unwrap_or(auto_default);
            let mut url_val = self.settings_page.update_url_buf.clone().unwrap_or(url_default);
            let mut save_update = false;
            let mut check = false;
            let mut import = false;
            widgets::card(p).show(ui, |ui| {
                if let Some(s) = &state_snap {
                    let r = &s.rules;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("Установлены правила {}", r.version)).font(theme::font_semibold(15.0)).color(p.text));
                        widgets::badge(ui, if r.signed { "подписанный пакет" } else { "встроенный набор" }, p.text_secondary, p.surface_alt, Some(if r.signed { "badge-check" } else { "package-check" }));
                    });
                    ui.add_space(4.0);
                    let created = chrono::DateTime::parse_from_rfc3339(&r.created_at).map(|d| d.with_timezone(&chrono::Local).format("%d.%m.%Y").to_string()).unwrap_or_else(|_| r.created_at.clone());
                    let notes = if r.notes.is_empty() { "без примечаний".to_string() } else { r.notes.clone() };
                    ui.label(RichText::new(format!("Источник: {} · от {created} · {notes}", source_label(&r.source))).font(theme::font_regular(12.5)).color(p.text_secondary));
                    ui.add_space(4.0);
                    match &r.update_url {
                        Some(url) => { ui.label(RichText::new(format!("Канал обновлений: {url}")).font(theme::font_mono(11.5)).color(p.text_secondary)); }
                        None => { ui.label(RichText::new("Источник обновлений не настроен. Можно импортировать подписанный пакет вручную.").font(theme::font_regular(12.5)).color(p.text_muted)); }
                    };
                }
                ui.add_space(10.0);
                let _ = settings_toggle_row(ui, p, "Проверять обновления автоматически", "Раз в сутки служба запрашивает подписанный пакет с настроенного адреса", &mut auto_val);
                ui.add_space(8.0);
                ui.label(RichText::new("Свой адрес канала (необязательно)").font(theme::font_medium(12.5)).color(p.text_secondary));
                ui.add_space(4.0);
                ui.add_sized(
                    [ui.available_width(), 34.0],
                    egui::TextEdit::singleline(&mut url_val)
                        .font(theme::font_mono(12.0))
                        .hint_text("https://updates.example.ru/trustav — пусто = адрес из сборки")
                        .margin(egui::Margin::symmetric(10, 8)),
                );
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if widgets::button(ui, p, if self.settings_page.rules_busy { "Проверяем…" } else { "Проверить обновления" }, Some("refresh-cw"), BtnKind::Primary, service_ok && !self.settings_page.rules_busy).clicked() {
                        check = true;
                    }
                    if widgets::button(ui, p, "Импортировать пакет…", Some("download"), BtnKind::Secondary, service_ok && !self.settings_page.rules_busy).clicked() {
                        import = true;
                    }
                    if widgets::button(ui, p, "Сохранить настройки", None, BtnKind::Ghost, service_ok).clicked() {
                        save_update = true;
                    }
                });
                if let Some(res) = &self.settings_page.rules_result {
                    ui.add_space(10.0);
                    let msg = if res.version_before != res.version_after {
                        format!("{}: {} → {}", res.message, res.version_before, res.version_after)
                    } else {
                        res.message.clone()
                    };
                    widgets::notice_box(ui, p, if res.ok { widgets::NoticeKind::Success } else { widgets::NoticeKind::Warning }, if res.ok { "Обновление правил" } else { "Обновление не установлено" }, &msg, None);
                }
            });
            self.settings_page.update_auto_buf = Some(auto_val);
            self.settings_page.update_url_buf = Some(url_val.clone());
            if save_update {
                match self.request(&Request::SetUpdateSettings { auto_check: auto_val, custom_base_url: url_val.clone() }) {
                    Ok(_) => {
                        self.settings_page.notice = Some("Настройки обновлений сохранены".into());
                        self.settings_page.error = None;
                        self.refresh_now();
                    }
                    Err(e) => self.settings_page.error = Some(e),
                }
            }
            if check || import {
                let (tx, rx) = channel();
                self.settings_page.rules_rx = Some(rx);
                self.settings_page.rules_busy = true;
                self.settings_page.rules_result = None;
                let pipe = self.pipe.clone();
                thread::spawn(move || {
                    let res = if check {
                        match call_timeout(&pipe, &Request::RulesCheckUpdate, Duration::from_secs(40)) {
                            Ok(Response::UpdateResult(o)) => Ok(o),
                            Ok(Response::Error { message }) => Err(message),
                            Ok(_) => Err("Неожиданный ответ службы".into()),
                            Err(e) => Err(e.to_string()),
                        }
                    } else {
                        match rfd::FileDialog::new().set_title("Выберите пакет правил TrustAV").add_filter("Пакет правил TrustAV", &["tavpack"]).pick_file() {
                            Some(path) => match call_timeout(&pipe, &Request::RulesImport { path: path.to_string_lossy().to_string() }, Duration::from_secs(40)) {
                                Ok(Response::UpdateResult(o)) => Ok(o),
                                Ok(Response::Error { message }) => Err(message),
                                Ok(_) => Err("Неожиданный ответ службы".into()),
                                Err(e) => Err(e.to_string()),
                            },
                            None => Err(String::new()),
                        }
                    };
                    let _ = tx.send(res);
                });
            }
            ui.add_space(16.0);

            // ---------------- Interface ----------------
            widgets::section_label(ui, p, "Интерфейс");
            widgets::card(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Тема").font(theme::font_medium(14.0)).color(p.text));
                        ui.label(RichText::new("Светлая, тёмная или как в Windows").font(theme::font_regular(12.5)).color(p.text_secondary));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mut mode = ThemeMode::from_str(&self.prefs.theme);
                        egui::ComboBox::from_id_salt("theme_combo").selected_text(mode.label_ru()).width(160.0).show_ui(ui, |ui| {
                            for m in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
                                if ui.selectable_value(&mut mode, m, m.label_ru()).changed() {
                                    self.prefs.theme = mode.as_str().to_string();
                                    self.prefs.save();
                                }
                            }
                        });
                    });
                });
                ui.add_space(10.0);
                widgets::hline(ui, p);
                ui.add_space(10.0);
                let mut close = self.prefs.close_to_tray;
                if settings_toggle_row(ui, p, "Закрывать окно в трей", "Кнопка закрытия прячет окно; защита продолжает работать в фоне", &mut close).changed() {
                    self.prefs.close_to_tray = close;
                    self.prefs.save();
                }
                ui.add_space(8.0);
                let mut notify = self.prefs.notifications;
                if settings_toggle_row(ui, p, "Уведомления о находках", "Показывать системное уведомление, когда окно скрыто и обнаружена угроза или подозрительный файл", &mut notify).changed() {
                    self.prefs.notifications = notify;
                    self.prefs.save();
                }
            });
            ui.add_space(16.0);

            // ---------------- About ----------------
            widgets::section_label(ui, p, "О программе");
            widgets::card(p).show(ui, |ui| {
                about_row(ui, p, "TrustAV", trustav_ipc::SERVICE_VERSION);
                about_row(ui, p, "Служба защиты", &state_snap.as_ref().map(|s| s.service_version.clone()).unwrap_or_else(|| "недоступна".into()));
                about_row(ui, p, "Правила обнаружения", &state_snap.as_ref().map(|s| s.rules.version.clone()).unwrap_or_else(|| "—".into()));
                about_row(ui, p, "Платформа", "Windows 10/11 x64");
                ui.add_space(6.0);
                ui.label(RichText::new("Работает рядом с Microsoft Defender и не отключает его. Без телеметрии, рекламы и облачной отправки файлов.").font(theme::font_regular(12.5)).color(p.text_secondary));
                ui.add_space(4.0);
                ui.label(RichText::new("Fira Sans и JetBrains Mono — SIL OFL; Lucide — ISC; движок YARA-X; интерфейс egui.").font(theme::font_regular(11.5)).color(p.text_muted));
            });
            ui.add_space(12.0);
        });

        // Remove exclusion confirmation.
        if let Some(ex) = self.settings_page.remove_candidate.clone() {
            let lines = vec![
                format!("{}: {}", if ex.kind == "path" { "Путь" } else { "SHA-256" }, ex.value),
                "Файл или папка снова начнут проверяться сразу после удаления исключения.".to_string(),
            ];
            match widgets::confirm_dialog(ui.ctx(), p, "Убрать исключение?", &lines, "Убрать", false, "shield-check") {
                widgets::ConfirmResult::Confirm => {
                    self.settings_page.remove_candidate = None;
                    match self.request(&Request::RemoveExclusion { kind: ex.kind.clone(), value: ex.value.clone() }) {
                        Ok(_) => {
                            self.settings_page.notice = Some("Исключение удалено".into());
                            self.settings_page.error = None;
                            self.refresh_now();
                            if let Ok(Response::Exclusions(list)) = self.request(&Request::ListExclusions) {
                                self.settings_page.exclusions = list;
                            }
                        }
                        Err(e) => self.settings_page.error = Some(e),
                    }
                }
                widgets::ConfirmResult::Cancel => self.settings_page.remove_candidate = None,
                widgets::ConfirmResult::None => {}
            }
        }
        let _ = sys::is_admin();
    }
}

fn settings_toggle_row(ui: &mut Ui, p: &Palette, title: &str, description: &str, value: &mut bool) -> egui::Response {
    let mut toggle_resp: Option<egui::Response> = None;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).font(theme::font_medium(14.0)).color(p.text));
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(description).font(theme::font_regular(12.5)).color(p.text_secondary)).wrap());
        });
        ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
            ui.add_space(8.0);
            toggle_resp = Some(widgets::toggle(ui, p, value));
        });
    });
    toggle_resp.expect("toggle is always drawn")
}

fn hour_minute_pickers(ui: &mut Ui, _p: &Palette, id: &str, hour: &mut u8, minute: &mut u8) {
    egui::ComboBox::from_id_salt(format!("{id}_h"))
        .selected_text(format!("{:02}", *hour))
        .width(64.0)
        .show_ui(ui, |ui| {
            for h in 0..24u8 {
                ui.selectable_value(hour, h, format!("{h:02}"));
            }
        });
    ui.label(RichText::new(":").font(theme::font_medium(14.0)).color(_p.text_secondary));
    egui::ComboBox::from_id_salt(format!("{id}_m"))
        .selected_text(format!("{:02}", *minute))
        .width(64.0)
        .show_ui(ui, |ui| {
            for m in (0..60u8).step_by(5) {
                ui.selectable_value(minute, m, format!("{m:02}"));
            }
        });
}

fn about_row(ui: &mut Ui, p: &Palette, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).font(theme::font_regular(13.0)).color(p.text_secondary));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).font(theme::font_mono(12.0)).color(p.text));
        });
    });
    ui.add_space(2.0);
}

#[allow(dead_code)]
fn _keep(_: CornerRadius, _: Stroke) {}
