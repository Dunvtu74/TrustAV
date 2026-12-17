//! Processes page: live snapshot with signer information and careful actions
//! (scan, reveal, terminate own process with confirmation).

use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use egui::{Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{ScanKind, ScanSource};
use trustav_platform::authenticode::SignatureState;
use trustav_platform::processes::{self, ProcessInfo};

use crate::app::TrustAvApp;
use crate::theme::{self, Palette};
use crate::util::{format_bytes, truncate_middle};
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct ProcessesPage {
    procs: Vec<ProcessInfo>,
    rx: Option<Receiver<Result<Vec<ProcessInfo>, String>>>,
    loading_initial: bool,
    selected: Option<u32>,
    error: Option<String>,
    notice: Option<String>,
    last_refresh: Option<Instant>,
    verifying: bool,
    confirm_kill: Option<ProcessInfo>,
}

impl ProcessesPage {
    pub fn on_open(&mut self) {
        self.error = None;
        if self.procs.is_empty() {
            self.start_load(true);
        } else {
            self.last_refresh = None;
        }
    }

    fn start_load(&mut self, verify: bool) {
        if self.rx.is_some() {
            return;
        }
        self.loading_initial = self.procs.is_empty();
        self.verifying = verify;
        self.last_refresh = Some(Instant::now());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        thread::spawn(move || {
            let res = std::panic::catch_unwind(|| processes::list_processes(verify))
                .map_err(|_| "Не удалось получить список процессов".to_string());
            let _ = tx.send(res);
        });
    }

    fn poll(&mut self) {
        let msg = self.rx.as_ref().and_then(|rx| match rx.try_recv() {
            Ok(m) => Some(m),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("Поток завершился".into())),
        });
        if let Some(res) = msg {
            let was_verify = self.verifying;
            self.rx = None;
            self.loading_initial = false;
            match res {
                Ok(mut list) => {
                    if !was_verify {
                        let old: HashMap<String, trustav_platform::authenticode::SignatureInfo> = self
                            .procs
                            .iter()
                            .filter_map(|p| Some((p.path.clone()?, p.signature.clone()?)))
                            .collect();
                        for p in list.iter_mut() {
                            if p.signature.is_none() {
                                if let Some(path) = &p.path {
                                    if let Some(sig) = old.get(path) {
                                        p.signature = Some(sig.clone());
                                    }
                                }
                            }
                        }
                    }
                    self.procs = list;
                    self.error = None;
                    if let Some(sel) = self.selected {
                        if !self.procs.iter().any(|p| p.pid == sel) {
                            self.selected = None;
                        }
                    }
                }
                Err(e) => self.error = Some(e),
            }
        }
    }
}

impl TrustAvApp {
    pub fn page_processes(&mut self, ui: &mut Ui, p: &Palette) {
        self.processes_page.poll();
        if self.processes_page.rx.is_none() {
            let due = self
                .processes_page
                .last_refresh
                .map(|t| t.elapsed() > Duration::from_millis(2500))
                .unwrap_or(true);
            if due {
                self.processes_page.start_load(false);
            }
        }

        ui.label(RichText::new("Процессы").font(theme::font_semibold(24.0)).color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new("Запущенные программы с путём, владельцем и цифровой подписью. TrustAV не завершает процессы автоматически.").font(theme::font_regular(14.0)).color(p.text_secondary));
        ui.add_space(10.0);

        if let Some(err) = self.processes_page.error.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Ошибка", &err, None);
            ui.add_space(8.0);
        }
        if let Some(msg) = self.processes_page.notice.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
            ui.add_space(8.0);
        }

        let selected_proc: Option<ProcessInfo> = self
            .processes_page
            .selected
            .and_then(|pid| self.processes_page.procs.iter().find(|pr| pr.pid == pid).cloned());
        let mut scan_path: Option<String> = None;
        let mut reveal_path: Option<String> = None;
        let mut ask_kill: Option<ProcessInfo> = None;

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Процессов: {}", self.processes_page.procs.len())).font(theme::font_regular(12.5)).color(p.text_muted));
            if self.processes_page.verifying || self.processes_page.loading_initial {
                ui.label(RichText::new("· проверяем подписи…").font(theme::font_regular(12.5)).color(p.text_muted));
            }
            if let Some(pr) = &selected_proc {
                ui.add_space(12.0);
                if let Some(path) = &pr.path {
                    if widgets::button(ui, p, "Проверить файл", Some("scan-search"), BtnKind::Secondary, true).clicked() {
                        scan_path = Some(path.clone());
                    }
                    if widgets::button(ui, p, "Открыть папку", Some("folder-open"), BtnKind::Ghost, true).clicked() {
                        reveal_path = Some(path.clone());
                    }
                }
                let can_kill = pr.owned_by_current_user && pr.pid > 4;
                let btn = widgets::button(ui, p, "Завершить процесс", Some("x"), BtnKind::DangerGhost, can_kill);
                let btn = if can_kill { btn } else { btn.on_hover_text("Можно завершать только собственные незащищённые процессы") };
                if btn.clicked() {
                    ask_kill = Some(pr.clone());
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::icon_button(ui, p, "refresh-cw", "Обновить сейчас", true).clicked() {
                    self.processes_page.last_refresh = None;
                }
            });
        });
        ui.add_space(8.0);

        if let Some(path) = scan_path {
            if let Err(e) = self.start_scan(ScanKind::Custom, Some(path), ScanSource::Manual) {
                self.processes_page.error = Some(e);
            }
        }
        if let Some(path) = reveal_path {
            trustav_platform::processes::reveal_in_explorer(std::path::Path::new(&path));
        }
        if let Some(pr) = ask_kill {
            self.processes_page.confirm_kill = Some(pr);
        }

        let avail_h = ui.available_height().max(200.0);
        let mut clicked_pid: Option<u32> = None;
        // Table header.
        ui.horizontal(|ui| {
            let total = ui.available_width();
            let (w_name, w_user, w_pub, w_mem) = (210.0_f32.min(total * 0.24), 140.0_f32.min(total * 0.16), 170.0_f32.min(total * 0.2), 76.0);
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(Vec2::new(w_name, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Процесс").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(w_user, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Пользователь").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(w_pub, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Издатель / подпись").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(w_mem, 18.0), Layout::right_to_left(Align::Center), |ui| { ui.label(RichText::new("Память").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.label(RichText::new("Путь").font(theme::font_medium(11.5)).color(p.text_muted));
        });
        ui.add_space(4.0);

        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("processes_scroll").max_height((avail_h - 36.0).max(120.0)).auto_shrink([false, false]).show(ui, |ui| {
                    if self.processes_page.loading_initial && self.processes_page.procs.is_empty() {
                        ui.add_space(24.0);
                        ui.vertical_centered(|ui| {
                            ui.spinner();
                            ui.add_space(6.0);
                            ui.label(RichText::new("Загружаем процессы и проверяем подписи…").font(theme::font_regular(13.0)).color(p.text_secondary));
                        });
                        ui.add_space(24.0);
                    }
                    let total = ui.available_width();
                    let w_name = 210.0_f32.min(total * 0.24);
                    let w_user = 140.0_f32.min(total * 0.16);
                    let w_pub = 170.0_f32.min(total * 0.2);
                    let w_mem = 76.0;
                    for pr in &self.processes_page.procs {
                        let selected = self.processes_page.selected == Some(pr.pid);
                        let (resp, _) = widgets::row_frame(ui, p, selected, 42.0, true, |ui| {
                            ui.allocate_ui_with_layout(Vec2::new(w_name, 36.0), Layout::left_to_right(Align::Center), |ui| {
                                ui.add(egui::Label::new(RichText::new(&pr.name).font(theme::font_medium(13.0)).color(p.text)).truncate());
                                ui.label(RichText::new(format!("· {}", pr.pid)).font(theme::font_mono(10.5)).color(p.text_muted));
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w_user, 36.0), Layout::left_to_right(Align::Center), |ui| {
                                let user = pr.user.as_deref().and_then(|u| u.split('\\').next_back()).unwrap_or("—");
                                ui.add(egui::Label::new(RichText::new(user).font(theme::font_regular(12.5)).color(p.text_secondary)).truncate()).on_hover_text(pr.user.clone().unwrap_or_default());
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w_pub, 36.0), Layout::left_to_right(Align::Center), |ui| {
                                let (text, color) = signature_label(pr, p);
                                ui.add(egui::Label::new(RichText::new(text).font(theme::font_regular(12.5)).color(color)).truncate());
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w_mem, 36.0), Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(format_bytes(pr.memory_bytes)).font(theme::font_mono(11.0)).color(p.text_secondary));
                            });
                            let path = pr.path.as_deref().unwrap_or("—");
                            let shown = truncate_middle(path, 46);
                            ui.add(egui::Label::new(RichText::new(shown).font(theme::font_mono(10.5)).color(p.text_muted)).truncate()).on_hover_text(path);
                        });
                        if resp.clicked() {
                            clicked_pid = Some(pr.pid);
                        }
                    }
                });
            });
        if let Some(pid) = clicked_pid {
            self.processes_page.selected = if self.processes_page.selected == Some(pid) { None } else { Some(pid) };
        }

        if let Some(pr) = self.processes_page.confirm_kill.clone() {
            let lines = vec![
                format!("Процесс: {} (PID {})", pr.name, pr.pid),
                "Несохранённые данные программы будут потеряны. Завершайте процесс только если уверены, что он не нужен системе.".to_string(),
            ];
            match widgets::confirm_dialog(ui.ctx(), p, "Завершить процесс?", &lines, "Завершить", true, "x") {
                widgets::ConfirmResult::Confirm => {
                    self.processes_page.confirm_kill = None;
                    match processes::terminate_process(pr.pid) {
                        Ok(()) => {
                            self.processes_page.notice = Some(format!("Процесс {} завершён", pr.name));
                            self.processes_page.error = None;
                            self.processes_page.last_refresh = None;
                        }
                        Err(e) => {
                            self.processes_page.error = Some(e);
                            self.processes_page.notice = None;
                        }
                    }
                }
                widgets::ConfirmResult::Cancel => self.processes_page.confirm_kill = None,
                widgets::ConfirmResult::None => {}
            }
        }
        let _ = (Sense::hover(), BtnKind::Ghost);
    }
}

fn signature_label(pr: &ProcessInfo, p: &Palette) -> (String, egui::Color32) {
    match &pr.signature {
        Some(sig) if sig.state == SignatureState::Valid => {
            let name = sig.publisher.clone().unwrap_or_else(|| "подпись из каталога Windows".into());
            (name, p.text_secondary)
        }
        Some(sig) if sig.state == SignatureState::Invalid => ("Подпись недействительна".into(), p.warning),
        Some(sig) if sig.state == SignatureState::NotSigned => ("Без подписи".into(), p.text_muted),
        _ => ("—".into(), p.text_muted),
    }
}
