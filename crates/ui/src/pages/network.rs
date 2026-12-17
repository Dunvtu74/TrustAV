//! Network page: read-only TCP/UDP connections mapped to owning processes.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use egui::{Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{ScanKind, ScanSource};
use trustav_platform::authenticode::SignatureState;
use trustav_platform::network::{self, ConnectionInfo};
use trustav_platform::processes::{self, ProcessInfo};

use crate::app::TrustAvApp;
use crate::theme::{self, Palette};
use crate::widgets::{self, BtnKind};

type NetPayload = (Vec<ConnectionInfo>, Vec<ProcessInfo>);

#[derive(Default)]
pub struct NetworkPage {
    conns: Vec<ConnectionInfo>,
    flagged: HashSet<u32>,
    proc_by_pid: HashMap<u32, ProcessInfo>,
    rx: Option<Receiver<Result<NetPayload, String>>>,
    error: Option<String>,
    last_refresh: Option<Instant>,
    loading_initial: bool,
    selected: Option<usize>,
}

impl NetworkPage {
    pub fn on_open(&mut self) {
        self.error = None;
        self.last_refresh = None;
        if self.conns.is_empty() {
            self.start_load();
        }
    }

    fn start_load(&mut self) {
        if self.rx.is_some() {
            return;
        }
        self.loading_initial = self.conns.is_empty();
        self.last_refresh = Some(Instant::now());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        thread::spawn(move || {
            let res = std::panic::catch_unwind(|| {
                let conns = network::list_connections();
                let procs = processes::list_processes(true);
                (conns, procs)
            })
            .map_err(|_| "Не удалось получить список соединений".to_string());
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
            self.rx = None;
            self.loading_initial = false;
            match res {
                Ok((conns, procs)) => {
                    let mut flagged = HashSet::new();
                    let mut map = HashMap::new();
                    for p in procs {
                        let suspicious_location = p
                            .path
                            .as_deref()
                            .map(is_user_writable_location)
                            .unwrap_or(false);
                        let unsigned = !p
                            .signature
                            .as_ref()
                            .map(|s| s.state == SignatureState::Valid)
                            .unwrap_or(false);
                        if suspicious_location && unsigned {
                            flagged.insert(p.pid);
                        }
                        map.insert(p.pid, p);
                    }
                    self.flagged = flagged;
                    self.proc_by_pid = map;
                    self.conns = conns;
                    self.error = None;
                    if let Some(sel) = self.selected {
                        if sel >= self.conns.len() {
                            self.selected = None;
                        }
                    }
                }
                Err(e) => self.error = Some(e),
            }
        }
    }
}

fn is_user_writable_location(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains(r"\appdata\")
        || lower.contains(r"\temp\")
        || lower.contains(r"\downloads\")
        || lower.contains(r"\users\public\")
        || lower.contains(r"\desktop\")
        || lower.contains(r"\documents\")
}

impl TrustAvApp {
    pub fn page_network(&mut self, ui: &mut Ui, p: &Palette) {
        self.network_page.poll();
        if self.network_page.rx.is_none() {
            let due = self
                .network_page
                .last_refresh
                .map(|t| t.elapsed() > Duration::from_millis(2500))
                .unwrap_or(true);
            if due {
                self.network_page.start_load();
            }
        }

        ui.label(RichText::new("Сеть").font(theme::font_semibold(24.0)).color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new("Активные TCP- и UDP-соединения с привязкой к процессам. Только просмотр: TrustAV не блокирует трафик и не заменяет сетевой экран.").font(theme::font_regular(14.0)).color(p.text_secondary));
        ui.add_space(10.0);
        if let Some(err) = self.network_page.error.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Ошибка", &err, None);
            ui.add_space(8.0);
        }

        let selected_conn: Option<ConnectionInfo> = self
            .network_page
            .selected
            .and_then(|i| self.network_page.conns.get(i).cloned());
        let mut scan_path: Option<String> = None;
        let mut reveal_path: Option<String> = None;
        let proc_info = selected_conn.as_ref().and_then(|c| self.network_page.proc_by_pid.get(&c.pid).cloned());

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Соединений: {}", self.network_page.conns.len())).font(theme::font_regular(12.5)).color(p.text_muted));
            if let Some(pr) = &proc_info {
                ui.add_space(12.0);
                if let Some(path) = &pr.path {
                    if widgets::button(ui, p, "Проверить файл процесса", Some("scan-search"), BtnKind::Secondary, true).clicked() {
                        scan_path = Some(path.clone());
                    }
                    if widgets::button(ui, p, "Открыть папку", Some("folder-open"), BtnKind::Ghost, true).clicked() {
                        reveal_path = Some(path.clone());
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::icon_button(ui, p, "refresh-cw", "Обновить сейчас", true).clicked() {
                    self.network_page.last_refresh = None;
                }
            });
        });
        ui.add_space(6.0);

        if let Some(path) = scan_path {
            if let Err(e) = self.start_scan(ScanKind::Custom, Some(path), ScanSource::Manual) {
                self.network_page.error = Some(e);
            }
        }
        if let Some(path) = reveal_path {
            processes::reveal_in_explorer(std::path::Path::new(&path));
        }

        let note = widgets::notice_box(
            ui,
            p,
            widgets::NoticeKind::Info,
            "Янтарная точка — не приговор",
            "Она означает, что процесс без действительной подписи запущен из папки, доступной для записи пользователю, и имеет сетевые соединения. Это повод присмотреться, а не обнаруженная угроза.",
            None,
        );
        let _ = note;
        ui.add_space(8.0);

        let avail_h = ui.available_height().max(200.0);
        let header_row_w = ui.available_width().max(900.0);
        let header_addr_w = (header_row_w - 320.0 - 64.0 - 64.0 - 110.0 - 70.0 - 16.0).max(300.0);
        let header_local_w = header_addr_w * 0.5;
        let header_remote_w = header_addr_w * 0.5;
        ui.horizontal(|ui| {
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(Vec2::new(200.0, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Процесс").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(64.0, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Протокол").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(header_local_w, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Локальный адрес").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(header_remote_w, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Удалённый адрес").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.allocate_ui_with_layout(Vec2::new(110.0, 18.0), Layout::left_to_right(Align::Center), |ui| { ui.label(RichText::new("Состояние").font(theme::font_medium(11.5)).color(p.text_muted)); });
            ui.label(RichText::new("PID").font(theme::font_medium(11.5)).color(p.text_muted));
        });
        ui.add_space(4.0);

        let mut clicked: Option<usize> = None;
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("network_scroll").max_height((avail_h - 36.0).max(120.0)).auto_shrink([false, false]).show(ui, |ui| {
                    if self.network_page.loading_initial && self.network_page.conns.is_empty() {
                        ui.add_space(24.0);
                        ui.vertical_centered(|ui| {
                            ui.spinner();
                            ui.add_space(6.0);
                            ui.label(RichText::new("Читаем таблицы соединений…").font(theme::font_regular(13.0)).color(p.text_secondary));
                        });
                        ui.add_space(24.0);
                        return;
                    }
                    if self.network_page.conns.is_empty() {
                        widgets::empty_state(ui, p, "network", "Активных соединений нет", "Список обновляется автоматически, пока открыт этот экран");
                        return;
                    }
                    let row_w = ui.available_width().max(900.0);
                    let avail_for_addr = (row_w - 320.0 - 64.0 - 64.0 - 110.0 - 70.0 - 16.0).max(300.0);
                    let (w_local, w_remote) = (avail_for_addr * 0.5, avail_for_addr * 0.5);
                    for (i, c) in self.network_page.conns.iter().enumerate() {
                        let selected = self.network_page.selected == Some(i);
                        let flagged = self.network_page.flagged.contains(&c.pid);
                        let (resp, _) = widgets::row_frame(ui, p, selected, 38.0, true, |ui| {
                            ui.allocate_ui_with_layout(Vec2::new(200.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
                                if flagged {
                                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                                    ui.painter().circle_filled(dot.center(), 3.2, p.warning);
                                } else {
                                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                                    ui.painter().circle_filled(dot.center(), 2.0, p.border_strong);
                                }
                                ui.add(egui::Label::new(RichText::new(&c.process).font(theme::font_medium(12.5)).color(p.text)).truncate());
                            });
                            ui.allocate_ui_with_layout(Vec2::new(64.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
                                ui.label(RichText::new(&c.protocol).font(theme::font_mono(11.0)).color(p.text_secondary));
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w_local, 32.0), Layout::left_to_right(Align::Center), |ui| {
                                ui.add(egui::Label::new(RichText::new(&c.local).font(theme::font_mono(11.0)).color(p.text_secondary)).truncate());
                            });
                            ui.allocate_ui_with_layout(Vec2::new(w_remote, 32.0), Layout::left_to_right(Align::Center), |ui| {
                                ui.add(egui::Label::new(RichText::new(&c.remote).font(theme::font_mono(11.0)).color(if c.remote == "—" { p.text_muted } else { p.text })).truncate());
                            });
                            ui.allocate_ui_with_layout(Vec2::new(110.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
                                let state_color = if c.state == "Установлено" { p.text_secondary } else { p.text_muted };
                                ui.add(egui::Label::new(RichText::new(&c.state).font(theme::font_regular(12.0)).color(state_color)).truncate());
                            });
                            ui.label(RichText::new(c.pid.to_string()).font(theme::font_mono(11.0)).color(p.text_muted));
                        });
                        if resp.clicked() {
                            clicked = Some(i);
                        }
                    }
                });
            });
        if let Some(i) = clicked {
            self.network_page.selected = if self.network_page.selected == Some(i) { None } else { Some(i) };
        }
    }
}
