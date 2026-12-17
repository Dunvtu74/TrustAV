//! Quarantine page: encrypted vault browsing, restore through the user
//! process and permanent deletion with confirmation.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{
    call_timeout, restore_download, QuarantineEntry, Request, Response,
};

use crate::app::TrustAvApp;
use crate::icons::glyph;
use crate::theme::{self, Palette};
use crate::util::{format_bytes, format_ts, source_label};
use crate::widgets::{self, BtnKind};

enum QMsg {
    Restored(Result<String, String>),
    Deleted(Result<String, String>),
}

#[derive(Default)]
pub struct QuarantinePage {
    entries: Vec<QuarantineEntry>,
    loaded: bool,
    stale: bool,
    selected: Option<String>,
    error: Option<String>,
    notice: Option<String>,
    restore_candidate: Option<QuarantineEntry>,
    delete_candidate: Option<QuarantineEntry>,
    busy: Option<String>,
    rx: Option<Receiver<QMsg>>,
}

impl QuarantinePage {
    pub fn mark_stale(&mut self) {
        self.stale = true;
    }
    pub fn on_open(&mut self) {
        self.stale = true;
        self.error = None;
    }

    fn reload(&mut self, pipe: &str, service_ok: bool) {
        if !service_ok || (!self.stale && self.loaded) {
            return;
        }
        self.stale = false;
        match call_timeout(pipe, &Request::ListQuarantine, Duration::from_secs(6)) {
            Ok(Response::Quarantine(list)) => {
                self.entries = list;
                self.loaded = true;
                self.error = None;
                if let Some(sel) = &self.selected {
                    if !self.entries.iter().any(|e| &e.id == sel) {
                        self.selected = self.entries.first().map(|e| e.id.clone());
                    }
                } else {
                    self.selected = self.entries.first().map(|e| e.id.clone());
                }
            }
            Ok(Response::Error { message }) => self.error = Some(message),
            Err(e) => self.error = Some(e.to_string()),
            _ => {}
        }
    }

    fn poll_worker(&mut self, pipe: &str) {
        let msg = self.rx.as_ref().and_then(|rx| match rx.try_recv() {
            Ok(m) => Some(m),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        });
        if let Some(msg) = msg {
            self.busy = None;
            self.rx = None;
            self.stale = true;
            match msg {
                QMsg::Restored(Ok(path)) => {
                    self.notice = Some(format!("Файл возвращён: {path}"));
                    self.error = None;
                }
                QMsg::Restored(Err(e)) => {
                    self.error = Some(e);
                }
                QMsg::Deleted(Ok(name)) => {
                    self.notice = Some(format!("Файл удалён из карантина: {name}"));
                    self.error = None;
                }
                QMsg::Deleted(Err(e)) => self.error = Some(e),
            }
        }
        let _ = pipe;
    }

    pub fn page_view(&mut self, ui: &mut Ui, p: &Palette, pipe: &str, service_ok: bool) {
        self.poll_worker(pipe);
        self.reload(pipe, service_ok);

        ui.label(RichText::new("Карантин").font(theme::font_semibold(24.0)).color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new("Файлы с высокой уверенностью хранятся здесь в зашифрованном виде. TrustAV не удаляет их без вашего решения.").font(theme::font_regular(14.0)).color(p.text_secondary));
        ui.add_space(12.0);

        if let Some(err) = self.error.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Ошибка", &err, None);
            ui.add_space(8.0);
        }
        if let Some(msg) = self.notice.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
            ui.add_space(8.0);
        }
        if let Some(busy) = self.busy.clone() {
            widgets::notice_box(ui, p, widgets::NoticeKind::Info, &busy, "Операция выполняется, подождите…", None);
            ui.add_space(8.0);
        }

        if self.entries.is_empty() {
            egui::Frame::NONE
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                .inner_margin(egui::Margin::same(20))
                .show(ui, |ui| {
                    widgets::empty_state(ui, p, "archive", "Карантин пуст", "Сюда попадают только файлы, в которых TrustAV уверен на 4–5 из 5. Подозрительные файлы остаются на месте до вашего решения.");
                });
            return;
        }

        let avail_h = ui.available_height().max(200.0);
        let left_w = ((ui.available_width() - 16.0) * 0.4).clamp(280.0, 420.0);
        let selected_entry = self
            .selected
            .as_ref()
            .and_then(|id| self.entries.iter().find(|e| &e.id == id).cloned());
        let mut click_select: Option<String> = None;
        let mut want_restore = false;
        let mut want_delete = false;

        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, avail_h), Layout::top_down(Align::LEFT), |ui| {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("quarantine_list").auto_shrink([false, true]).show(ui, |ui| {
                            for e in &self.entries {
                                let selected = self.selected.as_deref() == Some(e.id.as_str());
                                let (resp, _) = widgets::row_frame(ui, p, selected, 60.0, true, |ui| {
                                    let vcolor = p.verdict_color(e.verdict);
                                    let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                                    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph("file-warning").to_string(), theme::font_icon(18.0), vcolor);
                                    ui.add_space(2.0);
                                    ui.vertical(|ui| {
                                        ui.add_space(9.0);
                                        ui.add(egui::Label::new(RichText::new(&e.name).font(theme::font_medium(13.5)).color(p.text)).truncate());
                                        ui.add_space(2.0);
                                        ui.label(RichText::new(format!("{} · {}", format_ts(e.ts, true), format_bytes(e.size))).font(theme::font_mono(10.5)).color(p.text_muted));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add_space(4.0);
                                        ui.label(RichText::new(if e.confidence >= 5 { "5/5" } else { "4/5" }).font(theme::font_mono(10.5)).color(vcolor));
                                    });
                                });
                                if resp.clicked() {
                                    click_select = Some(e.id.clone());
                                }
                            }
                        });
                    });
            });
            ui.add_space(16.0);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail_h), Layout::top_down(Align::LEFT), |ui| {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("quarantine_detail").auto_shrink([false, true]).show(ui, |ui| {
                            if let Some(e) = &selected_entry {
                                let vcolor = p.verdict_color(e.verdict);
                                let vbg = p.verdict_bg(e.verdict);
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&e.name).font(theme::font_semibold(17.0)).color(p.text));
                                        ui.add_space(2.0);
                                        ui.label(RichText::new(format!("Помещён в карантин {} · {}", format_ts(e.ts, true), source_label(&e.source))).font(theme::font_regular(12.5)).color(p.text_muted));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                                        widgets::badge(ui, e.verdict.label_ru(), vcolor, vbg, None);
                                    });
                                });
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("Уверенность {}/5", e.confidence)).font(theme::font_mono(11.5)).color(p.text_secondary));
                                    ui.add_space(4.0);
                                    widgets::confidence_scale(ui, p, e.confidence);
                                });
                                ui.add_space(12.0);
                                widgets::hline(ui, p);
                                ui.add_space(10.0);
                                detail_label(ui, p, "Исходный путь");
                                ui.add(egui::Label::new(RichText::new(&e.original_path).font(theme::font_mono(11.5)).color(p.text_secondary)).wrap());
                                ui.add_space(8.0);
                                detail_label(ui, p, "SHA-256");
                                ui.add(egui::Label::new(RichText::new(&e.sha256).font(theme::font_mono(11.0)).color(p.text_secondary)).wrap());
                                ui.add_space(8.0);
                                detail_label(ui, p, "Размер и семейство");
                                ui.label(RichText::new(format!("{} · {}", format_bytes(e.size), e.family.clone().unwrap_or_else(|| "семейство не определено".into()))).font(theme::font_regular(13.0)).color(p.text_secondary));
                                if !e.evidence.is_empty() {
                                    ui.add_space(12.0);
                                    detail_label(ui, p, "Почему файл здесь");
                                    crate::pages::draw_evidence(ui, p, &e.evidence, vcolor);
                                }
                                ui.add_space(14.0);
                                ui.horizontal_wrapped(|ui| {
                                    let can_act = self.busy.is_none();
                                    if widgets::button(ui, p, "Вернуть файл", Some("rotate-ccw"), BtnKind::Secondary, can_act).clicked() {
                                        want_restore = true;
                                    }
                                    if widgets::button(ui, p, "Удалить навсегда", Some("trash-2"), BtnKind::DangerGhost, can_act).clicked() {
                                        want_delete = true;
                                    }
                                });
                                ui.add_space(6.0);
                                ui.label(RichText::new("При возврате SHA-256 файла добавляется в исключения, иначе файловый монитор снова поместит его в карантин. Исключение можно убрать в настройках.").font(theme::font_regular(12.0)).color(p.text_muted));
                            } else {
                                widgets::empty_state(ui, p, "archive", "Выберите файл", "Слева — список, здесь появятся подробности и действия");
                            }
                        });
                    });
            });
        });
        if let Some(id) = click_select {
            self.selected = Some(id);
        }
        if want_restore {
            if let Some(e) = selected_entry.clone() {
                self.restore_candidate = Some(e);
            }
        }
        if want_delete {
            if let Some(e) = selected_entry.clone() {
                self.delete_candidate = Some(e);
            }
        }

        // Restore confirmation modal.
        if let Some(e) = self.restore_candidate.clone() {
            let lines = vec![
                format!("Файл «{}» будет возвращён по исходному пути. Если путь недоступен или файл уже существует, он будет сохранён в Загрузки под новым именем.", e.name),
                "SHA-256 файла будет добавлен в исключения, чтобы защита не заблокировала его снова. Удалить исключение можно в настройках.".to_string(),
                "Верните файл, только если уверены, что это ложное срабатывание.".to_string(),
            ];
            match widgets::confirm_dialog(ui.ctx(), p, "Вернуть файл из карантина?", &lines, "Вернуть файл", false, "rotate-ccw") {
                widgets::ConfirmResult::Confirm => {
                    self.restore_candidate = None;
                    self.busy = Some(format!("Восстанавливаем «{}»…", e.name));
                    self.error = None;
                    self.notice = None;
                    let (tx, rx) = channel();
                    self.rx = Some(rx);
                    let pipe = pipe.to_string();
                    thread::spawn(move || {
                        let res = restore_worker(&pipe, &e);
                        let _ = tx.send(QMsg::Restored(res));
                    });
                }
                widgets::ConfirmResult::Cancel => self.restore_candidate = None,
                widgets::ConfirmResult::None => {}
            }
        }

        // Delete confirmation modal.
        if let Some(e) = self.delete_candidate.clone() {
            let lines = vec![
                format!("Файл «{}» будет удалён из зашифрованного карантина без возможности восстановления.", e.name),
                format!("Исходный путь: {}", e.original_path),
            ];
            match widgets::confirm_dialog(ui.ctx(), p, "Удалить файл навсегда?", &lines, "Удалить навсегда", true, "trash-2") {
                widgets::ConfirmResult::Confirm => {
                    self.delete_candidate = None;
                    self.busy = Some(format!("Удаляем «{}»…", e.name));
                    let (tx, rx) = channel();
                    self.rx = Some(rx);
                    let pipe = pipe.to_string();
                    let id = e.id.clone();
                    let name = e.name.clone();
                    thread::spawn(move || {
                        let res = match call_timeout(&pipe, &Request::QuarantineDelete { id }, Duration::from_secs(8)) {
                            Ok(Response::Ok) => Ok(name),
                            Ok(Response::Error { message }) => Err(message),
                            Ok(_) => Err("Неожиданный ответ службы".into()),
                            Err(err) => Err(err.to_string()),
                        };
                        let _ = tx.send(QMsg::Deleted(res));
                    });
                }
                widgets::ConfirmResult::Cancel => self.delete_candidate = None,
                widgets::ConfirmResult::None => {}
            }
        }
    }
}

impl TrustAvApp {
    pub fn page_quarantine(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe = self.pipe.clone();
        let ok = self.overview.is_some();
        self.quarantine_page.page_view(ui, p, &pipe, ok);
        let previous_count = self.last_quarantine_count;
        let _ = previous_count;
    }
}

fn detail_label(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(RichText::new(text).font(theme::font_medium(12.0)).color(p.text_muted));
    ui.add_space(2.0);
}

fn unique_path(path: &Path) -> PathBuf {
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
    let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for i in 1..10_000 {
        let candidate = parent.join(format!("{stem} (восстановлен {i}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem} (восстановлен){ext}"))
}

fn restore_worker(pipe: &str, entry: &QuarantineEntry) -> Result<String, String> {
    let (header, data) = restore_download(pipe, &entry.id, Duration::from_secs(20)).map_err(|e| e.to_string())?;
    // Register the exclusion before writing so the watcher does not grab the
    // restored file again. It is rolled back if writing fails.
    let mut exclusion_added = false;
    match call_timeout(
        pipe,
        &Request::AddExclusion {
            kind: "sha256".into(),
            value: header.sha256.clone(),
        },
        Duration::from_secs(8),
    ) {
        Ok(Response::Ok) => exclusion_added = true,
        Ok(Response::Error { message }) => return Err(format!("Не удалось добавить исключение: {message}")),
        Ok(_) => return Err("Неожиданный ответ службы".into()),
        Err(e) => return Err(e.to_string()),
    }

    let primary = PathBuf::from(&header.original_path);
    let primary = if primary.exists() { unique_path(&primary) } else { primary };
    let dest = match write_restored(&primary, &data) {
        Ok(path) => path,
        Err(first_err) => {
            let downloads = trustav_platform::sys::profile_dir().join("Downloads");
            let mut alt = downloads.join(&header.name);
            if alt.exists() {
                alt = unique_path(&alt);
            }
            match write_restored(&alt, &data) {
                Ok(path) => path,
                Err(second_err) => {
                    if exclusion_added {
                        let _ = call_timeout(
                            pipe,
                            &Request::RemoveExclusion {
                                kind: "sha256".into(),
                                value: header.sha256.clone(),
                            },
                            Duration::from_secs(8),
                        );
                    }
                    return Err(format!("Не удалось записать файл: {second_err} (исходный путь: {first_err})"));
                }
            }
        }
    };

    match call_timeout(
        pipe,
        &Request::QuarantineRestoreConfirm {
            id: entry.id.clone(),
            add_exclusion: true,
        },
        Duration::from_secs(10),
    ) {
        Ok(Response::Ok) => Ok(dest.to_string_lossy().to_string()),
        Ok(Response::Error { message }) => Err(format!("Файл записан в {}, но подтверждение карантина не прошло: {message}", dest.display())),
        Ok(_) => Err("Неожиданный ответ службы при подтверждении восстановления".into()),
        Err(e) => Err(format!("Файл записан в {}, но подтверждение карантина не прошло: {e}", dest.display())),
    }
}

fn write_restored(path: &Path, data: &[u8]) -> Result<PathBuf, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("папка недоступна: {e}"))?;
    }
    fs::write(path, data).map_err(|e| e.to_string())?;
    Ok(path.to_path_buf())
}
