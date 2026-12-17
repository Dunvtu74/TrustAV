//! Cleanup page: base categories run in the user process, deep categories are
//! allowlisted handlers executed by the service. Analysis always comes first.

use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{call_timeout, CleanupStatus, Request, Response};
use trustav_platform::cleanup::{
    analyze_base, base_defs, clean_base, deep_defs, CategoryAnalysis, CleanupDef, CleanupOutcome,
};

use crate::app::TrustAvApp;
use crate::theme::{self, Palette};
use crate::util::format_bytes;
use crate::widgets::{self, BtnKind};

struct CleanupRow {
    def: CleanupDef,
    selected: bool,
    analysis: Option<CategoryAnalysis>,
    analyzing: bool,
    touched: bool,
}

impl CleanupRow {
    fn new(def: CleanupDef, default_selected: bool) -> Self {
        Self {
            def,
            selected: default_selected,
            analysis: None,
            analyzing: true,
            touched: false,
        }
    }
}

enum AnalysisMsg {
    Base(CategoryAnalysis),
    Deep(Vec<CategoryAnalysis>),
    Done,
}

struct OutcomeRow {
    title: String,
    freed: u64,
    removed: u64,
    skipped: u64,
    message: String,
}

enum RunMsg {
    Progress(String),
    Finished { rows: Vec<OutcomeRow>, error: Option<String> },
}

#[derive(Default)]
pub struct CleanupPage {
    base: Vec<CleanupRow>,
    deep: Vec<CleanupRow>,
    started_once: bool,
    analysis_rx: Option<Receiver<AnalysisMsg>>,
    running: bool,
    progress_text: String,
    run_rx: Option<Receiver<RunMsg>>,
    outcomes: Vec<OutcomeRow>,
    error: Option<String>,
    notice: Option<String>,
    confirm_open: bool,
    confirm_step: Option<ConfirmStep>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfirmStep {
    Main,
    Deep,
}

impl Default for ConfirmStep {
    fn default() -> Self {
        ConfirmStep::Main
    }
}

impl CleanupPage {
    pub fn on_open(&mut self) {
        self.error = None;
    }

    pub fn on_overview_updated(&mut self) {}

    fn ensure_analysis(&mut self, pipe: &str, service_ok: bool) {
        if self.base.is_empty() {
            self.base = base_defs().into_iter().map(|d| CleanupRow::new(d, true)).collect();
            self.deep = deep_defs().into_iter().map(|d| CleanupRow::new(d, false)).collect();
        }
        if self.analysis_rx.is_some() || self.running {
            return;
        }
        // Start a fresh analysis when the page opens for the first time or
        // after a cleanup run.
        if self.started_once && self.outcomes.is_empty() {
            return;
        }
        self.started_once = true;
        self.outcomes.clear();
        for r in self.base.iter_mut().chain(self.deep.iter_mut()) {
            r.analysis = None;
            r.analyzing = true;
        }
        let base_names: Vec<String> = base_defs().into_iter().map(|d| d.id).collect();
        let (tx, rx) = channel();
        self.analysis_rx = Some(rx);
        let pipe = pipe.to_string();
        thread::spawn(move || {
            for id in base_names {
                let a = analyze_base(&id);
                if tx.send(AnalysisMsg::Base(a)).is_err() {
                    return;
                }
            }
            if service_ok {
                let deep = match call_timeout(&pipe, &Request::CleanupAnalyzeDeep, Duration::from_secs(30)) {
                    Ok(Response::DeepAnalysis(list)) => list,
                    _ => Vec::new(),
                };
                let _ = tx.send(AnalysisMsg::Deep(deep));
            } else {
                let _ = tx.send(AnalysisMsg::Deep(Vec::new()));
            }
            let _ = tx.send(AnalysisMsg::Done);
        });
    }

    fn poll_analysis(&mut self) {
        let mut msgs = Vec::new();
        if let Some(rx) = &self.analysis_rx {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
        let mut done = false;
        let mut got_deep = false;
        for m in msgs {
            match m {
                AnalysisMsg::Base(a) => {
                    if let Some(row) = self.base.iter_mut().find(|r| r.def.id == a.id) {
                        if let Some(err) = &a.error {
                            if self.error.is_none() {
                                self.error = Some(format!("Не удалось проанализировать «{}»: {err}", row.def.title));
                            }
                        }
                        row.analysis = Some(a);
                        row.analyzing = false;
                    }
                }
                AnalysisMsg::Deep(list) => {
                    got_deep = true;
                    for row in self.deep.iter_mut() {
                        if let Some(a) = list.iter().find(|a| a.id == row.def.id) {
                            row.analysis = Some(a.clone());
                        } else {
                            row.analysis = Some(CategoryAnalysis {
                                id: row.def.id.clone(),
                                note: Some("Служба недоступна — размер не рассчитан".into()),
                                ..Default::default()
                            });
                        }
                        row.analyzing = false;
                    }
                }
                AnalysisMsg::Done => done = true,
            }
        }
        if !got_deep {
            // If the service is unavailable, still finish deep rows at Done.
        }
        if done {
            for row in self.deep.iter_mut() {
                if row.analyzing {
                    row.analyzing = false;
                }
            }
            self.analysis_rx = None;
        }
    }

    fn poll_run(&mut self, pipe: &str, service_ok: bool) {
        let mut msgs = Vec::new();
        if let Some(rx) = &self.run_rx {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
        let mut finished = false;
        for m in msgs {
            match m {
                RunMsg::Progress(text) => self.progress_text = text,
                RunMsg::Finished { rows, error } => {
                    self.outcomes = rows;
                    self.error = error;
                    self.running = false;
                    self.progress_text.clear();
                    finished = true;
                    self.confirm_open = false;
                    let total: u64 = self.outcomes.iter().map(|o| o.freed).sum();
                    self.notice = Some(format!("Очистка завершена. Освобождено {}.", format_bytes(total)));
                }
            }
        }
        if finished {
            self.run_rx = None;
            self.started_once = false;
            self.ensure_analysis(pipe, service_ok);
        }
    }

    fn start_cleanup(&mut self, pipe: &str, service_ok: bool) {
        let base_ids: Vec<String> = self.base.iter().filter(|r| r.selected).map(|r| r.def.id.clone()).collect();
        let deep_ids: Vec<String> = self.deep.iter().filter(|r| r.selected).map(|r| r.def.id.clone()).collect();
        if base_ids.is_empty() && deep_ids.is_empty() {
            self.confirm_open = false;
            return;
        }
        self.running = true;
        self.confirm_open = false;
        self.error = None;
        self.notice = None;
        self.outcomes.clear();
        self.progress_text = "Подготовка…".into();
        let (tx, rx) = channel();
        self.run_rx = Some(rx);
        let pipe = pipe.to_string();
        let base_defs_all = base_defs();
        let deep_defs_all = deep_defs();
        thread::spawn(move || {
            let mut rows: Vec<OutcomeRow> = Vec::new();
            for id in &base_ids {
                let title = base_defs_all.iter().find(|d| &d.id == id).map(|d| d.title.clone()).unwrap_or_else(|| id.clone());
                let _ = tx.send(RunMsg::Progress(format!("Очищаем: {title}…")));
                let out = clean_base(id);
                rows.push(OutcomeRow {
                    title,
                    freed: out.freed_bytes,
                    removed: out.removed,
                    skipped: out.skipped,
                    message: out.message,
                });
            }
            let mut error = None;
            if !deep_ids.is_empty() {
                if !service_ok {
                    error = Some("Глубокие категории недоступны: служба не запущена".into());
                } else {
                    let _ = tx.send(RunMsg::Progress("Запускаем глубокую очистку…".into()));
                    match call_timeout(&pipe, &Request::CleanupStartDeep { categories: deep_ids.clone() }, Duration::from_secs(8)) {
                        Ok(Response::Ok) => {
                            let mut final_status: Option<CleanupStatus> = None;
                            loop {
                                thread::sleep(Duration::from_millis(350));
                                match call_timeout(&pipe, &Request::CleanupStatus, Duration::from_secs(6)) {
                                    Ok(Response::CleanupStatus(st)) => {
                                        if !st.progress_text.is_empty() {
                                            let _ = tx.send(RunMsg::Progress(st.progress_text.clone()));
                                        }
                                        if !st.running {
                                            final_status = Some(st);
                                            break;
                                        }
                                    }
                                    Ok(Response::Error { message }) => {
                                        error = Some(message);
                                        break;
                                    }
                                    Err(e) => {
                                        error = Some(format!("Потеряна связь со службой: {e}"));
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(st) = final_status {
                                if let Some(err) = &st.error {
                                    error = Some(err.clone());
                                }
                                for (id, out) in deep_ids.iter().zip(st.outcomes.iter()) {
                                    let title = deep_defs_all.iter().find(|d| &d.id == id).map(|d| d.title.clone()).unwrap_or_else(|| id.clone());
                                    rows.push(OutcomeRow {
                                        title,
                                        freed: out.freed_bytes,
                                        removed: out.removed,
                                        skipped: out.skipped,
                                        message: out.message.clone(),
                                    });
                                }
                            }
                        }
                        Ok(Response::Error { message }) => error = Some(message),
                        Ok(_) => error = Some("Неожиданный ответ службы".into()),
                        Err(e) => error = Some(e.to_string()),
                    }
                }
            }
            let _ = tx.send(RunMsg::Finished { rows, error });
        });
    }

    pub fn page_view(&mut self, ui: &mut Ui, p: &Palette, pipe: &str, service_ok: bool) {
        self.ensure_analysis(pipe, service_ok);
        self.poll_analysis();
        self.poll_run(pipe, service_ok);

        egui::ScrollArea::vertical().id_salt("cleanup_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new("Очистка").font(theme::font_semibold(24.0)).color(p.text));
            ui.add_space(4.0);
            ui.label(RichText::new("Сначала анализ, затем удаление только выбранного. Занятые файлы пропускаются; документы, пароли, cookie и история браузеров не затрагиваются.").font(theme::font_regular(14.0)).color(p.text_secondary));
            ui.add_space(14.0);

            if let Some(err) = self.error.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Warning, "Замечание", &err, None);
                ui.add_space(8.0);
            }
            if let Some(msg) = self.notice.clone() {
                widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
                ui.add_space(8.0);
            }

            if self.running {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, "Очистка", p.accent, p.accent_soft, Some("loader-circle"));
                            ui.label(RichText::new(if self.progress_text.is_empty() { "Выполняется…" } else { &self.progress_text }).font(theme::font_medium(14.0)).color(p.text));
                        });
                        ui.add_space(8.0);
                        ui.label(RichText::new("Не закрывайте службу. Глубокие операции (Windows.old, компоненты Windows) могут занять несколько минут.").font(theme::font_regular(12.5)).color(p.text_muted));
                    });
                ui.add_space(12.0);
            }

            if !self.outcomes.is_empty() {
                let total: u64 = self.outcomes.iter().map(|o| o.freed).sum();
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Результат очистки").font(theme::font_medium(15.0)).color(p.text));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(format!("Освобождено {}", format_bytes(total))).font(theme::font_semibold(14.0)).color(p.success));
                            });
                        });
                        ui.add_space(8.0);
                        for row in &self.outcomes {
                            ui.horizontal_top(|ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                let color = if row.freed > 0 || row.message.contains("очищен") { p.success } else if row.skipped > 0 { p.warning } else { p.text_muted };
                                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, crate::icons::glyph("circle-check").to_string(), theme::font_icon(14.0), color);
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&row.title).font(theme::font_medium(13.0)).color(p.text));
                                        ui.label(RichText::new(format!("+{}", format_bytes(row.freed))).font(theme::font_mono(11.5)).color(p.text_secondary));
                                        if row.skipped > 0 {
                                            ui.label(RichText::new(format!("пропущено: {}", row.skipped)).font(theme::font_mono(11.0)).color(p.warning));
                                        }
                                    });
                                    if !row.message.is_empty() {
                                        ui.label(RichText::new(&row.message).font(theme::font_regular(12.0)).color(p.text_secondary));
                                    }
                                });
                            });
                            ui.add_space(4.0);
                        }
                    });
                ui.add_space(14.0);
            }

            // Base categories.
            let mut base_changed = false;
            section_with_rows(ui, p, "Базовые категории", "Безопасные для повседневного использования. Выполняются от имени пользователя.", &mut self.base, &mut base_changed, self.running);
            ui.add_space(16.0);
            // Deep categories.
            let mut deep_changed = false;
            egui::Frame::NONE
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                .inner_margin(egui::Margin::same(20))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, crate::icons::glyph("shield").to_string(), theme::font_icon(16.0), p.text_secondary);
                        ui.label(RichText::new("Глубокие категории").font(theme::font_medium(15.0)).color(p.text));
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new("Системные операции выполняются службой. Windows.old и компоненты Windows очищаются штатными средствами Windows и могут занять несколько минут.").font(theme::font_regular(12.5)).color(p.text_secondary));
                    ui.add_space(8.0);
                    for row in self.deep.iter_mut() {
                        if render_cleanup_row(ui, p, row, self.running) {
                            row.touched = true;
                            deep_changed = true;
                        }
                    }
                });
            let _ = (base_changed, deep_changed);
            ui.add_space(16.0);

            let selected_base: Vec<&CleanupRow> = self.base.iter().filter(|r| r.selected).collect();
            let selected_deep: Vec<&CleanupRow> = self.deep.iter().filter(|r| r.selected).collect();
            let total_size: u64 = selected_base
                .iter()
                .chain(selected_deep.iter())
                .filter_map(|r| r.analysis.as_ref().map(|a| a.size_bytes))
                .sum();
            let any_analyzing = self.base.iter().any(|r| r.analyzing) || self.deep.iter().any(|r| r.analyzing);
            let count = selected_base.len() + selected_deep.len();
            let mut open_confirm = false;
            egui::Frame::NONE
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                .inner_margin(egui::Margin::symmetric(20, 14))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            let text = if count == 0 {
                                "Ничего не выбрано".to_string()
                            } else {
                                format!("Выбрано: {} · около {}", crate::util::plural_ru(count as u64, ["категория", "категории", "категорий"]), format_bytes(total_size))
                            };
                            ui.label(RichText::new(text).font(theme::font_medium(14.0)).color(p.text));
                            if any_analyzing {
                                ui.label(RichText::new("Анализ ещё идёт — размеры могут уточняться").font(theme::font_regular(12.0)).color(p.text_muted));
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let label = format!("Очистить выбранное{}", if total_size > 0 { format!(" ({})", format_bytes(total_size)) } else { String::new() });
                            if widgets::button(ui, p, &label, Some("trash-2"), BtnKind::Primary, !self.running && count > 0 && !any_analyzing).clicked() {
                                open_confirm = true;
                            }
                        });
                    });
                });
            if open_confirm {
                self.confirm_open = true;
                self.confirm_step = Some(ConfirmStep::Main);
            }
            ui.add_space(8.0);
        });

        // Confirmation modals: base first, then deep gets its own explicit step.
        if self.confirm_open {
            if let Some(step) = self.confirm_step {
                let base_sel: Vec<&CleanupRow> = self.base.iter().filter(|r| r.selected).collect();
                let deep_sel: Vec<&CleanupRow> = self.deep.iter().filter(|r| r.selected).collect();
                match step {
                    ConfirmStep::Main => {
                        let mut lines: Vec<String> = Vec::new();
                        if !base_sel.is_empty() {
                            lines.push(format!("Базовые категории: {}.", base_sel.iter().map(|r| r.def.title.as_str()).collect::<Vec<_>>().join(", ")));
                        }
                        if !deep_sel.is_empty() {
                            lines.push(format!("Глубокие категории: {}.", deep_sel.iter().map(|r| r.def.title.as_str()).collect::<Vec<_>>().join(", ")));
                            lines.push("Следующий шаг — отдельное подтверждение глубокой очистки: она выполняется службой и может занять несколько минут.".into());
                        }
                        lines.push("Файлы, которые используются другими программами, будут пропущены. Это действие нельзя отменить.".into());
                        match widgets::confirm_dialog(ui.ctx(), p, "Очистить выбранное?", &lines, if deep_sel.is_empty() { "Очистить" } else { "Продолжить" }, true, "trash-2") {
                            widgets::ConfirmResult::Confirm => {
                                if deep_sel.is_empty() {
                                    self.confirm_open = false;
                                    self.confirm_step = None;
                                    self.start_cleanup(pipe, service_ok);
                                } else {
                                    self.confirm_step = Some(ConfirmStep::Deep);
                                }
                            }
                            widgets::ConfirmResult::Cancel => {
                                self.confirm_open = false;
                                self.confirm_step = None;
                            }
                            widgets::ConfirmResult::None => {}
                        }
                    }
                    ConfirmStep::Deep => {
                        let lines = vec![
                            format!("Будут выполнены системные операции: {}.", deep_sel.iter().map(|r| r.def.title.as_str()).collect::<Vec<_>>().join(", ")),
                            "Они выполняются службой TrustAV с правами системы, только штатными средствами Windows. Во время работы может появиться окно очистки диска. Не выключайте компьютер до завершения.".to_string(),
                            "Продолжить?".to_string(),
                        ];
                        match widgets::confirm_dialog(ui.ctx(), p, "Подтвердите глубокую очистку", &lines, "Очистить", true, "shield") {
                            widgets::ConfirmResult::Confirm => {
                                self.confirm_step = None;
                                self.start_cleanup(pipe, service_ok);
                            }
                            widgets::ConfirmResult::Cancel => {
                                self.confirm_open = false;
                                self.confirm_step = None;
                            }
                            widgets::ConfirmResult::None => {}
                        }
                    }
                }
            }
        }
    }
}

impl TrustAvApp {
    pub fn page_cleanup(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe = self.pipe.clone();
        let ok = self.overview.is_some();
        self.cleanup_page.page_view(ui, p, &pipe, ok);
    }
}

fn section_with_rows(ui: &mut Ui, p: &Palette, title: &str, subtitle: &str, rows: &mut [CleanupRow], _changed: &mut bool, busy: bool) {
    egui::Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.label(RichText::new(title).font(theme::font_medium(15.0)).color(p.text));
            ui.add_space(2.0);
            ui.label(RichText::new(subtitle).font(theme::font_regular(12.5)).color(p.text_secondary));
            ui.add_space(6.0);
            for row in rows.iter_mut() {
                if render_cleanup_row(ui, p, row, busy) {
                    row.touched = true;
                }
            }
        });
}

fn render_cleanup_row(ui: &mut Ui, p: &Palette, row: &mut CleanupRow, busy: bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let enabled = !busy && (row.analysis.is_some() || row.analysis.as_ref().map(|a| a.error.is_some()).unwrap_or(false));
        let mut sel = row.selected;
        let resp = widgets::checkbox(ui, p, &mut sel, "");
        if resp.clicked() && !busy {
            row.selected = !row.selected;
            changed = true;
        } else {
            row.selected = sel;
        }
        let _ = enabled;
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(&row.def.title).font(theme::font_medium(13.5)).color(p.text));
            ui.add_space(1.0);
            ui.add(egui::Label::new(RichText::new(&row.def.description).font(theme::font_regular(12.0)).color(p.text_secondary)).wrap());
            if let Some(note) = row.analysis.as_ref().and_then(|a| a.note.clone()) {
                ui.label(RichText::new(note).font(theme::font_regular(11.5)).color(p.text_muted));
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(8.0);
            if row.analyzing {
                ui.label(RichText::new("Анализ…").font(theme::font_mono(11.0)).color(p.text_muted));
            } else if let Some(a) = &row.analysis {
                if let Some(err) = &a.error {
                    ui.label(RichText::new("—").font(theme::font_mono(11.5)).color(p.text_muted)).on_hover_text(err);
                } else if a.file_count == 0 {
                    ui.label(RichText::new("0 Б").font(theme::font_mono(11.5)).color(p.text_muted));
                } else {
                    ui.label(RichText::new(format_bytes(a.size_bytes)).font(theme::font_mono(11.5)).color(p.text_secondary));
                }
            }
        });
    });
    ui.add_space(4.0);
    changed
}
