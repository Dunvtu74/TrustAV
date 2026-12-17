//! Scan page: start quick/full/custom scans, watch live progress, inspect
//! findings with explanations and browse recent scan reports.

use std::collections::HashSet;

use egui::{Align, Color32, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_core::Verdict;
use trustav_ipc::{
    FindingView, Request, Response, ScanControl, ScanKind, ScanProgress, ScanReport, ScanSource,
    ScanStatus, ScanSummary,
};

use crate::app::{Page, TrustAvApp};
use crate::theme::{self, Palette};
use crate::util::{format_bytes, format_duration, format_number, format_ts, plural_ru, source_label};
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct ScanPage {
    pub custom_path: String,
    pub error: Option<String>,
    pub notice: Option<String>,
    history: Vec<ScanSummary>,
    history_loaded: bool,
    pub viewed_history_id: Option<String>,
    pub report: Option<ScanReport>,
    exclude_candidate: Option<FindingView>,
    excluded_paths: HashSet<String>,
}

impl ScanPage {
    pub fn on_scan_started(&mut self, _scan_id: &str) {
        self.viewed_history_id = None;
        self.report = None;
        self.error = None;
        self.notice = None;
        self.history_loaded = false;
    }

    pub fn on_open(&mut self) {
        self.history_loaded = false;
        self.error = None;
    }

    pub fn on_overview_updated(&mut self) {}

    fn load_history_if_needed(&mut self, app: &TrustAvApp) {
        if self.history_loaded {
            return;
        }
        if let Ok(Response::History(list)) = app.request(&Request::GetHistory { limit: 20 }) {
            self.history = list;
        }
        self.history_loaded = true;
    }

}

impl TrustAvApp {
    pub fn page_scan(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe_ok = self.overview.is_some();
        if !self.scan_page.history_loaded && pipe_ok {
            if let Ok(Response::History(list)) = self.request(&Request::GetHistory { limit: 20 }) {
                self.scan_page.history = list;
            }
            self.scan_page.history_loaded = true;
        }

        egui::ScrollArea::vertical()
            .id_salt("trustav_scan_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new("Проверка").font(theme::font_semibold(24.0)).color(p.text));
                ui.add_space(4.0);
                ui.label(RichText::new("Быстрая проверка смотрит на активные угрозы, полная — обходит все локальные диски. Кэш ускоряет повторные проверки.").font(theme::font_regular(14.0)).color(p.text_secondary));
                ui.add_space(16.0);

                if let Some(err) = self.scan_page.error.clone() {
                    widgets::notice_box(ui, p, widgets::NoticeKind::Danger, "Не удалось выполнить действие", &err, None);
                    ui.add_space(10.0);
                }
                if let Some(msg) = self.scan_page.notice.clone() {
                    widgets::notice_box(ui, p, widgets::NoticeKind::Success, &msg, "", None);
                    ui.add_space(10.0);
                }

                let active = self.overview.as_ref().and_then(|o| o.state.active_scan.clone());
                let scanning = active
                    .as_ref()
                    .map(|a| matches!(a.status, ScanStatus::Running | ScanStatus::Paused))
                    .unwrap_or(false);
                let viewing_history = self.scan_page.viewed_history_id.is_some();

                // History selector.
                if !self.scan_page.history.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Показать:").font(theme::font_regular(13.0)).color(p.text_secondary));
                        let current_label = if viewing_history {
                            self.scan_page.report
                                .as_ref()
                                .map(|r| format!("{} · {}", r.kind.label_ru(), format_ts(r.started_at, true)))
                                .unwrap_or_else(|| "Сохранённая проверка".into())
                        } else {
                            "Текущая проверка".to_string()
                        };
                        let mut pick: Option<Option<String>> = None;
                        egui::ComboBox::from_id_salt("scan_history_combo")
                            .selected_text(current_label)
                            .width(360.0)
                            .show_ui(ui, |ui| {
                                if active.is_some() && ui.selectable_label(!viewing_history, "Текущая проверка").clicked() {
                                    pick = Some(None);
                                }
                                for sum in &self.scan_page.history {
                                    let res = result_short(&sum.status, sum.threats, sum.suspicious);
                                    let label = format!("{} · {} · {}", sum.kind.label_ru(), format_ts(sum.started_at, true), res);
                                    if ui.selectable_label(self.scan_page.viewed_history_id.as_deref() == Some(sum.scan_id.as_str()), label).clicked() {
                                        pick = Some(Some(sum.scan_id.clone()));
                                    }
                                }
                            });
                        if let Some(choice) = pick {
                            match choice {
                                None => {
                                    self.scan_page.viewed_history_id = None;
                                    self.scan_page.report = None;
                                }
                                Some(id) => match self.request(&Request::GetScanReport { scan_id: id.clone() }) {
                                    Ok(Response::ScanReport(Some(report))) => {
                                        self.scan_page.report = Some(report);
                                        self.scan_page.viewed_history_id = Some(id);
                                        self.scan_page.error = None;
                                    }
                                    Ok(Response::ScanReport(None)) => self.scan_page.error = Some("Сохранённый отчёт не найден".into()),
                                    Ok(Response::Error { message }) => self.scan_page.error = Some(message),
                                    Ok(_) => {}
                                    Err(e) => self.scan_page.error = Some(e),
                                },
                            }
                        }
                    });
                    ui.add_space(12.0);
                }

                if scanning {
                    if let Some(a) = &active {
                        self.draw_progress_card(ui, p, a);
                        ui.add_space(16.0);
                        if !a.findings.is_empty() {
                            self.draw_findings(ui, p, &a.findings, false);
                        }
                    }
                } else {
                    self.draw_new_scan_card(ui, p);
                    ui.add_space(16.0);
                    let mut have_result = false;
                    let mut header_kind = ScanKind::Quick;
                    let mut header_source = ScanSource::Manual;
                    let mut header_status = ScanStatus::Completed;
                    let mut files = 0u64;
                    let mut bytes = 0u64;
                    let mut elapsed = 0u64;
                    let mut started_at = 0i64;
                    let mut error: Option<String> = None;
                    let mut cancelled = false;
                    let mut total_estimate: Option<u64> = None;
                    let mut findings: Vec<FindingView> = Vec::new();
                    if viewing_history {
                        if let Some(r) = &self.scan_page.report {
                            have_result = true;
                            header_kind = r.kind.clone();
                            header_source = r.source.clone();
                            header_status = r.status.clone();
                            files = r.files_scanned;
                            bytes = r.bytes_scanned;
                            elapsed = r.elapsed_ms;
                            started_at = r.started_at;
                            error = r.error.clone();
                            cancelled = r.cancelled;
                            findings = r.findings.clone();
                        }
                    } else if let Some(a) = &active {
                        have_result = true;
                        header_kind = a.kind.clone();
                        header_source = a.source.clone();
                        header_status = a.status.clone();
                        files = a.files_scanned;
                        bytes = a.bytes_scanned;
                        elapsed = a.elapsed_ms;
                        started_at = a.started_at;
                        error = a.error.clone();
                        cancelled = a.status == ScanStatus::Cancelled;
                        total_estimate = a.total_estimate;
                        findings = a.findings.clone();
                    }
                    if have_result {
                        if viewing_history {
                            widgets::notice_box(
                                ui,
                                p,
                                widgets::NoticeKind::Info,
                                "Сохранённая проверка",
                                &format!("{} · {} · {}", header_kind.label_ru(), header_source.label_ru(), format_ts(started_at, true)),
                                None,
                            );
                            ui.add_space(10.0);
                        }
                        let threats = findings.iter().filter(|f| f.verdict == Verdict::Threat).count();
                        let suspicious = findings.iter().filter(|f| f.verdict == Verdict::Suspicious).count();
                        self.draw_result_summary(
                            ui,
                            p,
                            &header_status,
                            files,
                            bytes,
                            elapsed,
                            started_at,
                            error.as_deref(),
                            cancelled,
                            total_estimate,
                            threats,
                            suspicious,
                        );
                        if !findings.is_empty() {
                            ui.add_space(12.0);
                            self.draw_findings(ui, p, &findings, viewing_history);
                        }
                    }
                }
                ui.add_space(10.0);
            });

        // Exclude confirmation modal.
        if let Some(f) = self.scan_page.exclude_candidate.clone() {
            let lines = vec![
                format!("Файл: {}", f.path),
                "TrustAV перестанет проверять этот файл вручную, файловым монитором и по расписанию. Делайте это только если уверены в безопасности файла.".to_string(),
            ];
            match widgets::confirm_dialog(ui.ctx(), p, "Исключить файл из проверок?", &lines, "Исключить", true, "shield-off") {
                widgets::ConfirmResult::Confirm => {
                    self.scan_page.exclude_candidate = None;
                    match self.request(&Request::AddExclusion { kind: "path".into(), value: f.path.clone() }) {
                        Ok(_) => {
                            self.scan_page.excluded_paths.insert(f.path.to_lowercase());
                            self.scan_page.notice = Some(format!("Файл исключён из проверок: {}", f.display_name));
                            self.refresh_now();
                        }
                        Err(e) => self.scan_page.error = Some(e),
                    }
                }
                widgets::ConfirmResult::Cancel => self.scan_page.exclude_candidate = None,
                widgets::ConfirmResult::None => {}
            }
        }
    }

    fn draw_new_scan_card(&mut self, ui: &mut Ui, p: &Palette) {
        let gap = 12.0;
        let total_w = ui.available_width();
        let tile_w = ((total_w - gap * 2.0) / 3.0).floor().max(180.0);
        let mut start_quick = false;
        let mut start_full = false;
        let mut pick_file = false;
        let mut pick_folder = false;
        let mut run_custom = false;

        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(20))
            .show(ui, |ui| {
                ui.label(RichText::new("Новая проверка").font(theme::font_medium(15.0)).color(p.text));
                ui.add_space(12.0);
                ui.horizontal_top(|ui| {
                    start_quick = scan_tile(ui, p, tile_w, "scan-search", "Быстрая", "Процессы, автозагрузка и свежие файлы в Загрузках, Temp и документах.", |ui| {
                        widgets::button(ui, p, "Запустить", None, BtnKind::Primary, true).clicked()
                    });
                    ui.add_space(gap);
                    start_full = scan_tile(ui, p, tile_w, "hard-drive", "Полная", "Все локальные диски. Кэш использует результаты прошлых проверок и не читает неизменённые файлы заново.", |ui| {
                        widgets::button(ui, p, "Запустить", None, BtnKind::Secondary, true).clicked()
                    });
                    ui.add_space(gap);
                    let custom_path = self.scan_page.custom_path.clone();
                    let short_path = if custom_path.is_empty() {
                        "Файл или папка не выбраны".to_string()
                    } else {
                        crate::util::truncate_middle(&custom_path, 36)
                    };
                    let (pf, pd, run) = scan_tile(ui, p, tile_w, "folder-open", "Своя проверка", &short_path, |ui| {
                        let mut pf = false;
                        let mut pd = false;
                        let mut run = false;
                        ui.horizontal(|ui| {
                            if widgets::button(ui, p, "Файл…", None, BtnKind::Secondary, true).clicked() {
                                pf = true;
                            }
                            if widgets::button(ui, p, "Папка…", None, BtnKind::Secondary, true).clicked() {
                                pd = true;
                            }
                        });
                        if !custom_path.is_empty() {
                            ui.add_space(4.0);
                            if widgets::button(ui, p, "Проверить выбранное", Some("play"), BtnKind::Primary, true).clicked() {
                                run = true;
                            }
                        }
                        (pf, pd, run)
                    });
                    pick_file = pf;
                    pick_folder = pd;
                    run_custom = run;
                });
            });

        if pick_file {
            if let Some(path) = rfd::FileDialog::new().set_title("Выберите файл для проверки").pick_file() {
                self.scan_page.custom_path = path.to_string_lossy().to_string();
            }
        }
        if pick_folder {
            if let Some(path) = rfd::FileDialog::new().set_title("Выберите папку для проверки").pick_folder() {
                self.scan_page.custom_path = path.to_string_lossy().to_string();
            }
        }
        if start_quick {
            self.quick_scan();
        } else if start_full {
            self.full_scan();
        } else if run_custom {
            let path = self.scan_page.custom_path.clone();
            if let Err(e) = self.start_scan(ScanKind::Custom, Some(path), ScanSource::Manual) {
                self.scan_page.error = Some(e);
            }
        }
    }

    fn draw_progress_card(&mut self, ui: &mut Ui, p: &Palette, a: &ScanProgress) {
        let paused = a.status == ScanStatus::Paused;
        let mut action: Option<ScanControl> = None;
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(22))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (label, fg, bg) = if paused {
                        ("Пауза", p.warning, p.warning_bg)
                    } else {
                        ("Идёт проверка", p.accent, p.accent_soft)
                    };
                    widgets::badge(ui, label, fg, bg, if paused { Some("pause") } else { Some("loader-circle") });
                    if a.kind == ScanKind::Full {
                        ui.label(RichText::new("Окно можно свернуть — проверка продолжится в фоне.").font(theme::font_regular(12.5)).color(p.text_muted));
                    }
                });
                ui.add_space(8.0);
                ui.label(RichText::new(a.kind.label_ru()).font(theme::font_semibold(19.0)).color(p.text));
                ui.add_space(4.0);
                let total = a.total_estimate.unwrap_or(0).max(a.files_scanned).max(1);
                let frac = if a.files_scanned == 0 { 0.0 } else { (a.files_scanned as f32 / total as f32).min(1.0) };
                widgets::progress_bar(ui, p, frac, if paused { p.warning } else { p.accent });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if let Some(path) = &a.current_path {
                        ui.add(egui::Label::new(RichText::new(crate::util::truncate_middle(path, 78)).font(theme::font_mono(11.5)).color(p.text_secondary)).truncate()).on_hover_text(path);
                    } else if a.files_scanned == 0 {
                        ui.label(RichText::new("Собираем список файлов…").font(theme::font_regular(12.5)).color(p.text_secondary));
                    } else {
                        ui.label(RichText::new("Завершаем проверку…").font(theme::font_regular(12.5)).color(p.text_secondary));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format_duration(a.elapsed_ms)).font(theme::font_mono(11.5)).color(p.text_muted));
                    });
                });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    stat_cell(ui, p, "Проверено", &format_number(a.files_scanned), p.text);
                    stat_cell(ui, p, "Объём", &format_bytes(a.bytes_scanned), p.text);
                    stat_cell(ui, p, "Угрозы", &a.threats.to_string(), if a.threats > 0 { p.danger } else { p.text });
                    stat_cell(ui, p, "Подозрительные", &a.suspicious.to_string(), if a.suspicious > 0 { p.warning } else { p.text });
                });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if paused {
                        if widgets::button(ui, p, "Продолжить", Some("play"), BtnKind::Secondary, true).clicked() {
                            action = Some(ScanControl::Resume);
                        }
                    } else if widgets::button(ui, p, "Пауза", Some("pause"), BtnKind::Secondary, true).clicked() {
                        action = Some(ScanControl::Pause);
                    }
                    if widgets::button(ui, p, "Отменить проверку", Some("x"), BtnKind::DangerGhost, true).clicked() {
                        action = Some(ScanControl::Cancel);
                    }
                });
            });
        if let Some(act) = action {
            if let Err(e) = self.request(&Request::ControlScan { action: act }) {
                self.scan_page.error = Some(e);
            }
            self.refresh_now();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_result_summary(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        status: &ScanStatus,
        files: u64,
        bytes: u64,
        elapsed_ms: u64,
        started_at: i64,
        error: Option<&str>,
        cancelled: bool,
        total_estimate: Option<u64>,
        threats: usize,
        suspicious: usize,
    ) {
        let (icon_name, color, bg, title, subtitle) = match status {
            ScanStatus::Failed => (
                "circle-alert",
                p.danger,
                p.danger_bg,
                "Проверка не выполнена".to_string(),
                error.unwrap_or("Неизвестная ошибка").to_string(),
            ),
            ScanStatus::Cancelled => (
                "circle-x",
                p.warning,
                p.warning_bg,
                "Проверка отменена".to_string(),
                format!(
                    "Проверено {} из {}. Результаты неполные.",
                    files,
                    total_estimate.map(|t| t.to_string()).unwrap_or_else(|| "?".into())
                ),
            ),
            _ if threats > 0 => (
                "shield-alert",
                p.danger,
                p.danger_bg,
                "Найдены угрозы".to_string(),
                format!("Угроз: {threats}, подозрительных: {suspicious}. Угрозы с высокой уверенностью помещены в карантин."),
            ),
            _ if suspicious > 0 => (
                "triangle-alert",
                p.warning,
                p.warning_bg,
                "Есть подозрительные файлы".to_string(),
                format!("Подозрительных: {suspicious}. TrustAV не трогает их без вашего решения — посмотрите причины ниже."),
            ),
            _ => (
                "circle-check",
                p.success,
                p.success_bg,
                "Ничего не найдено".to_string(),
                format!("Проверено {} ({}) за {}.", plural_ru(files, ["файл", "файла", "файлов"]), format_bytes(bytes), format_duration(elapsed_ms)),
            ),
        };
        let _ = (cancelled, started_at);
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(20))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    ui.painter().rect_filled(r, CornerRadius::same(10), bg);
                    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, crate::icons::glyph(icon_name).to_string(), theme::font_icon(19.0), color);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(title).font(theme::font_semibold(16.0)).color(p.text));
                        ui.add(egui::Label::new(RichText::new(subtitle).font(theme::font_regular(13.0)).color(p.text_secondary)).wrap());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format!("{} · {}", format_ts(started_at, true), format_duration(elapsed_ms))).font(theme::font_mono(11.0)).color(p.text_muted));
                    });
                });
            });
    }

    fn draw_findings(&mut self, ui: &mut Ui, p: &Palette, findings: &[FindingView], readonly_history: bool) {
        if findings.is_empty() {
            return;
        }
        ui.label(RichText::new(format!("Находки · {}", findings.len())).font(theme::font_medium(14.0)).color(p.text_secondary));
        ui.add_space(8.0);
        #[derive(Clone)]
        enum Act {
            Quarantine(FindingView),
            Exclude(FindingView),
            OpenQuarantine,
        }
        for f in findings {
            if self.scan_page.excluded_paths.contains(&f.path.to_lowercase()) {
                continue;
            }
            let can_quarantine = !readonly_history && f.quarantine_entry_id.is_none() && f.verdict >= Verdict::Suspicious;
            let can_exclude = !readonly_history && f.verdict == Verdict::Suspicious;
            let open_q = f.quarantine_entry_id.is_some();
            let action = std::cell::Cell::new(0u8);
            let mut q_cb = || action.set(1);
            let mut e_cb = || action.set(2);
            let mut o_cb = || action.set(3);
            crate::pages::draw_finding_card(
                ui,
                p,
                f,
                if can_quarantine { Some(&mut q_cb) } else { None },
                if can_exclude { Some(&mut e_cb) } else { None },
                if open_q { Some(&mut o_cb) } else { None },
            );
            ui.add_space(10.0);
            let act: Option<Act> = match action.get() {
                1 => Some(Act::Quarantine(f.clone())),
                2 => Some(Act::Exclude(f.clone())),
                3 => Some(Act::OpenQuarantine),
                _ => None,
            };
            match act {
                Some(Act::Quarantine(f)) => {
                    match self.request(&Request::QuarantineAdd { path: f.path.clone(), sha256: f.sha256.clone() }) {
                        Ok(Response::QuarantineEntry(entry)) => {
                            self.scan_page.notice = Some(format!("Файл помещён в карантин: {}", entry.name));
                            self.scan_page.error = None;
                            self.refresh_now();
                        }
                        Ok(Response::Error { message }) => self.scan_page.error = Some(message),
                        Ok(_) => self.scan_page.error = Some("Неожиданный ответ службы".into()),
                        Err(e) => self.scan_page.error = Some(e),
                    }
                    break;
                }
                Some(Act::Exclude(f)) => {
                    self.scan_page.exclude_candidate = Some(f);
                    break;
                }
                Some(Act::OpenQuarantine) => {
                    self.switch_page(Page::Quarantine);
                    break;
                }
                None => {}
            }
        }
    }
}

fn result_short(status: &ScanStatus, threats: u32, suspicious: u32) -> String {
    match status {
        ScanStatus::Completed if threats > 0 => format!("угроз: {threats}"),
        ScanStatus::Completed if suspicious > 0 => format!("подозрительных: {suspicious}"),
        ScanStatus::Completed => "чисто".into(),
        ScanStatus::Cancelled => "отменена".into(),
        ScanStatus::Failed => "ошибка".into(),
        _ => "—".into(),
    }
}

fn scan_tile<R>(
    ui: &mut Ui,
    p: &Palette,
    width: f32,
    icon_name: &str,
    title: &str,
    description: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::NONE
        .fill(p.surface_alt)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(width - 32.0);
            ui.set_min_height(146.0);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, crate::icons::glyph(icon_name).to_string(), theme::font_icon(19.0), p.accent);
                ui.label(RichText::new(title).font(theme::font_semibold(15.0)).color(p.text));
            });
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(description).font(theme::font_regular(12.5)).color(p.text_secondary)).wrap());
            ui.add_space(12.0);
            add(ui)
        })
        .inner
}

fn stat_cell(ui: &mut Ui, p: &Palette, label: &str, value: &str, color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).font(theme::font_regular(11.5)).color(p.text_muted));
        ui.label(RichText::new(value).font(theme::font_semibold(16.0)).color(color));
    });
    ui.add_space(28.0);
}
