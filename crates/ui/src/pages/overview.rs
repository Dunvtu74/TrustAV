//! Overview page: protection status, quick actions, real activity chart,
//! compact summary strip and the latest journal events.

use egui::{Align, Color32, CornerRadius, Layout, RichText, Sense, Stroke, Ui, Vec2};
use trustav_ipc::{ActivityBucket, Event, ScanStatus};
use trustav_platform::sys;

use crate::app::{Page, TrustAvApp};
use crate::icons::glyph;
use crate::theme::{self, Palette};
use crate::util::{format_bytes, format_clock, format_duration, format_number, format_ts, plural_ru, source_label};
use crate::widgets::{self, BtnKind};

impl TrustAvApp {
    pub fn page_overview(&mut self, ui: &mut Ui, p: &Palette) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new("Обзор").font(theme::font_semibold(24.0)).color(p.text));
                ui.add_space(18.0);

                self.draw_hero(ui, p);

                // Contextual banners.
                if self.service_error.is_none() {
                    if let Some(o) = self.overview.clone() {
                        let s = &o.state;
                        if s.paused_until_reboot || s.paused_until.is_some() {
                            ui.add_space(12.0);
                            if let Some(r) = widgets::notice_box(
                                ui,
                                p,
                                widgets::NoticeKind::Warning,
                                "Защита приостановлена",
                                "Новые файлы и сценарии временно не проверяются. Проверки по требованию продолжают работать.",
                                Some(("Возобновить", "play")),
                            ) {
                                if r.clicked() {
                                    let _ = self.request(&trustav_ipc::Request::SetPause { mode: "resume".into() });
                                    self.refresh_now();
                                }
                            }
                        } else if !s.watcher_enabled {
                            ui.add_space(12.0);
                            if let Some(r) = widgets::notice_box(
                                ui,
                                p,
                                widgets::NoticeKind::Warning,
                                "Файловый монитор отключён",
                                "Автоматическая проверка новых файлов не выполняется. Включите монитор в настройках защиты.",
                                Some(("Настройки", "settings")),
                            ) {
                                if r.clicked() {
                                    self.switch_page(Page::Settings);
                                }
                            }
                        } else if !s.amsi_registered {
                            ui.add_space(12.0);
                            if let Some(r) = widgets::notice_box(
                                ui,
                                p,
                                widgets::NoticeKind::Info,
                                "Проверка скриптов AMSI не зарегистрирована",
                                "Файлы и сценарии проверяются файловым монитором, но PowerShell, WSH и макросы Office не перехватываются в момент выполнения. Компонент AMSI устанавливается вместе с TrustAV.",
                                None,
                            ) {
                                let _ = r;
                            }
                        }
                    }
                }

                ui.add_space(16.0);
                self.draw_summary_strip(ui, p);
                ui.add_space(16.0);
                self.draw_activity(ui, p);
                ui.add_space(16.0);
                self.draw_recent_events(ui, p);
                ui.add_space(8.0);
            });
    }

    fn draw_hero(&mut self, ui: &mut Ui, p: &Palette) {
        let (title, detail, color, bg) = self.protection_presentation();
        let mut quick = false;
        let mut full = false;
        let mut resume = false;
        let mut fix_watcher = false;
        let paused = self.is_paused();
        let scanning = self.is_scanning();

        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::same(24))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let left_w = (ui.available_width() - 240.0).max(360.0);
                    ui.allocate_ui_with_layout(Vec2::new(left_w, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        ui.horizontal(|ui| {
                            let (dot, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                            ui.painter().circle_filled(dot.center(), 4.0, color);
                            ui.label(RichText::new("Защита в реальном времени").font(theme::font_medium(12.5)).color(p.text_secondary));
                        });
                        ui.add_space(6.0);
                        ui.label(RichText::new(&title).font(theme::font_semibold(28.0)).color(p.text));
                        ui.add_space(2.0);
                        ui.label(RichText::new(&detail).font(theme::font_regular(14.0)).color(p.text_secondary));
                        ui.add_space(18.0);
                        ui.horizontal_wrapped(|ui| {
                            if paused {
                                if widgets::button(ui, p, "Возобновить защиту", Some("play"), BtnKind::Primary, true).clicked() {
                                    resume = true;
                                }
                            } else if widgets::button(ui, p, "Быстрая проверка", Some("scan-search"), BtnKind::Primary, !scanning).clicked() {
                                quick = true;
                            }
                            if widgets::button(ui, p, "Полная проверка", Some("hard-drive"), BtnKind::Secondary, !scanning).clicked() {
                                full = true;
                            }
                            if scanning {
                                if widgets::button(ui, p, "К проверке", Some("arrow-right"), BtnKind::Ghost, true).clicked() {
                                    self.switch_page(Page::Scan);
                                }
                            }
                        });
                        if paused {
                            ui.add_space(8.0);
                            ui.label(RichText::new("Проверки по требованию доступны и на паузе").font(theme::font_regular(12.0)).color(p.text_muted));
                        }
                    });

                    ui.with_layout(Layout::top_down(Align::RIGHT), |ui| {
                        let st = self.overview.as_ref().map(|o| &o.state);
                        if let Some(s) = st {
                            let components = [
                                (
                                    "Файловый монитор",
                                    if paused {
                                        "на паузе".to_string()
                                    } else if s.watcher_enabled {
                                        "работает".to_string()
                                    } else {
                                        "отключён".to_string()
                                    },
                                    if s.watcher_enabled && !paused { p.success } else { p.warning },
                                ),
                                (
                                    "Проверка скриптов",
                                    if s.amsi_registered { "AMSI активен".to_string() } else { "не установлена".to_string() },
                                    if s.amsi_registered { p.success } else { p.warning },
                                ),
                                (
                                    "Правила",
                                    format!("{} · {}", s.rules.version, if s.rules.signed { "пакет" } else { "встроенные" }),
                                    p.text_muted,
                                ),
                            ];
                            for (name, value, dot_color) in components {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(value).font(theme::font_mono(11.5)).color(p.text_secondary));
                                    ui.add_space(4.0);
                                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                    if dot_color == p.text_muted {
                                        ui.painter().circle_stroke(dot.center(), 3.0, Stroke::new(1.2, p.text_muted));
                                    } else {
                                        ui.painter().circle_filled(dot.center(), 3.5, dot_color);
                                    }
                                    ui.add_space(2.0);
                                    ui.label(RichText::new(name).font(theme::font_medium(13.0)).color(p.text));
                                });
                                ui.add_space(8.0);
                            }
                        } else {
                            ui.label(RichText::new("Подключение к службе…").font(theme::font_regular(13.0)).color(p.text_muted));
                        }
                    });
                });
            });
        let _ = bg;
        let _ = fix_watcher;
        if quick {
            self.quick_scan();
        } else if full {
            self.full_scan();
        } else if resume {
            let _ = self.request(&trustav_ipc::Request::SetPause { mode: "resume".into() });
            self.refresh_now();
        }
    }

    fn draw_summary_strip(&mut self, ui: &mut Ui, p: &Palette) {
        let mut open_journal = false;
        let mut open_quarantine = false;
        let mut open_settings = false;
        let overview = self.overview.clone();
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::symmetric(22, 16))
            .show(ui, |ui| {
                let total_w = ui.available_width();
                let col_w = (total_w - 2.0) / 3.0;
                ui.horizontal(|ui| {
                    // Last scan
                    ui.allocate_ui_with_layout(Vec2::new(col_w, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        ui.label(RichText::new("Последняя проверка").font(theme::font_medium(12.0)).color(p.text_muted));
                        ui.add_space(4.0);
                        if let Some(sum) = overview.as_ref().and_then(|o| o.state.last_scan.clone()) {
                            let status = match sum.status {
                                ScanStatus::Completed if sum.threats > 0 => format!("угроз: {}", sum.threats),
                                ScanStatus::Completed if sum.suspicious > 0 => format!("подозрительных: {}", sum.suspicious),
                                ScanStatus::Completed => "чисто".to_string(),
                                ScanStatus::Cancelled => "отменена".to_string(),
                                ScanStatus::Failed => "ошибка".to_string(),
                                _ => "выполняется".to_string(),
                            };
                            ui.label(RichText::new(status).font(theme::font_semibold(15.0)).color(p.text));
                            let when = sum.finished_at.or(Some(sum.started_at)).map(|t| format_ts(t, true)).unwrap_or_default();
                            ui.label(RichText::new(format!("{} · {}", sum.kind.label_ru(), when)).font(theme::font_regular(12.0)).color(p.text_secondary));
                            ui.label(RichText::new(format!("{} · {}", plural_ru(sum.files_scanned, ["файл", "файла", "файлов"]), format_duration(sum.elapsed_ms))).font(theme::font_regular(12.0)).color(p.text_muted));
                        } else {
                            ui.label(RichText::new("Ещё не проводилась").font(theme::font_semibold(15.0)).color(p.text));
                            ui.label(RichText::new("Быстрая проверка занимает меньше минуты").font(theme::font_regular(12.0)).color(p.text_secondary));
                        }
                    });
                    // vertical hairline
                    let (r, _) = ui.allocate_exact_size(Vec2::new(1.0, 64.0), Sense::hover());
                    ui.painter().vline(r.center().x, r.y_range(), Stroke::new(1.0, p.border));
                    // Rules
                    ui.add_space(6.0);
                    ui.allocate_ui_with_layout(Vec2::new(col_w - 8.0, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        ui.label(RichText::new("Правила обнаружения").font(theme::font_medium(12.0)).color(p.text_muted));
                        ui.add_space(4.0);
                        if let Some(r) = overview.as_ref().map(|o| &o.state.rules) {
                            ui.label(RichText::new(format!("Версия {}", r.version)).font(theme::font_semibold(15.0)).color(p.text));
                            ui.label(RichText::new(format!("{} · подпись {}", source_label(&r.source), if r.signed { "проверена" } else { "встроенная" })).font(theme::font_regular(12.0)).color(p.text_secondary));
                            let upd = overview.as_ref().and_then(|o| o.state.update.last_result.clone());
                            match upd {
                                Some(msg) => {
                                    ui.add(egui::Label::new(RichText::new(crate::util::truncate_middle(&msg, 52)).font(theme::font_regular(12.0)).color(p.text_muted)).truncate()).on_hover_text(msg);
                                }
                                None => {
                                    ui.label(RichText::new(if overview.as_ref().map(|o| o.state.rules.update_url.is_some()).unwrap_or(false) { "Обновления подключены" } else { "Источник обновлений не настроен" }).font(theme::font_regular(12.0)).color(p.text_muted));
                                }
                            }
                        }
                    });
                    let (r, _) = ui.allocate_exact_size(Vec2::new(1.0, 64.0), Sense::hover());
                    ui.painter().vline(r.center().x, r.y_range(), Stroke::new(1.0, p.border));
                    ui.add_space(6.0);
                    // Quarantine + pause quick actions
                    ui.allocate_ui_with_layout(Vec2::new(col_w - 12.0, 0.0), Layout::top_down(Align::LEFT), |ui| {
                        ui.label(RichText::new("Карантин").font(theme::font_medium(12.0)).color(p.text_muted));
                        ui.add_space(4.0);
                        let count = overview.as_ref().map(|o| o.state.quarantine_count).unwrap_or(0);
                        ui.label(RichText::new(if count == 0 { "Пуст".to_string() } else { plural_ru(count as u64, ["файл", "файла", "файлов"]) }).font(theme::font_semibold(15.0)).color(p.text));
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            if widgets::button(ui, p, "Открыть", None, BtnKind::Ghost, true).clicked() {
                                open_quarantine = true;
                            }
                            if widgets::button(ui, p, "Журнал", None, BtnKind::Ghost, true).clicked() {
                                open_journal = true;
                            }
                            if widgets::button(ui, p, "Настройки", None, BtnKind::Ghost, true).clicked() {
                                open_settings = true;
                            }
                        });
                    });
                });
            });
        if open_quarantine {
            self.switch_page(Page::Quarantine);
        } else if open_journal {
            self.switch_page(Page::Journal);
        } else if open_settings {
            self.switch_page(Page::Settings);
        }
    }

    fn draw_activity(&mut self, ui: &mut Ui, p: &Palette) {
        let buckets: Vec<ActivityBucket> = self
            .overview
            .as_ref()
            .map(|o| o.activity.clone())
            .unwrap_or_default();
        let total_files: u64 = buckets.iter().map(|b| b.files).sum();
        let total_threats: u64 = buckets.iter().map(|b| b.threats).sum();
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::symmetric(22, 18))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Активность за сутки").font(theme::font_medium(15.0)).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if total_files > 0 {
                            let summary = if total_threats > 0 {
                                format!("{} · угроз: {}", plural_ru(total_files, ["файл", "файла", "файлов"]), total_threats)
                            } else {
                                plural_ru(total_files, ["файл", "файла", "файлов"])
                            };
                            ui.label(RichText::new(summary).font(theme::font_mono(11.5)).color(p.text_secondary));
                        }
                    });
                });
                ui.add_space(2.0);
                ui.label(RichText::new("Сколько файлов проверили монитор и проверки по часам").font(theme::font_regular(12.5)).color(p.text_muted));
                ui.add_space(12.0);
                if buckets.is_empty() || total_files == 0 {
                    ui.label(RichText::new("За сутки проверок не было. Лента заполнится, когда файловый монитор или проверки начнут работать.").font(theme::font_regular(13.0)).color(p.text_secondary));
                    return;
                }
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 128.0), Sense::hover());
                draw_activity_chart(ui, p, rect, &buckets);
            });
    }

    fn draw_recent_events(&mut self, ui: &mut Ui, p: &Palette) {
        let events: Vec<Event> = self
            .overview
            .as_ref()
            .map(|o| o.recent_events.clone())
            .unwrap_or_default();
        let mut open_journal = false;
        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
            .inner_margin(egui::Margin::symmetric(22, 18))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Последние события").font(theme::font_medium(15.0)).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(ui, p, "Весь журнал", Some("arrow-right"), BtnKind::Ghost, true).clicked() {
                            open_journal = true;
                        }
                    });
                });
                ui.add_space(6.0);
                if events.is_empty() {
                    ui.label(RichText::new("Событий пока нет").font(theme::font_regular(13.0)).color(p.text_secondary));
                    return;
                }
                for (i, ev) in events.iter().take(4).enumerate() {
                    if i > 0 {
                        ui.add_space(2.0);
                        widgets::hline(ui, p);
                        ui.add_space(2.0);
                    }
                    let (icon_name, color) = event_icon(&ev, p);
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(28.0, 28.0), Sense::hover());
                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph(icon_name).to_string(), theme::font_icon(17.0), color);
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.add(egui::Label::new(RichText::new(&ev.title).font(theme::font_medium(13.5)).color(p.text)).truncate());
                            let detail = if ev.detail.chars().count() > 110 { format!("{}…", ev.detail.chars().take(110).collect::<String>()) } else { ev.detail.clone() };
                            ui.add(egui::Label::new(RichText::new(detail).font(theme::font_regular(12.5)).color(p.text_secondary)).truncate());
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format_ts(ev.ts, true)).font(theme::font_mono(11.0)).color(p.text_muted));
                        });
                    });
                }
            });
        if open_journal {
            self.switch_page(Page::Journal);
        }
    }
}

fn event_icon(ev: &Event, p: &Palette) -> (&'static str, Color32) {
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
            _ => ("info", p.text_secondary),
        },
    }
}

fn draw_activity_chart(ui: &mut Ui, p: &Palette, rect: egui::Rect, buckets: &[ActivityBucket]) {
    let painter = ui.painter_at(rect);
    let label_h = 18.0;
    let chart_bottom = rect.bottom() - label_h;
    let chart_top = rect.top() + 14.0;
    let chart_h = (chart_bottom - chart_top).max(20.0);
    let n = buckets.len().max(1);
    let gap = 4.0;
    let bar_w = ((rect.width() - gap * (n as f32 - 1.0)) / n as f32).max(2.0);
    let max_files = buckets.iter().map(|b| b.files).max().unwrap_or(1).max(1) as f32;
    // Baseline hairline
    painter.hline(rect.left()..=rect.right(), chart_bottom, Stroke::new(1.0, p.border));
    let pointer = ui.ctx().pointer_hover_pos();
    let mut hovered: Option<(egui::Rect, &ActivityBucket)> = None;
    for (i, b) in buckets.iter().enumerate() {
        let x = rect.left() + i as f32 * (bar_w + gap);
        let h = if b.files == 0 { 2.0 } else { (b.files as f32 / max_files * (chart_h - 6.0)).max(5.0) };
        let bar = egui::Rect::from_min_size(egui::pos2(x, chart_bottom - h), Vec2::new(bar_w, h));
        let color = if b.files == 0 {
            p.border
        } else if b.threats > 0 {
            p.accent
        } else {
            p.accent.gamma_multiply(if p.dark { 0.85 } else { 0.78 })
        };
        painter.rect_filled(bar, CornerRadius::same(2), color);
        if b.threats > 0 {
            painter.circle_filled(egui::pos2(bar.center().x, bar.top() - 6.0), 2.8, p.danger);
        }
        if let Some(pos) = pointer {
            if egui::Rect::from_min_max(egui::pos2(x, chart_top), egui::pos2(x + bar_w, chart_bottom)).contains(pos) {
                hovered = Some((bar, b));
            }
        }
    }
    // Sparse hour labels: 00, 06, 12, 18, 23
    let first_hour = buckets.first().map(|b| chrono::DateTime::from_timestamp(b.hour_ts, 0).map(|d| d.with_timezone(&chrono::Local).format("%H").to_string()).unwrap_or_default()).unwrap_or_default();
    if !first_hour.is_empty() {
        for i in [0usize, 6, 12, 18, 23] {
            if let Some(b) = buckets.get(i) {
                let x = rect.left() + i as f32 * (bar_w + gap) + bar_w / 2.0;
                let label = chrono::DateTime::from_timestamp(b.hour_ts, 0)
                    .map(|d| d.with_timezone(&chrono::Local).format("%H:00").to_string())
                    .unwrap_or_default();
                let align = if i == 0 { egui::Align2::LEFT_BOTTOM } else if i == 23 { egui::Align2::RIGHT_BOTTOM } else { egui::Align2::CENTER_BOTTOM };
                let pos = egui::pos2(if i == 0 { x - bar_w / 2.0 } else if i == 23 { x + bar_w / 2.0 } else { x }, rect.bottom());
                painter.text(pos, align, label, theme::font_mono(10.0), p.text_muted);
            }
        }
    }
    if let Some((bar, b)) = hovered {
        let hour_label = chrono::DateTime::from_timestamp(b.hour_ts, 0)
            .map(|d| d.with_timezone(&chrono::Local).format("%H:00").to_string())
            .unwrap_or_default();
        let text = if b.threats > 0 {
            format!("{hour_label} · {} · угроз: {}", plural_ru(b.files, ["файл", "файла", "файлов"]), b.threats)
        } else {
            format!("{hour_label} · {}", plural_ru(b.files, ["файл", "файла", "файлов"]))
        };
        egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), egui::Id::new("activity_tip"), |ui| {
            ui.label(RichText::new(text).font(theme::font_regular(12.5)).color(p.text));
        });
        let _ = bar;
    }
}

#[allow(dead_code)]
fn _unused(_: fn(&str) -> Color32, _: fn(&str) -> String, _: fn(i64) -> String, _: fn(u64) -> String, _: fn(i64, bool) -> String) {
    let _ = (sys::current_user_sid, format_bytes, format_clock, format_number, format_ts);
}
