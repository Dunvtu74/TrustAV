//! Offline link checker backed by the service's signed pack heuristics/feed.

use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Stroke, Ui};
use trustav_core::{LinkCheckResult, Verdict};
use trustav_ipc::{call_timeout, Request, Response};

use crate::app::TrustAvApp;
use crate::theme::{self, Palette};
use crate::widgets::{self, BtnKind};

#[derive(Default)]
pub struct LinkPage {
    input: String,
    result: Option<LinkCheckResult>,
    error: Option<String>,
    busy: bool,
    rx: Option<Receiver<Result<LinkCheckResult, String>>>,
}

impl LinkPage {
    pub fn on_open(&mut self) {}

    fn start(&mut self, pipe: &str) {
        let url = self.input.trim().to_string();
        if url.is_empty() {
            self.error = Some("Введите ссылку".into());
            return;
        }
        self.busy = true;
        self.error = None;
        let pipe = pipe.to_string();
        let (tx, rx) = channel();
        self.rx = Some(rx);
        thread::spawn(move || {
            let req = Request::CheckLink { url };
            let res = match call_timeout(&pipe, &req, Duration::from_secs(10)) {
                Ok(Response::LinkResult(r)) => Ok(r),
                Ok(Response::Error { message }) => Err(message),
                Ok(_) => Err("Неожиданный ответ службы".into()),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(res);
        });
    }

    pub fn page_view(&mut self, ui: &mut Ui, p: &Palette, pipe: &str, service_ok: bool) {
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(Ok(r)) => {
                    self.result = Some(r);
                    self.busy = false;
                    self.rx = None;
                    self.error = None;
                }
                Ok(Err(e)) => {
                    self.error = Some(e);
                    self.busy = false;
                    self.rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.busy = false;
                    self.rx = None;
                }
            }
        }

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new("Проверка ссылки").font(theme::font_semibold(24.0)).color(p.text));
            ui.add_space(4.0);
            ui.label(RichText::new("Локальный разбор адреса и сверка с офлайн-фидом фишинга. TrustAV не открывает ссылку и не отправляет её в сеть.").font(theme::font_regular(14.0)).color(p.text_secondary));
            ui.add_space(16.0);

            let mut submit = false;
            egui::Frame::NONE
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                .inner_margin(egui::Margin::same(20))
                .show(ui, |ui| {
                    ui.label(RichText::new("Адрес").font(theme::font_medium(13.0)).color(p.text_secondary));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let button_w = 150.0;
                        let edit_w = (ui.available_width() - button_w - 8.0).max(200.0);
                        let resp = ui.add_sized(
                            [edit_w, 36.0],
                            egui::TextEdit::singleline(&mut self.input)
                                .font(theme::font_mono(13.0))
                                .hint_text("https://example.ru/…")
                                .margin(egui::Margin::symmetric(12, 9)),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        if widgets::button(ui, p, if self.busy { "Проверяем…" } else { "Проверить ссылку" }, Some("link"), BtnKind::Primary, !self.busy && service_ok).clicked() {
                            submit = true;
                        }
                    });
                    if let Some(err) = &self.error {
                        ui.add_space(8.0);
                        ui.label(RichText::new(err).font(theme::font_regular(13.0)).color(p.danger));
                    }
                });
            if submit {
                self.start(pipe);
            }
            ui.add_space(16.0);

            if let Some(res) = &self.result {
                draw_link_result(ui, p, res);
            } else if !self.busy {
                egui::Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        widgets::empty_state(
                            ui,
                            p,
                            "link",
                            "Вставьте ссылку из письма или сообщения",
                            "TrustAV проверит домен, punycode и омоглифы, IP вместо домена, сокращённые ссылки, имитацию брендов и совпадение с офлайн-фидом.",
                        );
                    });
            }
        });
    }
}

impl TrustAvApp {
    pub fn page_link(&mut self, ui: &mut Ui, p: &Palette) {
        let pipe = self.pipe.clone();
        let ok = self.overview.is_some();
        self.link_page.page_view(ui, p, &pipe, ok);
    }
}

fn draw_link_result(ui: &mut Ui, p: &Palette, res: &LinkCheckResult) {
    let (title, detail, color, bg, icon_name) = match res.verdict {
        Verdict::Threat => (
            "Совпадение с базой фишинга",
            "Адрес найден в офлайн-фиде вредоносных и фишинговых ссылок. Не открывайте его и не вводите данные.",
            p.danger,
            p.danger_bg,
            "octagon-alert",
        ),
        Verdict::Suspicious => (
            "Ссылка выглядит подозрительной",
            "Найдено несколько признаков, характерных для фишинга или мошеннических страниц.",
            p.warning,
            p.warning_bg,
            "triangle-alert",
        ),
        Verdict::Notice => (
            "Есть поводы для осторожности",
            "Серьёзных совпадений нет, но отдельные признаки стоит принять во внимание.",
            p.text_secondary,
            p.surface_alt,
            "info",
        ),
        Verdict::Clean => (
            "Явных признаков не найдено",
            "В локальной базе и по эвристикам совпадений нет. Это не гарантия безопасности: TrustAV не открывает ссылку и не проверяет содержимое сайта.",
            p.success,
            p.success_bg,
            "circle-check",
        ),
    };
    egui::Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(theme::CARD_RADIUS))
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(36.0, 36.0), egui::Sense::hover());
                ui.painter().rect_filled(r, CornerRadius::same(10), bg);
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, crate::icons::glyph(icon_name).to_string(), theme::font_icon(19.0), color);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).font(theme::font_semibold(17.0)).color(p.text));
                    ui.add(egui::Label::new(RichText::new(detail).font(theme::font_regular(13.0)).color(p.text_secondary)).wrap());
                });
                ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                    ui.vertical(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::confidence_scale(ui, p, res.confidence);
                        });
                        ui.label(RichText::new(format!("уверенность {}/5", res.confidence)).font(theme::font_mono(11.0)).color(p.text_muted));
                    });
                });
            });
            ui.add_space(12.0);
            widgets::hline(ui, p);
            ui.add_space(12.0);
            if let Some(u) = &res.normalized_url {
                ui.label(RichText::new("Проверенный адрес").font(theme::font_medium(12.5)).color(p.text_muted));
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(u).font(theme::font_mono(12.0)).color(p.text)).wrap());
            }
            if let Some(h) = &res.display_host {
                ui.add_space(8.0);
                ui.label(RichText::new("Домен").font(theme::font_medium(12.5)).color(p.text_muted));
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(h).font(theme::font_mono(12.5)).color(p.text));
                    if let Some(raw) = &res.host {
                        if raw != h {
                            ui.label(RichText::new(format!("({raw})")).font(theme::font_mono(11.0)).color(p.text_muted));
                        }
                    }
                });
            }
            if !res.reasons.is_empty() {
                ui.add_space(14.0);
                ui.label(RichText::new("Что насторожило").font(theme::font_medium(13.5)).color(p.text));
                ui.add_space(6.0);
                crate::pages::draw_evidence(ui, p, &res.reasons, color);
            } else {
                ui.add_space(12.0);
                ui.label(RichText::new("Подозрительных признаков не обнаружено.").font(theme::font_regular(13.0)).color(p.text_secondary));
            }
            ui.add_space(12.0);
            ui.label(RichText::new(&res.disclaimer).font(theme::font_regular(12.0)).color(p.text_muted));
        });
}
