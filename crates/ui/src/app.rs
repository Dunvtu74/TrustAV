//! Main TrustAV window: sidebar, live state, tray integration and page routing.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use trustav_platform::pipe::{self, PipeClient};

use eframe::App;
use egui::{
    Align, Align2, Color32, CornerRadius, CursorIcon, Layout, Margin, RichText, Sense, Stroke, Ui, Vec2,
};
use trustav_ipc::{
    call_timeout, Overview, Request, Response, ScanKind, ScanSource, StateSnapshot,
};
use trustav_platform::sys;

use crate::client::{spawn_poller, PollMsg, Poller};
use crate::icons::glyph;
use crate::pages::{
    autostart::AutostartPage, cleanup::CleanupPage, journal::JournalPage, link::LinkPage,
    network::NetworkPage, processes::ProcessesPage, quarantine::QuarantinePage, scan::ScanPage,
    settings::SettingsPage,
};
use crate::theme::{self, Palette, ThemeMode};
use crate::tray::{setup_tray, TrayMsg, TrayState, TrayStatus};
use crate::util::UiPrefs;
use crate::widgets;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Overview,
    Scan,
    Cleanup,
    Quarantine,
    Journal,
    Autostart,
    Processes,
    Network,
    Link,
    Settings,
}

#[derive(Clone, Debug)]
pub enum UiCommand {
    Show,
    Scan(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UiWire {
    pub scan: Option<String>,
}

/// Serve the per-session single-instance pipe for a running UI. A second
/// process (for example launched from Explorer's context menu) sends a path.
pub fn run_ui_pipe_server(pipe_name: String, tx: Sender<UiCommand>, ctx: egui::Context) {
    let _ = std::thread::Builder::new()
        .name("trustav-ui-pipe".into())
        .spawn(move || {
            let result = pipe::serve_pipe(&pipe_name, move |mut conn, _identity| {
                if let Ok(frame) = conn.read_frame() {
                    if let Ok(wire) = serde_json::from_slice::<UiWire>(&frame) {
                        let cmd = match wire.scan {
                            Some(path) => UiCommand::Scan(path),
                            None => UiCommand::Show,
                        };
                        let _ = tx.send(cmd);
                        ctx.request_repaint();
                    }
                }
            });
            if let Err(e) = result {
                tracing::warn!("ui ipc server: {e}");
            }
        });
}

/// Send a command to an already running UI instance. Returns true on success.
pub fn send_ui_wire(pipe_name: &str, wire: &UiWire) -> bool {
    let Ok(mut client) = PipeClient::connect(pipe_name, Duration::from_millis(700)) else {
        return false;
    };
    let Ok(data) = serde_json::to_vec(wire) else {
        return false;
    };
    client.write_frame(&data, Duration::from_millis(1000)).is_ok()
}

pub struct LaunchOptions {
    pub pipe: String,
    pub start_hidden: bool,
    pub initial_scan: Option<String>,
    pub initial_page: Option<Page>,
    pub ui_rx: Option<Receiver<UiCommand>>,
    pub ui_server: Option<(String, Sender<UiCommand>)>,
}

pub struct TrustAvApp {
    pub pipe: String,
    pub page: Page,
    pub overview: Option<Overview>,
    pub service_error: Option<String>,
    pub initialized: bool,
    pub last_seen_event_id: i64,
    pub last_quarantine_count: usize,
    pub prefs: UiPrefs,
    pub poller: Poller,
    pub tray: TrayState,
    tray_status_last: Option<(TrayStatus, bool)>,
    pub window_visible: bool,
    pub allow_close: bool,
    tray_hint_shown: bool,
    last_title: Option<String>,
    ui_rx: Option<Receiver<UiCommand>>,
    pending_scan: Option<(String, ScanSource)>,
    initial_page: Option<Page>,
    current_dark: bool,
    last_theme_key: Option<(String, bool)>,
    pub scan_page: ScanPage,
    pub cleanup_page: CleanupPage,
    pub quarantine_page: QuarantinePage,
    pub journal_page: JournalPage,
    pub autostart_page: AutostartPage,
    pub processes_page: ProcessesPage,
    pub network_page: NetworkPage,
    pub link_page: LinkPage,
    pub settings_page: SettingsPage,
}

impl TrustAvApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: LaunchOptions) -> Self {
        let ctx = &cc.egui_ctx;
        theme::install_fonts(ctx);
        let prefs = UiPrefs::load();
        let dark = resolve_dark(ctx, ThemeMode::from_str(&prefs.theme));
        let palette = if dark { Palette::dark() } else { Palette::light() };
        theme::apply_style(ctx, &palette);
        let tray = setup_tray(ctx.clone());
        let poller = spawn_poller(ctx.clone(), opts.pipe.clone());
        if let Some((name, tx)) = opts.ui_server {
            run_ui_pipe_server(name, tx, ctx.clone());
        }
        let mut pending_scan = None;
        if let Some(path) = opts.initial_scan {
            pending_scan = Some((path, ScanSource::ContextMenu));
        }
        Self {
            pipe: opts.pipe,
            page: Page::Overview,
            overview: None,
            service_error: None,
            initialized: false,
            last_seen_event_id: 0,
            last_quarantine_count: 0,
            prefs,
            poller,
            tray,
            tray_status_last: None,
            window_visible: !opts.start_hidden,
            allow_close: false,
            tray_hint_shown: false,
            last_title: None,
            ui_rx: opts.ui_rx,
            pending_scan,
            initial_page: opts.initial_page,
            current_dark: dark,
            last_theme_key: None,
            scan_page: ScanPage::default(),
            cleanup_page: CleanupPage::default(),
            quarantine_page: QuarantinePage::default(),
            journal_page: JournalPage::default(),
            autostart_page: AutostartPage::default(),
            processes_page: ProcessesPage::default(),
            network_page: NetworkPage::default(),
            link_page: LinkPage::default(),
            settings_page: SettingsPage::default(),
        }
    }

    pub fn refresh_now(&self) {
        let _ = self.poller.wake.send(());
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        if !self.window_visible {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            self.window_visible = true;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    pub fn is_paused(&self) -> bool {
        self.overview
            .as_ref()
            .map(|o| o.state.paused_until_reboot || o.state.paused_until.is_some())
            .unwrap_or(false)
    }

    pub fn state(&self) -> Option<&StateSnapshot> {
        self.overview.as_ref().map(|o| &o.state)
    }

    /// Call a simple local IPC request synchronously (non-network).
    pub fn request(&self, req: &Request) -> Result<Response, String> {
        match call_timeout(&self.pipe, req, Duration::from_secs(8)) {
            Ok(Response::Error { message }) => Err(message),
            Ok(resp) => Ok(resp),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn start_scan(&mut self, kind: ScanKind, path: Option<String>, source: ScanSource) -> Result<String, String> {
        let resp = self.request(&Request::StartScan {
            kind: kind.clone(),
            path: path.clone(),
            source: source.clone(),
        })?;
        match resp {
            Response::ScanStarted { scan_id } => {
                self.page = Page::Scan;
                self.scan_page.on_scan_started(&scan_id);
                self.refresh_now();
                Ok(scan_id)
            }
            _ => Err("Неожиданный ответ службы".into()),
        }
    }

    pub fn quick_scan(&mut self) {
        if let Err(e) = self.start_scan(ScanKind::Quick, None, ScanSource::Manual) {
            self.scan_page.error = Some(e);
            self.page = Page::Scan;
        }
    }

    pub fn full_scan(&mut self) {
        if let Err(e) = self.start_scan(ScanKind::Full, None, ScanSource::Manual) {
            self.scan_page.error = Some(e);
            self.page = Page::Scan;
        }
    }

    fn handle_ui_commands(&mut self) {
        let mut commands = Vec::new();
        if let Some(rx) = &self.ui_rx {
            while let Ok(cmd) = rx.try_recv() {
                commands.push(cmd);
            }
        }
        for cmd in commands {
            match cmd {
                UiCommand::Show => self.window_visible = true,
                UiCommand::Scan(path) => {
                    self.pending_scan = Some((path, ScanSource::ContextMenu));
                    self.window_visible = true;
                }
            }
        }
    }

    fn handle_tray_messages(&mut self, ctx: &egui::Context) {
        let mut msgs = Vec::new();
        while let Ok(m) = self.tray.rx.try_recv() {
            msgs.push(m);
        }
        for msg in msgs {
            match msg {
                TrayMsg::LeftClick => self.show_window(ctx),
                TrayMsg::Menu(id) => match id.as_str() {
                    "open" => self.show_window(ctx),
                    "quick" => {
                        self.show_window(ctx);
                        self.quick_scan();
                    }
                    "pause" => {
                        let mode = if self.is_paused() { "resume" } else { "1h" };
                        let _ = self.request(&Request::SetPause { mode: mode.into() });
                        self.refresh_now();
                    }
                    "quit" => {
                        self.allow_close = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    _ => {}
                },
            }
        }
    }

    fn apply_overview(&mut self, ctx: &egui::Context, result: Result<Overview, String>) {
        match result {
            Ok(o) => {
                let max_id = o.recent_events.iter().map(|e| e.id).max().unwrap_or(0);
                if self.initialized {
                    if !self.window_visible && self.prefs.notifications {
                        let mut new_events: Vec<_> = o
                            .recent_events
                            .iter()
                            .filter(|e| {
                                e.id > self.last_seen_event_id
                                    && (e.kind == "detection" || e.kind == "amsi")
                                    && (e.severity == "threat" || e.severity == "warning")
                            })
                            .collect();
                        new_events.sort_by_key(|e| e.id);
                        for ev in new_events.into_iter().rev().take(3) {
                            let _ = notify_rust::Notification::new()
                                .app_id(trustav_ipc::APP_USER_MODEL_ID)
                                .summary(&ev.title)
                                .body(&ev.detail)
                                .show();
                        }
                    }
                }
                if max_id > self.last_seen_event_id {
                    self.last_seen_event_id = max_id;
                    self.journal_page.mark_stale();
                }
                let qcount = o.state.quarantine_count;
                if qcount != self.last_quarantine_count {
                    self.last_quarantine_count = qcount;
                    self.quarantine_page.mark_stale();
                }
                self.overview = Some(o);
                self.service_error = None;
                let first = !self.initialized;
                self.initialized = true;
                if first {
                    if let Some(page) = self.initial_page.take() {
                        self.switch_page(page);
                    }
                }
                self.scan_page.on_overview_updated();
                self.cleanup_page.on_overview_updated();
                // Launch a pending context-menu scan once the service is reachable.
                if self.pending_scan.is_some() && !self.is_scanning() {
                    if let Some((path, source)) = self.pending_scan.take() {
                        let p = PathBuf::from(&path);
                        let meta_ok = std::fs::symlink_metadata(&p).is_ok();
                        if !meta_ok {
                            self.scan_page.error = Some(format!("Путь недоступен: {path}"));
                            self.page = Page::Scan;
                        } else if let Err(e) = self.start_scan(ScanKind::Custom, Some(path), source) {
                            self.scan_page.error = Some(e);
                            self.page = Page::Scan;
                        }
                    }
                }
            }
            Err(e) => {
                if self.service_error.as_deref() != Some(e.as_str()) {
                    self.service_error = Some(e);
                }
            }
        }
        let _ = ctx;
    }

    pub fn is_scanning(&self) -> bool {
        self.overview
            .as_ref()
            .and_then(|o| o.state.active_scan.as_ref())
            .map(|s| matches!(s.status, trustav_ipc::ScanStatus::Running | trustav_ipc::ScanStatus::Paused))
            .unwrap_or(false)
    }

    fn update_tray(&mut self, ctx: &egui::Context) {
        let status = if self.service_error.is_some() || self.overview.is_none() {
            TrayStatus::Disconnected
        } else if self.is_paused() {
            TrayStatus::Paused
        } else if let Some(o) = &self.overview {
            let s = &o.state;
            if !s.watcher_enabled {
                TrayStatus::Limited
            } else if s.amsi_registered {
                TrayStatus::Active
            } else {
                TrayStatus::Limited
            }
        } else {
            TrayStatus::Disconnected
        };
        let paused = self.is_paused();
        if self.tray_status_last != Some((status, paused)) {
            self.tray.update(status, paused);
            self.tray_status_last = Some((status, paused));
        }
        // Window title reflects protection state without being noisy.
        let title = match status {
            TrayStatus::Active => "TrustAV",
            TrayStatus::Paused => "TrustAV — защита на паузе",
            TrayStatus::Limited => "TrustAV — защита ограничена",
            TrayStatus::Disconnected => "TrustAV — служба недоступна",
        };
        if self.last_title.as_deref() != Some(title) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.to_string()));
            self.last_title = Some(title.to_string());
        }
    }

    pub fn protection_presentation(&self) -> (String, String, Color32, Color32) {
        let p = if self.current_dark { Palette::dark() } else { Palette::light() };
        if self.service_error.is_some() || self.overview.is_none() {
            return (
                "Служба недоступна".into(),
                "Фоновая защита и проверки сейчас не работают".into(),
                p.danger,
                p.danger_bg,
            );
        }
        let Some(o) = &self.overview else {
            return ("Служба недоступна".into(), String::new(), p.danger, p.danger_bg);
        };
        let s = &o.state;
        if s.paused_until_reboot {
            return (
                "Защита на паузе".into(),
                "Приостановлена до перезагрузки компьютера".into(),
                p.warning,
                p.warning_bg,
            );
        }
        if let Some(until) = s.paused_until {
            let mins = ((until - s.now).max(0) + 59) / 60;
            return (
                "Защита на паузе".into(),
                format!("Приостановлена ещё на {mins} мин"),
                p.warning,
                p.warning_bg,
            );
        }
        if !s.watcher_enabled {
            return (
                "Защита ограничена".into(),
                "Файловый монитор отключён".into(),
                p.warning,
                p.warning_bg,
            );
        }
        if !s.amsi_registered {
            return (
                "Защита ограничена".into(),
                "Проверка скриптов AMSI не зарегистрирована".into(),
                p.warning,
                p.warning_bg,
            );
        }
        (
            "Защита активна".into(),
            "Файловый монитор и проверка скриптов работают".into(),
            p.success,
            p.success_bg,
        )
    }

    fn draw_sidebar(&mut self, ctx: &egui::Context, ui: &mut Ui, p: &Palette) {
        let width = ui.available_width();
        // Brand mark + wordmark.
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
            ui.painter().rect_filled(r, CornerRadius::same(8), p.accent);
            ui.painter().text(
                r.center(),
                Align2::CENTER_CENTER,
                glyph("shield-check").to_string(),
                theme::font_icon(18.0),
                if p.dark { Color32::from_rgb(0x0D, 0x14, 0x22) } else { Color32::WHITE },
            );
            ui.add_space(2.0);
            ui.label(RichText::new("TrustAV").font(theme::font_semibold(18.0)).color(p.text));
        });
        ui.add_space(20.0);

        let mut go: Option<Page> = None;
        let items = [
            (Page::Overview, "layout-dashboard", "Обзор", None),
            (Page::Scan, "scan-search", "Проверка", None),
            (Page::Cleanup, "trash-2", "Очистка", None),
            (
                Page::Quarantine,
                "archive",
                "Карантин",
                self.overview.as_ref().map(|o| o.state.quarantine_count).filter(|c| *c > 0),
            ),
            (Page::Journal, "scroll-text", "Журнал", None),
        ];
        for (page, icon, label, badge) in items {
            if nav_item(ui, p, width, icon, label, self.page == page, badge, None).clicked() {
                go = Some(page);
            }
        }
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("Инструменты").font(theme::font_medium(12.0)).color(p.text_muted));
        });
        ui.add_space(6.0);
        let tools = [
            (Page::Autostart, "power", "Автозагрузка"),
            (Page::Processes, "activity", "Процессы"),
            (Page::Network, "network", "Сеть"),
            (Page::Link, "link", "Проверка ссылки"),
        ];
        for (page, icon, label) in tools {
            if nav_item(ui, p, width, icon, label, self.page == page, None, None).clicked() {
                go = Some(page);
            }
        }
        if let Some(page) = go {
            self.switch_page(page);
        }

        // Bottom: settings + status.
        let used = ui.min_rect().height();
        let total = ui.max_rect().height();
        let reserve = 104.0;
        let gap = (total - used - reserve).max(8.0);
        ui.add_space(gap);
        if nav_item(ui, p, width, "settings", "Настройки", self.page == Page::Settings, None, None).clicked() {
            self.switch_page(Page::Settings);
        }
        ui.add_space(10.0);
        widgets::hline(ui, p);
        ui.add_space(10.0);
        let (label, color) = if self.service_error.is_some() || self.overview.is_none() {
            ("Служба недоступна", p.danger)
        } else if self.is_paused() {
            ("Защита на паузе", p.warning)
        } else if let Some(o) = &self.overview {
            if o.state.watcher_enabled && o.state.amsi_registered {
                ("Служба работает", p.success)
            } else {
                ("Защита ограничена", p.warning)
            }
        } else {
            ("Подключение…", p.text_muted)
        };
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 3.5, color);
            ui.label(RichText::new(label).font(theme::font_medium(12.5)).color(p.text_secondary));
        });
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            let rules = self
                .overview
                .as_ref()
                .map(|o| format!("Правила {}", o.state.rules.version))
                .unwrap_or_else(|| format!("Версия {}", trustav_ipc::SERVICE_VERSION));
            ui.label(RichText::new(rules).font(theme::font_mono(11.0)).color(p.text_muted));
        });
        let _ = ctx;
    }

    pub fn switch_page(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            match page {
                Page::Scan => self.scan_page.on_open(),
                Page::Cleanup => self.cleanup_page.on_open(),
                Page::Quarantine => self.quarantine_page.on_open(),
                Page::Journal => self.journal_page.on_open(),
                Page::Autostart => self.autostart_page.on_open(),
                Page::Processes => self.processes_page.on_open(),
                Page::Network => self.network_page.on_open(),
                Page::Settings => self.settings_page.on_open(),
                _ => {}
            }
        }
    }
}

fn resolve_dark(ctx: &egui::Context, mode: ThemeMode) -> bool {
    match mode {
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
        ThemeMode::System => ctx.system_theme().map(|t| t == egui::Theme::Dark).unwrap_or(false),
    }
}

fn nav_item(
    ui: &mut Ui,
    p: &Palette,
    width: f32,
    icon_name: &str,
    label: &str,
    selected: bool,
    badge: Option<usize>,
    _hint: Option<&str>,
) -> egui::Response {
    let height = 36.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let bg = if selected {
        p.selection
    } else if resp.hovered() {
        p.hover
    } else {
        Color32::TRANSPARENT
    };
    if bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    }
    if selected {
        let bar = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.top() + 8.0), Vec2::new(3.0, height - 16.0));
        ui.painter().rect_filled(bar, CornerRadius::same(2), p.accent);
    }
    let icon_color = if selected { p.accent } else { p.text_secondary };
    let icon_rect = egui::Rect::from_min_size(egui::pos2(rect.left() + 10.0, rect.center().y - 9.0), Vec2::splat(18.0));
    ui.painter().text(
        icon_rect.center(),
        Align2::CENTER_CENTER,
        glyph(icon_name).to_string(),
        theme::font_icon(18.0),
        icon_color,
    );
    ui.painter().text(
        egui::pos2(rect.left() + 38.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        if selected { theme::font_medium(14.0) } else { theme::font_regular(14.0) },
        if selected { p.text } else { p.text_secondary },
    );
    if let Some(n) = badge {
        ui.painter().text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            Align2::RIGHT_CENTER,
            n.to_string(),
            theme::font_mono(11.5),
            p.text_muted,
        );
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

impl App for TrustAvApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 1. Theme (system theme may change while running).
        let mode = ThemeMode::from_str(&self.prefs.theme);
        let dark = resolve_dark(ctx, mode);
        let key = (self.prefs.theme.clone(), dark);
        if self.last_theme_key.as_ref() != Some(&key) {
            let palette = if dark { Palette::dark() } else { Palette::light() };
            theme::apply_style(ctx, &palette);
            // Follow egui's own light/dark preference for built-in widgets.
            ctx.set_theme(if dark { egui::ThemePreference::Dark } else { egui::ThemePreference::Light });
            self.current_dark = dark;
            self.last_theme_key = Some(key);
        }
        let p = if self.current_dark { Palette::dark() } else { Palette::light() };

        // 2. Incoming state and messages.
        self.handle_ui_commands();
        self.handle_tray_messages(ctx);
        let mut poll_messages = Vec::new();
        while let Ok(m) = self.poller.rx.try_recv() {
            poll_messages.push(m);
        }
        for PollMsg::Overview(res) in poll_messages {
            self.apply_overview(ctx, res);
        }

        // 3. Close-to-tray behaviour.
        if ctx.input(|i| i.viewport().close_requested()) {
            if !self.allow_close && self.prefs.close_to_tray {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.window_visible = false;
                if !self.tray_hint_shown {
                    self.tray_hint_shown = true;
                    if self.prefs.notifications {
                        let _ = notify_rust::Notification::new()
                            .app_id(trustav_ipc::APP_USER_MODEL_ID)
                            .summary("TrustAV остаётся в трее")
                            .body("Защита продолжает работать. Открыть окно можно щелчком по значку.")
                            .show();
                    }
                }
            }
        }

        // 4. Poll cadence: faster during scans, lazy while hidden.
        let interval = if !self.window_visible {
            2000
        } else if self.is_scanning() {
            500
        } else {
            750
        };
        self.poller.interval_ms.store(interval, std::sync::atomic::Ordering::Relaxed);

        self.update_tray(ctx);

        // 5. Layout.
        egui::SidePanel::left("trustav_sidebar")
            .resizable(false)
            .exact_width(theme::SIDEBAR_WIDTH)
            .frame(
                egui::Frame::NONE
                    .fill(p.sidebar)
                    .inner_margin(Margin::symmetric(16, 16)),
            )
            .show(ctx, |ui| {
                self.draw_sidebar(ctx, ui, &p);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(p.window)
                    .inner_margin(Margin::symmetric(theme::PAGE_PAD_X as i8, theme::PAGE_PAD_Y as i8)),
            )
            .show(ctx, |ui| {
                if self.service_error.is_some() || (!self.initialized && self.overview.is_none()) {
                    let err = self
                        .service_error
                        .clone()
                        .unwrap_or_else(|| "Подключение к службе…".into());
                    let action = widgets::notice_box(
                        ui,
                        &p,
                        widgets::NoticeKind::Warning,
                        "Служба TrustAV недоступна",
                        &err,
                        Some(("Повторить", "refresh-cw")),
                    );
                    if action.map(|r| r.clicked()).unwrap_or(false) {
                        self.refresh_now();
                    }
                    ui.add_space(12.0);
                }
                match self.page {
                    Page::Overview => {
                        self.page_overview(ui, &p);
                    }
                    Page::Scan => {
                        self.page_scan(ui, &p);
                    }
                    Page::Cleanup => {
                        self.page_cleanup(ui, &p);
                    }
                    Page::Quarantine => {
                        self.page_quarantine(ui, &p);
                    }
                    Page::Journal => {
                        self.page_journal(ui, &p);
                    }
                    Page::Autostart => {
                        self.page_autostart(ui, &p);
                    }
                    Page::Processes => {
                        self.page_processes(ui, &p);
                    }
                    Page::Network => {
                        self.page_network(ui, &p);
                    }
                    Page::Link => {
                        self.page_link(ui, &p);
                    }
                    Page::Settings => {
                        self.page_settings(ui, &p);
                    }
                }
            });
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = if self.current_dark {
            Palette::dark().window
        } else {
            Palette::light().window
        };
        [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0, 1.0]
    }
}


