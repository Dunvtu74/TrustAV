//! Notification-area icon and menu, plus the bridge threads that wake the
//! egui event loop when the window is hidden.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use egui::Context;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Debug)]
pub enum TrayMsg {
    LeftClick,
    Menu(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Active,
    Paused,
    Limited,
    Disconnected,
}

pub struct TrayState {
    pub tray: Option<TrayIcon>,
    pub rx: Receiver<TrayMsg>,
    pub pause_item: Option<MenuItem>,
    pub status_item: Option<MenuItem>,
}

fn make_icon(status: TrayStatus) -> Option<Icon> {
    const S: usize = 32;
    let mut rgba = vec![0u8; S * S * 4];
    let base: [u8; 3] = match status {
        TrayStatus::Active => [0x2F, 0x5F, 0xD0],
        TrayStatus::Paused => [0x7C, 0x87, 0x96],
        TrayStatus::Limited => [0xB0, 0x7A, 0x1E],
        TrayStatus::Disconnected => [0x8A, 0x92, 0x9E],
    };
    let put = |rgba: &mut [u8], x: i32, y: i32, c: [u8; 4]| {
        if x >= 0 && y >= 0 && (x as usize) < S && (y as usize) < S {
            let i = ((y as usize) * S + (x as usize)) * 4;
            rgba[i..i + 4].copy_from_slice(&c);
        }
    };
    // Rounded square background.
    for y in 0..S as i32 {
        for x in 0..S as i32 {
            let r = 6.0_f32;
            let dx = (x as f32 - 3.0).min(28.0 - x as f32).max(0.0);
            let dy = (y as f32 - 3.0).min(28.0 - y as f32).max(0.0);
            if dx * dx + dy * dy <= r * r {
                put(&mut rgba, x, y, [base[0], base[1], base[2], 255]);
            }
        }
    }
    // Check mark (or pause bars) in light ink.
    let ink: [u8; 4] = match status {
        TrayStatus::Paused => [0xF2, 0xF4, 0xF7, 255],
        _ => [0xFF, 0xFF, 0xFF, 255],
    };
    let draw_line = |rgba: &mut Vec<u8>, x0: f32, y0: f32, x1: f32, y1: f32, w: f32| {
        let steps = 40;
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let cx = x0 + (x1 - x0) * t;
            let cy = y0 + (y1 - y0) * t;
            let wh = w / 2.0;
            for yy in (cy - wh).floor() as i32..=(cy + wh).ceil() as i32 {
                for xx in (cx - wh).floor() as i32..=(cx + wh).ceil() as i32 {
                    let ddx = xx as f32 - cx;
                    let ddy = yy as f32 - cy;
                    if ddx * ddx + ddy * ddy <= wh * wh + 0.6 {
                        put(rgba, xx, yy, ink);
                    }
                }
            }
        }
    };
    match status {
        TrayStatus::Paused => {
            for yy in 10..22 {
                for xx in 11..14 {
                    put(&mut rgba, xx, yy, ink);
                }
                for xx in 18..21 {
                    put(&mut rgba, xx, yy, ink);
                }
            }
            // Small status dot at bottom-right.
            for yy in 24..28 {
                for xx in 24..28 {
                    put(&mut rgba, xx, yy, [0xE7, 0xEC, 0xF2, 255]);
                }
            }
        }
        TrayStatus::Disconnected => {
            draw_line(&mut rgba, 10.5, 16.5, 14.5, 20.5, 3.2);
            draw_line(&mut rgba, 14.5, 20.5, 22.0, 11.5, 3.2);
        }
        _ => {
            draw_line(&mut rgba, 9.5, 16.5, 14.0, 21.0, 3.2);
            draw_line(&mut rgba, 14.0, 21.0, 22.5, 11.0, 3.2);
        }
    }
    Icon::from_rgba(rgba, S as u32, S as u32).ok()
}

/// RGBA icon for the window/taskbar (64x64).
pub fn app_icon_rgba() -> (Vec<u8>, u32, u32) {
    const S: usize = 64;
    let mut rgba = vec![0u8; S * S * 4];
    let put = |rgba: &mut [u8], x: i32, y: i32, c: [u8; 4]| {
        if x >= 0 && y >= 0 && (x as usize) < S && (y as usize) < S {
            let i = ((y as usize) * S + (x as usize)) * 4;
            rgba[i..i + 4].copy_from_slice(&c);
        }
    };
    for y in 0..S as i32 {
        for x in 0..S as i32 {
            let r = 13.0_f32;
            let dx = (x as f32 - 6.0).min(57.0 - x as f32).max(0.0);
            let dy = (y as f32 - 6.0).min(57.0 - y as f32).max(0.0);
            if dx * dx + dy * dy <= r * r {
                put(&mut rgba, x, y, [0x2F, 0x5F, 0xD0, 255]);
            }
        }
    }
    let ink = [0xFF, 0xFF, 0xFF, 255];
    let draw_line = |rgba: &mut Vec<u8>, x0: f32, y0: f32, x1: f32, y1: f32, w: f32| {
        let steps = 60;
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let cx = x0 + (x1 - x0) * t;
            let cy = y0 + (y1 - y0) * t;
            let wh = w / 2.0;
            for yy in (cy - wh).floor() as i32..=(cy + wh).ceil() as i32 {
                for xx in (cx - wh).floor() as i32..=(cx + wh).ceil() as i32 {
                    let ddx = xx as f32 - cx;
                    let ddy = yy as f32 - cy;
                    if ddx * ddx + ddy * ddy <= wh * wh + 0.8 {
                        put(rgba, xx, yy, ink);
                    }
                }
            }
        }
    };
    draw_line(&mut rgba, 19.0, 33.0, 28.0, 42.0, 6.0);
    draw_line(&mut rgba, 28.0, 42.0, 45.0, 22.0, 6.0);
    (rgba, S as u32, S as u32)
}

pub fn setup_tray(ctx: Context) -> TrayState {
    let (tx, rx): (Sender<TrayMsg>, Receiver<TrayMsg>) = channel();

    // Bridge menu events.
    let menu_tx = tx.clone();
    let menu_ctx = ctx.clone();
    thread::Builder::new()
        .name("trustav-tray-menu".into())
        .spawn(move || loop {
            match MenuEvent::receiver().recv() {
                Ok(ev) => {
                    let _ = menu_tx.send(TrayMsg::Menu(ev.id.0.clone()));
                    menu_ctx.request_repaint();
                }
                Err(_) => break,
            }
        })
        .ok();

    // Bridge icon clicks.
    let click_ctx = ctx.clone();
    thread::Builder::new()
        .name("trustav-tray-click".into())
        .spawn(move || loop {
            match TrayIconEvent::receiver().recv() {
                Ok(TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }) => {
                    let _ = tx.send(TrayMsg::LeftClick);
                    click_ctx.request_repaint();
                }
                Ok(_) => {}
                Err(_) => break,
            }
        })
        .ok();

    let menu = Menu::new();
    let status_item = MenuItem::with_id("status", "TrustAV: служба недоступна", false, None);
    let open_item = MenuItem::with_id("open", "Открыть TrustAV", true, None);
    let quick_item = MenuItem::with_id("quick", "Быстрая проверка", true, None);
    let pause_item = MenuItem::with_id("pause", "Пауза защиты на 1 час", true, None);
    let quit_item = MenuItem::with_id("quit", "Выход", true, None);
    let _ = menu.append(&status_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&open_item);
    let _ = menu.append(&quick_item);
    let _ = menu.append(&pause_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&quit_item);

    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("TrustAV — служба недоступна")
        .with_menu_on_left_click(false);
    if let Some(icon) = make_icon(TrayStatus::Disconnected) {
        builder = builder.with_icon(icon);
    }
    let tray = builder.build().ok();
    if tray.is_none() {
        tracing::warn!("tray icon could not be created");
    }
    TrayState {
        tray,
        rx,
        pause_item: Some(pause_item),
        status_item: Some(status_item),
    }
}

impl TrayState {
    pub fn update(&self, status: TrayStatus, paused: bool) -> bool {
        let mut changed = false;
        // Update icon when the visual state changes.
        if let Some(tray) = &self.tray {
            if let Some(icon) = make_icon(status) {
                let _ = tray.set_icon(Some(icon));
            }
            let tooltip = match status {
                TrayStatus::Active => "TrustAV — защита активна",
                TrayStatus::Paused => "TrustAV — защита на паузе",
                TrayStatus::Limited => "TrustAV — защита ограничена",
                TrayStatus::Disconnected => "TrustAV — служба недоступна",
            };
            let _ = tray.set_tooltip(Some(tooltip));
        }
        if let Some(item) = &self.status_item {
            let text = match status {
                TrayStatus::Active => "Защита активна",
                TrayStatus::Paused => "Защита на паузе",
                TrayStatus::Limited => "Защита ограничена",
                TrayStatus::Disconnected => "Служба недоступна",
            };
            item.set_text(text);
            changed = true;
        }
        if let Some(item) = &self.pause_item {
            item.set_text(if paused { "Возобновить защиту" } else { "Пауза защиты на 1 час" });
            changed = true;
        }
        changed
    }
}
