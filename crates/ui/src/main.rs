//! TrustAV desktop UI entry point: single instance, tray startup, context-menu
//! scan handoff and the eframe/egui application window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod client;
mod icons;
mod pages;
mod theme;
mod tray;
mod util;
mod widgets;

use std::sync::mpsc::channel;
use std::sync::Arc;

use clap::Parser;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;

use crate::app::{send_ui_wire, LaunchOptions, TrustAvApp, UiCommand, UiWire};
use crate::tray::app_icon_rgba;

#[derive(Parser, Debug)]
#[command(name = "TrustAV", version, about = "TrustAV — быстрый и спокойный антивирус для Windows")]
struct Args {
    /// Scan a file, folder or drive immediately (used by Explorer's context menu).
    #[arg(long)]
    scan: Option<String>,
    /// Start minimized to the notification area.
    #[arg(long)]
    tray: bool,
    /// Service named pipe override (development).
    #[arg(long)]
    pipe: Option<String>,
    /// Open a specific page on start (development/QA): overview, scan,
    /// cleanup, quarantine, journal, autostart, processes, network, link,
    /// settings.
    #[arg(long, hide = true)]
    page: Option<String>,
}

fn ui_pipe_name(service_pipe: &str) -> String {
    if service_pipe == trustav_ipc::PIPE_SERVICE {
        trustav_ipc::PIPE_UI.to_string()
    } else {
        format!("TrustAV.UI.{}", service_pipe.trim_start_matches("TrustAV.Service."))
    }
}

fn acquire_single_instance(service_pipe: &str) -> (bool, Option<HANDLE>) {
    let name = format!("Local\\TrustAV.UI.Instance.{}", service_pipe.replace('.', "_"));
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        match CreateMutexW(None, false, PCWSTR(wide.as_ptr())) {
            Ok(handle) => {
                let already = GetLastError() == ERROR_ALREADY_EXISTS;
                (already, Some(handle))
            }
            Err(_) => (false, None),
        }
    }
}

fn main() {
    let args = Args::parse();
    let service_pipe = args
        .pipe
        .clone()
        .or_else(|| std::env::var("TRUSTAV_PIPE").ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| trustav_ipc::PIPE_SERVICE.to_string());
    let ui_pipe = ui_pipe_name(&service_pipe);

    let (already_running, _mutex_guard) = acquire_single_instance(&service_pipe);
    if already_running {
        let wire = UiWire {
            scan: args.scan.clone(),
        };
        if !send_ui_wire(&ui_pipe, &wire) {
            // The previous instance may be shutting down; ask the user to retry.
            eprintln!("TrustAV уже запущен, но не отвечает. Повторите попытку через пару секунд.");
        }
        return;
    }

    let (tx, rx) = channel::<UiCommand>();
    let start_hidden = args.tray && args.scan.is_none();
    let (rgba, w, h) = app_icon_rgba();
    let icon = egui::IconData {
        rgba,
        width: w,
        height: h,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 640.0])
            .with_min_inner_size([940.0, 560.0])
            .with_icon(Arc::new(icon))
            .with_title("TrustAV")
            .with_visible(!start_hidden),
        ..Default::default()
    };
    let initial_page = match args.page.as_deref().map(|s| s.to_lowercase()).as_deref() {
        Some("scan") => Some(app::Page::Scan),
        Some("cleanup") => Some(app::Page::Cleanup),
        Some("quarantine") => Some(app::Page::Quarantine),
        Some("journal") => Some(app::Page::Journal),
        Some("autostart") => Some(app::Page::Autostart),
        Some("processes") => Some(app::Page::Processes),
        Some("network") => Some(app::Page::Network),
        Some("link") => Some(app::Page::Link),
        Some("settings") => Some(app::Page::Settings),
        Some("overview") => Some(app::Page::Overview),
        _ => None,
    };
    let start_hidden = start_hidden && initial_page.is_none();
    let launch = LaunchOptions {
        pipe: service_pipe,
        start_hidden,
        initial_scan: args.scan,
        initial_page,
        ui_rx: Some(rx),
        ui_server: Some((ui_pipe, tx)),
    };
    let result = eframe::run_native(
        "TrustAV",
        options,
        Box::new(move |cc| Ok(Box::new(TrustAvApp::new(cc, launch)))),
    );
    if let Err(e) = result {
        eprintln!("Не удалось запустить интерфейс TrustAV: {e}");
        std::process::exit(1);
    }
}
