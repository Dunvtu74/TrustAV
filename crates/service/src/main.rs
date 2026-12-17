//! TrustAV protection service. Runs as LocalSystem under the Service Control
//! Manager in production, and in a console mode for development and tests.

mod cleanup;
mod handlers;
mod quarantine;
mod scan;
mod scheduler;
mod state;
mod updater;
mod util;
mod watcher;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tracing_subscriber::prelude::*;
use trustav_platform::pipe;
use trustav_platform::sys;

use crate::state::AppState;

#[derive(Parser, Debug)]
#[command(name = "trustav-service", version, about = "Служба защиты TrustAV")]
struct Args {
    /// Run in the foreground (development/tests) instead of SCM mode.
    #[arg(long)]
    console: bool,
    /// Override the data directory (default: %ProgramData%\TrustAV).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Override the named pipe name (default: TrustAV.Service.v1).
    #[arg(long)]
    pipe: Option<String>,
    /// Watch only this directory (repeatable, console mode).
    #[arg(long = "watch-dir")]
    watch_dirs: Vec<PathBuf>,
    /// Do not start real-time watchers (console mode).
    #[arg(long)]
    no_watch: bool,
}

fn main() {
    let args = Args::parse();
    if args.console {
        if let Err(e) = run_console(args) {
            eprintln!("Критическая ошибка службы: {e}");
            std::process::exit(1);
        }
    } else {
        run_scm();
    }
}

fn init_logging(data_dir: &PathBuf) {
    let logs = data_dir.join("logs");
    let _ = std::fs::create_dir_all(&logs);
    let appender = tracing_appender::rolling::daily(&logs, "service.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    // Third-party crates (wasmtime/YARA-X) are very chatty at trace level;
    // keep service diagnostics at INFO and our own modules at DEBUG.
    let filter = tracing_subscriber::EnvFilter::new("info,trustav_service=debug,trustav_platform=debug");
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(false),
        )
        .try_init();
    // The guard flushes buffered log lines when dropped; leak it so logging
    // stays alive for the whole process lifetime.
    std::mem::forget(guard);
}

fn resolve_data_dir(arg: Option<PathBuf>) -> PathBuf {
    if let Some(d) = arg {
        return d;
    }
    if let Ok(v) = std::env::var("TRUSTAV_DATA_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    sys::default_data_dir()
}

fn resolve_pipe(arg: Option<String>, console: bool) -> String {
    if let Some(p) = arg {
        return p;
    }
    if let Ok(v) = std::env::var("TRUSTAV_PIPE") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    if console {
        "TrustAV.Service.dev".to_string()
    } else {
        trustav_ipc::PIPE_SERVICE.to_string()
    }
}

fn build_state(
    data_dir: PathBuf,
    pipe_name: String,
    watch_override: Option<Vec<PathBuf>>,
    no_watch: bool,
) -> Result<Arc<AppState>, String> {
    let state = AppState::new(data_dir.clone(), pipe_name.clone(), watch_override, no_watch)?;
    init_logging(&data_dir);
    let roots = watcher::start_watchers(&state);
    scheduler::spawn_scheduler(Arc::clone(&state));
    tracing::info!(
        "TrustAV service {} started: pipe={}, data={}, watch_roots={}",
        trustav_ipc::SERVICE_VERSION,
        pipe_name,
        data_dir.display(),
        roots
    );
    state.events.add(
        "system",
        "info",
        "Служба защиты запущена",
        format!("Версия {}, правил: {}", trustav_ipc::SERVICE_VERSION, state.rules_info().version),
        None,
        None,
    );
    Ok(state)
}

fn run_console(args: Args) -> Result<(), String> {
    let data_dir = resolve_data_dir(args.data_dir);
    let pipe_name = resolve_pipe(args.pipe, true);
    let watch_override = if args.watch_dirs.is_empty() {
        std::env::var("TRUSTAV_WATCH_DIRS").ok().map(|v| {
            v.split(';')
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .collect::<Vec<_>>()
        })
    } else {
        Some(args.watch_dirs.clone())
    };
    // Console mode is dev/test oriented: do not watch real user directories
    // unless explicitly requested.
    let no_watch = args.no_watch || watch_override.is_none();
    let state = build_state(data_dir, pipe_name.clone(), watch_override, no_watch)?;
    eprintln!(
        "TrustAV service {} (console). Pipe: \\\\.\\pipe\\{}. Нажмите Ctrl+C для выхода.",
        trustav_ipc::SERVICE_VERSION,
        pipe_name
    );
    let handler_state = Arc::clone(&state);
    pipe::serve_pipe(&pipe_name, move |conn, identity| {
        handlers::handle_connection(Arc::clone(&handler_state), conn, identity);
    })
    .map_err(|e| format!("не удалось запустить IPC: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows Service Control Manager integration
// ---------------------------------------------------------------------------

windows_service::define_windows_service!(ffi_service_main, trustav_service_main);

fn run_scm() {
    if let Err(e) = windows_service::service_dispatcher::start(trustav_ipc::SERVICE_NAME, ffi_service_main) {
        eprintln!("Не удалось запустить службу через SCM: {e}. Для отладки используйте --console.");
        std::process::exit(1);
    }
}

fn trustav_service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        // Best-effort file log before the SCM terminates the process.
        let logs = sys::default_data_dir().join("logs");
        let _ = std::fs::create_dir_all(&logs);
        let _ = std::fs::write(
            logs.join("service-start-error.log"),
            format!("{}: {e}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")),
        );
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
    let status_handle = service_control_handler::register(trustav_ipc::SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = shutdown_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;

    let pending = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(15),
        process_id: None,
    };
    status_handle.set_service_status(pending)?;

    let data_dir = resolve_data_dir(None);
    let pipe_name = trustav_ipc::PIPE_SERVICE.to_string();
    let state = match build_state(data_dir.clone(), pipe_name.clone(), None, false) {
        Ok(s) => s,
        Err(e) => {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::ServiceSpecific(1),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            });
            return Err(e.into());
        }
    };

    let server_state = Arc::clone(&state);
    let server_pipe = pipe_name.clone();
    std::thread::Builder::new()
        .name("trustav-pipe-server".into())
        .spawn(move || {
            if let Err(e) = pipe::serve_pipe(&server_pipe, move |conn, identity| {
                handlers::handle_connection(Arc::clone(&server_state), conn, identity);
            }) {
                tracing::error!("IPC server failed: {e}");
            }
        })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let _ = shutdown_rx.recv();
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    });
    state.cache.flush();
    state.events.add(
        "system",
        "info",
        "Служба защиты остановлена",
        "Плановое завершение работы службы",
        None,
        None,
    );
    // Named-pipe server threads block in ConnectNamedPipe; terminate promptly.
    std::process::exit(0);
}
