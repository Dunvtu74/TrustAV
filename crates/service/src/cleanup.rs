//! Deep cleanup executed by the service (running as LocalSystem). Only the
//! fixed, allowlisted categories below can be requested by the UI; arbitrary
//! paths are never accepted. Windows.old and component cleanup use the
//! operating system's own tools instead of deleting system folders by hand.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trustav_ipc::CleanupStatus;
use trustav_platform::cleanup as pc;
use trustav_platform::cleanup::CleanupOutcome;
use trustav_platform::sys;

use crate::state::AppState;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct CleanupState {
    pub status: CleanupStatus,
}

pub fn initial_cleanup_state() -> CleanupState {
    CleanupState {
        status: CleanupStatus {
            running: false,
            finished: false,
            ..Default::default()
        },
    }
}

fn windows_dir() -> PathBuf {
    sys::env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn windows_old_dir() -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(format!(r"{drive}\Windows.old"))
}

fn update_download_dir() -> PathBuf {
    windows_dir().join(r"SoftwareDistribution\Download")
}

fn delivery_opt_dirs() -> Vec<PathBuf> {
    vec![
        windows_dir().join(r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
        windows_dir().join(r"SoftwareDistribution\DeliveryOptimization"),
    ]
}

fn known_deep_id(id: &str) -> bool {
    pc::deep_defs().iter().any(|d| d.id == id)
}

fn combine(total: &mut CleanupOutcome, part: CleanupOutcome) {
    total.freed_bytes += part.freed_bytes;
    total.removed += part.removed;
    total.skipped += part.skipped;
    if total.message.is_empty() && !part.message.is_empty() {
        total.message = part.message;
    }
}

impl AppState {
    pub fn cleanup_analyze_deep(&self) -> Vec<trustav_platform::cleanup::CategoryAnalysis> {
        let mut out = Vec::new();
        for def in pc::deep_defs() {
            let mut a = trustav_platform::cleanup::CategoryAnalysis {
                id: def.id.clone(),
                ..Default::default()
            };
            match def.id.as_str() {
                "windows_temp" => {
                    let (s, c) = pc::analyze_directory_contents(&windows_dir().join("Temp"), Some(Duration::from_secs(24 * 3600)));
                    a.size_bytes = s;
                    a.file_count = c;
                }
                "windows_update_cache" => {
                    let (s, c) = pc::analyze_directory_contents(&update_download_dir(), Some(Duration::from_secs(7 * 24 * 3600)));
                    a.size_bytes = s;
                    a.file_count = c;
                }
                "delivery_optimization" => {
                    for dir in delivery_opt_dirs() {
                        let (s, c) = pc::analyze_directory_contents(&dir, Some(Duration::from_secs(24 * 3600)));
                        a.size_bytes += s;
                        a.file_count += c;
                    }
                }
                "windows_old" => {
                    let dir = windows_old_dir();
                    if dir.is_dir() {
                        let (s, c) = pc::dir_size(&dir);
                        a.size_bytes = s;
                        a.file_count = c;
                    } else {
                        a.note = Some("Windows.old не найден".into());
                    }
                }
                "component_store" => {
                    a.note = Some("Объём заранее не рассчитывается; операция может занять несколько минут".into());
                }
                "trustav_service_logs" => {
                    let (s, c) = pc::analyze_directory_contents(&self.data_dir.join("logs"), Some(Duration::from_secs(30 * 24 * 3600)));
                    a.size_bytes = s;
                    a.file_count = c;
                }
                _ => {}
            }
            out.push(a);
        }
        out
    }

    pub fn cleanup_status(&self) -> CleanupStatus {
        self.cleanup
            .lock()
            .map(|c| c.status.clone())
            .unwrap_or_default()
    }

    pub fn cleanup_start_deep(self: &Arc<Self>, categories: Vec<String>) -> Result<(), String> {
        if categories.is_empty() {
            return Err("Не выбрано ни одной категории".into());
        }
        for id in &categories {
            if !known_deep_id(id) {
                return Err("Неизвестная категория глубокой очистки".into());
            }
        }
        {
            let mut c = self.cleanup.lock().map_err(|_| "состояние очистки занято".to_string())?;
            if c.status.running {
                return Err("Очистка уже выполняется".into());
            }
            c.status = CleanupStatus {
                running: true,
                finished: false,
                progress_text: "Подготовка…".into(),
                ..Default::default()
            };
        }
        let state = Arc::clone(self);
        thread::Builder::new()
            .name("trustav-cleanup".into())
            .spawn(move || {
                run_cleanup(state, categories);
            })
            .map_err(|e| format!("не удалось запустить очистку: {e}"))?;
        Ok(())
    }
}

fn set_status(state: &AppState, f: impl FnOnce(&mut CleanupStatus)) {
    if let Ok(mut c) = state.cleanup.lock() {
        f(&mut c.status);
    }
}

fn run_cleanup(state: Arc<AppState>, categories: Vec<String>) {
    for id in categories {
        let title = pc::deep_defs()
            .into_iter()
            .find(|d| d.id == id)
            .map(|d| d.title)
            .unwrap_or_else(|| id.clone());
        set_status(&state, |s| {
            s.current_id = Some(id.clone());
            s.current_title = Some(title.clone());
            s.progress_text = format!("{title}…");
        });
        let outcome = match id.as_str() {
            "windows_temp" => pc::clean_directory_contents(
                &windows_dir().join("Temp"),
                Some(Duration::from_secs(24 * 3600)),
            ),
            "windows_update_cache" => pc::clean_directory_contents(
                &update_download_dir(),
                Some(Duration::from_secs(7 * 24 * 3600)),
            ),
            "delivery_optimization" => {
                let mut total = CleanupOutcome::default();
                for dir in delivery_opt_dirs() {
                    combine(
                        &mut total,
                        pc::clean_directory_contents(&dir, Some(Duration::from_secs(24 * 3600))),
                    );
                }
                total
            }
            "windows_old" => clean_windows_old(&state),
            "component_store" => clean_component_store(&state),
            "trustav_service_logs" => pc::clean_directory_contents(
                &state.data_dir.join("logs"),
                Some(Duration::from_secs(30 * 24 * 3600)),
            ),
            _ => CleanupOutcome::default(),
        };
        set_status(&state, |s| {
            s.total_freed += outcome.freed_bytes;
            s.outcomes.push(outcome);
        });
    }
    let status_snapshot = {
        let mut c = match state.cleanup.lock() {
            Ok(c) => c,
            Err(_) => return,
        };
        c.status.running = false;
        c.status.finished = true;
        c.status.current_id = None;
        c.status.current_title = None;
        c.status.progress_text = format!(
            "Очистка завершена. Освобождено {}",
            format_bytes(c.status.total_freed)
        );
        c.status.clone()
    };
    let problems = status_snapshot
        .outcomes
        .iter()
        .filter(|o| o.skipped > 0 && o.freed_bytes == 0)
        .count();
    state.events.add(
        "cleanup",
        if problems > 0 { "warning" } else { "success" },
        "Глубокая очистка завершена",
        format!(
            "Освобождено {}. Категорий обработано: {}, с замечаниями: {}",
            format_bytes(status_snapshot.total_freed),
            status_snapshot.outcomes.len(),
            problems
        ),
        None,
        None,
    );
}

fn format_bytes(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 {
        format!("{:.2} ГБ", n as f64 / 1024.0 / 1024.0 / 1024.0)
    } else if n >= 1024 * 1024 {
        format!("{:.1} МБ", n as f64 / 1024.0 / 1024.0)
    } else if n >= 1024 {
        format!("{:.1} КБ", n as f64 / 1024.0)
    } else {
        format!("{n} Б")
    }
}

/// Wait for a child process with a hard timeout, killing it on expiry.
fn wait_timeout(mut child: std::process::Child, timeout: Duration) -> Result<std::process::ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("превышено время ожидания".into());
                }
                thread::sleep(Duration::from_millis(250));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn clean_windows_old(state: &AppState) -> CleanupOutcome {
    let old = windows_old_dir();
    if !old.is_dir() {
        return CleanupOutcome {
            message: "Windows.old не найден".into(),
            ..Default::default()
        };
    }
    let (before, _) = pc::dir_size(&old);
    set_status(state, |s| {
        s.progress_text = "Очистка предыдущей версии Windows штатным средством…".into();
    });

    // Configure Disk Cleanup profile 4242 for "Previous Windows Installation(s)".
    const PROFILE_ID: u32 = 4242;
    let flag_name = format!("StateFlags{PROFILE_ID:04}");
    let matched = match configure_volume_caches(&flag_name, true) {
        Ok(n) => n,
        Err(e) => {
            return CleanupOutcome {
                skipped: 1,
                message: format!("Не удалось подготовить очистку диска: {e}"),
                ..Default::default()
            }
        }
    };
    if matched == 0 {
        return CleanupOutcome {
            skipped: 1,
            message: "Штатный компонент очистки предыдущей версии Windows не найден; удаление не выполнено".into(),
            ..Default::default()
        };
    }

    let result = Command::new("cleanmgr.exe")
        .arg(format!("/sagerun:{PROFILE_ID}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("не удалось запустить cleanmgr: {e}"))
        .and_then(|child| wait_timeout(child, Duration::from_secs(20 * 60)));

    let _ = configure_volume_caches(&flag_name, false);
    let (after, _) = pc::dir_size(&old);
    match result {
        Ok(status) => {
            let freed = before.saturating_sub(after);
            if after == 0 {
                CleanupOutcome {
                    freed_bytes: freed,
                    removed: 1,
                    skipped: 0,
                    message: "Предыдущая версия Windows удалена".into(),
                }
            } else if status.success() {
                CleanupOutcome {
                    freed_bytes: freed,
                    removed: 0,
                    skipped: 1,
                    message: "Очистка диска завершилась, но часть Windows.old осталась (возможно, занята или требует перезагрузки)".into(),
                }
            } else {
                CleanupOutcome {
                    freed_bytes: freed,
                    removed: 0,
                    skipped: 1,
                    message: "Штатная очистка Windows.old завершилась с ошибкой".into(),
                }
            }
        }
        Err(e) => CleanupOutcome {
            skipped: 1,
            message: format!("Очистка Windows.old не выполнена: {e}"),
            ..Default::default()
        },
    }
}

fn configure_volume_caches(flag_name: &str, enable: bool) -> Result<usize, String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let root = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches",
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
        )
        .map_err(|e| e.to_string())?;
    let mut matched = 0usize;
    for name in root.enum_keys().flatten() {
        let lower = name.to_lowercase();
        let is_previous = lower.contains("previous windows");
        // Enabling targets only "Previous Windows Installation(s)". Disabling
        // resets the profile flag in every VolumeCaches subkey that has it.
        if enable && !is_previous {
            continue;
        }
        if let Ok(sub) = root.open_subkey_with_flags(&name, KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY) {
            if enable {
                let value: u32 = 2;
                if sub.set_value(flag_name, &value).is_ok() {
                    matched += 1;
                }
            } else {
                let value: u32 = 0;
                let _ = sub.set_value(flag_name, &value);
            }
        }
    }
    Ok(matched)
}

fn clean_component_store(state: &AppState) -> CleanupOutcome {
    set_status(state, |s| {
        s.progress_text = "DISM: очистка устаревших компонентов Windows…".into();
    });
    let dism = windows_dir().join(r"System32\Dism.exe");
    if !dism.is_file() {
        return CleanupOutcome {
            skipped: 1,
            message: "DISM не найден".into(),
            ..Default::default()
        };
    }
    let result = Command::new(&dism)
        .args(["/Online", "/Cleanup-Image", "/StartComponentCleanup", "/NoRestart"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("не удалось запустить DISM: {e}"))
        .and_then(|child| wait_timeout(child, Duration::from_secs(30 * 60)));
    match result {
        Ok(status) if status.success() => CleanupOutcome {
            freed_bytes: 0,
            removed: 0,
            skipped: 0,
            message: "Устаревшие компоненты Windows очищены (объём не измеряется)".into(),
        },
        Ok(_) => CleanupOutcome {
            skipped: 1,
            message: "DISM завершился с ошибкой; компоненты не изменены".into(),
            ..Default::default()
        },
        Err(e) => CleanupOutcome {
            skipped: 1,
            message: format!("Очистка компонентов не выполнена: {e}"),
            ..Default::default()
        },
    }
}

#[allow(dead_code)]
fn _path(_: &Path, _: fs::Metadata) {}
