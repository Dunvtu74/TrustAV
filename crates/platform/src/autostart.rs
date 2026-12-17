//! Reversible autostart management: Run/RunOnce (HKCU/HKLM, both registry
//! views), Startup folders and scheduled tasks.

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY,
};
use winreg::RegKey;

use crate::sys::{local_app_data, program_data, roaming_app_data};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUNONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const APPROVED_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
const BACKUP_SUBKEY: &str = r"Software\TrustAV\AutostartBackup";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutostartEntry {
    /// Stable identifier used by the UI and the service.
    pub id: String,
    /// hkcu | hklm | startup_user | startup_common | task
    pub scope: String,
    /// run | runonce | startup | task
    pub kind: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub path: Option<String>,
    pub enabled: bool,
    pub requires_admin: bool,
}

impl AutostartEntry {
    pub fn source_label(&self) -> &'static str {
        match self.scope.as_str() {
            "hkcu" => "Пользователь · реестр",
            "hklm" => "Система · реестр",
            "startup_user" => "Пользователь · автозагрузка",
            "startup_common" => "Система · автозагрузка",
            "task" => "Планировщик задач",
            _ => "Автозагрузка",
        }
    }
}

fn b64(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s.as_bytes())
}
fn unb64(s: &str) -> Option<String> {
    URL_SAFE_NO_PAD.decode(s.as_bytes()).ok().and_then(|b| String::from_utf8(b).ok())
}

fn startup_folder(common: bool) -> PathBuf {
    if common {
        program_data().join(r"Microsoft\Windows\Start Menu\Programs\Startup")
    } else {
        roaming_app_data().join(r"Microsoft\Windows\Start Menu\Programs\Startup")
    }
}

fn startup_backup_dir(common: bool) -> PathBuf {
    if common {
        program_data().join(r"TrustAV\AutostartBackup\Startup")
    } else {
        local_app_data().join(r"TrustAV\AutostartBackup\Startup")
    }
}

fn parse_run_id(id: &str) -> Option<(String, String, u32, String)> {
    let parts: Vec<&str> = id.splitn(5, ':').collect();
    if parts.len() != 5 || parts[0] != "run" {
        return None;
    }
    let scope = parts[1].to_string();
    let kind = parts[2].to_string();
    let view = parts[3].parse::<u32>().ok()?;
    let name = unb64(parts[4])?;
    Some((scope, kind, view, name))
}

fn parse_startup_id(id: &str) -> Option<(bool, String)> {
    let parts: Vec<&str> = id.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "startup" {
        return None;
    }
    let common = parts[1] == "common";
    let name = unb64(parts[2])?;
    Some((common, name))
}

fn parse_task_id(id: &str) -> Option<String> {
    let rest = id.strip_prefix("task:")?;
    unb64(rest)
}

fn hkey_root(scope: &str) -> Option<winreg::HKEY> {
    match scope {
        "hkcu" => Some(HKEY_CURRENT_USER),
        "hklm" => Some(HKEY_LOCAL_MACHINE),
        _ => None,
    }
}

fn open_run_key(scope: &str, kind: &str, view: u32, write: bool) -> std::io::Result<RegKey> {
    let root = hkey_root(scope).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "scope"))?;
    let sub = if kind == "runonce" { RUNONCE_SUBKEY } else { RUN_SUBKEY };
    let flags = (if write { KEY_SET_VALUE | KEY_READ } else { KEY_READ }) | view;
    RegKey::predef(root).open_subkey_with_flags(sub, flags)
}

fn list_run_scope(scope: &str, view: u32, out: &mut Vec<AutostartEntry>) {
    for kind in ["run", "runonce"] {
        let Ok(key) = open_run_key(scope, kind, view, false) else {
            continue;
        };
        let location = format!(
            "{}\\{} ({})",
            if scope == "hkcu" { "HKCU" } else { "HKLM" },
            if kind == "runonce" { "RunOnce" } else { "Run" },
            if view == KEY_WOW64_32KEY { "32-bit" } else { "64-bit" }
        );
        for value in key.enum_values().flatten() {
            let (name, _) = value;
            if name.is_empty() {
                continue;
            }
            let command = key
                .get_value::<String, _>(&name)
                .or_else(|_| key.get_value::<String, _>(&name).map(|_| String::new()))
                .unwrap_or_default();
            if command.is_empty() {
                continue;
            }
            let id = format!("run:{scope}:{kind}:{view}:{}", b64(&name));
            out.push(AutostartEntry {
                id,
                scope: scope.to_string(),
                kind: kind.to_string(),
                name: name.clone(),
                command: command.clone(),
                location: location.clone(),
                path: Some(extract_executable(&command)),
                enabled: true,
                requires_admin: scope == "hklm",
            });
        }
    }

    // Disabled entries live in TrustAV's backup key.
    let backup_sub = format!(r"{}\{}", BACKUP_SUBKEY, scope);
    let Ok(backup) = RegKey::predef(hkey_root(scope).unwrap()).open_subkey_with_flags(&backup_sub, KEY_READ)
    else {
        return;
    };
    for value in backup.enum_values().flatten() {
        let (_, raw) = value;
        let Ok(text) = String::from_utf16(
            &raw.bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        ) else {
            continue;
        };
        let Ok(backup_entry) = serde_json::from_str::<RunBackup>(&text) else {
            continue;
        };
        if backup_entry.view != view {
            continue;
        }
        out.push(AutostartEntry {
            id: backup_entry.id.clone(),
            scope: scope.to_string(),
            kind: backup_entry.kind.clone(),
            name: backup_entry.name.clone(),
            command: backup_entry.command.clone(),
            location: backup_entry.location.clone(),
            path: Some(extract_executable(&backup_entry.command)),
            enabled: false,
            requires_admin: scope == "hklm",
        });
    }
}

#[derive(Serialize, Deserialize)]
struct RunBackup {
    id: String,
    kind: String,
    view: u32,
    name: String,
    command: String,
    location: String,
}

fn extract_executable(command: &str) -> String {
    let trimmed = command.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    let lower = trimmed.to_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1", ".vbs", ".js", ".com", ".msc"] {
        if let Some(pos) = lower.find(ext) {
            return trimmed[..pos + ext.len()].to_string();
        }
    }
    trimmed.split_whitespace().next().unwrap_or(trimmed).to_string()
}

fn list_startup_scope(common: bool, out: &mut Vec<AutostartEntry>) {
    let scope = if common { "startup_common" } else { "startup_user" };
    let folder = startup_folder(common);
    if let Ok(entries) = fs::read_dir(&folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let id = format!("startup:{}:{}", if common { "common" } else { "user" }, b64(&name));
            out.push(AutostartEntry {
                id,
                scope: scope.to_string(),
                kind: "startup".to_string(),
                name: name.clone(),
                command: path.to_string_lossy().to_string(),
                location: folder.to_string_lossy().to_string(),
                path: Some(path.to_string_lossy().to_string()),
                enabled: true,
                requires_admin: common,
            });
        }
    }
    let backup_dir = startup_backup_dir(common);
    if let Ok(entries) = fs::read_dir(&backup_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            let Some(encoded) = fname.strip_suffix(".bak") else {
                continue;
            };
            let expected_id = format!("startup:{}:{}", if common { "common" } else { "user" }, encoded);
            let Some(name) = unb64(encoded) else {
                continue;
            };
            out.push(AutostartEntry {
                id: expected_id,
                scope: scope.to_string(),
                kind: "startup".to_string(),
                name: name.clone(),
                command: format!("(отключено) {}", folder.join(&name).to_string_lossy()),
                location: folder.to_string_lossy().to_string(),
                path: Some(path.to_string_lossy().to_string()),
                enabled: false,
                requires_admin: common,
            });
        }
    }
}

/// List all autostart entries visible to the current user. Scheduled tasks are
/// included on a best-effort basis.
pub fn list_autostart() -> Vec<AutostartEntry> {
    let mut out = Vec::new();
    list_run_scope("hkcu", KEY_WOW64_64KEY, &mut out);
    list_run_scope("hkcu", KEY_WOW64_32KEY, &mut out);
    list_run_scope("hklm", KEY_WOW64_64KEY, &mut out);
    list_run_scope("hklm", KEY_WOW64_32KEY, &mut out);
    list_startup_scope(false, &mut out);
    list_startup_scope(true, &mut out);
    out.extend(list_tasks_best_effort());
    out.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    // Drop duplicate ids that can appear if a backup entry is read twice.
    out.dedup_by(|a, b| a.id == b.id);
    out
}

fn set_run_enabled(id: &str, enabled: bool) -> Result<(), String> {
    let (scope, kind, view, name) = parse_run_id(id).ok_or_else(|| "некорректный идентификатор".to_string())?;
    let root = hkey_root(&scope).ok_or_else(|| "некорректная область".to_string())?;
    let backup_sub = format!(r"{}\{}", BACKUP_SUBKEY, scope);
    let backup_key_name = b64(id);
    let location = format!(
        "{}\\{} ({})",
        if scope == "hkcu" { "HKCU" } else { "HKLM" },
        if kind == "runonce" { "RunOnce" } else { "Run" },
        if view == KEY_WOW64_32KEY { "32-bit" } else { "64-bit" }
    );

    if enabled {
        // Re-enable from TrustAV backup.
        let backup = RegKey::predef(root)
            .open_subkey_with_flags(&backup_sub, KEY_READ | KEY_SET_VALUE)
            .map_err(|e| format!("резервная копия записи не найдена: {e}"))?;
        let text: String = backup
            .get_value(&backup_key_name)
            .map_err(|e| format!("резервная копия записи не найдена: {e}"))?;
        let saved: RunBackup =
            serde_json::from_str(&text).map_err(|e| format!("повреждённая резервная копия: {e}"))?;
        let target = open_run_key(&scope, &saved.kind, saved.view, true)
            .map_err(|e| format!("не удалось открыть раздел автозагрузки: {e}"))?;
        target
            .set_value(&saved.name, &saved.command)
            .map_err(|e| format!("не удалось восстановить запись: {e}"))?;
        let _ = backup.delete_value(&backup_key_name);
        Ok(())
    } else {
        let source = open_run_key(&scope, &kind, view, true)
            .map_err(|e| format!("не удалось открыть раздел автозагрузки: {e}"))?;
        let command: String = source
            .get_value(&name)
            .map_err(|e| format!("запись не найдена: {e}"))?;
        let backup = RegKey::predef(root)
            .create_subkey_with_flags(&backup_sub, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
            .map_err(|e| format!("не удалось создать резервную копию: {e}"))?
            .0;
        let saved = RunBackup {
            id: id.to_string(),
            kind: kind.clone(),
            view,
            name: name.clone(),
            command,
            location,
        };
        let text = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
        backup
            .set_value(&backup_key_name, &text)
            .map_err(|e| format!("не удалось сохранить резервную копию: {e}"))?;
        source
            .delete_value(&name)
            .map_err(|e| format!("не удалось отключить запись: {e}"))?;
        Ok(())
    }
}

fn set_startup_enabled(id: &str, enabled: bool) -> Result<(), String> {
    let (common, name) = parse_startup_id(id).ok_or_else(|| "некорректный идентификатор".to_string())?;
    let folder = startup_folder(common);
    let backup_dir = startup_backup_dir(common);
    let backup_name = format!("{}.bak", b64(&name));
    let backup_path = backup_dir.join(&backup_name);
    let original_path = folder.join(&name);

    if enabled {
        if !backup_path.exists() {
            return Err("файл в резервной копии не найден".into());
        }
        if original_path.exists() {
            return Err("в папке автозагрузки уже есть файл с таким именем".into());
        }
        fs::create_dir_all(&folder).map_err(|e| format!("не удалось открыть папку автозагрузки: {e}"))?;
        fs::rename(&backup_path, &original_path)
            .map_err(|e| format!("не удалось вернуть файл: {e}"))?;
        Ok(())
    } else {
        if !original_path.exists() {
            return Err("файл автозагрузки не найден".into());
        }
        fs::create_dir_all(&backup_dir)
            .map_err(|e| format!("не удалось создать резервную копию: {e}"))?;
        fs::rename(&original_path, &backup_path)
            .map_err(|e| format!("не удалось отключить файл: {e}"))?;
        Ok(())
    }
}

/// Toggle a scheduled task using the built-in schtasks.exe tool. Only tasks
/// returned by our listing (non-Microsoft) can be changed.
fn set_task_enabled(id: &str, enabled: bool) -> Result<(), String> {
    let path = parse_task_id(id).ok_or_else(|| "некорректный идентификатор задачи".to_string())?;
    if path.to_lowercase().starts_with(r"\microsoft\windows\") {
        return Err("системные задачи Windows не изменяются".into());
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    let output = std::process::Command::new("schtasks.exe")
        .args(["/Change", "/TN", &path, flag])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("не удалось запустить планировщик задач: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err("планировщик задач отклонил изменение (нужны права администратора?)".into())
    }
}

/// Toggle an autostart entry. Local user entries work without elevation;
/// machine entries require administrator rights (the service handles them).
pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
    if id.starts_with("run:") {
        set_run_enabled(id, enabled)
    } else if id.starts_with("startup:") {
        set_startup_enabled(id, enabled)
    } else if id.starts_with("task:") {
        set_task_enabled(id, enabled)
    } else {
        Err("неизвестный тип автозагрузки".into())
    }
}

/// True for entries the service may change on behalf of the user.
pub fn id_requires_admin(id: &str) -> bool {
    id.starts_with("task:")
        || id.starts_with("run:hklm:")
        || id.starts_with("startup:common:")
}

/// Best-effort list of non-Microsoft scheduled tasks. Filled in by the COM
/// helper module; returns an empty list when Task Scheduler is unavailable.
fn list_tasks_best_effort() -> Vec<AutostartEntry> {
    tasks::list_root_tasks()
}

mod tasks {
    use super::AutostartEntry;

    /// COM-based enumeration is implemented in `tasks_com`; this thin wrapper
    /// keeps the autostart module readable.
    pub fn list_root_tasks() -> Vec<AutostartEntry> {
        match crate::tasks_com::list_root_tasks() {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("scheduled tasks unavailable: {e}");
                Vec::new()
            }
        }
    }
}

#[allow(dead_code)]
fn _path_type(_: &Path) {}
