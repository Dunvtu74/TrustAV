//! Scheduled-task enumeration for the autostart page. Uses PowerShell's
//! Task Scheduler cmdlets with a hidden window and parses compact JSON; this
//! avoids locale-dependent `schtasks` text output. Toggling still goes through
//! `schtasks /Change` in autostart.rs and is restricted to non-Microsoft tasks.

use std::os::windows::process::CommandExt;
use std::process::Command;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

use crate::autostart::AutostartEntry;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Deserialize)]
struct RawTask {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Path", default)]
    path: String,
    #[serde(rename = "Enabled", default)]
    enabled: bool,
    #[serde(rename = "Command", default)]
    command: String,
}

const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$list = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $acts = @($_.Actions | Where-Object { $_.Execute } | ForEach-Object { (($_.Execute + ' ' + $_.Arguments).Trim()) })
  [pscustomobject]@{
    Name = $_.TaskName
    Path = $_.TaskPath
    Enabled = ($_.State -ne 'Disabled')
    Command = ($acts -join '; ')
  }
})
if ($list.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $list -Compress -Depth 3 }
"#;

pub fn list_root_tasks() -> Result<Vec<AutostartEntry>, String> {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", PS_SCRIPT])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("не удалось запустить планировщик задач: {e}"))?;
    if !output.status.success() && output.stdout.is_empty() {
        return Err("планировщик задач недоступен".into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Ok(Vec::new());
    }
    let raw: Vec<RawTask> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("разбор задач: {e}"))?
    } else {
        vec![serde_json::from_str(trimmed).map_err(|e| format!("разбор задач: {e}"))?]
    };
    let mut out = Vec::new();
    for t in raw {
        let name = t.name.trim().to_string();
        let folder = t.path.trim().to_string();
        if name.is_empty() || folder.to_lowercase().starts_with(r"\microsoft") {
            continue;
        }
        let full_path = if folder.ends_with('\\') {
            format!("{folder}{name}")
        } else {
            format!("{folder}\\{name}")
        };
        let command = if t.command.trim().is_empty() {
            "(действие не задано или запускается COM-обработчик)".to_string()
        } else {
            t.command.trim().to_string()
        };
        let id = format!("task:{}", URL_SAFE_NO_PAD.encode(full_path.as_bytes()));
        out.push(AutostartEntry {
            id,
            scope: "task".into(),
            kind: "task".into(),
            name,
            command: command.clone(),
            location: format!("Планировщик задач · {folder}"),
            path: Some(extract_exe(&command)),
            enabled: t.enabled,
            requires_admin: true,
        });
        if out.len() >= 400 {
            break;
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(out)
}

fn extract_exe(command: &str) -> String {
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
