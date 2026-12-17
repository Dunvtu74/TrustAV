//! Formatting helpers and per-user UI preferences.

use std::path::PathBuf;

use chrono::Datelike;
use serde::{Deserialize, Serialize};
use trustav_platform::sys;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiPrefs {
    pub theme: String,
    pub close_to_tray: bool,
    pub notifications: bool,
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            theme: "system".into(),
            close_to_tray: true,
            notifications: true,
        }
    }
}

impl UiPrefs {
    fn path() -> PathBuf {
        sys::ui_data_dir().join("ui.json")
    }
    pub fn load() -> Self {
        std::fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(self) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

pub fn format_bytes(n: u64) -> String {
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

pub fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('\u{2009}');
        }
        out.push(c);
    }
    out
}

pub fn format_duration(ms: u64) -> String {
    let total_sec = ms / 1000;
    if total_sec < 60 {
        format!("{:.1} с", ms as f64 / 1000.0)
    } else if total_sec < 3600 {
        format!("{} мин {} с", total_sec / 60, total_sec % 60)
    } else {
        format!("{} ч {} мин", total_sec / 3600, (total_sec % 3600) / 60)
    }
}

pub fn format_ts(ts: i64, with_time: bool) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| {
            let local = d.with_timezone(&chrono::Local);
            let now = chrono::Local::now();
            if with_time {
                if local.date_naive() == now.date_naive() {
                    format!("сегодня, {}", local.format("%H:%M"))
                } else if local.date_naive() == now.date_naive() - chrono::Duration::days(1) {
                    format!("вчера, {}", local.format("%H:%M"))
                } else if local.year() == now.year() {
                    local.format("%d %b, %H:%M").to_string()
                } else {
                    local.format("%d.%m.%Y, %H:%M").to_string()
                }
            } else if local.year() == now.year() {
                local.format("%d %b").to_string()
            } else {
                local.format("%d.%m.%Y").to_string()
            }
        })
        .unwrap_or_default()
}

pub fn format_clock(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

/// Russian plural form: plural_ru(n, ["файл", "файла", "файлов"]).
pub fn plural_ru(n: u64, forms: [&str; 3]) -> String {
    let n100 = n % 100;
    let n10 = n % 10;
    let word = if (11..=19).contains(&n100) {
        forms[2]
    } else if n10 == 1 {
        forms[0]
    } else if (2..=4).contains(&n10) {
        forms[1]
    } else {
        forms[2]
    };
    format!("{} {}", format_number(n), word)
}

pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 8 {
        return s.to_string();
    }
    let keep = max_chars - 1;
    let left = keep / 2;
    let right = keep - left;
    let mut out: String = chars[..left].iter().collect();
    out.push('…');
    out.extend(chars[chars.len() - right..].iter());
    out
}

pub fn weekday_name(d: u8) -> &'static str {
    match d {
        1 => "Понедельник",
        2 => "Вторник",
        3 => "Среда",
        4 => "Четверг",
        5 => "Пятница",
        6 => "Суббота",
        7 => "Воскресенье",
        _ => "—",
    }
}

pub fn month_day_label(d: u8) -> String {
    format!("{d}-е число месяца")
}

pub fn source_label(source: &str) -> &'static str {
    match source {
        "builtin" => "встроенный набор",
        "installed" => "загруженный пакет",
        "watch" => "файловый монитор",
        "scan" => "проверка",
        "manual" => "вручную",
        "amsi" => "AMSI",
        _ => "защита",
    }
}
