//! Small persistence and formatting helpers for the service.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => T::default(),
    }
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    fs::write(&tmp, &bytes)?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Windows rename can fail if another process briefly holds the file.
            let _ = fs::remove_file(path);
            let res = fs::rename(&tmp, path);
            if res.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            res
        }
    }
}

/// Normalized key for case-insensitive path comparisons on Windows.
pub fn path_key(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\").to_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

/// True if `path` equals the excluded path or lies inside the excluded folder.
pub fn path_under_or_equal(path_key: &str, excluded_key: &str) -> bool {
    if excluded_key.is_empty() {
        return false;
    }
    if path_key == excluded_key {
        return true;
    }
    if path_key.starts_with(excluded_key) {
        let next = path_key.as_bytes().get(excluded_key.len()).copied();
        if excluded_key.ends_with('\\') || next == Some(b'\\') {
            return true;
        }
    }
    false
}

/// Extract an executable path from a command line (quotes aware, common exts).
pub fn executable_from_command(command: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else {
        let lower = trimmed.to_lowercase();
        let mut end = None;
        for ext in [".exe", ".cmd", ".bat", ".ps1", ".vbs", ".js", ".com", ".msc", ".hta", ".lnk"] {
            if let Some(pos) = lower.find(ext) {
                let cut = pos + ext.len();
                if end.map(|e| cut < e).unwrap_or(true) {
                    end = Some(cut);
                }
            }
        }
        match end {
            Some(cut) => trimmed[..cut].to_string(),
            None => trimmed.split_whitespace().next().unwrap_or("").to_string(),
        }
    };
    let expanded = expand_env_vars(&candidate);
    if expanded.is_empty() {
        None
    } else {
        Some(PathBuf::from(expanded))
    }
}

fn expand_env_vars(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if let Ok(val) = std::env::var(&name) {
                    out.push_str(&val);
                    i += end + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// User profile hot directories (all profiles for the machine, plus current).
pub struct HotDirs {
    pub profile: PathBuf,
    pub downloads: PathBuf,
    pub desktop: PathBuf,
    pub documents: PathBuf,
    pub temp: PathBuf,
    pub startup: PathBuf,
}

pub fn user_hot_dirs() -> Vec<HotDirs> {
    let users_root = PathBuf::from(r"C:\Users");
    let mut profiles: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = fs::read_dir(&users_root) {
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_lowercase();
            if p.is_dir() && !matches!(name.as_str(), "public" | "default" | "default user" | "all users") {
                profiles.push(p);
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile);
        if p.is_dir() && !profiles.iter().any(|x| x == &p) {
            profiles.push(p);
        }
    }
    profiles
        .into_iter()
        .map(|profile| HotDirs {
            downloads: profile.join("Downloads"),
            desktop: profile.join("Desktop"),
            documents: profile.join("Documents"),
            temp: profile.join(r"AppData\Local\Temp"),
            startup: profile.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
            profile,
        })
        .collect()
}

pub fn format_ts(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M").to_string())
        .unwrap_or_default()
}
