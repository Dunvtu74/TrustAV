//! Junk cleanup. Base categories run in the user's process and never require
//! elevation; deep categories are allowlisted and executed by the service.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::sys::{env_path, local_app_data, program_data, temp_dir};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupDef {
    pub id: String,
    pub title: String,
    pub description: String,
    pub deep: bool,
}

pub fn base_defs() -> Vec<CleanupDef> {
    let d = |id: &str, title: &str, description: &str| CleanupDef {
        id: id.into(),
        title: title.into(),
        description: description.into(),
        deep: false,
    };
    vec![
        d("user_temp", "Временные файлы", "Содержимое папок Temp старше 24 часов. Занятые файлы пропускаются"),
        d("browser_cache", "Кэш браузеров", "Только кэш Chrome, Edge, Firefox, Brave, Яндекс Браузера и Opera. Без паролей, cookie и истории"),
        d("thumbnails", "Кэш эскизов Проводника", "Миниатюры изображений и видео; Проводник создаст их заново при необходимости"),
        d("shader_cache", "Кэш шейдеров DirectX", "Скомпилированные шейдеры DirectX, NVIDIA и AMD; игры соберут их заново"),
        d("error_reports", "Дампы и отчёты об ошибках", "Аварийные дампы и пользовательские отчёты Windows Error Reporting"),
        d("trustav_logs", "Старые логи TrustAV", "Собственные журналы приложения старше 30 дней"),
        d("recycle_bin", "Корзина", "Безвозвратно очищает корзину текущего пользователя"),
    ]
}

pub fn deep_defs() -> Vec<CleanupDef> {
    let d = |id: &str, title: &str, description: &str| CleanupDef {
        id: id.into(),
        title: title.into(),
        description: description.into(),
        deep: true,
    };
    vec![
        d("windows_temp", "Системный Temp", "Содержимое C:\\Windows\\Temp старше 24 часов"),
        d(
            "windows_update_cache",
            "Кэш загруженных обновлений",
            "Файлы в SoftwareDistribution\\Download старше 7 дней. Неиспользуемые файлы удаляются, занятые пропускаются",
        ),
        d(
            "delivery_optimization",
            "Кэш Delivery Optimization",
            "Файлы кэша доставки обновлений Windows старше 24 часов",
        ),
        d(
            "windows_old",
            "Предыдущая версия Windows",
            "Windows.old удаляется штатным средством очистки диска. Может занять несколько минут",
        ),
        d(
            "component_store",
            "Компоненты предыдущих обновлений",
            "DISM StartComponentCleanup: удаляет устаревшие компоненты WinSxS. Может занять несколько минут",
        ),
        d("trustav_service_logs", "Старые логи службы", "Журналы службы TrustAV старше 30 дней"),
    ]
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CleanupOutcome {
    pub freed_bytes: u64,
    pub removed: u64,
    pub skipped: u64,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CategoryAnalysis {
    pub id: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub note: Option<String>,
    pub error: Option<String>,
}

fn now() -> SystemTime {
    SystemTime::now()
}

#[derive(Clone)]
enum Target {
    Dir { path: PathBuf, older_than: Option<Duration> },
    Files { dir: PathBuf, prefix: &'static str, suffix: &'static str, older_than: Option<Duration> },
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn chromium_cache_dirs(base: &Path, out: &mut Vec<PathBuf>) {
    let names = [
        "Cache",
        "Code Cache",
        "GPUCache",
        "GrShaderCache",
        "ShaderCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "GraphiteDawnCache",
    ];
    if !base.is_dir() {
        return;
    }
    // Opera-like layout: the base itself contains cache folders.
    for name in names {
        let p = base.join(name);
        if p.is_dir() {
            out.push(p);
        }
    }
    // Chromium profile layout: Default, Profile 1, ...
    if let Ok(entries) = fs::read_dir(base) {
        for entry in entries.flatten() {
            let profile = entry.path();
            if !profile.is_dir() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_lowercase();
            if fname == "default" || fname.starts_with("profile ") || fname == "guest profile" || fname == "system profile" {
                for name in names {
                    let p = profile.join(name);
                    if p.is_dir() {
                        out.push(p);
                    }
                }
            }
        }
    }
}

fn base_targets(id: &str) -> Vec<Target> {
    let mut targets = Vec::new();
    let local = local_app_data();
    let roaming = env_path("APPDATA").unwrap_or_else(|| local.clone());
    match id {
        "user_temp" => {
            let mut dirs = vec![temp_dir()];
            let alt = local.join("Temp");
            if !dirs.contains(&alt) {
                dirs.push(alt);
            }
            for dir in dirs {
                if dir.is_dir() && !dir.starts_with(program_data().join("TrustAV")) {
                    targets.push(Target::Dir {
                        path: dir,
                        older_than: Some(Duration::from_secs(24 * 3600)),
                    });
                }
            }
        }
        "browser_cache" => {
            let mut cache_dirs = Vec::new();
            chromium_cache_dirs(&local.join(r"Google\Chrome\User Data"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"Microsoft\Edge\User Data"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"BraveSoftware\Brave-Browser\User Data"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"Yandex\YandexBrowser\User Data"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"Chromium\User Data"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"Opera Software\Opera Stable"), &mut cache_dirs);
            chromium_cache_dirs(&local.join(r"Opera Software\Opera GX Stable"), &mut cache_dirs);
            // Firefox cache2 lives in LOCALAPPDATA profiles.
            let ff_profiles = local.join(r"Mozilla\Firefox\Profiles");
            if let Ok(entries) = fs::read_dir(&ff_profiles) {
                for entry in entries.flatten() {
                    let cache2 = entry.path().join("cache2");
                    if cache2.is_dir() {
                        cache_dirs.push(cache2);
                    }
                }
            }
            cache_dirs.sort();
            cache_dirs.dedup();
            for path in cache_dirs {
                targets.push(Target::Dir {
                    path,
                    older_than: None,
                });
            }
            // Old Opera cache location under Roaming is not touched; cookies and
            // sessions are never part of the target list.
            let _ = &roaming;
        }
        "thumbnails" => {
            targets.push(Target::Files {
                dir: local.join(r"Microsoft\Windows\Explorer"),
                prefix: "thumbcache_",
                suffix: ".db",
                older_than: None,
            });
        }
        "shader_cache" => {
            for p in [
                local.join("D3DSCache"),
                local.join(r"NVIDIA\DXCache"),
                local.join(r"NVIDIA\GLCache"),
                local.join(r"AMD\DxCache"),
                local.join(r"AMD\GLCache"),
            ] {
                if p.is_dir() {
                    targets.push(Target::Dir {
                        path: p,
                        older_than: None,
                    });
                }
            }
        }
        "error_reports" => {
            for p in [
                local.join("CrashDumps"),
                local.join(r"Microsoft\Windows\WER\ReportArchive"),
                local.join(r"Microsoft\Windows\WER\ReportQueue"),
            ] {
                if p.is_dir() {
                    targets.push(Target::Dir {
                        path: p,
                        older_than: None,
                    });
                }
            }
        }
        "trustav_logs" => {
            let logs = local.join(r"TrustAV\logs");
            if logs.is_dir() {
                targets.push(Target::Dir {
                    path: logs,
                    older_than: Some(Duration::from_secs(30 * 24 * 3600)),
                });
            }
        }
        _ => {}
    }
    targets
}

fn file_matches(dir: &Path, entry: &fs::DirEntry, prefix: &str, suffix: &str) -> Option<fs::Metadata> {
    let name = entry.file_name().to_string_lossy().to_string();
    if !prefix.is_empty() && !name.to_lowercase().starts_with(prefix) {
        return None;
    }
    if !suffix.is_empty() && !name.to_lowercase().ends_with(suffix) {
        return None;
    }
    let meta = fs::symlink_metadata(dir.join(entry.file_name())).ok()?;
    if !meta.is_file() || is_reparse(&meta) {
        return None;
    }
    Some(meta)
}

fn within_age(meta: &fs::Metadata, older_than: Option<Duration>) -> bool {
    match older_than {
        None => true,
        Some(limit) => meta
            .modified()
            .ok()
            .and_then(|m| now().duration_since(m).ok())
            .map(|age| age >= limit)
            .unwrap_or(false),
    }
}

fn analyze_target(target: &Target) -> (u64, u64) {
    let mut size = 0u64;
    let mut count = 0u64;
    match target {
        Target::Dir { path, older_than } => {
            for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
                if entry.depth() == 0 {
                    continue;
                }
                let Ok(meta) = entry.metadata() else { continue };
                if meta.is_file() && !is_reparse(&meta) && within_age(&meta, *older_than) {
                    size += meta.len();
                    count += 1;
                }
            }
        }
        Target::Files { dir, prefix, suffix, older_than } => {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Some(meta) = file_matches(dir, &entry, prefix, suffix) {
                        if within_age(&meta, *older_than) {
                            size += meta.len();
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    (size, count)
}

fn clean_target(target: &Target) -> CleanupOutcome {
    let mut out = CleanupOutcome::default();
    match target {
        Target::Dir { path, older_than } => {
            let mut dirs_to_prune: Vec<PathBuf> = Vec::new();
            for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
                if entry.depth() == 0 {
                    continue;
                }
                let p = entry.path().to_path_buf();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    out.skipped += 1;
                    continue;
                };
                if meta.is_dir() && !is_reparse(&meta) {
                    dirs_to_prune.push(p);
                    continue;
                }
                if is_reparse(&meta) {
                    // Remove the link itself, never its target.
                    if fs::remove_file(&p).is_ok() || fs::remove_dir(&p).is_ok() {
                        out.removed += 1;
                    } else {
                        out.skipped += 1;
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                if !within_age(&meta, *older_than) {
                    continue;
                }
                let size = meta.len();
                match fs::remove_file(&p) {
                    Ok(()) => {
                        out.freed_bytes += size;
                        out.removed += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => out.skipped += 1,
                }
            }
            // Remove now-empty subdirectories, deepest first; keep the root.
            dirs_to_prune.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            for p in dirs_to_prune {
                if fs::read_dir(&p).map(|mut it| it.next().is_none()).unwrap_or(false) {
                    let _ = fs::remove_dir(&p);
                }
            }
        }
        Target::Files { dir, prefix, suffix, older_than } => {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Some(meta) = file_matches(dir, &entry, prefix, suffix) {
                        if !within_age(&meta, *older_than) {
                            continue;
                        }
                        let p = dir.join(entry.file_name());
                        match fs::remove_file(&p) {
                            Ok(()) => {
                                out.freed_bytes += meta.len();
                                out.removed += 1;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(_) => out.skipped += 1,
                        }
                    }
                }
            }
        }
    }
    out
}

fn recycle_bin_info() -> (u64, u64) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};
    let root: Vec<u16> = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".into())
        .encode_utf16()
        .chain([b'\\' as u16, 0])
        .collect();
    unsafe {
        let mut info = SHQUERYRBINFO::default();
        info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
        if SHQueryRecycleBinW(PCWSTR(root.as_ptr()), &mut info).is_ok() {
            (info.i64Size as u64, info.i64NumItems as u64)
        } else {
            (0, 0)
        }
    }
}

fn empty_recycle_bin() -> CleanupOutcome {
    use windows::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };
    let (size, count) = recycle_bin_info();
    let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
    let ok = unsafe { SHEmptyRecycleBinW(None, None, flags) }.is_ok();
    if ok {
        CleanupOutcome {
            freed_bytes: size,
            removed: count,
            skipped: 0,
            message: "Корзина очищена".into(),
        }
    } else {
        CleanupOutcome {
            freed_bytes: 0,
            removed: 0,
            skipped: count,
            message: "Не удалось очистить корзину".into(),
        }
    }
}

pub fn analyze_base(id: &str) -> CategoryAnalysis {
    if id == "recycle_bin" {
        let (size, count) = recycle_bin_info();
        return CategoryAnalysis {
            id: id.into(),
            size_bytes: size,
            file_count: count,
            note: None,
            error: None,
        };
    }
    let defs = base_defs();
    if !defs.iter().any(|d| d.id == id) {
        return CategoryAnalysis {
            id: id.into(),
            error: Some("неизвестная категория".into()),
            ..Default::default()
        };
    }
    let mut size = 0;
    let mut count = 0;
    for target in base_targets(id) {
        let (s, c) = analyze_target(&target);
        size += s;
        count += c;
    }
    CategoryAnalysis {
        id: id.into(),
        size_bytes: size,
        file_count: count,
        note: None,
        error: None,
    }
}

pub fn clean_base(id: &str) -> CleanupOutcome {
    if id == "recycle_bin" {
        return empty_recycle_bin();
    }
    if !base_defs().iter().any(|d| d.id == id) {
        return CleanupOutcome {
            skipped: 1,
            message: "неизвестная категория".into(),
            ..Default::default()
        };
    }
    let mut total = CleanupOutcome::default();
    for target in base_targets(id) {
        let part = clean_target(&target);
        total.freed_bytes += part.freed_bytes;
        total.removed += part.removed;
        total.skipped += part.skipped;
    }
    total
}

/// Helpers used by the service for allowlisted deep cleanup.
pub fn windows_dir() -> PathBuf {
    env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Clean a directory's contents with an optional minimum age, skipping files
/// we cannot delete. Does not follow reparse points and never removes `dir`.
pub fn clean_directory_contents(dir: &Path, older_than: Option<Duration>) -> CleanupOutcome {
    if !dir.is_dir() {
        return CleanupOutcome::default();
    }
    clean_target(&Target::Dir {
        path: dir.to_path_buf(),
        older_than,
    })
}

pub fn analyze_directory_contents(dir: &Path, older_than: Option<Duration>) -> (u64, u64) {
    if !dir.is_dir() {
        return (0, 0);
    }
    analyze_target(&Target::Dir {
        path: dir.to_path_buf(),
        older_than,
    })
}

/// Size of a directory tree (used for Windows.old preview), without following links.
pub fn dir_size(dir: &Path) -> (u64, u64) {
    analyze_directory_contents(dir, None)
}

pub fn is_protected_trustav_path(path: &Path) -> bool {
    let data = program_data().join("TrustAV");
    let data = data.to_string_lossy().to_lowercase();
    path.to_string_lossy().to_lowercase().starts_with(&data)
}

#[allow(dead_code)]
fn _keep(_: PathBuf) {}
