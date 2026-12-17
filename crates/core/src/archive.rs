//! Bounded archive readers. Nothing is ever extracted to disk here: entries
//! are streamed into a callback and every limit (entries, entry size, total
//! unpacked bytes, compression ratio) is enforced to stop zip bombs.

use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use sevenz_rust::{Password, SevenZReader};
use zip::ZipArchive;

#[derive(Clone, Debug)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_nesting: u8,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 1500,
            max_entry_bytes: 24 * 1024 * 1024,
            max_total_bytes: 128 * 1024 * 1024,
            max_nesting: 3,
        }
    }
}

fn clean_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if s.chars().count() > 240 {
        let mut out: String = s.chars().take(240).collect();
        out.push('…');
        out
    } else {
        s
    }
}

/// Scan ZIP entries. Calls `f(name, bytes, truncated)` for each readable file.
pub fn read_zip<F>(data: &[u8], limits: &ArchiveLimits, f: &mut F) -> Vec<String>
where
    F: FnMut(&str, &[u8], bool),
{
    let mut notes = Vec::new();
    let mut zip = match ZipArchive::new(Cursor::new(data)) {
        Ok(z) => z,
        Err(_) => {
            notes.push("ZIP-архив повреждён или не поддерживается".into());
            return notes;
        }
    };
    let mut total: u64 = 0;
    let mut processed = 0usize;
    for i in 0..zip.len() {
        if processed >= limits.max_entries {
            notes.push(format!("Проверены первые {} файлов архива", limits.max_entries));
            break;
        }
        let Ok(mut entry) = zip.by_index(i) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = clean_name(entry.name());
        if entry.encrypted() {
            notes.push(format!("Зашифрованный файл в архиве не проверен: {name}"));
            processed += 1;
            continue;
        }
        let size = entry.size();
        let compressed = entry.compressed_size().max(1);
        let mut take_limit = limits.max_entry_bytes.min(limits.max_total_bytes.saturating_sub(total));
        let mut truncated = false;
        // Zip bomb guard: a single huge, very highly compressed entry is only
        // inspected by its prefix.
        if size > 16 * 1024 * 1024 && size / compressed > 200 {
            take_limit = take_limit.min(2 * 1024 * 1024);
            truncated = true;
            notes.push(format!(
                "Файл {name} подозрительно сильно сжат ({} МБ из {} КБ); проверено начало",
                size / (1024 * 1024),
                compressed / 1024
            ));
        }
        let mut buf = Vec::new();
        let planned = take_limit.saturating_add(1).min(size.saturating_add(1));
        let read = (&mut entry).take(planned).read_to_end(&mut buf);
        if read.is_err() {
            notes.push(format!("Не удалось распаковать файл архива: {name}"));
            processed += 1;
            continue;
        }
        if buf.len() as u64 > take_limit {
            buf.truncate(take_limit as usize);
            truncated = true;
        }
        total += buf.len() as u64;
        processed += 1;
        f(&name, &buf, truncated);
        if total >= limits.max_total_bytes {
            notes.push("Достигнут лимит распаковки архива; часть файлов не проверена".into());
            break;
        }
    }
    notes
}

/// Scan TAR or GZ-compressed TAR entries.
pub fn read_tar_gz<F>(data: &[u8], limits: &ArchiveLimits, f: &mut F) -> Vec<String>
where
    F: FnMut(&str, &[u8], bool),
{
    let mut notes = Vec::new();
    let is_gz = data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b;
    let mut total: u64 = 0;
    let mut processed = 0usize;
    let mut any = false;

    {
        let reader: Box<dyn Read> = if is_gz {
            Box::new(GzDecoder::new(Cursor::new(data)))
        } else {
            Box::new(Cursor::new(data))
        };
        let mut archive = tar::Archive::new(reader);
        let entries = match archive.entries() {
            Ok(e) => e,
            Err(_) => {
                notes.push("Архив TAR/GZ повреждён".into());
                return notes;
            }
        };
        for entry in entries {
            let Ok(mut entry) = entry else {
                break;
            };
            if processed >= limits.max_entries {
                notes.push(format!("Проверены первые {} файлов архива", limits.max_entries));
                break;
            }
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let name = clean_name(&entry.path().map(|p| p.to_string_lossy().to_string()).unwrap_or_default());
            let size = entry.header().size().unwrap_or(0);
            let take_limit = limits.max_entry_bytes.min(limits.max_total_bytes.saturating_sub(total));
            let mut buf = Vec::new();
            if (&mut entry).take(take_limit.saturating_add(1)).read_to_end(&mut buf).is_err() {
                notes.push(format!("Не удалось распаковать файл архива: {name}"));
                continue;
            }
            let truncated = buf.len() as u64 > take_limit || size > take_limit;
            if buf.len() as u64 > take_limit {
                buf.truncate(take_limit as usize);
            }
            any = true;
            total += buf.len() as u64;
            processed += 1;
            f(&name, &buf, truncated);
            if total >= limits.max_total_bytes {
                notes.push("Достигнут лимит распаковки архива; часть файлов не проверена".into());
                break;
            }
        }
    }

    if !any && total == 0 && processed == 0 {
        // Not a tar (for example a .gz of a single file): inspect the stream.
        if is_gz {
            let mut dec = GzDecoder::new(Cursor::new(data));
            let mut buf = Vec::new();
            let _ = (&mut dec).take(limits.max_entry_bytes.saturating_add(1)).read_to_end(&mut buf);
            let truncated = buf.len() as u64 > limits.max_entry_bytes;
            if truncated {
                buf.truncate(limits.max_entry_bytes as usize);
            }
            if !buf.is_empty() {
                f("decompressed.bin", &buf, truncated);
                return notes;
            }
        }
        if !is_gz {
            notes.push("Архив TAR/GZ пуст или повреждён".into());
        }
    }
    notes
}

/// Scan a 7z archive from a file path. Encrypted archives are not checked.
pub fn read_7z_path<F>(path: &Path, limits: &ArchiveLimits, f: &mut F) -> Vec<String>
where
    F: FnMut(&str, &[u8], bool),
{
    let mut notes = Vec::new();
    let mut reader = match SevenZReader::open(path, Password::empty()) {
        Ok(r) => r,
        Err(_) => {
            notes.push("Архив 7z повреждён, зашифрован паролем или не поддерживается".into());
            return notes;
        }
    };
    let mut total: u64 = 0;
    let mut processed = 0usize;
    let mut limit_added = false;
    let mut exceed = false;
    let result = reader.for_each_entries(|entry, rd| -> Result<bool, sevenz_rust::Error> {
        if exceed {
            return Ok(false);
        }
        if entry.is_directory() {
            return Ok(true);
        }
        if processed >= limits.max_entries {
            exceed = true;
            return Ok(false);
        }
        let name = clean_name(entry.name());
        let take_limit = limits.max_entry_bytes.min(limits.max_total_bytes.saturating_sub(total));
        let mut buf = Vec::new();
        let _ = rd.take(take_limit.saturating_add(1)).read_to_end(&mut buf);
        let truncated = buf.len() as u64 > take_limit || entry.size() > take_limit;
        if buf.len() as u64 > take_limit {
            buf.truncate(take_limit as usize);
        }
        total += buf.len() as u64;
        processed += 1;
        f(&name, &buf, truncated);
        if total >= limits.max_total_bytes {
            exceed = true;
            if !limit_added {
                limit_added = true;
                notes.push("Достигнут лимит распаковки архива; часть файлов не проверена".into());
            }
            return Ok(false);
        }
        Ok(true)
    });
    if result.is_err() && processed == 0 {
        notes.push("Архив 7z повреждён, зашифрован паролем или не поддерживается".into());
    }
    notes
}
