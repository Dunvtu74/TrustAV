//! OOXML (docx/xlsx/pptx and macro-enabled variants) heuristics: macros,
//! external relationships, embedded executables, DDE and raw macro streams.

use std::io::{Cursor, Read};

use zip::ZipArchive;

use crate::model::Evidence;
use crate::strings::extract_strings;

#[derive(Clone, Debug, Default)]
pub struct OoxmlAnalysis {
    pub evidence: Vec<Evidence>,
    pub notes: Vec<String>,
    pub has_macros: bool,
    pub has_external: bool,
}

pub fn looks_like_ooxml(data: &[u8]) -> bool {
    let Ok(mut zip) = ZipArchive::new(Cursor::new(data)) else {
        return false;
    };
    let mut has_content_types = false;
    let mut has_office_part = false;
    for i in 0..zip.len().min(64) {
        let Ok(entry) = zip.by_index_raw(i) else {
            continue;
        };
        let name = entry.name().to_lowercase();
        if name == "[content_types].xml" {
            has_content_types = true;
        }
        if name.starts_with("word/") || name.starts_with("xl/") || name.starts_with("ppt/") {
            has_office_part = true;
        }
    }
    has_content_types && has_office_part
}

fn read_entry_limited<R: Read>(entry: &mut zip::read::ZipFile<'_, R>, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = entry.take(limit as u64).read_to_end(&mut buf);
    buf
}

fn is_media(name: &str) -> bool {
    let lower = name.to_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".emf", ".wmf", ".mp3", ".mp4", ".wav", ".avi", ".woff", ".woff2", ".ttf", ".eot"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

pub fn analyze_ooxml(data: &[u8]) -> OoxmlAnalysis {
    let mut out = OoxmlAnalysis::default();
    let Ok(mut zip) = ZipArchive::new(Cursor::new(data)) else {
        return out;
    };
    let mut macro_names = Vec::new();
    let mut external_targets: Vec<String> = Vec::new();
    let mut embedded_execs: Vec<String> = Vec::new();
    let mut dde = false;
    let mut vba_autoexec = false;
    let mut vba_shell = false;
    let mut vba_network = false;
    let mut xml_bytes = 0usize;

    for i in 0..zip.len().min(2000) {
        let Ok(mut entry) = zip.by_index(i) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let lower = name.to_lowercase();
        if is_media(&lower) {
            continue;
        }

        if lower.ends_with("vbaproject.bin") {
            out.has_macros = true;
            macro_names.push(name.clone());
            let bytes = read_entry_limited(&mut entry, 4 * 1024 * 1024);
            let strings = extract_strings(&bytes, 8000);
            let joined = strings.join("\n").to_lowercase();
            let autoexec = ["autoopen", "document_open", "workbook_open", "auto_open", "documentopen", "workbookopen"]
                .iter()
                .any(|s| joined.contains(s));
            let shell = [
                "wscript.shell",
                "shell(",
                "shell ",
                "createobject",
                "shellexecute",
                "urldownloadtofile",
                "powershell",
                ".run ",
                ".exec ",
            ]
            .iter()
            .any(|s| joined.contains(s));
            let network = joined.contains("http://") || joined.contains("https://") || joined.contains("msxml2.xmlhttp") || joined.contains("winhttp");
            vba_autoexec |= autoexec;
            vba_shell |= shell;
            vba_network |= network;
            continue;
        }

        let ext_exec = [".exe", ".dll", ".scr", ".com", ".cpl", ".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".lnk", ".url"]
            .iter()
            .any(|e| lower.ends_with(e));
        if ext_exec && !lower.ends_with(".xml") && !lower.ends_with(".rels") {
            embedded_execs.push(name.clone());
        }

        if lower.ends_with(".rels") {
            let bytes = read_entry_limited(&mut entry, 1024 * 1024);
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("TargetMode=\"External\"") || text.contains("TargetMode='External'") {
                // Extract a few external targets for explanation.
                for chunk in text.split("Target=\"") {
                    if let Some(end) = chunk.find('"') {
                        let target = &chunk[..end];
                        if target.starts_with("http://") || target.starts_with("https://") || target.starts_with("file:") || target.starts_with("\\\\") {
                            if !external_targets.contains(&target.to_string()) && external_targets.len() < 6 {
                                external_targets.push(target.to_string());
                            }
                        }
                    }
                }
                if external_targets.is_empty() {
                    external_targets.push("внешний ресурс".into());
                }
            }
            continue;
        }

        if lower.ends_with(".xml") && xml_bytes < 8 * 1024 * 1024 {
            let bytes = read_entry_limited(&mut entry, 2 * 1024 * 1024);
            xml_bytes += bytes.len();
            let text = String::from_utf8_lossy(&bytes).to_lowercase();
            if text.contains("ddeauto") || text.contains("cmd|") || text.contains("msexcel|") {
                dde = true;
            }
        }
    }

    out.has_external = !external_targets.is_empty();
    if out.has_macros {
        out.notes.push(format!(
            "Документ содержит макросы VBA ({})",
            macro_names.first().cloned().unwrap_or_default()
        ));
    }
    if vba_autoexec && vba_shell {
        let mut pts = 26;
        if vba_network {
            pts += 10;
        }
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "Макрос автозапуска запускает команды",
            "В vbaProject.bin найдены процедура автозапуска (AutoOpen/Document_Open) и вызовы Shell/WScript.Shell",
            pts,
        ));
    } else if vba_autoexec && vba_network {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "Сетевой макрос автозапуска",
            "Макрос автозапуска обращается к сети (URL, XMLHTTP или WinHTTP)",
            20,
        ));
    }
    if out.has_macros && out.has_external {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "Макросы и внешние связи в документе",
            format!(
                "Документ с макросами ссылается на внешние ресурсы: {}",
                external_targets.join(", ")
            ),
            18,
        ));
    } else if out.has_external {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "Внешние связи в документе",
            format!("Документ загружает данные по внешним ссылкам: {}", external_targets.join(", ")),
            10,
        ));
    }
    if dde {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "Поле DDE в документе",
            "Документ содержит поле DDE (cmd|, DDEAUTO) — technique выполнения команд без макросов",
            20,
        ));
    }
    if !embedded_execs.is_empty() {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "В документ встроены исполняемые файлы",
            format!("Внутри документа: {}", embedded_execs.join(", ")),
            16,
        ));
    }
    if out.has_external && dde {
        out.evidence.push(Evidence::heuristic(
            "ooxml",
            "DDE и внешние ссылки",
            "Сочетание DDE и внешних ссылок характерно для вредоносных документов",
            12,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn detects_simple_ooxml_shape() {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cur);
            let o = SimpleFileOptions::default();
            w.start_file("[Content_Types].xml", o).unwrap();
            w.write_all(b"<Types/>").unwrap();
            w.start_file("word/document.xml", o).unwrap();
            w.write_all(b"<w:document/>").unwrap();
            w.finish().unwrap();
        }
        assert!(looks_like_ooxml(cur.get_ref()));
    }
}
