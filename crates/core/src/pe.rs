//! Static PE analysis: structure, entropy, imports, embedded strings and
//! signer reputation. Everything here is advisory evidence; only YARA rules
//! with confidence >= 4 can produce a Threat verdict.

use std::collections::HashSet;
use std::path::Path;

use goblin::pe::PE;
use trustav_platform::authenticode::{is_trusted_publisher, SignatureInfo, SignatureState};

use crate::model::Evidence;
use crate::strings::extract_strings;

fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn section_name(section: &goblin::pe::section_table::SectionTable) -> String {
    if let Some(real) = &section.real_name {
        return real.clone();
    }
    let raw = &section.name;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

fn any_imports(imports: &HashSet<String>, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .filter(|n| imports.contains(**n))
        .map(|n| n.to_string())
        .collect()
}

/// Analyze a PE file and return heuristic + reputation evidence.
pub fn analyze_pe(
    data: &[u8],
    path: &Path,
    sig: &SignatureInfo,
    trusted_publishers: &[String],
) -> Vec<Evidence> {
    let mut ev: Vec<Evidence> = Vec::new();
    let pe = match PE::parse(data) {
        Ok(pe) => pe,
        Err(_) => {
            // A truncated or malformed PE can be a deliberate trick, but also a
            // corrupt download. Keep it advisory.
            ev.push(Evidence::heuristic(
                "pe",
                "Повреждённая структура PE",
                "Заголовки PE не удалось разобрать полностью",
                8,
            ));
            apply_reputation(&mut ev, sig, trusted_publishers);
            return ev;
        }
    };

    // --- sections ---
    let mut high_entropy_sections = Vec::new();
    let mut wx_sections = Vec::new();
    let mut max_raw_end: usize = 0;
    for s in &pe.sections {
        let name = section_name(s);
        let start = s.pointer_to_raw_data as usize;
        let len = s.size_of_raw_data as usize;
        let end = start.saturating_add(len);
        max_raw_end = max_raw_end.max(end);
        if len >= 4096 && start < data.len() {
            let slice = &data[start..end.min(data.len())];
            let e = entropy(slice);
            if e >= 7.2 {
                high_entropy_sections.push(format!("{name} ({e:.2})"));
            }
        }
        // IMAGE_SCN_MEM_WRITE (0x80000000) + IMAGE_SCN_MEM_EXECUTE (0x20000000)
        if s.characteristics & 0x8000_0000 != 0 && s.characteristics & 0x2000_0000 != 0 {
            wx_sections.push(name);
        }
    }
    if !wx_sections.is_empty() {
        ev.push(Evidence::heuristic(
            "pe",
            "Секция одновременно для записи и исполнения",
            format!("Секции с правами W+X: {}", wx_sections.join(", ")),
            12,
        ));
    }
    if !high_entropy_sections.is_empty() {
        let points = if high_entropy_sections.len() >= 2 { 14 } else { 9 };
        ev.push(Evidence::heuristic(
            "pe",
            "Секции с высокой энтропией",
            format!(
                "Данные выглядят сжатыми или зашифрованными: {}",
                high_entropy_sections.join(", ")
            ),
            points,
        ));
    }

    // --- imports ---
    let mut imports: HashSet<String> = HashSet::new();
    for imp in &pe.imports {
        if !imp.name.is_empty() {
            imports.insert(imp.name.to_uppercase());
        }
    }
    let inj = any_imports(
        &imports,
        &[
            "VIRTUALALLOCEX",
            "WRITEPROCESSMEMORY",
            "CREATEREMOTETHREAD",
            "QUEUEUSERAPC",
            "SETTHREADCONTEXT",
            "NTMAPVIEWOFSECTION",
            "NTCREATETHREADEX",
            "RTLQUEUEUSERAPC",
            "RESUMETHREAD",
        ],
    );
    if inj.len() >= 2 {
        ev.push(Evidence::heuristic(
            "pe",
            "API внедрения в чужие процессы",
            format!("Импортируются функции: {}", inj.join(", ")),
            if inj.len() >= 4 { 18 } else { 12 },
        ));
    }

    let net = any_imports(
        &imports,
        &[
            "URLDOWNLOADTOFILEA",
            "URLDOWNLOADTOFILEW",
            "INTERNETOPENURLA",
            "INTERNETOPENURLW",
            "WINHTTPOPEN",
            "WINHTTPSENDREQUEST",
            "WINHTTPRECEIVERESPONSE",
            "INTERNETREADFILE",
        ],
    );
    let exec = any_imports(
        &imports,
        &["SHELLEXECUTEA", "SHELLEXECUTEW", "CREATEPROCESSA", "CREATEPROCESSW", "WINEXEC"],
    );
    if !net.is_empty() && !exec.is_empty() {
        ev.push(Evidence::heuristic(
            "pe",
            "Загрузка из сети и запуск программ",
            format!(
                "Импорты загрузки: {}; запуска: {}",
                net.join(", "),
                exec.join(", ")
            ),
            10,
        ));
    }

    let crypto = any_imports(
        &imports,
        &[
            "CRYPTENCRYPT",
            "CRYPTGENKEY",
            "CRYPTACQUIRECONTEXTW",
            "BCRYPTENCRYPT",
            "BCRYPTGENERATESYMMETRICKEY",
        ],
    );
    let file_enum = any_imports(&imports, &["FINDFIRSTFILEW", "FINDNEXTFILEW"]);
    if !crypto.is_empty() && !file_enum.is_empty() {
        ev.push(Evidence::heuristic(
            "pe",
            "Шифрование в сочетании с обходом файлов",
            format!("Импорты: {}", crypto.join(", ")),
            8,
        ));
    }

    let cred = any_imports(
        &imports,
        &[
            "CREDREADW",
            "CREDENUMERATEW",
            "CRYPTPROTECTDATA",
            "CRYPTUNPROTECTDATA",
            "LSAENUMERATELOGONSESSIONS",
        ],
    );
    if cred.len() >= 2 {
        ev.push(Evidence::heuristic(
            "pe",
            "API доступа к учётным данным",
            format!("Импортируются функции: {}", cred.join(", ")),
            8,
        ));
    }

    // Packed-looking: tiny import table, big high-entropy section.
    if pe.imports.len() <= 3 && !high_entropy_sections.is_empty() && data.len() > 32 * 1024 {
        ev.push(Evidence::heuristic(
            "pe",
            "Признаки упаковщика",
            "Мало импортов при крупных разделах с высокой энтропией — файл может быть упакован или зашифрован",
            14,
        ));
    }

    // Overlay beyond the last section (ignore the certificate table).
    if max_raw_end > 0 && data.len() > max_raw_end + 16 * 1024 && !sig.is_valid() {
        ev.push(Evidence::heuristic(
            "pe",
            "Данные после последней секции",
            format!(
                "Вне секций находится {} КБ данных",
                (data.len() - max_raw_end) / 1024
            ),
            4,
        ));
    }

    // --- embedded strings ---
    let strings = extract_strings(&data[..data.len().min(8 * 1024 * 1024)], 6000);
    let joined = strings.join("\n").to_lowercase();
    // Match contiguous phrases rather than unrelated words scattered across a
    // large binary (e.g. aitstatic.exe contains "wmic", "shadowcopy" and
    // "delete" in completely different strings).
    if (joined.contains("vssadmin delete shadows") || joined.contains("vssadmin.exe delete shadows"))
        && (joined.contains("/all") || joined.contains("/quiet"))
    {
        ev.push(Evidence::heuristic(
            "pe",
            "Команда удаления теневых копий",
            "В файле есть строка вида vssadmin delete shadows — типичный приём шифровальщиков",
            28,
        ));
    }
    if joined.contains("wmic shadowcopy delete") {
        ev.push(Evidence::heuristic(
            "pe",
            "Удаление теневых копий через WMIC",
            "Найдена команда wmic shadowcopy delete",
            28,
        ));
    }
    if joined.contains("recoveryenabled no") && joined.contains("bcdedit") {
        ev.push(Evidence::heuristic(
            "pe",
            "Отключение восстановления системы",
            "Найдена команда изменения параметров загрузки bcdedit recoveryenabled no",
            18,
        ));
    }
    if (joined.contains("add-mppreference")
        && (joined.contains("exclusionpath") || joined.contains("exclusionprocess")))
        || (joined.contains("set-mppreference")
            && (joined.contains("disablerealtimemonitoring")
                || joined.contains("disableioavprotection")
                || joined.contains("disablebehaviormonitoring")))
    {
        ev.push(Evidence::heuristic(
            "pe",
            "Отключение защиты Defender",
            "Строки пытаются отключить мониторинг или добавить исключения Microsoft Defender",
            25,
        ));
    }
    if (joined.contains("your files") || joined.contains("all your files"))
        && (joined.contains("encrypted") || joined.contains("decrypt"))
        && (joined.contains("bitcoin") || joined.contains("btc") || joined.contains("monero"))
    {
        ev.push(Evidence::heuristic(
            "pe",
            "Текст, похожий на записку о выкупе",
            "Файл содержит характерные фразы шифровальщика о зашифрованных файлах и выкупе",
            24,
        ));
    }
    if joined.contains("downloadstring")
        && (joined.contains("frombase64string") || joined.contains("-encodedcommand"))
        && (joined.contains("hidden") || joined.contains("bypass"))
    {
        ev.push(Evidence::heuristic(
            "pe",
            "Скрытый запуск PowerShell",
            "В файле есть строки загрузки и скрытого выполнения PowerShell",
            18,
        ));
    }
    let url_count = joined.matches("http://").count() + joined.matches("https://").count();
    if url_count > 0 && joined.contains(".onion") {
        ev.push(Evidence::heuristic(
            "pe",
            "Ссылка на скрытый сервис .onion",
            "В файле найден адрес в сети Tor",
            8,
        ));
    }

    // Running from a user-writable staging directory.
    let path_lower = path.to_string_lossy().to_lowercase();
    let staging = path_lower.contains(r"\appdata\local\temp\")
        || path_lower.contains(r"\users\public\")
        || path_lower.contains(r"\downloads\")
        || path_lower.contains(r"\windows\temp\");
    if staging && !sig.is_valid() {
        ev.push(Evidence::heuristic(
            "pe",
            "Неподписанный файл во временной папке или Загрузках",
            "Исполняемые файлы в таких папках чаще оказываются нежелательными",
            5,
        ));
    }

    apply_reputation(&mut ev, sig, trusted_publishers);
    ev
}

fn apply_reputation(ev: &mut Vec<Evidence>, sig: &SignatureInfo, trusted_publishers: &[String]) {
    match sig.state {
        SignatureState::Valid => {
            let publisher = sig.publisher.clone().unwrap_or_else(|| "издатель из каталога Windows".into());
            if is_trusted_publisher(sig, trusted_publishers) {
                ev.push(Evidence::heuristic(
                    "reputation",
                    "Подпись известного издателя",
                    format!("Действительная подпись: {publisher}"),
                    -35,
                ));
            } else {
                ev.push(Evidence::heuristic(
                    "reputation",
                    "Файл подписан",
                    format!("Действительная подпись: {publisher}"),
                    -20,
                ));
            }
        }
        SignatureState::Invalid => {
            ev.push(Evidence::heuristic(
                "reputation",
                "Цифровая подпись недействительна",
                "Файл содержит подпись, но проверить её не удалось",
                12,
            ));
        }
        SignatureState::NotSigned | SignatureState::Unknown => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert!(entropy(&[0u8; 1024]) < 0.01);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!(entropy(&all) > 7.9);
    }
}
