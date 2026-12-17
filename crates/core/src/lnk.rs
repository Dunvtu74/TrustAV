//! Windows .lnk parser and heuristics (no execution, bounds-checked).

use crate::model::Evidence;

#[derive(Clone, Debug, Default)]
pub struct LnkInfo {
    pub target: String,
    pub relative_path: String,
    pub working_dir: String,
    pub arguments: String,
    pub icon_location: String,
    pub description: String,
    pub env_target: String,
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn c_string(data: &[u8], off: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let end = data[off..].iter().position(|&b| b == 0).unwrap_or(data.len() - off);
    String::from_utf8_lossy(&data[off..off + end]).to_string()
}

fn wide_c_string(data: &[u8], off: usize, max_units: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let mut units = Vec::new();
    let mut pos = off;
    while pos + 1 < data.len() && units.len() < max_units {
        let u = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        pos += 2;
    }
    String::from_utf16_lossy(&units)
}

fn read_counted_string(data: &[u8], pos: &mut usize, unicode: bool) -> Option<String> {
    if *pos + 2 > data.len() {
        return None;
    }
    let count = u16_at(data, *pos)? as usize;
    *pos += 2;
    let bytes = if unicode { count * 2 } else { count };
    if *pos + bytes > data.len() {
        return None;
    }
    let slice = &data[*pos..*pos + bytes];
    *pos += bytes;
    let s = if unicode {
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(slice).into_owned()
    };
    Some(s)
}

fn parse_link_info(data: &[u8], off: usize) -> (String, bool) {
    let Some(size) = u32_at(data, off) else {
        return (String::new(), false);
    };
    let size = size as usize;
    if size < 0x1c || off + size > data.len() {
        return (String::new(), false);
    }
    let li = &data[off..off + size];
    let Some(header_size) = u32_at(li, 4) else {
        return (String::new(), false);
    };
    let flags = u32_at(li, 8).unwrap_or(0);
    let local_off = u32_at(li, 16).unwrap_or(0) as usize;
    let network_off = u32_at(li, 20).unwrap_or(0) as usize;
    let suffix_off = u32_at(li, 24).unwrap_or(0) as usize;

    let mut base = String::new();
    if flags & 1 != 0 {
        base = c_string(li, local_off);
        if header_size >= 0x24 {
            if let Some(uni_off) = u32_at(li, 28) {
                let u = wide_c_string(li, uni_off as usize, 1024);
                if !u.is_empty() {
                    base = u;
                }
            }
        }
    }
    let mut suffix = c_string(li, suffix_off);
    if header_size >= 0x24 {
        if let Some(uni_off) = u32_at(li, 32) {
            let u = wide_c_string(li, uni_off as usize, 1024);
            if !u.is_empty() {
                suffix = u;
            }
        }
    }
    let has_network = flags & 2 != 0 && network_off != 0;
    if base.is_empty() && has_network {
        // CommonNetworkRelativeLink: NetNameOffset at +8 (ANSI) or +20 for
        // newer headers; parse the common case conservatively.
        if let Some(cnrl_off) = Some(network_off) {
            if cnrl_off + 0x14 <= li.len() {
                let net_name_off = u32_at(li, cnrl_off + 8).unwrap_or(0) as usize;
                let name = c_string(li, cnrl_off + net_name_off);
                base = name;
            }
        }
    }
    let path = if suffix.is_empty() {
        base
    } else {
        format!("{}\\{}", base.trim_end_matches('\\'), suffix.trim_start_matches('\\'))
    };
    (path, has_network)
}

pub fn parse_lnk(data: &[u8]) -> Option<LnkInfo> {
    if data.len() < 0x4c {
        return None;
    }
    let flags = u32_at(data, 0x14)?;
    let mut pos = 0x4c;
    if flags & 0x01 != 0 {
        let id_size = u16_at(data, pos)? as usize;
        pos += 2 + id_size;
    }
    let mut info = LnkInfo::default();
    if flags & 0x02 != 0 {
        let li_size = u32_at(data, pos)? as usize;
        if li_size > 0 && pos + li_size <= data.len() {
            info.target = parse_link_info(data, pos).0;
        }
        pos += li_size;
    }
    let unicode = flags & 0x80 != 0;
    let next_string = |pos: &mut usize| -> String {
        read_counted_string(data, pos, unicode).unwrap_or_default()
    };
    if flags & 0x04 != 0 {
        info.description = next_string(&mut pos);
    }
    if flags & 0x08 != 0 {
        info.relative_path = next_string(&mut pos);
    }
    if flags & 0x10 != 0 {
        info.working_dir = next_string(&mut pos);
    }
    if flags & 0x20 != 0 {
        info.arguments = next_string(&mut pos);
    }
    if flags & 0x40 != 0 {
        info.icon_location = next_string(&mut pos);
    }

    // Extra data blocks.
    while pos + 4 <= data.len() {
        let block_size = u32_at(data, pos)? as usize;
        if block_size < 4 {
            break;
        }
        let Some(sig) = u32_at(data, pos + 4) else {
            break;
        };
        if block_size < 8 || pos + block_size > data.len() {
            break;
        }
        if sig == 0xA000_0001 && block_size >= 0x314 {
            // EnvironmentVariableDataBlock: TargetAnsi[260], TargetUnicode[520].
            let uni = wide_c_string(data, pos + 8 + 260, 260);
            if !uni.is_empty() {
                info.env_target = uni;
            }
        }
        pos += block_size;
    }
    Some(info)
}

fn longest_base64_run(text: &str) -> usize {
    let mut best = 0;
    let mut cur = 0;
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

pub fn analyze_lnk(data: &[u8]) -> (Option<String>, Vec<Evidence>) {
    let Some(info) = parse_lnk(data) else {
        return (
            None,
            vec![Evidence::heuristic(
                "lnk",
                "Повреждённый ярлык",
                "Структура .lnk не разбирается",
                4,
            )],
        );
    };
    let args = info.arguments.to_lowercase();
    let target = format!("{} {} {}", info.target, info.relative_path, info.env_target).to_lowercase();
    let mut ev = Vec::new();

    let ps = args.contains("powershell") || args.contains("pwsh");
    let encoded = args.contains("-enc") || args.contains("-e ") || args.contains("frombase64string");
    let hidden = args.contains("-w hidden") || args.contains("-windowstyle hidden") || args.contains("-window hidden");
    let download = args.contains("downloadstring")
        || args.contains("downloadfile")
        || args.contains("invoke-webrequest")
        || args.contains("http://")
        || args.contains("https://");
    if ps && (encoded || hidden) {
        ev.push(Evidence::heuristic(
            "lnk",
            "Ярлык запускает скрытый PowerShell",
            format!("Аргументы: {}", truncate(&info.arguments, 180)),
            18,
        ));
    }
    if ps && download {
        ev.push(Evidence::heuristic(
            "lnk",
            "Ярлык запускает загрузку из сети",
            "В аргументах PowerShell есть URL или функция загрузки",
            14,
        ));
    }
    if args.contains("mshta") && (args.contains("http") || args.contains("javascript:")) {
        ev.push(Evidence::heuristic(
            "lnk",
            "Ярлык запускает HTA из сети",
            format!("Аргументы: {}", truncate(&info.arguments, 180)),
            24,
        ));
    }
    if args.contains("cmd") && (args.contains("/c") || args.contains("/k")) && (args.contains("http") || args.contains("powershell") || args.contains("certutil")) {
        ev.push(Evidence::heuristic(
            "lnk",
            "Ярлык запускает команду cmd с загрузкой",
            format!("Аргументы: {}", truncate(&info.arguments, 180)),
            16,
        ));
    }
    if (args.contains("wscript") || args.contains("cscript") || args.contains("rundll32") || args.contains("regsvr32"))
        && (args.contains("http") || args.contains("javascript:"))
    {
        ev.push(Evidence::heuristic(
            "lnk",
            "Ярлык запускает сценарий из сети",
            format!("Аргументы: {}", truncate(&info.arguments, 180)),
            22,
        ));
    }
    if args.contains("certutil") && (args.contains("-urlcache") || args.contains("-decode")) {
        ev.push(Evidence::heuristic(
            "lnk",
            "Загрузка через certutil",
            "Certutil в аргументах ярлыка используется для загрузки или декодирования файлов",
            20,
        ));
    }
    if longest_base64_run(&args) >= 100 {
        ev.push(Evidence::heuristic(
            "lnk",
            "Крупный блок Base64 в аргументах",
            "Аргументы ярлыка содержат длинную Base64-последовательность",
            10,
        ));
    }
    let staging_target = target.contains(r"\temp\")
        || target.contains(r"\appdata\")
        || target.contains(r"\users\public\")
        || target.contains(r"\downloads\");
    if staging_target && (!info.arguments.is_empty() || !info.working_dir.is_empty()) {
        ev.push(Evidence::heuristic(
            "lnk",
            "Цель ярлыка во временной или пользовательской папке",
            format!("Цель: {}", truncate(&target.trim(), 160)),
            10,
        ));
    }
    if ps || args.contains("mshta") || args.contains("javascript:") || args.contains("certutil") {
        if !info.target.is_empty() && !target.contains("powershell") && !target.contains("cmd.exe") {
            ev.push(Evidence::heuristic(
                "lnk",
                "Необычная цель для команды",
                format!("Цель «{}» запускает командный интерпретатор с аргументами", truncate(&info.target, 100)),
                8,
            ));
        }
    }

    let summary = if info.arguments.is_empty() {
        info.target.clone()
    } else {
        format!("{} {}", info.target, info.arguments)
    };
    (Some(summary.trim().to_string()), ev)
}

fn truncate(s: &str, max: usize) -> String {
    let cleaned: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if cleaned.chars().count() <= max {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_does_not_panic() {
        let (_, ev) = analyze_lnk(&[0u8; 10]);
        assert!(!ev.is_empty());
        assert!(parse_lnk(&[0u8; 20]).is_none());
    }
}
