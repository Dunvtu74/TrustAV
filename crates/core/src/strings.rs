//! String extraction and text helpers used by static heuristics.

/// Decode a text file that may be UTF-16LE (PowerShell often writes it) or UTF-8/ANSI.
pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return decode_utf16le(&bytes[2..]);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let swapped: Vec<u8> = bytes[2..]
            .chunks_exact(2)
            .flat_map(|c| [c[1], c[0]])
            .collect();
        return decode_utf16le(&swapped);
    }
    // Heuristic: many NUL bytes in even positions means UTF-16LE without BOM.
    if bytes.len() >= 16 {
        let sample = &bytes[..bytes.len().min(512)];
        let zeros_even = sample.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = sample.len() / 2;
        if pairs > 0 && zeros_even * 3 > pairs * 2 {
            return decode_utf16le(bytes);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Extract printable ASCII strings (length >= 4) and UTF-16LE strings.
/// Limited to keep memory and CPU bounded on large binaries.
pub fn extract_strings(data: &[u8], max_strings: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if cur.len() >= 4 {
            out.push(std::mem::take(cur));
        } else {
            cur.clear();
        }
    };

    for &b in data {
        if (0x20..0x7f).contains(&b) {
            cur.push(b as char);
            if cur.len() >= 400 {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            flush(&mut cur, &mut out);
        }
        if out.len() >= max_strings {
            return out;
        }
    }
    flush(&mut cur, &mut out);
    if out.len() >= max_strings {
        return out;
    }

    // UTF-16LE: printable byte followed by NUL. Try both alignments.
    for offset in [0usize, 1usize] {
        let mut i = offset;
        let mut cur = String::new();
        while i + 1 < data.len() {
            let lo = data[i];
            let hi = data[i + 1];
            if (0x20..0x7f).contains(&lo) && hi == 0 {
                cur.push(lo as char);
                if cur.len() >= 300 {
                    if cur.len() >= 4 {
                        out.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                }
            } else {
                if cur.len() >= 4 {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                if out.len() >= max_strings {
                    return out;
                }
            }
            i += 2;
        }
        if cur.len() >= 4 {
            out.push(cur);
        }
        if out.len() >= max_strings {
            return out;
        }
    }
    out
}

/// Which of `needles` occur in `hay_lower` (haystack must already be lowercase).
pub fn matched<'a>(hay_lower: &str, needles: &[&'a str]) -> Vec<&'a str> {
    needles
        .iter()
        .copied()
        .filter(|n| hay_lower.contains(&n.to_lowercase()))
        .collect()
}

pub fn has_all(hay_lower: &str, groups: &[&[&str]]) -> bool {
    groups
        .iter()
        .all(|alts| alts.iter().any(|n| hay_lower.contains(&n.to_lowercase())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf16le_script() {
        let text = "powershell -enc AAAA";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_text(&bytes), text);
    }

    #[test]
    fn extracts_ascii_and_wide() {
        let mut data = b"hello world\0\0\0".to_vec();
        data.extend("powershell".encode_utf16().flat_map(|u| u.to_le_bytes()));
        let strings = extract_strings(&data, 100);
        assert!(strings.iter().any(|s| s == "hello world"));
        assert!(strings.iter().any(|s| s == "powershell"));
    }
}
