//! Content-based file type detection. Extensions are only a hint; magic bytes
//! decide for executables, archives and documents.

use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    Pe,
    Powershell,
    VbScript,
    JsScript,
    Batch,
    Hta,
    Wsh,
    Lnk,
    Ooxml,
    Zip,
    SevenZ,
    TarGz,
    Pdf,
    Other,
}

impl FileKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            FileKind::Pe => "Исполняемый файл PE",
            FileKind::Powershell => "Сценарий PowerShell",
            FileKind::VbScript => "Сценарий VBScript",
            FileKind::JsScript => "Сценарий JScript",
            FileKind::Batch => "Командный файл",
            FileKind::Hta => "Приложение HTML (HTA)",
            FileKind::Wsh => "Сценарий Windows Script Host",
            FileKind::Lnk => "Ярлык Windows",
            FileKind::Ooxml => "Документ Office (OOXML)",
            FileKind::Zip => "ZIP-архив",
            FileKind::SevenZ => "Архив 7z",
            FileKind::TarGz => "Архив TAR/GZ",
            FileKind::Pdf => "Документ PDF",
            FileKind::Other => "Файл",
        }
    }

    pub fn is_script(&self) -> bool {
        matches!(
            self,
            FileKind::Powershell
                | FileKind::VbScript
                | FileKind::JsScript
                | FileKind::Batch
                | FileKind::Hta
                | FileKind::Wsh
        )
    }

    pub fn is_archive(&self) -> bool {
        matches!(self, FileKind::Zip | FileKind::SevenZ | FileKind::TarGz)
    }
}

pub fn extension_lower(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn script_from_extension(ext: &str) -> Option<FileKind> {
    match ext {
        "ps1" | "psm1" | "psd1" | "ps1xml" => Some(FileKind::Powershell),
        "vbs" | "vbe" => Some(FileKind::VbScript),
        "js" | "jse" => Some(FileKind::JsScript),
        "bat" | "cmd" | "btm" => Some(FileKind::Batch),
        "hta" => Some(FileKind::Hta),
        "wsf" | "wsh" => Some(FileKind::Wsh),
        _ => None,
    }
}

pub fn is_risky_extension(ext: &str) -> bool {
    matches!(
        ext,
        "exe" | "dll"
            | "sys"
            | "scr"
            | "com"
            | "cpl"
            | "ocx"
            | "drv"
            | "msi"
            | "msp"
            | "ps1"
            | "psm1"
            | "psd1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "bat"
            | "cmd"
            | "hta"
            | "lnk"
            | "url"
            | "reg"
            | "zip"
            | "7z"
            | "rar"
            | "tar"
            | "gz"
            | "tgz"
            | "docm"
            | "dotm"
            | "xlsm"
            | "xltm"
            | "pptm"
            | "potm"
            | "docx"
            | "xlsx"
            | "pptx"
            | "pdf"
            | "jar"
            | "vxd"
    )
}

fn is_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    pe_off + 4 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0"
}

fn is_lnk(data: &[u8]) -> bool {
    const CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ];
    data.len() >= 20 && data[0..4] == [0x4C, 0x00, 0x00, 0x00] && data[4..20] == CLSID
}

fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4
        && (data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") || data.starts_with(b"PK\x07\x08"))
}

fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

fn is_tar(data: &[u8]) -> bool {
    data.len() > 262 && &data[257..262] == b"ustar"
}

/// Detect the effective type. `data` is the (possibly truncated) file content.
pub fn detect(path: &Path, data: &[u8]) -> FileKind {
    if is_pe(data) {
        return FileKind::Pe;
    }
    if is_lnk(data) {
        return FileKind::Lnk;
    }
    if data.len() >= 6 && data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return FileKind::SevenZ;
    }
    if is_zip(data) {
        if crate::ooxml::looks_like_ooxml(data) {
            return FileKind::Ooxml;
        }
        return FileKind::Zip;
    }
    if is_gzip(data) || is_tar(data) {
        return FileKind::TarGz;
    }
    if data.starts_with(b"%PDF-") {
        return FileKind::Pdf;
    }
    let ext = extension_lower(path);
    if let Some(kind) = script_from_extension(&ext) {
        return kind;
    }
    FileKind::Other
}
