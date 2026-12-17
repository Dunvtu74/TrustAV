//! Lucide icon font codepoints (auto-generated from lucide-static CSS).
#![allow(dead_code)]

include!("../../../assets/icons/lucide_codes.rs");

pub fn glyph(name: &str) -> char {
    codepoint(name).unwrap_or('\u{25A1}')
}
