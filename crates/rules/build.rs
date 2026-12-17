//! Encodes the built-in rule pack before it is embedded into binaries.
//!
//! The service, UI, AMSI provider and test binaries all embed the rule pack.
//! If the rule source were stored verbatim, the binaries themselves would
//! contain strings such as "vssadmin delete shadows" or "sekurlsa::" and could
//! match their own signatures when scanned. A simple XOR obfuscation keeps the
//! plaintext out of executables while plain files stay the single source of
//! truth in the repository.

use std::env;
use std::fs;
use std::path::Path;

const KEY: u8 = 0xA7;

fn main() {
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR is set by cargo");
    let files = [
        ("builtin/rules.yar", "rules.enc"),
        ("builtin/phishing.txt", "phishing.enc"),
        ("builtin/brands.txt", "brands.enc"),
        ("builtin/shorteners.txt", "shorteners.enc"),
        ("builtin/suspicious_tlds.txt", "tlds.enc"),
        ("builtin/publishers.txt", "publishers.enc"),
    ];
    for (src, dst) in files {
        println!("cargo:rerun-if-changed={src}");
        let data = fs::read(src).unwrap_or_else(|e| panic!("cannot read {src}: {e}"));
        let encoded: Vec<u8> = data.iter().map(|b| b ^ KEY).collect();
        fs::write(Path::new(&out_dir).join(dst), encoded).expect("write encoded builtin file");
    }
}
