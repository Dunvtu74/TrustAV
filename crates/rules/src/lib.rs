//! Rule packs for TrustAV: signed `.tavpack` archives, built-in pack and
//! Ed25519 signing helpers. The public key is compiled into the application;
//! the private key never lives in the repository.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

mod builtin_pubkey;
pub use builtin_pubkey::BUILTIN_PUBKEY_HEX;

pub const PACK_FORMAT: u32 = 1;
pub const PACK_NAME: &str = "TrustAV Rules";
pub const BUILTIN_VERSION: &str = "2026.12.17";
/// Built-in packs use codes below 2026121700. Published server packs must use
/// strictly greater codes, which also protects against rollback.
pub const BUILTIN_VERSION_CODE: u64 = 2026121700;
pub const MAX_PACK_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_FILES_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 32;

pub const RULES_FILE: &str = "rules.yar";
pub const PHISHING_FILE: &str = "phishing.txt";
pub const BRANDS_FILE: &str = "brands.txt";
pub const SHORTENERS_FILE: &str = "shorteners.txt";
pub const TLDS_FILE: &str = "suspicious_tlds.txt";
pub const PUBLISHERS_FILE: &str = "publishers.txt";
pub const PACK_FILES: [&str; 6] = [
    RULES_FILE,
    PHISHING_FILE,
    BRANDS_FILE,
    SHORTENERS_FILE,
    TLDS_FILE,
    PUBLISHERS_FILE,
];
pub const MANIFEST_FILE: &str = "manifest.json";
pub const SIGNATURE_FILE: &str = "manifest.sig";
pub const SIGNATURE_LEN: usize = 64;
pub const MIN_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default base URL for rule updates. Set `TRUSTAV_UPDATE_URL` at build time
/// (for example `https://updates.example.com/trustav`) to pin a server.
pub const DEFAULT_UPDATE_URL: &str = match option_env!("TRUSTAV_UPDATE_URL") {
    Some(v) => v,
    None => "",
};

// Encoded by build.rs so indicator strings do not appear verbatim in the
// binaries that embed the built-in pack (see build.rs for the rationale).
const BUILTIN_RULES_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules.enc"));
const BUILTIN_PHISHING_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/phishing.enc"));
const BUILTIN_BRANDS_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/brands.enc"));
const BUILTIN_SHORTENERS_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/shorteners.enc"));
const BUILTIN_TLDS_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/tlds.enc"));
const BUILTIN_PUBLISHERS_ENC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/publishers.enc"));

fn decode_builtin(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ 0xA7).collect()
}

#[derive(Debug, Error)]
pub enum PackError {
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка формата пакета: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("ошибка JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("пакет слишком большой")]
    TooLarge,
    #[error("в пакете отсутствует обязательный файл: {0}")]
    MissingFile(String),
    #[error("в пакете есть недопустимый файл: {0}")]
    UnexpectedFile(String),
    #[error("подпись пакета недействительна")]
    BadSignature,
    #[error("хеш файла не совпадает: {0}")]
    HashMismatch(String),
    #[error("размер файла не совпадает: {0}")]
    SizeMismatch(String),
    #[error("неподдерживаемый формат пакета")]
    BadFormat,
    #[error("пакет требует более новую версию приложения ({0})")]
    NeedsNewerApp(String),
    #[error("ключ подписи некорректен")]
    BadKey,
    #[error("ошибка подписи или проверки: {0}")]
    Crypto(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub name: String,
    pub version: String,
    pub version_code: u64,
    pub created_at: String,
    pub min_app_version: String,
    pub notes: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandRule {
    pub brand: String,
    pub official_domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RulePack {
    pub manifest: Manifest,
    pub signed: bool,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sig: Option<Vec<u8>>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub rules_source: String,
    pub phishing: Vec<String>,
    pub brands: Vec<BrandRule>,
    pub shorteners: Vec<String>,
    pub suspicious_tlds: Vec<String>,
    pub publishers: Vec<String>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Decode the embedded Ed25519 public key.
pub fn builtin_pubkey() -> Result<VerifyingKey, PackError> {
    verifying_key_from_hex(BUILTIN_PUBKEY_HEX)
}

pub fn verifying_key_from_hex(value: &str) -> Result<VerifyingKey, PackError> {
    let bytes = hex::decode(value.trim()).map_err(|_| PackError::BadKey)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| PackError::BadKey)?;
    VerifyingKey::from_bytes(&arr).map_err(|e| PackError::Crypto(e.to_string()))
}

pub fn verifying_key_hex(key: &VerifyingKey) -> String {
    hex::encode(key.to_bytes())
}

/// Generate a new Ed25519 key pair. Returns (signing key, secret hex seed, public hex).
pub fn generate_keypair() -> (SigningKey, String, String) {
    let mut csprng = rand::rngs::OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let secret = hex::encode(signing.to_bytes());
    let public = verifying_key_hex(&signing.verifying_key());
    (signing, secret, public)
}

pub fn signing_key_from_seed_hex(seed_hex: &str) -> Result<SigningKey, PackError> {
    let bytes = hex::decode(seed_hex.trim()).map_err(|_| PackError::BadKey)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| PackError::BadKey)?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, PackError> {
    let text = fs::read_to_string(path)?;
    signing_key_from_seed_hex(&text)
}

fn manifest_file_entries(files: &BTreeMap<String, Vec<u8>>) -> Vec<ManifestFile> {
    PACK_FILES
        .iter()
        .filter_map(|name| {
            files.get(*name).map(|data| ManifestFile {
                name: (*name).to_string(),
                sha256: sha256_hex(data),
                size: data.len() as u64,
            })
        })
        .collect()
}

pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

fn parse_brands(text: &str) -> Vec<BrandRule> {
    parse_lines(text)
        .into_iter()
        .filter_map(|line| {
            let (brand, domains) = line.split_once('|')?;
            let brand = brand.trim().to_lowercase();
            let official_domains: Vec<String> = domains
                .split(',')
                .map(|d| d.trim().trim_start_matches("*.").to_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            if brand.is_empty() || official_domains.is_empty() {
                None
            } else {
                Some(BrandRule {
                    brand,
                    official_domains,
                })
            }
        })
        .collect()
}

impl RulePack {
    fn from_manifest_and_files(
        manifest: Manifest,
        manifest_bytes: Vec<u8>,
        manifest_sig: Option<Vec<u8>>,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, PackError> {
        if manifest.format != PACK_FORMAT {
            return Err(PackError::BadFormat);
        }
        let rules_source = String::from_utf8(
            files
                .get(RULES_FILE)
                .ok_or_else(|| PackError::MissingFile(RULES_FILE.into()))?
                .clone(),
        )
        .map_err(|_| PackError::BadFormat)?;
        let text = |name: &str| -> Result<String, PackError> {
            String::from_utf8(
                files
                    .get(name)
                    .ok_or_else(|| PackError::MissingFile(name.into()))?
                    .clone(),
            )
            .map_err(|_| PackError::BadFormat)
        };
        let phishing = parse_lines(&text(PHISHING_FILE)?)
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        let brands = parse_brands(&text(BRANDS_FILE)?);
        let shorteners = parse_lines(&text(SHORTENERS_FILE)?)
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        let suspicious_tlds = parse_lines(&text(TLDS_FILE)?)
            .into_iter()
            .map(|s| s.trim_start_matches('.').to_lowercase())
            .collect();
        let publishers = parse_lines(&text(PUBLISHERS_FILE)?);
        Ok(Self {
            manifest,
            signed: manifest_sig.is_some(),
            manifest_bytes,
            manifest_sig,
            files,
            rules_source,
            phishing,
            brands,
            shorteners,
            suspicious_tlds,
            publishers,
        })
    }

    pub fn builtin() -> Self {
        let mut files = BTreeMap::new();
        files.insert(RULES_FILE.to_string(), decode_builtin(BUILTIN_RULES_ENC));
        files.insert(PHISHING_FILE.to_string(), decode_builtin(BUILTIN_PHISHING_ENC));
        files.insert(BRANDS_FILE.to_string(), decode_builtin(BUILTIN_BRANDS_ENC));
        files.insert(
            SHORTENERS_FILE.to_string(),
            decode_builtin(BUILTIN_SHORTENERS_ENC),
        );
        files.insert(TLDS_FILE.to_string(), decode_builtin(BUILTIN_TLDS_ENC));
        files.insert(
            PUBLISHERS_FILE.to_string(),
            decode_builtin(BUILTIN_PUBLISHERS_ENC),
        );
        let manifest = Manifest {
            format: PACK_FORMAT,
            name: PACK_NAME.to_string(),
            version: BUILTIN_VERSION.to_string(),
            version_code: BUILTIN_VERSION_CODE,
            created_at: "2026-12-17T00:00:00Z".to_string(),
            min_app_version: MIN_APP_VERSION.to_string(),
            notes: "Встроенный набор правил TrustAV".to_string(),
            files: manifest_file_entries(&files),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
        Self::from_manifest_and_files(manifest, manifest_bytes, None, files)
            .expect("built-in rule pack is valid")
    }

    /// Parse and cryptographically verify a `.tavpack` archive.
    pub fn from_tavpack(bytes: &[u8], pubkey: &VerifyingKey) -> Result<Self, PackError> {
        if bytes.len() > MAX_PACK_BYTES {
            return Err(PackError::TooLarge);
        }
        let cursor = std::io::Cursor::new(bytes);
        let mut zip = ZipArchive::new(cursor)?;
        if zip.len() > MAX_ZIP_ENTRIES {
            return Err(PackError::TooLarge);
        }
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total: usize = 0;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i)?;
            let name = entry.name().to_string();
            if name.contains('/') || name.contains('\\') || name.contains("..") {
                return Err(PackError::UnexpectedFile(name));
            }
            if name != MANIFEST_FILE
                && name != SIGNATURE_FILE
                && !PACK_FILES.contains(&name.as_str())
            {
                return Err(PackError::UnexpectedFile(name));
            }
            if entry.size() as usize > MAX_FILES_BYTES {
                return Err(PackError::TooLarge);
            }
            let mut data = Vec::new();
            let mut limited = (&mut entry).take((MAX_FILES_BYTES - total + 1) as u64);
            limited.read_to_end(&mut data)?;
            total += data.len();
            if total > MAX_FILES_BYTES {
                return Err(PackError::TooLarge);
            }
            if entries.insert(name.clone(), data).is_some() {
                return Err(PackError::UnexpectedFile(name));
            }
        }
        let manifest_bytes = entries
            .remove(MANIFEST_FILE)
            .ok_or_else(|| PackError::MissingFile(MANIFEST_FILE.into()))?;
        let sig_bytes = entries
            .remove(SIGNATURE_FILE)
            .ok_or_else(|| PackError::MissingFile(SIGNATURE_FILE.into()))?;
        if sig_bytes.len() != SIGNATURE_LEN {
            return Err(PackError::BadSignature);
        }
        let mut files = BTreeMap::new();
        for name in PACK_FILES {
            let data = entries
                .remove(name)
                .ok_or_else(|| PackError::MissingFile(name.into()))?;
            files.insert(name.to_string(), data);
        }
        if !entries.is_empty() {
            return Err(PackError::UnexpectedFile(
                entries.keys().next().cloned().unwrap_or_default(),
            ));
        }
        Self::verify_parts(manifest_bytes, &sig_bytes, files, pubkey)
    }

    /// Load a verified pack from an unpacked directory.
    pub fn from_dir(dir: &Path, pubkey: &VerifyingKey) -> Result<Self, PackError> {
        let manifest_bytes = fs::read(dir.join(MANIFEST_FILE))
            .map_err(|_| PackError::MissingFile(MANIFEST_FILE.into()))?;
        let sig_bytes = fs::read(dir.join(SIGNATURE_FILE))
            .map_err(|_| PackError::MissingFile(SIGNATURE_FILE.into()))?;
        if sig_bytes.len() != SIGNATURE_LEN {
            return Err(PackError::BadSignature);
        }
        let mut files = BTreeMap::new();
        for name in PACK_FILES {
            let path = dir.join(name);
            let meta = fs::symlink_metadata(&path)
                .map_err(|_| PackError::MissingFile(name.into()))?;
            if !meta.is_file() || meta.len() as usize > MAX_FILES_BYTES {
                return Err(PackError::UnexpectedFile(name.into()));
            }
            let data = fs::read(&path)?;
            files.insert(name.to_string(), data);
        }
        Self::verify_parts(manifest_bytes, &sig_bytes, files, pubkey)
    }

    fn verify_parts(
        manifest_bytes: Vec<u8>,
        sig_bytes: &[u8],
        files: BTreeMap<String, Vec<u8>>,
        pubkey: &VerifyingKey,
    ) -> Result<Self, PackError> {
        let sig_arr: [u8; SIGNATURE_LEN] = sig_bytes
            .try_into()
            .map_err(|_| PackError::BadSignature)?;
        let signature = Signature::from_bytes(&sig_arr);
        pubkey
            .verify(&manifest_bytes, &signature)
            .map_err(|_| PackError::BadSignature)?;
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
        if manifest.format != PACK_FORMAT {
            return Err(PackError::BadFormat);
        }
        let listed = manifest_file_entries(&files);
        if listed.len() != manifest.files.len() {
            return Err(PackError::MissingFile("files".into()));
        }
        for expected in &listed {
            let actual = manifest
                .files
                .iter()
                .find(|f| f.name == expected.name)
                .ok_or_else(|| PackError::MissingFile(expected.name.clone()))?;
            if actual.size != expected.size {
                return Err(PackError::SizeMismatch(expected.name.clone()));
            }
            if actual.sha256 != expected.sha256 {
                return Err(PackError::HashMismatch(expected.name.clone()));
            }
        }
        if manifest.files.len() != PACK_FILES.len() {
            return Err(PackError::MissingFile("files".into()));
        }
        Self::from_manifest_and_files(manifest, manifest_bytes, Some(sig_bytes.to_vec()), files)
    }

    /// Build a signed `.tavpack` from a directory with the six pack files.
    pub fn build_tavpack(
        source_dir: &Path,
        signing_key: &SigningKey,
        version: &str,
        version_code: u64,
        notes: &str,
    ) -> Result<Vec<u8>, PackError> {
        let mut files = BTreeMap::new();
        for name in PACK_FILES {
            let data = fs::read(source_dir.join(name))
                .map_err(|_| PackError::MissingFile(name.into()))?;
            files.insert(name.to_string(), data);
        }
        let manifest = Manifest {
            format: PACK_FORMAT,
            name: PACK_NAME.to_string(),
            version: version.to_string(),
            version_code,
            created_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            min_app_version: MIN_APP_VERSION.to_string(),
            notes: notes.to_string(),
            files: manifest_file_entries(&files),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let signature = signing_key.sign(&manifest_bytes).to_bytes();
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            writer.start_file(MANIFEST_FILE, options)?;
            writer.write_all(&manifest_bytes)?;
            writer.start_file(SIGNATURE_FILE, options)?;
            writer.write_all(&signature)?;
            for name in PACK_FILES {
                if let Some(data) = files.get(name) {
                    writer.start_file(name, options)?;
                    writer.write_all(data)?;
                }
            }
            writer.finish()?;
        }
        let bytes = cursor.into_inner();
        if bytes.len() > MAX_PACK_BYTES {
            return Err(PackError::TooLarge);
        }
        Ok(bytes)
    }

    /// Persist an unpacked verified pack (manifest, signature and six files).
    pub fn write_to_dir(&self, dir: &Path) -> Result<(), PackError> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join(MANIFEST_FILE), &self.manifest_bytes)?;
        if let Some(sig) = &self.manifest_sig {
            fs::write(dir.join(SIGNATURE_FILE), sig)?;
        }
        for (name, data) in &self.files {
            fs::write(dir.join(name), data)?;
        }
        Ok(())
    }
}

/// Version of an unpacked pack directory without verifying it; used only to
/// report what is installed and to compare rollback candidates.
pub fn installed_manifest(dir: &Path) -> Option<Manifest> {
    let bytes = fs::read(dir.join(MANIFEST_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Canonical update URL for the rolling `.tavpack`.
pub fn update_pack_url(base: &str) -> Option<String> {
    let base = base.trim().trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(base).ok()?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return None;
    }
    if parsed.host_str().is_none() {
        return None;
    }
    Some(format!("{base}/stable/trustav-rules.tavpack"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_pack_parses() {
        let pack = RulePack::builtin();
        assert!(pack.rules_source.contains("TrustAV_PS_Download_Exec"));
        assert!(pack.brands.iter().any(|b| b.brand == "сбербанк"));
        assert!(pack.manifest.version_code >= BUILTIN_VERSION_CODE);
    }

    #[test]
    fn sign_verify_and_reject_tamper() {
        let dir = tempfile::tempdir().unwrap();
        for name in PACK_FILES {
            fs::write(dir.path().join(name), format!("# {name}\n")).unwrap();
        }
        fs::write(dir.path().join(RULES_FILE), "rule Ok { condition: true }").unwrap();
        let (sk, _seed, pk_hex) = generate_keypair();
        let pk = verifying_key_from_hex(&pk_hex).unwrap();
        let bytes = RulePack::build_tavpack(dir.path(), &sk, "test", 10, "n").unwrap();
        let pack = RulePack::from_tavpack(&bytes, &pk).unwrap();
        assert_eq!(pack.manifest.version_code, 10);
        assert!(pack.signed);

        // Tamper a byte inside the compressed payload and ensure verification fails.
        let mut bad = bytes.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xFF;
        assert!(RulePack::from_tavpack(&bad, &pk).is_err());

        // Wrong key must fail.
        let (_sk2, _seed2, pk2_hex) = generate_keypair();
        let pk2 = verifying_key_from_hex(&pk2_hex).unwrap();
        assert!(RulePack::from_tavpack(&bytes, &pk2).is_err());
    }

    #[test]
    fn update_url_validation() {
        assert_eq!(
            update_pack_url("https://updates.example.com/trustav/").unwrap(),
            "https://updates.example.com/trustav/stable/trustav-rules.tavpack"
        );
        assert!(update_pack_url("ftp://example.com").is_none());
        assert!(update_pack_url("").is_none());
    }
}
