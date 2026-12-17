//! Encrypted quarantine vault. Files are stored with AES-256-GCM under the
//! service data directory; the master key is protected with machine-scoped
//! DPAPI. Metadata lives in `index.json` and is written atomically.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use trustav_core::model::{Evidence, Verdict};
use trustav_ipc::QuarantineEntry;
use trustav_platform::dpapi;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredEntry {
    pub id: String,
    pub ts: i64,
    pub original_path: String,
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub verdict: Verdict,
    pub confidence: u8,
    pub score: u8,
    pub family: Option<String>,
    pub evidence: Vec<Evidence>,
    pub source: String,
    pub owner_sid: String,
    pub blob: String,
}

impl StoredEntry {
    pub fn view(&self) -> QuarantineEntry {
        QuarantineEntry {
            id: self.id.clone(),
            ts: self.ts,
            original_path: self.original_path.clone(),
            name: self.name.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            verdict: self.verdict,
            confidence: self.confidence,
            score: self.score,
            family: self.family.clone(),
            evidence: self.evidence.clone(),
            source: self.source.clone(),
            added_exclusion: false,
        }
    }
}

pub struct Quarantine {
    dir: PathBuf,
    blobs_dir: PathBuf,
    index_path: PathBuf,
    key: [u8; 32],
    index: Mutex<Vec<StoredEntry>>,
}

const MAX_QUARANTINE_BYTES: u64 = 256 * 1024 * 1024;

impl Quarantine {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let dir = data_dir.join("quarantine");
        let blobs_dir = dir.join("blobs");
        let index_path = dir.join("index.json");
        fs::create_dir_all(&blobs_dir).map_err(|e| format!("карантин: {e}"))?;

        let key_path = dir.join("master.key");
        let key_vec = if key_path.exists() {
            let enc = fs::read(&key_path).map_err(|e| format!("ключ карантина: {e}"))?;
            dpapi::unprotect(&enc).map_err(|e| format!("не удалось расшифровать ключ карантина: {e}"))?
        } else {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            let enc = dpapi::protect(&key)?;
            fs::write(&key_path, &enc).map_err(|e| format!("ключ карантина: {e}"))?;
            key.to_vec()
        };
        let key: [u8; 32] = key_vec
            .try_into()
            .map_err(|_| "повреждённый ключ карантина".to_string())?;

        let index: Vec<StoredEntry> = match fs::read(&index_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        // Keep only entries whose blob file still exists.
        let index: Vec<StoredEntry> = index
            .into_iter()
            .filter(|e| blobs_dir.join(&e.blob).is_file())
            .collect();

        let q = Self {
            dir,
            blobs_dir,
            index_path,
            key,
            index: Mutex::new(index),
        };
        q.remove_orphan_blobs();
        Ok(q)
    }

    fn cipher(&self) -> Result<Aes256Gcm, String> {
        let key = Key::<Aes256Gcm>::from_slice(&self.key);
        Ok(Aes256Gcm::new(key))
    }

    fn remove_orphan_blobs(&self) {
        let known: std::collections::HashSet<String> = self
            .index
            .lock()
            .map(|i| i.iter().map(|e| e.blob.clone()).collect())
            .unwrap_or_default();
        if let Ok(entries) = fs::read_dir(&self.blobs_dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".qbin") && !known.contains(&name) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }

    fn save_index(&self, index: &[StoredEntry]) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(index).map_err(|e| e.to_string())?;
        let tmp = self.index_path.with_extension("tmp");
        fs::write(&tmp, bytes).map_err(|e| format!("журнал карантина: {e}"))?;
        if fs::rename(&tmp, &self.index_path).is_err() {
            let _ = fs::remove_file(&self.index_path);
            fs::rename(&tmp, &self.index_path).map_err(|e| format!("журнал карантина: {e}"))?;
        }
        Ok(())
    }

    /// Move a detected file into the encrypted vault. The original is deleted
    /// only after the encrypted blob is safely on disk.
    pub fn add(
        &self,
        path: &Path,
        sha256: &str,
        verdict: Verdict,
        confidence: u8,
        score: u8,
        family: Option<String>,
        evidence: Vec<Evidence>,
        source: &str,
        owner_sid: &str,
    ) -> Result<QuarantineEntry, String> {
        let meta = fs::metadata(path).map_err(|e| format!("файл недоступен: {e}"))?;
        if !meta.is_file() {
            return Err("это не обычный файл".into());
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            return Err("файл больше 256 МБ — слишком велик для карантина".into());
        }
        let plaintext = fs::read(path).map_err(|e| format!("не удалось прочитать файл: {e}"))?;
        let cipher = self.cipher()?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut sealed = cipher
            .encrypt(nonce, plaintext.as_slice())
            .map_err(|_| "не удалось зашифровать файл".to_string())?;
        let mut blob = Vec::with_capacity(12 + sealed.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.append(&mut sealed);

        let id = uuid::Uuid::new_v4().to_string();
        let blob_name = format!("{id}.qbin");
        let blob_path = self.blobs_dir.join(&blob_name);
        let tmp = self.blobs_dir.join(format!("{id}.tmp"));
        fs::write(&tmp, &blob).map_err(|e| format!("запись карантина: {e}"))?;
        fs::rename(&tmp, &blob_path).map_err(|e| format!("запись карантина: {e}"))?;

        // Delete the original only after the blob is committed.
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(&blob_path);
            return Err(format!("не удалось удалить исходный файл: {e}"));
        }

        let entry = StoredEntry {
            id,
            ts: chrono::Utc::now().timestamp(),
            original_path: path.to_string_lossy().to_string(),
            name: path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into()),
            sha256: sha256.to_string(),
            size: plaintext.len() as u64,
            verdict,
            confidence,
            score,
            family,
            evidence,
            source: source.to_string(),
            owner_sid: owner_sid.to_string(),
            blob: blob_name,
        };
        {
            let mut index = self.index.lock().map_err(|_| "карантин занят".to_string())?;
            index.push(entry.clone());
            if let Err(e) = self.save_index(&index) {
                index.pop();
                let _ = fs::remove_file(&blob_path);
                return Err(e);
            }
        }
        Ok(entry.view())
    }

    fn can_access(entry: &StoredEntry, caller_sid: &str, is_admin: bool) -> bool {
        is_admin || (!caller_sid.is_empty() && entry.owner_sid == caller_sid)
    }

    pub fn list(&self, caller_sid: &str, is_admin: bool) -> Vec<QuarantineEntry> {
        let Ok(index) = self.index.lock() else {
            return Vec::new();
        };
        let mut out: Vec<QuarantineEntry> = index
            .iter()
            .filter(|e| Self::can_access(e, caller_sid, is_admin))
            .map(|e| e.view())
            .collect();
        out.sort_by(|a, b| b.ts.cmp(&a.ts));
        out
    }

    pub fn count(&self, caller_sid: &str, is_admin: bool) -> usize {
        self.index
            .lock()
            .map(|i| i.iter().filter(|e| Self::can_access(e, caller_sid, is_admin)).count())
            .unwrap_or(0)
    }

    /// Decrypt a blob for streaming to the UI. The entry stays in quarantine
    /// until the UI confirms that the file was written successfully.
    pub fn read_for_restore(
        &self,
        id: &str,
        caller_sid: &str,
        is_admin: bool,
    ) -> Result<(QuarantineEntry, Vec<u8>), String> {
        let stored = {
            let index = self.index.lock().map_err(|_| "карантин занят".to_string())?;
            index
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись карантина не найдена".to_string())?
        };
        if !Self::can_access(&stored, caller_sid, is_admin) {
            return Err("Нет доступа к этой записи карантина".into());
        }
        let blob = fs::read(self.blobs_dir.join(&stored.blob))
            .map_err(|_| "Файл карантина повреждён или отсутствует".to_string())?;
        if blob.len() < 13 {
            return Err("Файл карантина повреждён".into());
        }
        let cipher = self.cipher()?;
        let nonce = Nonce::from_slice(&blob[..12]);
        let plaintext = cipher
            .decrypt(nonce, &blob[12..])
            .map_err(|_| "Не удалось расшифровать файл карантина".to_string())?;
        Ok((stored.view(), plaintext))
    }

    /// Remove an entry after the user process wrote the restored file.
    pub fn confirm_restore(&self, id: &str, caller_sid: &str, is_admin: bool) -> Result<StoredEntry, String> {
        let removed = self.remove_internal(id, caller_sid, is_admin)?;
        let _ = fs::remove_file(self.blobs_dir.join(&removed.blob));
        Ok(removed)
    }

    pub fn delete(&self, id: &str, caller_sid: &str, is_admin: bool) -> Result<StoredEntry, String> {
        self.remove_internal(id, caller_sid, is_admin)
    }

    fn remove_internal(&self, id: &str, caller_sid: &str, is_admin: bool) -> Result<StoredEntry, String> {
        let mut index = self.index.lock().map_err(|_| "карантин занят".to_string())?;
        let pos = index
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "Запись карантина не найдена".to_string())?;
        if !Self::can_access(&index[pos], caller_sid, is_admin) {
            return Err("Нет доступа к этой записи карантина".into());
        }
        let entry = index.remove(pos);
        if let Err(e) = self.save_index(&index) {
            index.insert(pos, entry);
            return Err(e);
        }
        let _ = fs::remove_file(self.blobs_dir.join(&entry.blob));
        Ok(entry)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}
