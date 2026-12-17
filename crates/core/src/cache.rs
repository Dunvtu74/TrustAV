//! Persistent scan cache keyed by path, size, mtime, rule version and engine
//! version. Stored as one compact JSON file written lazily (every 64 updates).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::model::ScanResult;

pub const ENGINE_CACHE_VERSION: &str = "trustav-engine-1";
const SAVE_EVERY: u32 = 64;
const MAX_ENTRIES: usize = 80_000;

#[derive(Serialize, Deserialize, Clone)]
struct CacheEntry {
    size: u64,
    mtime_ns: i64,
    rules_version: u64,
    engine_version: String,
    updated_at: i64,
    result: ScanResult,
}

#[derive(Default)]
struct CacheInner {
    map: HashMap<String, CacheEntry>,
    dirty_since_save: u32,
    dirty: bool,
}

pub struct ScanCache {
    path: PathBuf,
    inner: Mutex<CacheInner>,
}

impl ScanCache {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let inner = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<HashMap<String, CacheEntry>>(&bytes)
                .map(|map| CacheInner {
                    map,
                    ..Default::default()
                })
                .unwrap_or_default(),
            Err(_) => CacheInner::default(),
        };
        Ok(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(inner),
        })
    }

    pub fn get(
        &self,
        path_key: &str,
        size: u64,
        mtime_ns: i64,
        rules_version: u64,
        engine_version: &str,
    ) -> Option<ScanResult> {
        let inner = self.inner.lock().ok()?;
        let e = inner.map.get(path_key)?;
        if e.size != size
            || e.mtime_ns != mtime_ns
            || e.rules_version != rules_version
            || e.engine_version != engine_version
        {
            return None;
        }
        let mut result = e.result.clone();
        result.from_cache = true;
        Some(result)
    }

    pub fn put(
        &self,
        path_key: &str,
        size: u64,
        mtime_ns: i64,
        rules_version: u64,
        engine_version: &str,
        result: &ScanResult,
    ) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.map.len() >= MAX_ENTRIES && !inner.map.contains_key(path_key) {
            // Drop the oldest half instead of growing without bound.
            let mut ages: Vec<(String, i64)> = inner
                .map
                .iter()
                .map(|(k, v)| (k.clone(), v.updated_at))
                .collect();
            ages.sort_by_key(|(_, ts)| *ts);
            for (k, _) in ages.into_iter().take(MAX_ENTRIES / 2) {
                inner.map.remove(&k);
            }
        }
        inner.map.insert(
            path_key.to_string(),
            CacheEntry {
                size,
                mtime_ns,
                rules_version,
                engine_version: engine_version.to_string(),
                updated_at: chrono::Utc::now().timestamp(),
                result: result.clone(),
            },
        );
        inner.dirty = true;
        inner.dirty_since_save += 1;
        let should_save = inner.dirty_since_save >= SAVE_EVERY;
        drop(inner);
        if should_save {
            self.flush();
        }
    }

    /// Write the cache atomically (temp file + rename).
    pub fn flush(&self) {
        let json = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            if !inner.dirty {
                return;
            }
            // Prune entries not touched for 45 days.
            let cutoff = chrono::Utc::now().timestamp() - 45 * 86400;
            inner.map.retain(|_, v| v.updated_at >= cutoff);
            match serde_json::to_vec(&inner.map) {
                Ok(j) => {
                    inner.dirty = false;
                    inner.dirty_since_save = 0;
                    j
                }
                Err(_) => return,
            }
        };
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, &json).is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.map.clear();
            inner.dirty = true;
            inner.dirty_since_save = 0;
        }
        self.flush();
    }
}

impl Drop for ScanCache {
    fn drop(&mut self) {
        self.flush();
    }
}
