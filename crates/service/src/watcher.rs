//! Real-time file monitoring with ReadDirectoryChangesW. Events are debounced
//! and scanned asynchronously by the worker thread; high-confidence threats
//! are quarantined automatically.

use std::collections::HashMap;
use std::ffi::{c_void, OsString};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use trustav_core::filetype::is_risky_extension;
use trustav_core::Verdict;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use crate::scan::handle_realtime_result;
use crate::state::AppState;

const DEBOUNCE: Duration = Duration::from_millis(650);

/// Start watcher threads for every configured root plus the debounce worker.
pub fn start_watchers(state: &Arc<AppState>) -> usize {
    if state.watcher_roots.is_empty() {
        return 0;
    }
    let (tx, rx) = unbounded::<PathBuf>();
    let mut started = 0usize;
    for root in &state.watcher_roots {
        let root = root.clone();
        let tx = tx.clone();
        let state = Arc::clone(state);
        let name = format!("trustav-watch-{}", started);
        if thread::Builder::new()
            .name(name)
            .spawn(move || watch_root(root, tx, state))
            .is_ok()
        {
            started += 1;
        }
    }
    drop(tx);
    let worker_state = Arc::clone(state);
    let _ = thread::Builder::new()
        .name("trustav-watch-worker".into())
        .spawn(move || worker_loop(rx, worker_state));
    started
}

fn watch_root(root: PathBuf, tx: Sender<PathBuf>, state: Arc<AppState>) {
    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    loop {
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_BACKUP_SEMANTICS.0),
                None,
            )
        };
        let Ok(handle) = handle else {
            thread::sleep(Duration::from_secs(3));
            continue;
        };
        read_loop(handle, &root, &tx, &state);
        unsafe {
            let _ = CloseHandle(handle);
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn read_loop(handle: HANDLE, root: &Path, tx: &Sender<PathBuf>, state: &Arc<AppState>) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let mut bytes_returned = 0u32;
        let ok = unsafe {
            ReadDirectoryChangesW(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                Some(&mut bytes_returned),
                None,
                None,
            )
        };
        if ok.is_err() || bytes_returned == 0 {
            return;
        }
        let n = (bytes_returned as usize).min(buf.len());
        let mut off = 0usize;
        while off + 12 <= n {
            let next = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let action = u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
            let name_len = u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]) as usize;
            let name_start = off + 12;
            let name_end = name_start.saturating_add(name_len);
            if name_end > n {
                break;
            }
            // Only new, modified and rename-target files matter.
            if matches!(action, 1 | 3 | 5) {
                let units: Vec<u16> = buf[name_start..name_end]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let rel = OsString::from_wide(&units);
                let path = root.join(rel);
                if should_enqueue(&path, state) {
                    let _ = tx.send(path);
                }
            }
            if next == 0 {
                break;
            }
            off = off.saturating_add(next);
            if next < 12 {
                break;
            }
        }
    }
}

fn in_startup(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    lower.contains(r"\start menu\programs\startup\")
}

fn should_enqueue(path: &Path, state: &AppState) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name.is_empty() || name == "desktop.ini" {
        return false;
    }
    if [".tmp", ".crdownload", ".part", ".partial", ".download", ".opdownload"]
        .iter()
        .any(|s| name.ends_with(s))
    {
        return false;
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !is_risky_extension(&ext) && !in_startup(path) && !ext.is_empty() {
        return false;
    }
    if ext.is_empty() && !in_startup(path) {
        return false;
    }
    let key = path.to_string_lossy().to_lowercase();
    let data = state.data_dir.to_string_lossy().to_lowercase();
    if key.starts_with(&data) {
        return false;
    }
    true
}

fn is_active(state: &AppState) -> bool {
    let enabled = state.settings.lock().map(|s| s.watcher_enabled).unwrap_or(false);
    enabled && !state.is_paused()
}

struct Pending {
    due: Instant,
    attempts: u8,
}

fn worker_loop(rx: Receiver<PathBuf>, state: Arc<AppState>) {
    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    loop {
        // Block briefly for new events, then drain whatever else is queued.
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(path) => {
                enqueue_pending(&mut pending, path, &state);
                while let Ok(p) = rx.try_recv() {
                    enqueue_pending(&mut pending, p, &state);
                    if pending.len() > 20_000 {
                        pending.clear();
                        break;
                    }
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
        if !is_active(&state) {
            pending.clear();
            continue;
        }
        let now = Instant::now();
        let due: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, p)| p.due <= now)
            .map(|(path, _)| path.clone())
            .collect();
        for path in due {
            let attempts = pending.get(&path).map(|p| p.attempts).unwrap_or(0);
            // Wait until the writer releases the file.
            if fs::File::open(&path).is_err() {
                if attempts < 8 {
                    pending.insert(
                        path,
                        Pending {
                            due: Instant::now() + Duration::from_millis(450),
                            attempts: attempts + 1,
                        },
                    );
                } else {
                    pending.remove(&path);
                }
                continue;
            }
            pending.remove(&path);
            if !is_active(&state) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() || is_reparse(&meta) {
                continue;
            }
            if state.is_excluded_path(&path) {
                continue;
            }
            let engine = state.engine();
            let result = engine.scan_path(&path);
            if result.verdict >= Verdict::Suspicious {
                handle_realtime_result(&state, &result, None, "watch");
            }
        }
    }
}

fn enqueue_pending(pending: &mut HashMap<PathBuf, Pending>, path: PathBuf, state: &AppState) {
    if !is_active(state) {
        return;
    }
    if state.is_excluded_path(&path) {
        return;
    }
    let entry = pending.entry(path).or_insert(Pending {
        due: Instant::now() + DEBOUNCE,
        attempts: 0,
    });
    entry.due = Instant::now() + DEBOUNCE;
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}
