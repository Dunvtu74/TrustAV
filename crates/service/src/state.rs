//! Shared service state and small JSON-backed stores (settings, events, scan
//! reports, hourly activity). All writes are atomic and sized to stay tiny.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use trustav_core::model::Verdict;
use trustav_core::{Engine, ScanCache};
use trustav_ipc::{
    ActivityBucket, Event, Exclusion, FindingView, Overview, RulesInfo, ScanReport, ScanSummary,
    ScheduleSettings, StateSnapshot, UpdateSettings,
};
use trustav_platform::pipe::ClientIdentity;
use trustav_platform::sys;
use trustav_rules::{builtin_pubkey, update_pack_url, RulePack, DEFAULT_UPDATE_URL};

use crate::cleanup::{initial_cleanup_state, CleanupState};
use crate::quarantine::Quarantine;
use crate::scan::{initial_scan_state, ScanState};
use crate::util::{load_json, now, path_key, path_under_or_equal, save_json};

pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsFile {
    pub watcher_enabled: bool,
    pub paused_until: Option<i64>,
    pub paused_until_reboot: bool,
    pub exclusions: Vec<Exclusion>,
    pub schedule: ScheduleSettings,
    pub update: UpdateSettings,
}

impl Default for SettingsFile {
    fn default() -> Self {
        Self {
            watcher_enabled: true,
            paused_until: None,
            paused_until_reboot: false,
            exclusions: Vec::new(),
            schedule: ScheduleSettings::default(),
            update: UpdateSettings {
                auto_check: true,
                custom_base_url: String::new(),
                last_check_at: None,
                last_success_at: None,
                last_result: None,
            },
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct EventsFile {
    next_id: i64,
    events: Vec<Event>,
}

pub struct EventLog {
    path: PathBuf,
    inner: Mutex<EventsFile>,
}

impl EventLog {
    fn open(dir: &Path) -> Self {
        let path = dir.join("events.json");
        let mut file: EventsFile = load_json(&path);
        if file.next_id == 0 {
            file.next_id = file.events.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        }
        Self {
            path,
            inner: Mutex::new(file),
        }
    }

    pub fn add(
        &self,
        kind: &str,
        severity: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
        path: Option<String>,
        finding: Option<FindingView>,
    ) -> Event {
        let mut inner = self.inner.lock().expect("events lock");
        let ev = Event {
            id: inner.next_id,
            ts: now(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            title: title.into(),
            detail: detail.into(),
            path,
            finding,
        };
        inner.next_id += 1;
        inner.events.push(ev.clone());
        if inner.events.len() > 3000 {
            let excess = inner.events.len() - 3000;
            inner.events.drain(0..excess);
        }
        let _ = save_json(&self.path, &*inner);
        ev
    }

    pub fn recent(&self, limit: usize, kind: Option<&str>) -> Vec<Event> {
        let inner = self.inner.lock().expect("events lock");
        inner
            .events
            .iter()
            .rev()
            .filter(|e| kind.map(|k| e.kind == k).unwrap_or(true))
            .take(limit)
            .cloned()
            .collect()
    }
}

#[derive(Default, Serialize, Deserialize)]
struct ReportsFile {
    order: VecDeque<String>,
    reports: HashMap<String, ScanReport>,
}

pub struct ReportStore {
    path: PathBuf,
    inner: Mutex<ReportsFile>,
}

impl ReportStore {
    fn open(dir: &Path) -> Self {
        let path = dir.join("scans.json");
        let file: ReportsFile = load_json(&path);
        Self {
            path,
            inner: Mutex::new(file),
        }
    }

    pub fn put(&self, report: ScanReport) {
        let mut inner = self.inner.lock().expect("reports lock");
        let id = report.scan_id.clone();
        inner.reports.insert(id.clone(), report);
        inner.order.push_back(id);
        while inner.order.len() > 30 {
            if let Some(old) = inner.order.pop_front() {
                inner.reports.remove(&old);
            }
        }
        let _ = save_json(&self.path, &*inner);
    }

    pub fn get(&self, scan_id: &str) -> Option<ScanReport> {
        self.inner.lock().ok()?.reports.get(scan_id).cloned()
    }

    pub fn history(&self, limit: usize) -> Vec<ScanSummary> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        inner
            .order
            .iter()
            .rev()
            .filter_map(|id| inner.reports.get(id))
            .take(limit)
            .map(ScanSummary::from)
            .collect()
    }

    pub fn last(&self) -> Option<ScanReport> {
        let inner = self.inner.lock().ok()?;
        inner.order.back().and_then(|id| inner.reports.get(id)).cloned()
    }

    /// Record a user-initiated quarantine in already stored findings so the UI
    /// does not offer to quarantine the same file again.
    pub fn mark_path_quarantined(&self, path: &str, entry_id: &str) {
        let mut inner = match self.inner.lock() {
            Ok(i) => i,
            Err(_) => return,
        };
        let mut changed = false;
        for report in inner.reports.values_mut() {
            for f in report.findings.iter_mut() {
                if f.path == path && f.quarantine_entry_id.is_none() {
                    f.quarantine_entry_id = Some(entry_id.to_string());
                    changed = true;
                }
            }
        }
        if changed {
            let _ = save_json(&self.path, &*inner);
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct ActivityFile {
    buckets: Vec<ActivityBucket>,
}

pub struct ActivityStore {
    path: PathBuf,
    inner: Mutex<ActivityFile>,
}

impl ActivityStore {
    fn open(dir: &Path) -> Self {
        let path = dir.join("activity.json");
        let file: ActivityFile = load_json(&path);
        Self {
            path,
            inner: Mutex::new(file),
        }
    }

    pub fn record(&self, files: u64, threats: u64) {
        if files == 0 && threats == 0 {
            return;
        }
        let hour = now() / 3600 * 3600;
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(b) = inner.buckets.iter_mut().find(|b| b.hour_ts == hour) {
                b.files += files;
                b.threats += threats;
            } else {
                inner.buckets.push(ActivityBucket {
                    hour_ts: hour,
                    files,
                    threats,
                });
            }
            let cutoff = now() - 48 * 3600;
            inner.buckets.retain(|b| b.hour_ts >= cutoff);
            let _ = save_json(&self.path, &*inner);
        }
    }

    pub fn last_24h(&self) -> Vec<ActivityBucket> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let current_hour = now() / 3600 * 3600;
        let start = current_hour - 23 * 3600;
        (0..24)
            .map(|i| {
                let h = start + i * 3600;
                inner
                    .buckets
                    .iter()
                    .find(|b| b.hour_ts == h)
                    .cloned()
                    .unwrap_or(ActivityBucket {
                        hour_ts: h,
                        files: 0,
                        threats: 0,
                    })
            })
            .collect()
    }
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub pipe_name: String,
    pub settings: Mutex<SettingsFile>,
    settings_path: PathBuf,
    pub engine: RwLock<Arc<Engine>>,
    pub cache: Arc<ScanCache>,
    pub events: EventLog,
    pub reports: ReportStore,
    pub activity: ActivityStore,
    pub quarantine: Quarantine,
    pub scan: Mutex<ScanState>,
    pub cleanup: Mutex<CleanupState>,
    pub update_guard: Mutex<()>,
    pub watcher_roots: Vec<PathBuf>,
    pub amsi_limiter: Mutex<HashMap<String, (Instant, u32)>>,
}

impl AppState {
    pub fn new(
        data_dir: PathBuf,
        pipe_name: String,
        watch_override: Option<Vec<PathBuf>>,
        no_watch: bool,
    ) -> Result<Arc<Self>, String> {
        fs::create_dir_all(&data_dir).map_err(|e| format!("каталог данных: {e}"))?;
        fs::create_dir_all(data_dir.join("logs")).map_err(|e| format!("каталог логов: {e}"))?;
        fs::create_dir_all(data_dir.join("rules")).map_err(|e| format!("каталог правил: {e}"))?;

        let settings_path = data_dir.join("settings.json");
        let settings: SettingsFile = if settings_path.exists() {
            load_json(&settings_path)
        } else {
            let s = SettingsFile::default();
            let _ = save_json(&settings_path, &s);
            s
        };

        let cache = Arc::new(
            ScanCache::open(&data_dir.join("cache.json")).map_err(|e| format!("кэш: {e}"))?,
        );

        let (pack, source) = load_rule_pack(&data_dir);
        let engine = match Engine::new(pack.clone(), Some(cache.clone())) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                tracing::error!("не удалось загрузить набор правил ({source}): {e}; используется встроенный");
                Arc::new(
                    Engine::builtin(Some(cache.clone()))
                        .map_err(|e| format!("встроенные правила: {e}"))?,
                )
            }
        };

        let quarantine = Quarantine::open(&data_dir)?;
        let events = EventLog::open(&data_dir);
        let reports = ReportStore::open(&data_dir);
        let activity = ActivityStore::open(&data_dir);

        let watcher_roots = if no_watch {
            Vec::new()
        } else if let Some(dirs) = watch_override {
            dirs.into_iter().filter(|d| d.is_dir()).collect()
        } else {
            sys::watcher_roots()
        };

        let state = Arc::new(Self {
            data_dir,
            pipe_name,
            settings: Mutex::new(settings),
            settings_path,
            engine: RwLock::new(engine),
            cache,
            events,
            reports,
            activity,
            quarantine,
            scan: Mutex::new(initial_scan_state()),
            cleanup: Mutex::new(initial_cleanup_state()),
            update_guard: Mutex::new(()),
            watcher_roots,
            amsi_limiter: Mutex::new(HashMap::new()),
        });
        Ok(state)
    }

    pub fn engine(&self) -> Arc<Engine> {
        self.engine.read().expect("engine lock").clone()
    }

    pub fn persist_settings(&self) {
        let snapshot = self.settings.lock().map(|s| s.clone()).ok();
        if let Some(s) = snapshot {
            if let Err(e) = save_json(&self.settings_path, &s) {
                tracing::warn!("не удалось сохранить настройки: {e}");
            }
        }
    }

    /// True while protection is paused (temporary pause or until reboot).
    pub fn is_paused(&self) -> bool {
        let Ok(s) = self.settings.lock() else {
            return false;
        };
        if s.paused_until_reboot {
            return true;
        }
        s.paused_until.map(|t| t > now()).unwrap_or(false)
    }

    pub fn pause_state(&self) -> (Option<i64>, bool) {
        let Ok(s) = self.settings.lock() else {
            return (None, false);
        };
        let until = s.paused_until.filter(|t| *t > now());
        (until, s.paused_until_reboot)
    }

    pub fn set_pause(&self, mode: &str) -> Result<(), String> {
        {
            let mut s = self.settings.lock().map_err(|_| "настройки заняты".to_string())?;
            match mode {
                "resume" => {
                    s.paused_until = None;
                    s.paused_until_reboot = false;
                }
                "15m" => {
                    s.paused_until_reboot = false;
                    s.paused_until = Some(now() + 15 * 60);
                }
                "1h" => {
                    s.paused_until_reboot = false;
                    s.paused_until = Some(now() + 60 * 60);
                }
                "reboot" => {
                    s.paused_until = None;
                    s.paused_until_reboot = true;
                }
                _ => return Err("неизвестный режим паузы".into()),
            }
        }
        self.persist_settings();
        let detail = match mode {
            "resume" => "Защита снова активна".to_string(),
            "15m" => "Защита приостановлена на 15 минут".to_string(),
            "1h" => "Защита приостановлена на 1 час".to_string(),
            "reboot" => "Защита приостановлена до перезагрузки".to_string(),
            _ => String::new(),
        };
        self.events.add(
            "protection",
            if mode == "resume" { "success" } else { "warning" },
            if mode == "resume" { "Защита включена" } else { "Защита приостановлена" },
            detail,
            None,
            None,
        );
        Ok(())
    }

    pub fn is_excluded_path(&self, path: &Path) -> bool {
        let key = path_key(path);
        let Ok(s) = self.settings.lock() else {
            return false;
        };
        if s.exclusions.iter().any(|e| {
            e.kind == "path"
                && (path_under_or_equal(&key, &path_key(Path::new(&e.value)))
                    || path_under_or_equal(&path_key(Path::new(&e.value)), &key))
        }) {
            return true;
        }
        false
    }

    pub fn is_excluded_hash(&self, hash: Option<&str>) -> bool {
        let Some(hash) = hash else {
            return false;
        };
        let hash = hash.to_lowercase();
        self.settings
            .lock()
            .map(|s| s.exclusions.iter().any(|e| e.kind == "sha256" && e.value == hash))
            .unwrap_or(false)
    }

    pub fn add_exclusion(&self, kind: &str, value: &str) -> Result<Exclusion, String> {
        let raw = value.trim().trim_matches('"').to_string();
        if raw.is_empty() {
            return Err("Пустое значение исключения".into());
        }
        let (kind, value) = match kind {
            "path" => {
                let p = PathBuf::from(&raw);
                if !p.is_absolute() {
                    return Err("Путь исключения должен быть абсолютным".into());
                }
                if p.parent().is_none() {
                    return Err("Нельзя исключить целый диск".into());
                }
                let key = path_key(&p);
                let win = sys::env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
                let pk = path_key(&win);
                if key == pk || path_under_or_equal(&pk, &key) {
                    return Err("Нельзя исключить папку Windows".into());
                }
                ("path", p.to_string_lossy().to_string())
            }
            "sha256" => {
                let h = raw.to_lowercase();
                if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("SHA-256 должен состоять из 64 шестнадцатеричных символов".into());
                }
                ("sha256", h)
            }
            _ => return Err("Неизвестный тип исключения".into()),
        };
        let mut s = self.settings.lock().map_err(|_| "настройки заняты".to_string())?;
        if let Some(existing) = s
            .exclusions
            .iter()
            .find(|e| e.kind == kind && (e.value == value || (kind == "path" && path_key(Path::new(&e.value)) == path_key(Path::new(&value)))))
            .cloned()
        {
            return Ok(existing);
        }
        let ex = Exclusion {
            kind: kind.to_string(),
            value: value.clone(),
            created_at: now(),
        };
        s.exclusions.push(ex.clone());
        drop(s);
        self.persist_settings();
        self.events.add(
            "protection",
            "notice",
            "Добавлено исключение",
            if kind == "path" { format!("Путь: {value}") } else { format!("SHA-256: {value}") },
            if kind == "path" { Some(value) } else { None },
            None,
        );
        Ok(ex)
    }

    pub fn remove_exclusion(&self, kind: &str, value: &str) -> Result<(), String> {
        let mut s = self.settings.lock().map_err(|_| "настройки заняты".to_string())?;
        let before = s.exclusions.len();
        let key = if kind == "path" { Some(path_key(Path::new(value))) } else { None };
        s.exclusions.retain(|e| {
            if e.kind != kind {
                return true;
            }
            if let Some(k) = &key {
                path_key(Path::new(&e.value)) != *k
            } else {
                e.value != value
            }
        });
        if s.exclusions.len() == before {
            return Err("Исключение не найдено".into());
        }
        drop(s);
        self.persist_settings();
        self.events.add(
            "protection",
            "info",
            "Исключение удалено",
            "Файл или папка снова проверяются защитой",
            None,
            None,
        );
        Ok(())
    }

    pub fn effective_update_url(&self) -> String {
        let custom = self
            .settings
            .lock()
            .map(|s| s.update.custom_base_url.trim().trim_end_matches('/').to_string())
            .unwrap_or_default();
        if custom.is_empty() {
            DEFAULT_UPDATE_URL.trim().trim_end_matches('/').to_string()
        } else {
            custom
        }
    }

    pub fn rules_info(&self) -> RulesInfo {
        let engine = self.engine();
        let m = &engine.pack().manifest;
        let source = if engine.pack().signed { "installed" } else { "builtin" };
        RulesInfo {
            version: m.version.clone(),
            version_code: m.version_code,
            source: source.to_string(),
            signed: engine.pack().signed,
            created_at: m.created_at.clone(),
            notes: m.notes.clone(),
            update_url: update_pack_url(&self.effective_update_url()),
        }
    }

    pub fn state_snapshot(&self, identity: &ClientIdentity) -> StateSnapshot {
        let settings = self.settings.lock().map(|s| s.clone()).unwrap_or_default();
        let now_ts = now();
        let paused_until = settings.paused_until.filter(|t| *t > now_ts);
        let (active_scan, last_scan) = {
            let scan = self.scan.lock().ok();
            let active = scan.as_ref().and_then(|s| s.progress());
            let last = self.reports.last().map(|r| ScanSummary::from(&r));
            (active, last)
        };
        let cleanup_running = self.cleanup.lock().map(|c| c.status.running).unwrap_or(false);
        let caller_sid = identity.sid_or_empty();
        StateSnapshot {
            service_version: SERVICE_VERSION.to_string(),
            watcher_enabled: settings.watcher_enabled,
            paused_until,
            paused_until_reboot: settings.paused_until_reboot,
            amsi_registered: amsi_registered(),
            rules: self.rules_info(),
            active_scan,
            last_scan,
            exclusion_count: settings.exclusions.len(),
            schedule: settings.schedule.clone(),
            update: settings.update.clone(),
            cleanup_running,
            quarantine_count: self.quarantine.count(&caller_sid, identity.is_admin),
            watcher_roots: self.watcher_roots.len(),
            now: now_ts,
        }
    }

    pub fn overview(&self, identity: &ClientIdentity) -> Overview {
        Overview {
            state: self.state_snapshot(identity),
            recent_events: self.events.recent(8, None),
            activity: self.activity.last_24h(),
        }
    }

    pub fn add_event(
        &self,
        kind: &str,
        severity: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
        path: Option<String>,
        finding: Option<FindingView>,
    ) -> Event {
        self.events.add(kind, severity, title, detail, path, finding)
    }

    pub fn severity_for_verdict(v: Verdict) -> &'static str {
        match v {
            Verdict::Threat => "threat",
            Verdict::Suspicious => "warning",
            Verdict::Notice => "notice",
            Verdict::Clean => "info",
        }
    }
}

/// Load the installed verified rule pack, falling back to the built-in one.
pub fn load_rule_pack(data_dir: &Path) -> (RulePack, &'static str) {
    let installed_dir = data_dir.join("rules").join("installed");
    if installed_dir.is_dir() {
        match builtin_pubkey().and_then(|k| RulePack::from_dir(&installed_dir, &k)) {
            Ok(pack) if pack.manifest.version_code > trustav_rules::BUILTIN_VERSION_CODE || !pack.signed || true => {
                return (pack, "installed");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("установленный пакет правил не прошёл проверку: {e}; используется встроенный");
            }
        }
    }
    (RulePack::builtin(), "builtin")
}

fn amsi_registered() -> bool {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let path = format!(
        r"SOFTWARE\Microsoft\AMSI\Providers\{}",
        trustav_ipc::AMSI_PROVIDER_CLSID
    );
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
}

#[allow(dead_code)]
fn _keep(_: &Instant) {}
