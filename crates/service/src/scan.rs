//! Scan orchestration: quick/full/custom candidate enumeration, a bounded
//! worker pool, progress reporting, automatic quarantine of high-confidence
//! threats and scan report persistence.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::{bounded, unbounded, Receiver, Sender};
use trustav_core::model::{ScanResult, Verdict};
use trustav_ipc::{
    FindingView, ScanKind, ScanProgress, ScanReport, ScanSource, ScanStatus,
};
use trustav_platform::{autostart, processes, sys};
use walkdir::WalkDir;

use crate::state::AppState;
use crate::util::{executable_from_command, now, path_key, user_hot_dirs};

pub struct ScanControl {
    pub paused: AtomicBool,
    pub cancel: AtomicBool,
}

impl ScanControl {
    fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
        }
    }
}

pub struct ScanSlot {
    pub scan_id: String,
    pub progress: Arc<Mutex<ScanProgress>>,
    pub control: Arc<ScanControl>,
}

pub struct ScanState {
    pub current: Option<ScanSlot>,
}

pub fn initial_scan_state() -> ScanState {
    ScanState { current: None }
}

impl ScanState {
    pub fn progress(&self) -> Option<ScanProgress> {
        self.current
            .as_ref()
            .and_then(|s| s.progress.lock().ok().map(|p| p.clone()))
    }
    pub fn is_busy(&self) -> bool {
        self.current
            .as_ref()
            .and_then(|s| s.progress.lock().ok().map(|p| matches!(p.status, ScanStatus::Running | ScanStatus::Paused)))
            .unwrap_or(false)
    }
}

struct Outcome {
    result: ScanResult,
}

struct Collector {
    state: Arc<AppState>,
    scan_id: String,
    source: ScanSource,
    owner_sid: String,
    progress: Arc<Mutex<ScanProgress>>,
    started: Instant,
    findings: Vec<FindingView>,
    files: u64,
    bytes: u64,
    threats: u32,
    suspicious: u32,
    notices: u32,
    pending_files: u64,
    pending_threats: u64,
    last_activity_flush: Instant,
    last_progress_push: Instant,
}

impl Collector {
    fn update_progress(&self) {
        if let Ok(mut p) = self.progress.lock() {
            p.files_scanned = self.files;
            p.bytes_scanned = self.bytes;
            p.threats = self.threats;
            p.suspicious = self.suspicious;
            p.notices = self.notices;
            p.elapsed_ms = self.started.elapsed().as_millis() as u64;
        }
    }

    fn flush_activity(&mut self) {
        if self.pending_files > 0 || self.pending_threats > 0 {
            self.state.activity.record(self.pending_files, self.pending_threats);
            self.pending_files = 0;
            self.pending_threats = 0;
            self.last_activity_flush = Instant::now();
        }
    }

    fn handle(&mut self, outcome: Outcome) {
        let result = outcome.result;
        self.files += 1;
        self.bytes += result.size;
        self.pending_files += 1;

        if result.verdict == Verdict::Notice {
            self.notices += 1;
        } else if result.verdict >= Verdict::Suspicious
            && !self.state.is_excluded_hash(result.sha256.as_deref())
        {
            let now_ts = now();
            let mut qid = None;
            let mut extra_notes: Vec<String> = Vec::new();
            if result.verdict == Verdict::Threat {
                self.threats += 1;
                self.pending_threats += 1;
                match auto_quarantine_result(&self.state, &result, &self.owner_sid, "scan") {
                    Ok(Some(entry)) => qid = Some(entry.id),
                    Ok(None) => {}
                    Err(e) => extra_notes.push(format!("Карантин: {e}")),
                }
            } else {
                self.suspicious += 1;
            }
            let mut notes = result.notes.clone();
            notes.extend(extra_notes.iter().cloned());
            let finding = finding_from_result(
                &result,
                "scan",
                Some(self.scan_id.clone()),
                now_ts,
                qid.clone(),
                notes,
            );
            let (title, detail, severity) = if result.verdict == Verdict::Threat {
                (
                    format!("Угроза обнаружена: {}", result.display_name),
                    if qid.is_some() {
                        "Файл помещён в карантин".to_string()
                    } else if let Some(err) = extra_notes.first() {
                        format!("Не удалось поместить в карантин — {err}")
                    } else {
                        "Файл больше не существует на диске".to_string()
                    },
                    "threat",
                )
            } else {
                let reason = result
                    .evidence
                    .iter()
                    .find(|e| e.points > 0)
                    .map(|e| e.title.clone())
                    .unwrap_or_else(|| "Обнаружены подозрительные признаки".into());
                (
                    format!("Подозрительный файл: {}", result.display_name),
                    reason,
                    "warning",
                )
            };
            self.state.events.add(
                "detection",
                severity,
                title,
                detail,
                Some(result.path.clone()),
                Some(finding.clone()),
            );
            self.findings.push(finding);
        }

        if self.last_activity_flush.elapsed() >= Duration::from_secs(1) || self.pending_files >= 64 {
            self.flush_activity();
        }
        if self.last_progress_push.elapsed() >= Duration::from_millis(150) {
            self.update_progress();
            self.last_progress_push = Instant::now();
        }
    }

    /// Drain pending worker outcomes without blocking. Returns true when the
    /// outcome channel is disconnected (all workers finished).
    fn drain_nonblocking(&mut self, orx: &Receiver<Outcome>) -> bool {
        let mut disconnected = false;
        loop {
            match orx.try_recv() {
                Ok(o) => self.handle(o),
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        self.update_progress();
        self.last_progress_push = Instant::now();
        disconnected
    }
}

/// Build a FindingView from an engine result.
pub fn finding_from_result(
    result: &ScanResult,
    source: &str,
    scan_id: Option<String>,
    detected_at: i64,
    quarantine_entry_id: Option<String>,
    notes: Vec<String>,
) -> FindingView {
    FindingView {
        id: uuid::Uuid::new_v4().to_string(),
        path: result.path.clone(),
        display_name: result.display_name.clone(),
        size: result.size,
        sha256: result.sha256.clone(),
        file_type: result.file_type.clone(),
        verdict: result.verdict,
        confidence: result.confidence,
        score: result.score,
        family: result.family.clone(),
        evidence: result.evidence.clone(),
        notes,
        signature: result.signature.clone(),
        quarantine_entry_id,
        excluded: false,
        source: source.to_string(),
        detected_at,
        scan_id,
        origin: None,
    }
}

/// Put a high-confidence Threat file into quarantine. Returns Ok(None) if the
/// file no longer exists.
pub fn auto_quarantine_result(
    state: &Arc<AppState>,
    result: &ScanResult,
    owner_sid: &str,
    source: &str,
) -> Result<Option<trustav_ipc::QuarantineEntry>, String> {
    // Callers decide which verdicts may be quarantined: automatic paths only
    // call this for Threat, while a user-initiated QuarantineAdd is allowed for
    // Suspicious and Threat after the caller validated the fresh scan result.
    let path = Path::new(&result.path);
    if result.path.is_empty() || !path.is_file() {
        return Ok(None);
    }
    if state.is_excluded_path(path) || state.is_excluded_hash(result.sha256.as_deref()) {
        return Ok(None);
    }
    let owner = if !owner_sid.is_empty() {
        owner_sid.to_string()
    } else {
        sys::file_owner_sid(path).unwrap_or_default()
    };
    let sha = result.sha256.clone().unwrap_or_default();
    let entry = state.quarantine.add(
        path,
        &sha,
        result.verdict,
        result.confidence,
        result.score,
        result.family.clone(),
        result.evidence.clone(),
        source,
        &owner,
    )?;
    Ok(Some(entry))
}

/// Handle a real-time detection (watcher or AMSI): auto-quarantine Threats and
/// record Suspicious findings as events. Returns the created finding, if any.
pub fn handle_realtime_result(
    state: &Arc<AppState>,
    result: &ScanResult,
    owner_sid_hint: Option<&str>,
    source: &str,
) -> Option<FindingView> {
    if result.verdict < Verdict::Suspicious {
        return None;
    }
    if state.is_excluded_hash(result.sha256.as_deref()) || state.is_excluded_path(Path::new(&result.path)) {
        return None;
    }
    let now_ts = now();
    let mut extra_notes: Vec<String> = Vec::new();
    let mut qid = None;
    if result.verdict == Verdict::Threat && source != "amsi" {
        let owner = owner_sid_hint.unwrap_or("");
        match auto_quarantine_result(state, result, owner, source) {
            Ok(Some(entry)) => qid = Some(entry.id),
            Ok(None) => {}
            Err(e) => extra_notes.push(format!("Карантин: {e}")),
        }
    }
    let mut notes = result.notes.clone();
    notes.extend(extra_notes.iter().cloned());
    let finding = finding_from_result(result, source, None, now_ts, qid.clone(), notes);
    let (kind, severity, title, detail) = if source == "amsi" {
        if result.verdict == Verdict::Threat {
            (
                "amsi",
                "threat",
                format!("Скрипт заблокирован: {}", result.display_name),
                result
                    .evidence
                    .first()
                    .map(|e| e.title.clone())
                    .unwrap_or_else(|| "Обнаружен вредоносный сценарий".into()),
            )
        } else {
            (
                "amsi",
                "warning",
                format!("Подозрительный скрипт: {}", result.display_name),
                result
                    .evidence
                    .first()
                    .map(|e| e.title.clone())
                    .unwrap_or_else(|| "Обнаружены подозрительные признаки".into()),
            )
        }
    } else if result.verdict == Verdict::Threat {
        let detail = if qid.is_some() {
            "Файл помещён в карантин".to_string()
        } else if let Some(err) = extra_notes.first() {
            format!("Не удалось поместить в карантин — {err}")
        } else {
            "Файл больше не существует на диске".to_string()
        };
        (
            "detection",
            "threat",
            format!("Угроза обнаружена: {}", result.display_name),
            detail,
        )
    } else {
        (
            "detection",
            "warning",
            format!("Подозрительный файл: {}", result.display_name),
            result
                .evidence
                .iter()
                .find(|e| e.points > 0)
                .map(|e| e.title.clone())
                .unwrap_or_else(|| "Обнаружены подозрительные признаки".into()),
        )
    };
    state.events.add(
        kind,
        severity,
        title,
        detail,
        Some(result.path.clone()),
        Some(finding.clone()),
    );
    if source != "amsi" {
        state.activity.record(1, if result.verdict == Verdict::Threat { 1 } else { 0 });
    }
    Some(finding)
}

impl AppState {
    /// Mark matching findings as quarantined in the active scan slot and in
    /// persisted reports after a manual quarantine action.
    pub fn mark_path_quarantined(&self, path: &str, entry_id: &str) {
        if let Ok(scan) = self.scan.lock() {
            if let Some(slot) = &scan.current {
                if let Ok(mut p) = slot.progress.lock() {
                    for f in p.findings.iter_mut() {
                        if f.path == path && f.quarantine_entry_id.is_none() {
                            f.quarantine_entry_id = Some(entry_id.to_string());
                        }
                    }
                }
            }
        }
        self.reports.mark_path_quarantined(path, entry_id);
    }

    pub fn control_scan(&self, action: trustav_ipc::ScanControl) -> Result<(), String> {
        let scan = self.scan.lock().map_err(|_| "состояние проверки занято".to_string())?;
        let Some(slot) = &scan.current else {
            return Err("Активной проверки нет".into());
        };
        let mut p = slot.progress.lock().map_err(|_| "прогресс занят".to_string())?;
        match action {
            trustav_ipc::ScanControl::Pause => {
                if p.status == ScanStatus::Running {
                    slot.control.paused.store(true, Ordering::SeqCst);
                    p.status = ScanStatus::Paused;
                }
            }
            trustav_ipc::ScanControl::Resume => {
                if p.status == ScanStatus::Paused {
                    slot.control.paused.store(false, Ordering::SeqCst);
                    p.status = ScanStatus::Running;
                }
            }
            trustav_ipc::ScanControl::Cancel => {
                if matches!(p.status, ScanStatus::Running | ScanStatus::Paused) {
                    slot.control.cancel.store(true, Ordering::SeqCst);
                    slot.control.paused.store(false, Ordering::SeqCst);
                    if p.status == ScanStatus::Paused {
                        p.status = ScanStatus::Running;
                    }
                }
            }
        }
        Ok(())
    }
}

impl AppState {
    pub fn start_scan(
        self: &Arc<Self>,
        kind: ScanKind,
        path: Option<String>,
        source: ScanSource,
        caller_sid: &str,
    ) -> Result<String, String> {
        let custom_root = match kind {
            ScanKind::Custom => {
                let raw = path.ok_or_else(|| "Не указан путь для проверки".to_string())?;
                let p = PathBuf::from(raw.trim().trim_matches('"'));
                let meta = fs::symlink_metadata(&p).map_err(|_| "Выбранный путь недоступен".to_string())?;
                if !meta.is_file() && !meta.is_dir() {
                    return Err("Выбранный путь не является файлом или папкой".into());
                }
                Some(p)
            }
            _ => None,
        };

        let scan_id = format!("scan-{}", uuid::Uuid::new_v4().simple());
        let control = Arc::new(ScanControl::new());
        let progress = Arc::new(Mutex::new(ScanProgress {
            scan_id: scan_id.clone(),
            kind: kind.clone(),
            source: source.clone(),
            root: custom_root.as_ref().map(|p| p.to_string_lossy().to_string()),
            status: ScanStatus::Running,
            files_scanned: 0,
            bytes_scanned: 0,
            threats: 0,
            suspicious: 0,
            notices: 0,
            current_path: None,
            started_at: now(),
            finished_at: None,
            elapsed_ms: 0,
            total_estimate: None,
            error: None,
            findings: Vec::new(),
        }));

        {
            let mut scan = self.scan.lock().map_err(|_| "состояние проверки занято".to_string())?;
            if scan.is_busy() {
                return Err("Проверка уже выполняется".into());
            }
            scan.current = Some(ScanSlot {
                scan_id: scan_id.clone(),
                progress: progress.clone(),
                control: control.clone(),
            });
        }

        let state = Arc::clone(self);
        let sid = caller_sid.to_string();
        let id_clone = scan_id.clone();
        thread::Builder::new()
            .name("trustav-scan".into())
            .spawn(move || {
                run_scan(state, id_clone, kind, source, custom_root, sid, control, progress);
            })
            .map_err(|e| format!("не удалось запустить проверку: {e}"))?;
        Ok(scan_id)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    state: Arc<AppState>,
    scan_id: String,
    kind: ScanKind,
    source: ScanSource,
    custom_root: Option<PathBuf>,
    caller_sid: String,
    control: Arc<ScanControl>,
    progress: Arc<Mutex<ScanProgress>>,
) {
    let started = Instant::now();
    let workers = match kind {
        ScanKind::Quick => 4usize,
        _ => thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 8),
    };
    let (tx, rx) = bounded::<PathBuf>(workers * 8);
    let (otx, orx) = unbounded::<Outcome>();

    let engine = state.engine();
    let mut handles = Vec::new();
    for i in 0..workers {
        let rx = rx.clone();
        let otx = otx.clone();
        let engine = engine.clone();
        let control = control.clone();
        let handle = thread::Builder::new()
            .name(format!("trustav-scan-w{i}"))
            .spawn(move || worker_loop(rx, otx, engine, control));
        if let Ok(h) = handle {
            handles.push(h);
        }
    }
    drop(rx);
    drop(otx);

    let mut collector = Collector {
        state: Arc::clone(&state),
        scan_id: scan_id.clone(),
        source: source.clone(),
        owner_sid: caller_sid.clone(),
        progress: progress.clone(),
        started,
        findings: Vec::new(),
        files: 0,
        bytes: 0,
        threats: 0,
        suspicious: 0,
        notices: 0,
        pending_files: 0,
        pending_threats: 0,
        last_activity_flush: Instant::now(),
        last_progress_push: Instant::now(),
    };

    let mut enum_error: Option<String> = None;
    {
        let mut producer = Producer {
            state: &state,
            kind: &kind,
            control: &control,
            progress: &progress,
            tx: &tx,
            collector: &mut collector,
            orx: &orx,
            seen: HashSet::new(),
            sent: 0,
            last_drain: Instant::now(),
            max_candidates: None,
            cancelled: false,
        };
        if let Err(e) = producer.produce(custom_root.as_deref()) {
            enum_error = Some(e);
        }
        // Publish the number of queued files for a determinate progress bar.
        if let Ok(mut p) = progress.lock() {
            p.total_estimate = Some(producer.sent.max(1));
            if control.cancel.load(Ordering::SeqCst) {
                p.current_path = None;
            }
        }
        let sent = producer.sent;
        let _ = sent;
    }
    // No more candidates; let workers finish.
    drop(tx);

    for h in handles {
        let _ = h.join();
    }
    loop {
        match orx.recv_timeout(Duration::from_millis(100)) {
            Ok(o) => collector.handle(o),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                collector.update_progress();
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }
    collector.flush_activity();
    collector.update_progress();

    let cancelled = control.cancel.load(Ordering::SeqCst);
    let finished_at = now();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let mut findings = std::mem::take(&mut collector.findings);
    findings.sort_by(|a, b| {
        b.verdict
            .cmp(&a.verdict)
            .then(b.confidence.cmp(&a.confidence))
            .then(a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
    let status = if let Some(err) = &enum_error {
        ScanStatus::Failed
    } else if cancelled {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Completed
    };
    let report = ScanReport {
        scan_id: scan_id.clone(),
        kind: kind.clone(),
        source: source.clone(),
        root: custom_root.as_ref().map(|p| p.to_string_lossy().to_string()),
        status: status.clone(),
        started_at: progress.lock().map(|p| p.started_at).unwrap_or(finished_at),
        finished_at: Some(finished_at),
        elapsed_ms,
        files_scanned: collector.files,
        bytes_scanned: collector.bytes,
        cancelled,
        error: enum_error.clone(),
        findings: findings.clone(),
    };
    state.reports.put(report);

    if let Ok(mut p) = progress.lock() {
        p.status = status.clone();
        p.finished_at = Some(finished_at);
        p.elapsed_ms = elapsed_ms;
        p.files_scanned = collector.files;
        p.bytes_scanned = collector.bytes;
        p.threats = collector.threats;
        p.suspicious = collector.suspicious;
        p.notices = collector.notices;
        p.findings = findings;
        p.error = enum_error.clone();
        p.current_path = None;
        p.total_estimate = p.total_estimate.or(Some(collector.files.max(1)));
    }

    // Remember scheduled runs so the scheduler does not immediately re-trigger.
    if source == ScanSource::Schedule && !matches!(kind, ScanKind::Custom) {
        if let Ok(mut s) = state.settings.lock() {
            match kind {
                ScanKind::Quick => s.schedule.last_quick_at = Some(finished_at),
                ScanKind::Full => s.schedule.last_full_at = Some(finished_at),
                _ => {}
            }
        }
        state.persist_settings();
    }

    // Journal entry.
    let (severity, title, detail) = if let Some(err) = &enum_error {
        ("warning", format!("{} не выполнена", kind.label_ru()), format!("Ошибка: {err}"))
    } else if cancelled {
        (
            "info",
            format!("{} отменена", kind.label_ru()),
            format!("Проверено файлов: {}, найдено угроз: {}", collector.files, collector.threats),
        )
    } else if collector.threats > 0 {
        (
            "threat",
            format!("{} завершена: найдены угрозы", kind.label_ru()),
            format!(
                "Проверено файлов: {}, угроз: {}, подозрительных: {}. Угрозы помещены в карантин",
                collector.files, collector.threats, collector.suspicious
            ),
        )
    } else if collector.suspicious > 0 {
        (
            "warning",
            format!("{} завершена: есть подозрительные файлы", kind.label_ru()),
            format!(
                "Проверено файлов: {}, подозрительных: {}. Решение за вами",
                collector.files, collector.suspicious
            ),
        )
    } else {
        (
            "success",
            format!("{} завершена", kind.label_ru()),
            format!(
                "Проверено файлов: {}, ничего не найдено. Время: {:.1} с",
                collector.files,
                elapsed_ms as f64 / 1000.0
            ),
        )
    };
    state.events.add("scan", severity, title, detail, None, None);
    state.cache.flush();
}

fn worker_loop(rx: Receiver<PathBuf>, otx: Sender<Outcome>, engine: Arc<trustav_core::Engine>, control: Arc<ScanControl>) {
    loop {
        let path = match rx.recv() {
            Ok(p) => p,
            Err(_) => break,
        };
        loop {
            if control.cancel.load(Ordering::SeqCst) {
                return;
            }
            if !control.paused.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }
        if control.cancel.load(Ordering::SeqCst) {
            return;
        }
        let result = engine.scan_path(&path);
        if otx.send(Outcome { result }).is_err() {
            break;
        }
    }
}

struct Producer<'a> {
    state: &'a Arc<AppState>,
    kind: &'a ScanKind,
    control: &'a Arc<ScanControl>,
    progress: &'a Arc<Mutex<ScanProgress>>,
    tx: &'a Sender<PathBuf>,
    collector: &'a mut Collector,
    orx: &'a Receiver<Outcome>,
    seen: HashSet<String>,
    sent: u64,
    last_drain: Instant,
    max_candidates: Option<usize>,
    cancelled: bool,
}

impl Producer<'_> {
    fn set_current(&self, display: String) {
        if let Ok(mut p) = self.progress.lock() {
            p.current_path = Some(display);
        }
    }

    fn offer(&mut self, path: &Path) {
        if self.cancelled {
            return;
        }
        if self.max_candidates.map(|m| self.sent as usize >= m).unwrap_or(false) {
            return;
        }
        let key = path.to_string_lossy().to_lowercase();
        if self.seen.contains(&key) {
            return;
        }
        if self.state.is_excluded_path(path) {
            return;
        }
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() && !is_reparse(&m) => {}
            _ => return,
        }
        self.seen.insert(key);
        self.set_current(path.to_string_lossy().to_string());
        loop {
            if self.cancel_checked() {
                return;
            }
            match self.tx.send_timeout(path.to_path_buf(), Duration::from_millis(60)) {
                Ok(()) => {
                    self.sent += 1;
                    break;
                }
                Err(crossbeam_channel::SendTimeoutError::Timeout(_)) => {
                    self.drain(false);
                }
                Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => {
                    self.cancelled = true;
                    return;
                }
            }
        }
        self.drain(false);
    }

    fn cancel_checked(&mut self) -> bool {
        if self.control.cancel.load(Ordering::SeqCst) {
            self.cancelled = true;
            return true;
        }
        // Respect pause while producing candidates (do not flood the queue).
        while self.control.paused.load(Ordering::SeqCst) {
            if self.control.cancel.load(Ordering::SeqCst) {
                self.cancelled = true;
                return true;
            }
            self.collector.drain_nonblocking(self.orx);
            thread::sleep(Duration::from_millis(60));
        }
        false
    }

    fn drain(&mut self, force: bool) {
        if force || self.last_drain.elapsed() >= Duration::from_millis(120) {
            self.collector.drain_nonblocking(self.orx);
            self.last_drain = Instant::now();
        }
    }

    fn produce(&mut self, custom_root: Option<&Path>) -> Result<(), String> {
        match self.kind {
            ScanKind::Quick => {
                self.max_candidates = Some(8000);
                self.produce_quick();
                Ok(())
            }
            ScanKind::Full => {
                let drives = sys::fixed_drives();
                if drives.is_empty() {
                    return Err("не найдено локальных дисков".into());
                }
                let hot = hot_prefixes();
                for drive in drives {
                    if self.cancelled {
                        break;
                    }
                    self.set_current(format!("Диск {}", drive.display()));
                    self.walk_root(&drive, true, &hot);
                }
                Ok(())
            }
            ScanKind::Custom => {
                let root = custom_root.ok_or_else(|| "не указан путь".to_string())?;
                let meta = fs::symlink_metadata(root).map_err(|_| "путь недоступен".to_string())?;
                if meta.is_file() {
                    self.offer(root);
                } else {
                    let hot = hot_prefixes();
                    self.walk_root(root, true, &hot);
                }
                Ok(())
            }
        }
    }

    fn produce_quick(&mut self) {
        // Running processes.
        for p in processes::list_processes(false) {
            if self.cancelled {
                return;
            }
            if let Some(path) = p.path {
                let pb = PathBuf::from(path);
                if pb.is_file() {
                    self.offer(&pb);
                }
            }
        }
        // Autostart entries visible from the service account (machine + tasks).
        for entry in autostart::list_autostart() {
            if self.cancelled {
                return;
            }
            if let Some(p) = executable_from_command(&entry.command) {
                if p.is_file() {
                    self.offer(&p);
                }
            }
        }

        let cutoff_docs = SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
        let cutoff_temp = SystemTime::now() - Duration::from_secs(7 * 24 * 3600);
        for hot in user_hot_dirs() {
            if self.cancelled {
                return;
            }
            // Startup folder: every file, regardless of age or extension.
            self.walk_hot(&hot.startup, 4, cutoff_docs, true);
            self.walk_hot(&hot.downloads, 6, cutoff_docs, false);
            self.walk_hot(&hot.desktop, 6, cutoff_docs, false);
            self.walk_hot(&hot.documents, 6, cutoff_docs, false);
            self.walk_hot(&hot.temp, 6, cutoff_temp, false);
        }
        if let Ok(win) = std::env::var("SystemRoot") {
            self.walk_hot(&PathBuf::from(win).join("Temp"), 4, cutoff_temp, false);
        }
    }

    fn walk_hot(&mut self, root: &Path, max_depth: usize, modified_after: SystemTime, all_files: bool) {
        if !root.is_dir() || self.cancelled {
            return;
        }
        let root_owned = root.to_path_buf();
        let mut stop = false;
        for entry in WalkDir::new(&root_owned)
            .follow_links(false)
            .max_depth(max_depth)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_skipped_dir(e.path(), self.state))
            .flatten()
        {
            if self.cancelled {
                return;
            }
            if stop {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if !meta.is_file() || is_reparse(&meta) {
                continue;
            }
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let risky = trustav_core::filetype::is_risky_extension(&ext);
            if !all_files {
                if !risky {
                    continue;
                }
                if let Ok(mtime) = meta.modified() {
                    if mtime < modified_after {
                        continue;
                    }
                }
            }
            let before = self.sent;
            self.offer(path);
            if self.max_candidates.map(|m| self.sent as usize >= m).unwrap_or(false) {
                stop = true;
            }
            let _ = before;
        }
    }

    fn walk_root(&mut self, root: &Path, include_small_hot_files: bool, hot: &[String]) {
        if !root.is_dir() || self.cancelled {
            return;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_skipped_dir(e.path(), self.state))
            .flatten()
        {
            if self.cancelled {
                return;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if !meta.is_file() || is_reparse(&meta) {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "dumpstack.log.tmp"
            ) {
                continue;
            }
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let risky = trustav_core::filetype::is_risky_extension(&ext);
            let mut include = risky;
            if !include && include_small_hot_files {
                let key = path.to_string_lossy().to_lowercase();
                let in_hot = hot.iter().any(|h| key.starts_with(h.as_str()));
                if in_hot && meta.len() <= 64 * 1024 * 1024 {
                    include = true;
                }
            }
            if include {
                self.offer(path);
            }
        }
    }
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

fn is_skipped_dir(path: &Path, state: &AppState) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if matches!(
        name.as_str(),
        "system volume information"
            | "$recycle.bin"
            | "recovery"
            | "winsxs"
            | "csc"
            | "config.msi"
            | "msocache"
            | "windows.old"
            | "$windows.~bt"
            | "$windows.~ws"
            | "$sysreset"
            | "quarantine"
    ) {
        return true;
    }
    let key = path_key(path);
    let data_key = path_key(&state.data_dir);
    if key == data_key || key.starts_with(&format!("{data_key}\\")) {
        return true;
    }
    let pf = path_key(&sys::program_files().join("TrustAV"));
    if key == pf || key.starts_with(&format!("{pf}\\")) {
        return true;
    }
    if state.is_excluded_path(path) {
        return true;
    }
    false
}

fn hot_prefixes() -> Vec<String> {
    let mut hot = Vec::new();
    for h in user_hot_dirs() {
        for dir in [h.downloads, h.desktop, h.documents, h.temp, h.startup] {
            let mut k = path_key(&dir);
            if !k.ends_with('\\') {
                k.push('\\');
            }
            hot.push(k);
        }
    }
    for extra in [r"C:\Windows\Temp", r"C:\Users\Public"] {
        let mut k = path_key(Path::new(extra));
        if !k.ends_with('\\') {
            k.push('\\');
        }
        hot.push(k);
    }
    hot
}
