//! IPC protocol shared by service, UI and AMSI provider. Requests and
//! responses are JSON frames over the local named pipe; quarantine restore
//! data is streamed as raw chunks after the JSON header.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use trustav_core::model::{Evidence, Verdict};
use trustav_platform::authenticode::SignatureInfo;
use trustav_platform::cleanup::{CategoryAnalysis, CleanupOutcome};
use trustav_platform::pipe::{PipeClient, PipeError};

pub const PIPE_SERVICE: &str = "TrustAV.Service.v1";
pub const PIPE_UI: &str = "TrustAV.UI.v1";
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// CLSID under which the AMSI provider COM class and AMSI provider key are
/// registered by the installer.
pub const AMSI_PROVIDER_CLSID: &str = "{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}";
/// Well-known ID used for the notification area icon and shortcuts.
pub const APP_USER_MODEL_ID: &str = "TrustAV.Antivirus.Desktop";
pub const SERVICE_DISPLAY_NAME: &str = "TrustAV Protection Service";
pub const SERVICE_NAME: &str = "TrustAVService";

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("{0}")]
    Transport(String),
    #[error("ошибка протокола: {0}")]
    Protocol(String),
    #[error("ошибка сериализации: {0}")]
    Json(String),
}

impl From<PipeError> for IpcError {
    fn from(e: PipeError) -> Self {
        IpcError::Transport(e.to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
}

impl ScanKind {
    pub fn label_ru(&self) -> &'static str {
        match self {
            ScanKind::Quick => "Быстрая проверка",
            ScanKind::Full => "Полная проверка",
            ScanKind::Custom => "Проверка выбранного",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanSource {
    Manual,
    Schedule,
    ContextMenu,
    Tray,
}

impl ScanSource {
    pub fn label_ru(&self) -> &'static str {
        match self {
            ScanSource::Manual => "вручную",
            ScanSource::Schedule => "по расписанию",
            ScanSource::ContextMenu => "из меню Проводника",
            ScanSource::Tray => "из трея",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanControl {
    Pause,
    Resume,
    Cancel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FindingView {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub file_type: String,
    pub verdict: Verdict,
    pub confidence: u8,
    pub score: u8,
    pub family: Option<String>,
    pub evidence: Vec<Evidence>,
    pub notes: Vec<String>,
    pub signature: Option<SignatureInfo>,
    pub quarantine_entry_id: Option<String>,
    pub excluded: bool,
    /// scan | watch | amsi
    pub source: String,
    pub detected_at: i64,
    pub scan_id: Option<String>,
    /// Archive member names or other context for where the finding was seen.
    pub origin: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scan_id: String,
    pub kind: ScanKind,
    pub source: ScanSource,
    pub root: Option<String>,
    pub status: ScanStatus,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub threats: u32,
    pub suspicious: u32,
    pub notices: u32,
    pub current_path: Option<String>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed_ms: u64,
    pub total_estimate: Option<u64>,
    pub error: Option<String>,
    pub findings: Vec<FindingView>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    pub kind: ScanKind,
    pub source: ScanSource,
    pub root: Option<String>,
    pub status: ScanStatus,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed_ms: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub cancelled: bool,
    pub error: Option<String>,
    pub findings: Vec<FindingView>,
}

impl ScanReport {
    pub fn threats(&self) -> usize {
        self.findings.iter().filter(|f| f.verdict == Verdict::Threat).count()
    }
    pub fn suspicious(&self) -> usize {
        self.findings.iter().filter(|f| f.verdict == Verdict::Suspicious).count()
    }
    pub fn notices(&self) -> usize {
        self.findings.iter().filter(|f| f.verdict == Verdict::Notice).count()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub kind: ScanKind,
    pub source: ScanSource,
    pub root: Option<String>,
    pub status: ScanStatus,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed_ms: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub threats: u32,
    pub suspicious: u32,
    pub notices: u32,
    pub cancelled: bool,
}

impl From<&ScanReport> for ScanSummary {
    fn from(r: &ScanReport) -> Self {
        Self {
            scan_id: r.scan_id.clone(),
            kind: r.kind.clone(),
            source: r.source.clone(),
            root: r.root.clone(),
            status: r.status.clone(),
            started_at: r.started_at,
            finished_at: r.finished_at,
            elapsed_ms: r.elapsed_ms,
            files_scanned: r.files_scanned,
            bytes_scanned: r.bytes_scanned,
            threats: r.threats() as u32,
            suspicious: r.suspicious() as u32,
            notices: r.notices() as u32,
            cancelled: r.cancelled,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScheduleSettings {
    pub quick_enabled: bool,
    /// 1 = Monday .. 7 = Sunday
    pub quick_weekday: u8,
    pub quick_hour: u8,
    pub quick_minute: u8,
    pub full_enabled: bool,
    /// 1..28
    pub full_day: u8,
    pub full_hour: u8,
    pub full_minute: u8,
    pub only_idle: bool,
    pub skip_on_battery: bool,
    pub last_quick_at: Option<i64>,
    pub last_full_at: Option<i64>,
}

impl Default for ScheduleSettings {
    fn default() -> Self {
        Self {
            quick_enabled: true,
            quick_weekday: 7,
            quick_hour: 12,
            quick_minute: 0,
            full_enabled: false,
            full_day: 1,
            full_hour: 12,
            full_minute: 0,
            only_idle: true,
            skip_on_battery: true,
            last_quick_at: None,
            last_full_at: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UpdateSettings {
    pub auto_check: bool,
    /// Empty means "use build default" (which may also be empty).
    pub custom_base_url: String,
    pub last_check_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub last_result: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RulesInfo {
    pub version: String,
    pub version_code: u64,
    pub source: String,
    pub signed: bool,
    pub created_at: String,
    pub notes: String,
    pub update_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Exclusion {
    pub kind: String,
    pub value: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    /// detection | scan | cleanup | update | protection | schedule | system | quarantine | amsi
    pub kind: String,
    /// info | notice | warning | threat | success
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub path: Option<String>,
    pub finding: Option<FindingView>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ActivityBucket {
    pub hour_ts: i64,
    pub files: u64,
    pub threats: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub service_version: String,
    pub watcher_enabled: bool,
    pub paused_until: Option<i64>,
    pub paused_until_reboot: bool,
    pub amsi_registered: bool,
    pub rules: RulesInfo,
    pub active_scan: Option<ScanProgress>,
    pub last_scan: Option<ScanSummary>,
    pub exclusion_count: usize,
    pub schedule: ScheduleSettings,
    pub update: UpdateSettings,
    pub cleanup_running: bool,
    pub quarantine_count: usize,
    pub watcher_roots: usize,
    pub now: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Overview {
    pub state: StateSnapshot,
    pub recent_events: Vec<Event>,
    pub activity: Vec<ActivityBucket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineEntry {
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
    pub added_exclusion: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CleanupStatus {
    pub running: bool,
    pub current_id: Option<String>,
    pub current_title: Option<String>,
    pub progress_text: String,
    pub outcomes: Vec<CleanupOutcome>,
    pub error: Option<String>,
    pub total_freed: u64,
    pub finished: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateOutcome {
    pub ok: bool,
    pub message: String,
    pub version_before: String,
    pub version_after: String,
    pub checked_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AmsiResult {
    pub detected: bool,
    pub verdict: Verdict,
    pub confidence: u8,
    pub family: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineStreamHeader {
    pub id: String,
    pub name: String,
    pub original_path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", content = "data", rename_all = "snake_case")]
pub enum Request {
    Ping,
    GetOverview,
    GetState,
    StartScan { kind: ScanKind, path: Option<String>, source: ScanSource },
    ControlScan { action: ScanControl },
    GetScanReport { scan_id: String },
    GetHistory { limit: u32 },
    ListEvents { kind: Option<String>, limit: u32 },
    ListQuarantine,
    QuarantineAdd { path: String, sha256: Option<String> },
    QuarantineRestoreBegin { id: String },
    QuarantineRestoreConfirm { id: String, add_exclusion: bool },
    QuarantineDelete { id: String },
    ListExclusions,
    AddExclusion { kind: String, value: String },
    RemoveExclusion { kind: String, value: String },
    CleanupAnalyzeDeep,
    CleanupStartDeep { categories: Vec<String> },
    CleanupStatus,
    SetWatcher { enabled: bool },
    SetPause { mode: String },
    SetSchedule { schedule: ScheduleSettings },
    SetUpdateSettings { auto_check: bool, custom_base_url: String },
    RulesCheckUpdate,
    RulesImport { path: String },
    AutostartSetMachine { id: String, enabled: bool },
    CheckLink { url: String },
    AmsiScan { name: String, content_b64: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Pong { version: String, pid: u32 },
    State(StateSnapshot),
    Overview(Overview),
    ScanStarted { scan_id: String },
    Events(Vec<Event>),
    ScanReport(Option<ScanReport>),
    History(Vec<ScanSummary>),
    Quarantine(Vec<QuarantineEntry>),
    QuarantineEntry(QuarantineEntry),
    QuarantineStream(QuarantineStreamHeader),
    Exclusions(Vec<Exclusion>),
    DeepAnalysis(Vec<CategoryAnalysis>),
    CleanupStatus(CleanupStatus),
    UpdateResult(UpdateOutcome),
    LinkResult(trustav_core::LinkCheckResult),
    AmsiResult(AmsiResult),
    Error { message: String },
}

impl Response {
    pub fn error(message: impl Into<String>) -> Self {
        Response::Error {
            message: message.into(),
        }
    }

    pub fn is_error(&self) -> bool {
        matches!(self, Response::Error { .. })
    }
}

/// Send a request and read one response frame.
pub fn call_timeout(pipe: &str, req: &Request, timeout: Duration) -> Result<Response, IpcError> {
    let connect_timeout = timeout.min(Duration::from_millis(700));
    let mut client = PipeClient::connect(pipe, connect_timeout)?;
    let data = serde_json::to_vec(req).map_err(|e| IpcError::Json(e.to_string()))?;
    client.write_frame(&data, timeout)?;
    let reply = client.read_frame(timeout)?;
    serde_json::from_slice(&reply).map_err(|e| IpcError::Json(e.to_string()))
}

pub fn call(pipe: &str, req: &Request) -> Result<Response, IpcError> {
    call_timeout(pipe, req, Duration::from_secs(8))
}

/// Request a quarantine entry and download its raw bytes using the streaming
/// response. Returns header + decrypted bytes only; the caller writes the file
/// in user context and then confirms via `QuarantineRestoreConfirm`.
pub fn restore_download(
    pipe: &str,
    id: &str,
    timeout: Duration,
) -> Result<(QuarantineStreamHeader, Vec<u8>), IpcError> {
    let mut client = PipeClient::connect(pipe, Duration::from_millis(800))?;
    let req = Request::QuarantineRestoreBegin { id: id.to_string() };
    let data = serde_json::to_vec(&req).map_err(|e| IpcError::Json(e.to_string()))?;
    client.write_frame(&data, timeout)?;
    let reply = client.read_frame(timeout)?;
    let resp: Response = serde_json::from_slice(&reply).map_err(|e| IpcError::Json(e.to_string()))?;
    match resp {
        Response::QuarantineStream(header) => {
            let mut out = Vec::with_capacity(header.size.min(64 * 1024 * 1024) as usize);
            loop {
                let mut len_buf = [0u8; 4];
                read_exact_client(&mut client, &mut len_buf, timeout)?;
                let len = u32::from_le_bytes(len_buf) as usize;
                if len == 0 {
                    break;
                }
                let mut chunk = vec![0u8; len];
                read_exact_client(&mut client, &mut chunk, timeout)?;
                out.extend_from_slice(&chunk);
                if out.len() > 512 * 1024 * 1024 {
                    return Err(IpcError::Protocol("поток карантина слишком большой".into()));
                }
            }
            Ok((header, out))
        }
        Response::Error { message } => Err(IpcError::Transport(message)),
        other => Err(IpcError::Protocol(format!(
            "неожиданный ответ на восстановление: {other:?}"
        ))),
    }
}

fn read_exact_client(client: &mut PipeClient, buf: &mut [u8], timeout: Duration) -> Result<(), IpcError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = client.read_raw(&mut buf[filled..], timeout)?;
        if n == 0 {
            return Err(IpcError::Transport("поток карантина оборван".into()));
        }
        filled += n;
    }
    Ok(())
}

/// Extract a human-readable error from a response, if it is an error.
pub fn response_error(resp: &Response) -> Option<String> {
    match resp {
        Response::Error { message } => Some(message.clone()),
        _ => None,
    }
}
