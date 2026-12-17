//! TrustAV scanning engine: file loading, hashing, caching, YARA-X signatures,
//! static heuristics, bounded archive recursion and final verdict scoring.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use trustav_platform::authenticode::{self, is_trusted_publisher, SignatureInfo, SignatureState};
use trustav_rules::RulePack;
use yara_x::{Compiler, MetaValue, Rules, Scanner};

use crate::archive::{self, ArchiveLimits};
use crate::cache::{ScanCache, ENGINE_CACHE_VERSION};
use crate::filetype::{self, FileKind};
use crate::linkcheck::{LinkCheckResult, LinkChecker};
use crate::lnk;
use crate::model::{Evidence, ScanResult, Verdict};
use crate::ooxml;
use crate::pe;
use crate::score;
use crate::script;

/// Files up to 64 MiB are read completely; larger files are fully hashed and
/// their first 64 MiB are inspected.
pub const READ_LIMIT: usize = 64 * 1024 * 1024;
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("не удалось скомпилировать правила: {0}")]
    RuleCompile(String),
}

pub struct Engine {
    rules: Rules,
    pack: RulePack,
    link_checker: LinkChecker,
    trusted_publishers: Vec<String>,
    cache: Option<Arc<ScanCache>>,
    limits: ArchiveLimits,
    rules_version: u64,
}

struct StrongMatch {
    confidence: u8,
    family: Option<String>,
}

impl Engine {
    pub fn new(pack: RulePack, cache: Option<Arc<ScanCache>>) -> Result<Self, EngineError> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(pack.rules_source.as_str())
            .map_err(|e| EngineError::RuleCompile(e.to_string()))?;
        let rules = compiler.build();
        let link_checker = LinkChecker::new(&pack);
        let trusted_publishers = pack.publishers.clone();
        // Cache validity must change whenever the effective rule source
        // changes, even if the manifest version_code was not bumped (for
        // example when built-in rules are edited between builds).
        let source_hash = Sha256::digest(pack.rules_source.as_bytes());
        let source_tag = u64::from_le_bytes(source_hash[..8].try_into().unwrap_or([0u8; 8]));
        let rules_version = pack.manifest.version_code ^ source_tag;
        Ok(Self {
            rules,
            pack,
            link_checker,
            trusted_publishers,
            cache,
            limits: ArchiveLimits::default(),
            rules_version,
        })
    }

    pub fn builtin(cache: Option<Arc<ScanCache>>) -> Result<Self, EngineError> {
        Self::new(RulePack::builtin(), cache)
    }

    pub fn pack(&self) -> &RulePack {
        &self.pack
    }

    pub fn version_code(&self) -> u64 {
        // Real manifest version for update/rollback comparisons. Cache keys use
        // `self.rules_version`, which also includes a hash of the rule source.
        self.pack.manifest.version_code
    }

    pub fn check_link(&self, input: &str) -> Result<LinkCheckResult, String> {
        self.link_checker.check(input)
    }

    /// Scan in-memory content (AMSI scripts, tests). No cache, no file signature.
    pub fn inspect_bytes(&self, name: &str, data: &[u8]) -> ScanResult {
        self.scan_buffer(
            Path::new(name),
            name,
            data,
            None,
            None,
            0,
            false,
            data.len() as u64,
        )
    }

    /// Scan a file with cache lookup and storage.
    pub fn scan_path(&self, path: &Path) -> ScanResult {
        let started = Instant::now();
        let display = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string_lossy().to_string());
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                let mut r = ScanResult::clean(&path.to_string_lossy(), &display, "Недоступен");
                r.notes.push(format!("Файл недоступен: {e}"));
                return r;
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            let mut r = ScanResult::clean(&path.to_string_lossy(), &display, "Ссылка");
            r.notes.push("Символическая ссылка или точка повторной обработки не проверяется".into());
            return r;
        }
        if !meta.is_file() {
            let mut r = ScanResult::clean(&path.to_string_lossy(), &display, "Не файл");
            r.notes.push("Путь не является обычным файлом".into());
            return r;
        }
        let size = meta.len();
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let path_key = path.to_string_lossy().to_lowercase();

        if let Some(cache) = &self.cache {
            if let Some(mut hit) = cache.get(
                &path_key,
                size,
                mtime_ns,
                self.rules_version,
                ENGINE_CACHE_VERSION,
            ) {
                hit.path = path.to_string_lossy().to_string();
                hit.display_name = display;
                hit.from_cache = true;
                hit.duration_ms = started.elapsed().as_millis() as u64;
                return hit;
            }
        }

        let (data, full_hash, truncated, read_ok) = read_file_and_hash(path);
        let mut result = if read_ok {
            self.scan_buffer(
                path,
                &display,
                &data,
                Some(path),
                Some(&full_hash),
                0,
                truncated,
                size,
            )
        } else {
            let mut r = ScanResult::clean(&path.to_string_lossy(), &display, "Недоступен");
            r.notes.push("Не удалось прочитать файл".into());
            r
        };
        if result.notes.iter().any(|n| n == "файл изменялся во время проверки") {
            // Do not cache unstable content.
        } else if read_ok {
            if let Some(cache) = &self.cache {
                cache.put(
                    &path_key,
                    size,
                    mtime_ns,
                    self.rules_version,
                    ENGINE_CACHE_VERSION,
                    &result,
                );
            }
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_buffer(
        &self,
        path_hint: &Path,
        display_name: &str,
        data: &[u8],
        top_path: Option<&Path>,
        top_full_hash: Option<&str>,
        depth: u8,
        truncated: bool,
        full_size: u64,
    ) -> ScanResult {
        let content_hash = match top_full_hash {
            Some(h) => h.to_string(),
            None => sha256_hex(data),
        };
        let kind = filetype::detect(path_hint, data);
        let mut evidence: Vec<Evidence> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let mut children: Vec<ScanResult> = Vec::new();
        let mut strong: Option<StrongMatch> = None;
        let mut signature: Option<SignatureInfo> = None;

        if top_path.is_some() && truncated {
            notes.push(format!(
                "Файл больше {} МБ: полностью вычислен SHA-256, содержимое проверено до {} МБ",
                READ_LIMIT / (1024 * 1024),
                READ_LIMIT / (1024 * 1024)
            ));
        }
        if truncated && top_path.is_none() {
            notes.push("Содержимое файла в архиве проверено не полностью".into());
        }

        // --- EICAR standard test file by hash ---
        if content_hash == EICAR_SHA256 {
            evidence.push(Evidence::strong_rule(
                "EICAR_STANDARD_TEST",
                "Тестовый файл EICAR",
                "Содержимое совпадает с безвредным стандартным тестом EICAR",
                5,
            ));
            strong = Some(StrongMatch {
                confidence: 5,
                family: Some("EICAR.Test".into()),
            });
        }

        // --- YARA-X signatures ---
        self.run_yara(data, &mut evidence, &mut strong);

        // --- Type-specific static heuristics ---
        match &kind {
            FileKind::Pe => {
                let sig = if let Some(path) = top_path {
                    let info = authenticode::verify(path);
                    let local = info.clone();
                    signature = Some(info);
                    local
                } else {
                    SignatureInfo {
                        state: SignatureState::Unknown,
                        publisher: None,
                        thumbprint: None,
                        catalog_signed: false,
                        error: None,
                    }
                };
                let trusted = signature
                    .as_ref()
                    .map(|s| is_trusted_publisher(s, &self.trusted_publishers))
                    .unwrap_or(false);
                let _ = trusted;
                let pe_path = top_path.unwrap_or_else(|| Path::new(""));
                evidence.extend(pe::analyze_pe(data, pe_path, &sig, &self.trusted_publishers));
            }
            k if k.is_script() => {
                // Large JavaScript bundles and multi-megabyte scripts produce
                // coincidental keyword combinations; heuristics are only
                // meaningful for reasonably sized scripts. YARA rules still
                // run, with their own size limits.
                if data.len() <= 1_500_000 {
                    evidence.extend(script::analyze_script(k, data));
                }
            }
            FileKind::Lnk => {
                let (summary, ev) = lnk::analyze_lnk(data);
                if let Some(s) = summary {
                    if !s.is_empty() {
                        notes.push(format!("Ярлык ведёт на: {}", s.chars().take(240).collect::<String>()));
                    }
                }
                evidence.extend(ev);
            }
            FileKind::Pdf => {
                evidence.extend(analyze_pdf(data));
            }
            FileKind::Ooxml => {
                let analysis = ooxml::analyze_ooxml(data);
                evidence.extend(analysis.evidence);
                notes.extend(analysis.notes);
                if depth < self.limits.max_nesting {
                    self.scan_zip_members(
                        data,
                        depth,
                        true,
                        &mut evidence,
                        &mut notes,
                        &mut children,
                        &mut strong,
                    );
                }
            }
            FileKind::Zip => {
                if depth < self.limits.max_nesting {
                    self.scan_zip_members(
                        data,
                        depth,
                        false,
                        &mut evidence,
                        &mut notes,
                        &mut children,
                        &mut strong,
                    );
                } else {
                    notes.push("Достигнута максимальная вложенность архивов".into());
                }
            }
            FileKind::TarGz => {
                if depth < self.limits.max_nesting {
                    let limits = self.limits.clone();
                    let mut local_ev = Vec::new();
                    let mut local_notes = Vec::new();
                    let mut local_children = Vec::new();
                    let mut local_strong = None;
                    let mem_notes = archive::read_tar_gz(data, &limits, &mut |name, bytes, trunc| {
                        let child = self.scan_member(name, bytes, trunc, depth + 1);
                        merge_member(
                            child,
                            name,
                            &mut local_ev,
                            &mut local_children,
                            &mut local_strong,
                        );
                    });
                    local_notes.extend(mem_notes);
                    evidence.extend(local_ev);
                    notes.extend(local_notes);
                    children.extend(local_children);
                    merge_strong(&mut strong, local_strong);
                } else {
                    notes.push("Достигнута максимальная вложенность архивов".into());
                }
            }
            FileKind::SevenZ => {
                if depth < self.limits.max_nesting {
                    if let Some(path) = top_path {
                        let limits = self.limits.clone();
                        let mut local_ev = Vec::new();
                        let mut local_notes = Vec::new();
                        let mut local_children = Vec::new();
                        let mut local_strong = None;
                        let mem_notes = archive::read_7z_path(path, &limits, &mut |name, bytes, trunc| {
                            let child = self.scan_member(name, bytes, trunc, depth + 1);
                            merge_member(
                                child,
                                name,
                                &mut local_ev,
                                &mut local_children,
                                &mut local_strong,
                            );
                        });
                        local_notes.extend(mem_notes);
                        evidence.extend(local_ev);
                        notes.extend(local_notes);
                        children.extend(local_children);
                        merge_strong(&mut strong, local_strong);
                    } else {
                        notes.push("Вложенный архив 7z не распакован".into());
                    }
                } else {
                    notes.push("Достигнута максимальная вложенность архивов".into());
                }
            }
            _ => {}
        }

        score::sort_evidence(&mut evidence);
        let (strong_conf, family) = match &strong {
            Some(s) => (Some(s.confidence), s.family.clone()),
            None => (None, None),
        };
        let scored = score::finalize(&evidence, strong_conf, family);
        // Avoid leaking huge evidence lists; keep the most relevant 24 items.
        if evidence.len() > 24 {
            evidence.truncate(24);
        }

        ScanResult {
            path: top_path
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| display_name.to_string()),
            display_name: display_name.to_string(),
            size: full_size,
            sha256: top_path.map(|_| content_hash),
            file_type: kind.display_name().to_string(),
            verdict: scored.verdict,
            confidence: scored.confidence,
            score: scored.score,
            family: scored.family,
            evidence,
            notes,
            signature,
            children,
            from_cache: false,
            duration_ms: 0,
        }
    }

    fn scan_member(&self, name: &str, bytes: &[u8], truncated: bool, depth: u8) -> ScanResult {
        self.scan_buffer(
            Path::new(name),
            name,
            bytes,
            None,
            None,
            depth,
            truncated,
            bytes.len() as u64,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_zip_members(
        &self,
        data: &[u8],
        depth: u8,
        ooxml_mode: bool,
        evidence: &mut Vec<Evidence>,
        notes: &mut Vec<String>,
        children: &mut Vec<ScanResult>,
        strong: &mut Option<StrongMatch>,
    ) {
        let limits = self.limits.clone();
        let mut local_ev = Vec::new();
        let mut local_children = Vec::new();
        let mut local_strong: Option<StrongMatch> = None;
        let mem_notes = archive::read_zip(data, &limits, &mut |name, bytes, trunc| {
            if bytes.is_empty() || is_skippable_member(name, ooxml_mode) {
                return;
            }
            let child = self.scan_member(name, bytes, trunc, depth + 1);
            merge_member(
                child,
                name,
                &mut local_ev,
                &mut local_children,
                &mut local_strong,
            );
        });
        evidence.extend(local_ev);
        notes.extend(mem_notes);
        children.extend(local_children);
        merge_strong(strong, local_strong);
    }

    fn run_yara(&self, data: &[u8], evidence: &mut Vec<Evidence>, strong: &mut Option<StrongMatch>) {
        let mut scanner = Scanner::new(&self.rules);
        let results = match scanner.scan(data) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("yara scan error: {e}");
                return;
            }
        };
        for rule in results.matching_rules() {
            let id = rule.identifier().to_string();
            let mut confidence: i64 = 3;
            let mut description: Option<String> = None;
            let mut family: Option<String> = None;
            let mut reference: Option<String> = None;
            for (key, value) in rule.metadata() {
                match (key, value) {
                    ("confidence", MetaValue::Integer(v)) => confidence = v,
                    ("description", MetaValue::String(v)) => description = Some(v.to_string()),
                    ("family", MetaValue::String(v)) => family = Some(v.to_string()),
                    ("reference", MetaValue::String(v)) => reference = Some(v.to_string()),
                    _ => {}
                }
            }
            let conf = confidence.clamp(1, 5) as u8;
            let title = description.unwrap_or_else(|| format!("Правило {id}"));
            let is_strong = conf >= 4;
            let mut detail = format!("Совпадение с правилом {id}");
            if let Some(r) = reference {
                detail.push_str(&format!(" · {r}"));
            }
            evidence.push(Evidence {
                title,
                detail,
                points: conf as i32 * 20,
                rule: Some(id),
                category: "signature".into(),
                strong: is_strong,
            });
            if is_strong {
                let better = strong.as_ref().map(|s| conf > s.confidence).unwrap_or(true);
                if better {
                    *strong = Some(StrongMatch {
                        confidence: conf,
                        family: family.clone(),
                    });
                } else if let Some(s) = strong.as_mut() {
                    if s.family.is_none() && family.is_some() {
                        s.family = family;
                    }
                }
            }
        }
    }
}

fn merge_strong(target: &mut Option<StrongMatch>, incoming: Option<StrongMatch>) {
    let Some(inc) = incoming else {
        return;
    };
    let replace = target.as_ref().map(|t| inc.confidence > t.confidence).unwrap_or(true);
    if replace {
        *target = Some(inc);
    } else if let Some(t) = target.as_mut() {
        if t.family.is_none() && inc.family.is_some() {
            t.family = inc.family;
        }
    }
}

fn merge_member(
    child: ScanResult,
    name: &str,
    evidence: &mut Vec<Evidence>,
    children: &mut Vec<ScanResult>,
    strong: &mut Option<StrongMatch>,
) {
    if child.verdict >= Verdict::Suspicious {
        for mut ev in child.evidence.clone() {
            ev.detail = format!("Внутри архива «{name}»: {}", ev.detail);
            evidence.push(ev);
        }
        if child.verdict == Verdict::Threat {
            let family = child.family.clone();
            merge_strong(
                strong,
                Some(StrongMatch {
                    confidence: child.confidence.clamp(4, 5),
                    family,
                }),
            );
        }
        children.push(child);
    }
}

fn is_skippable_member(name: &str, ooxml_mode: bool) -> bool {
    let lower = name.to_lowercase();
    let media = [
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".emf", ".wmf",
        ".mp3", ".mp4", ".wav", ".avi", ".mkv", ".mov", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ];
    if media.iter().any(|e| lower.ends_with(e)) {
        return true;
    }
    if ooxml_mode {
        let boring = [".xml", ".rels", ".txt", ".bin"];
        // vbaProject.bin is handled by ooxml heuristics; other .bin parts are
        // rarely useful to rescan as raw blobs.
        if boring.iter().any(|e| lower.ends_with(e)) {
            return true;
        }
    }
    false
}

fn analyze_pdf(data: &[u8]) -> Vec<Evidence> {
    let mut ev = Vec::new();
    let window = &data[..data.len().min(8 * 1024 * 1024)];
    let lower: Vec<u8> = window.iter().map(|b| b.to_ascii_lowercase()).collect();
    let has = |needle: &[u8]| lower.windows(needle.len()).any(|w| w == needle);
    let js = has(b"/javascript") || has(b"/js");
    let open = has(b"/openaction") || has(b"/aa");
    let launch = has(b"/launch");
    let embedded = has(b"/embeddedfile");
    if js && open {
        ev.push(Evidence::heuristic(
            "pdf",
            "PDF с JavaScript и автозапуском",
            "Документ содержит код JavaScript и действие, запускаемое при открытии",
            14,
        ));
    }
    if launch && (open || embedded) {
        ev.push(Evidence::heuristic(
            "pdf",
            "PDF запускает или внедряет файлы",
            "Найдены действия /Launch или встроенные файлы в сочетании с автозапуском",
            18,
        ));
    }
    if embedded && js && open {
        ev.push(Evidence::heuristic(
            "pdf",
            "Встроенный файл и JavaScript при открытии",
            "Сочетание встроенных данных, JavaScript и /OpenAction характерно для вредоносных PDF",
            12,
        ));
    }
    ev
}

fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Read a file once, computing SHA-256 over the whole file and retaining up
/// to READ_LIMIT bytes for content inspection.
fn read_file_and_hash(path: &Path) -> (Vec<u8>, String, bool, bool) {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return (Vec::new(), String::new(), false, false),
    };
    let mut hasher = Sha256::new();
    let mut data = Vec::new();
    let mut buf = [0u8; 128 * 1024];
    let mut truncated = false;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if data.len() < READ_LIMIT {
                    let take = (READ_LIMIT - data.len()).min(n);
                    data.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => return (data, String::new(), truncated, false),
        }
    }
    (data, hex::encode(hasher.finalize()), truncated, true)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[allow(dead_code)]
fn _unused(_: SystemTime) {}
