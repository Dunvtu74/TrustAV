//! Shared verdict and scan-result types.

use serde::{Deserialize, Serialize};
use trustav_platform::authenticode::SignatureInfo;

/// Ordered from clean to the most severe finding.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Clean,
    Notice,
    Suspicious,
    Threat,
}

impl Verdict {
    pub fn label_ru(self) -> &'static str {
        match self {
            Verdict::Clean => "Чисто",
            Verdict::Notice => "Наблюдение",
            Verdict::Suspicious => "Подозрительно",
            Verdict::Threat => "Угроза",
        }
    }

    pub fn from_confidence(confidence: u8) -> Self {
        match confidence {
            0 => Verdict::Clean,
            1 | 2 => Verdict::Notice,
            3 => Verdict::Suspicious,
            _ => Verdict::Threat,
        }
    }

    /// Whether a user-facing card should be shown for this verdict.
    pub fn is_reportable(self) -> bool {
        self >= Verdict::Suspicious
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    /// Short human-readable reason, e.g. "Правило PowerShell.DownloadExec".
    pub title: String,
    /// Concrete detail: matched rule, API names, offsets, archive member.
    pub detail: String,
    /// Contribution to the heuristic score. Negative values reduce suspicion.
    pub points: i32,
    /// Rule identifier for YARA matches.
    pub rule: Option<String>,
    /// Grouping category: signature, pe, script, lnk, ooxml, archive, link, reputation, test.
    pub category: String,
    /// Strong evidence may produce a Threat verdict and automatic quarantine.
    pub strong: bool,
}

impl Evidence {
    pub fn heuristic(category: &str, title: impl Into<String>, detail: impl Into<String>, points: i32) -> Self {
        Self {
            title: title.into(),
            detail: detail.into(),
            points,
            rule: None,
            category: category.to_string(),
            strong: false,
        }
    }

    pub fn strong_rule(rule: &str, title: impl Into<String>, detail: impl Into<String>, confidence: u8) -> Self {
        Self {
            title: title.into(),
            detail: detail.into(),
            points: (confidence.min(5) as i32) * 20,
            rule: Some(rule.to_string()),
            category: "signature".to_string(),
            strong: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ScoreResult {
    pub verdict: Verdict,
    pub confidence: u8,
    pub score: u8,
    pub family: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanResult {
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
    /// Nested archive members with something notable; clean members are omitted.
    pub children: Vec<ScanResult>,
    #[serde(default)]
    pub from_cache: bool,
    #[serde(default)]
    pub duration_ms: u64,
}

impl ScanResult {
    pub fn clean(path: &str, display_name: &str, file_type: &str) -> Self {
        Self {
            path: path.to_string(),
            display_name: display_name.to_string(),
            size: 0,
            sha256: None,
            file_type: file_type.to_string(),
            verdict: Verdict::Clean,
            confidence: 0,
            score: 0,
            family: None,
            evidence: Vec::new(),
            notes: Vec::new(),
            signature: None,
            children: Vec::new(),
            from_cache: false,
            duration_ms: 0,
        }
    }
}
