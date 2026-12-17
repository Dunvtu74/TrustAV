//! Verdict scoring. Heuristics alone can never reach `Threat`; only strong
//! evidence from curated high-confidence signatures can. This is the main
//! guard against noisy false positives and unwanted automatic quarantines.

use crate::model::{Evidence, ScoreResult, Verdict};

/// Heuristic score needed for `Suspicious` when no strong signature matched.
pub const SUSPICIOUS_THRESHOLD: i32 = 35;
/// Heuristic score for the upper `Notice` level.
pub const NOTICE_HIGH_THRESHOLD: i32 = 15;

/// Strong evidence carries the YARA rule confidence (4 or 5).
pub fn finalize(evidence: &[Evidence], strong_confidence: Option<u8>, family: Option<String>) -> ScoreResult {
    let total: i32 = evidence.iter().map(|e| e.points).sum();

    if let Some(conf) = strong_confidence {
        let conf = conf.clamp(4, 5);
        let strong_points: i32 = evidence
            .iter()
            .filter(|e| e.strong)
            .map(|e| e.points)
            .max()
            .unwrap_or(conf as i32 * 20);
        let score = total.max(strong_points).clamp(1, 100) as u8;
        return ScoreResult {
            verdict: Verdict::Threat,
            confidence: conf,
            score,
            family,
        };
    }

    if total <= 0 {
        return ScoreResult {
            verdict: Verdict::Clean,
            confidence: 0,
            score: 0,
            family: None,
        };
    }
    if total >= SUSPICIOUS_THRESHOLD {
        return ScoreResult {
            verdict: Verdict::Suspicious,
            confidence: 3,
            score: total.min(74) as u8,
            family: None,
        };
    }
    let confidence = if total >= NOTICE_HIGH_THRESHOLD { 2 } else { 1 };
    ScoreResult {
        verdict: Verdict::Notice,
        confidence,
        score: total.min(34) as u8,
        family: None,
    }
}

/// Sort evidence: strong signatures first, then by contribution.
pub fn sort_evidence(evidence: &mut Vec<Evidence>) {
    evidence.sort_by(|a, b| {
        b.strong
            .cmp(&a.strong)
            .then(b.points.cmp(&a.points))
            .then(a.title.cmp(&b.title))
    });
    // Remove exact duplicates introduced by nested archive scanning.
    let mut seen = std::collections::HashSet::new();
    evidence.retain(|e| seen.insert((e.title.clone(), e.detail.clone(), e.rule.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heuristics_never_make_a_threat() {
        let ev: Vec<Evidence> = (0..10)
            .map(|i| Evidence::heuristic("pe", format!("h{i}"), "detail", 10))
            .collect();
        let r = finalize(&ev, None, None);
        assert_eq!(r.verdict, Verdict::Suspicious);
        assert_eq!(r.confidence, 3);
    }

    #[test]
    fn trusted_publisher_reduces_score() {
        let mut ev = vec![Evidence::heuristic("pe", "packed", "detail", 25)];
        ev.push(Evidence::heuristic("reputation", "Подпись издателя", "detail", -35));
        let r = finalize(&ev, None, None);
        assert_eq!(r.verdict, Verdict::Clean);
    }

    #[test]
    fn strong_rule_overrides_trust_adjustment() {
        let ev = vec![
            Evidence::strong_rule("Bad_Rule", "Bad_Rule", "detail", 5),
            Evidence::heuristic("reputation", "Подпись", "detail", -35),
        ];
        let r = finalize(&ev, Some(5), Some("Bad".into()));
        assert_eq!(r.verdict, Verdict::Threat);
        assert_eq!(r.confidence, 5);
    }

    #[test]
    fn low_scores() {
        let ev = vec![Evidence::heuristic("pe", "weak", "d", 5)];
        assert_eq!(finalize(&ev, None, None).verdict, Verdict::Notice);
        let ev = vec![Evidence::heuristic("pe", "medium", "d", 20)];
        let r = finalize(&ev, None, None);
        assert_eq!(r.verdict, Verdict::Notice);
        assert_eq!(r.confidence, 2);
    }
}
