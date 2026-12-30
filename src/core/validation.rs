use crate::core::risk::Severity;
use crate::error::{EchelonError, Result};
use crate::integrations::RawFinding;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    ToolOutput,
    SourceCode,
    Configuration,
    Advisory,
    Cve,
    Cwe,
    Documentation,
    IndependentAnalysis,
    SafeVerification,
    /// A heuristic pattern match. Supports a finding but cannot on its own
    /// promote it to Confirmed (a heuristic is not independent confirmation).
    PatternMatch,
}

impl EvidenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceKind::ToolOutput => "tool_output",
            EvidenceKind::SourceCode => "source_code",
            EvidenceKind::Configuration => "configuration",
            EvidenceKind::Advisory => "advisory",
            EvidenceKind::Cve => "cve",
            EvidenceKind::Cwe => "cwe",
            EvidenceKind::Documentation => "documentation",
            EvidenceKind::IndependentAnalysis => "independent_analysis",
            EvidenceKind::SafeVerification => "safe_verification",
            EvidenceKind::PatternMatch => "pattern_match",
        }
    }

    /// Evidence that can independently corroborate a scanner claim.
    pub fn can_confirm(&self) -> bool {
        matches!(
            self,
            EvidenceKind::SourceCode
                | EvidenceKind::Configuration
                | EvidenceKind::IndependentAnalysis
                | EvidenceKind::SafeVerification
        )
    }
}

/// Traceable evidence item with a SHA-256 content hash for integrity checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    pub source: String,
    pub summary: String,
    pub content_hash: String,
    pub collected_at: DateTime<Utc>,
    pub supports_finding: bool,
}

impl Evidence {
    pub fn new(
        kind: EvidenceKind,
        source: impl Into<String>,
        summary: impl Into<String>,
        content: &str,
        supports_finding: bool,
    ) -> Self {
        Self {
            id: format!("EV-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind,
            source: source.into(),
            summary: summary.into(),
            content_hash: sha256_hex(content),
            collected_at: Utc::now(),
            supports_finding,
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    pub fn verify_integrity(&self, content: &str) -> bool {
        !self.content_hash.is_empty() && sha256_hex(content) == self.content_hash
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Confirmed,
    Likely,
    NeedsReview,
    FalsePositive,
    Informational,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::Likely => "likely",
            FindingStatus::NeedsReview => "needs_review",
            FindingStatus::FalsePositive => "false_positive",
            FindingStatus::Informational => "informational",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationEvent {
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub status_before: FindingStatus,
    pub status_after: FindingStatus,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub asset: String,
    pub component: String,
    pub status: FindingStatus,
    /// 0..=100. Kept separate from severity.
    pub confidence: u8,
    pub severity: Severity,
    pub cvss_base: Option<f32>,
    pub evidence: Vec<Evidence>,
    pub references: Vec<String>,
    pub remediation: String,
    pub scanner_label: Option<String>,
    pub source_tool: Option<String>,
    pub verification_history: Vec<VerificationEvent>,
    pub risk_rationale: Option<String>,
    pub risk_factors: Vec<String>,
}

impl Finding {
    /// A scanner result always starts unvalidated. `Informational` inventory
    /// observations are marked informational but are still never "Confirmed".
    pub fn from_raw(raw: RawFinding, index: usize, now: DateTime<Utc>) -> Self {
        let id = format!("F-{index:03}");
        let mut evidence = Vec::new();
        let raw_text = serde_json::to_string(&raw.raw).unwrap_or_default();
        evidence.push(Evidence::new(
            raw.evidence_kind,
            raw.tool.clone(),
            format!("{} — raw result", raw.title),
            &raw_text,
            true,
        ));
        evidence.extend(raw.supporting_evidence.clone());

        let status = if raw.informational {
            FindingStatus::Informational
        } else {
            FindingStatus::NeedsReview
        };
        let confidence = if raw.informational { 80 } else { 30 };
        let severity = Severity::Informational;
        let component = raw.location.clone().unwrap_or_else(|| raw.asset.clone());
        let mut finding = Finding {
            id,
            title: raw.title,
            description: raw.description,
            asset: raw.asset,
            component,
            status,
            confidence,
            severity,
            cvss_base: None,
            evidence,
            references: raw.references,
            remediation: raw.remediation,
            scanner_label: raw.severity_label,
            source_tool: Some(raw.tool),
            verification_history: vec![],
            risk_rationale: None,
            risk_factors: vec![],
        };
        finding.verification_history.push(VerificationEvent {
            timestamp: now,
            actor: "orchestrator".into(),
            action: "finding_created".into(),
            status_before: status,
            status_after: status,
            note: format!(
                "Created from {} output as unvalidated finding (status {})",
                finding.source_tool.as_deref().unwrap_or("unknown"),
                status.as_str()
            ),
        });
        finding
    }

    pub fn add_evidence(&mut self, ev: Evidence) {
        if !self.evidence.iter().any(|e| e.id == ev.id) {
            self.evidence.push(ev);
        }
    }

    pub fn has_verifiable_evidence(&self) -> bool {
        self.evidence.iter().all(|e| !e.content_hash.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationResult {
    pub finding_id: String,
    pub status: FindingStatus,
    pub confidence: u8,
    pub note: String,
}

impl Finding {
    pub fn apply_validation_result(&mut self, result: &ValidationResult, now: DateTime<Utc>) {
        let before = self.status;
        self.status = result.status;
        self.confidence = result.confidence.min(100);
        self.verification_history.push(VerificationEvent {
            timestamp: now,
            actor: "independent-validator".into(),
            action: "validated".into(),
            status_before: before,
            status_after: result.status,
            note: result.note.clone(),
        });
    }
}

/// Independent validator. Never promotes a finding to Confirmed on scanner
/// output alone; requires independent evidence plus a reference.
#[derive(Debug, Default, Clone, Copy)]
pub struct Validator;

impl Validator {
    pub fn validate(
        &self,
        finding: &mut Finding,
        extra_evidence: Vec<Evidence>,
        now: DateTime<Utc>,
    ) -> ValidationResult {
        for ev in extra_evidence {
            finding.add_evidence(ev);
        }
        let supporting: Vec<&Evidence> = finding
            .evidence
            .iter()
            .filter(|e| e.supports_finding)
            .collect();
        let refuting: Vec<&Evidence> = finding
            .evidence
            .iter()
            .filter(|e| !e.supports_finding)
            .collect();
        let independent: Vec<&Evidence> = supporting
            .iter()
            .copied()
            .filter(|e| e.kind.can_confirm() && e.kind != EvidenceKind::ToolOutput)
            .collect();
        let has_reference = finding.references.iter().any(|r| !r.trim().is_empty());

        let (status, confidence, note);

        if finding.status == FindingStatus::Informational && refuting.is_empty() {
            status = FindingStatus::Informational;
            confidence = 90;
            note = "Inventory/informational observation without a vulnerability claim.".into();
        } else if finding.evidence.is_empty() {
            status = FindingStatus::NeedsReview;
            confidence = 10;
            note = "No evidence attached; cannot validate.".into();
        } else if supporting.is_empty() {
            status = FindingStatus::FalsePositive;
            confidence = 85;
            note = "All attached evidence refutes or fails to support the finding.".into();
        } else if !refuting.is_empty() && independent.is_empty() {
            status = FindingStatus::FalsePositive;
            confidence = 80;
            note =
                "Evidence contradicts the finding and no independent corroboration exists.".into();
        } else if !refuting.is_empty() && !independent.is_empty() {
            status = FindingStatus::NeedsReview;
            confidence = 40;
            note = "Conflicting evidence: independent evidence supports the finding but refuting evidence also exists.".into();
        } else if !independent.is_empty() && has_reference {
            status = FindingStatus::Confirmed;
            confidence = if independent.len() >= 2 { 95 } else { 85 };
            note = "Confirmed by independent, non-scanner evidence with at least one reference."
                .into();
        } else if !independent.is_empty() && !has_reference {
            status = FindingStatus::Likely;
            confidence = 60;
            note = "Independent evidence exists but no reference/advisory is attached; needs review for completeness.".into();
        } else if has_reference {
            status = FindingStatus::Likely;
            confidence = 55;
            note = "Scanner-only evidence with a reference; not confirmed without independent verification.".into();
        } else {
            status = FindingStatus::NeedsReview;
            confidence = 35;
            note =
                "Scanner-only evidence without a reference; additional assessment required.".into();
        }

        let result = ValidationResult {
            finding_id: finding.id.clone(),
            status,
            confidence,
            note,
        };
        finding.apply_validation_result(&result, now);
        result
    }
}

/// Verify evidence integrity against stored SHA-256 hashes.
pub fn verify_evidence_integrity(items: &[(Evidence, String)]) -> Result<()> {
    for (ev, content) in items {
        if !ev.verify_integrity(content) {
            return Err(EchelonError::Validation(format!(
                "evidence {} failed integrity verification",
                ev.id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::risk::Severity;
    use serde_json::json;

    fn raw(refs: Vec<&str>) -> RawFinding {
        RawFinding {
            tool: "scanner".into(),
            rule_id: Some("rule-1".into()),
            title: "Missing header".into(),
            description: "desc".into(),
            asset: "https://example.com".into(),
            location: Some("https://example.com/".into()),
            severity_label: Some("high".into()),
            references: refs.into_iter().map(|s| s.to_string()).collect(),
            informational: false,
            evidence_kind: EvidenceKind::ToolOutput,
            supporting_evidence: vec![],
            remediation: "fix".into(),
            raw: json!({"x": 1}),
        }
    }

    fn config_evidence() -> Evidence {
        Evidence::new(
            EvidenceKind::Configuration,
            "http-analyzer",
            "header absent in captured response",
            "content-security-policy: <absent>",
            true,
        )
    }

    #[test]
    fn scanner_only_is_never_confirmed() {
        let now = Utc::now();
        let mut f = Finding::from_raw(raw(vec!["https://owasp.org/"]), 1, now);
        let res = Validator.validate(&mut f, vec![], now);
        assert_eq!(res.status, FindingStatus::Likely);
        assert!(res.confidence < 70);
        assert_eq!(f.status, FindingStatus::Likely);
    }

    #[test]
    fn scanner_only_without_reference_needs_review() {
        let now = Utc::now();
        let mut f = Finding::from_raw(raw(vec![]), 1, now);
        let res = Validator.validate(&mut f, vec![], now);
        assert_eq!(res.status, FindingStatus::NeedsReview);
    }

    #[test]
    fn independent_evidence_confirms_with_reference() {
        let now = Utc::now();
        let mut f = Finding::from_raw(raw(vec!["https://owasp.org/"]), 1, now);
        let res = Validator.validate(&mut f, vec![config_evidence()], now);
        assert_eq!(res.status, FindingStatus::Confirmed);
        assert!(res.confidence >= 85);
    }

    #[test]
    fn independent_evidence_without_reference_is_likely() {
        let now = Utc::now();
        let mut f = Finding::from_raw(raw(vec![]), 1, now);
        let res = Validator.validate(&mut f, vec![config_evidence()], now);
        assert_eq!(res.status, FindingStatus::Likely);
    }

    #[test]
    fn refuting_evidence_marks_false_positive() {
        let now = Utc::now();
        let mut f = Finding::from_raw(raw(vec!["https://owasp.org/"]), 1, now);
        let refute = Evidence::new(
            EvidenceKind::Configuration,
            "http-analyzer",
            "header is present",
            "content-security-policy: default-src 'self'",
            false,
        );
        let res = Validator.validate(&mut f, vec![refute], now);
        assert_eq!(res.status, FindingStatus::FalsePositive);
    }

    #[test]
    fn informational_stays_informational() {
        let now = Utc::now();
        let mut r = raw(vec![]);
        r.informational = true;
        let mut f = Finding::from_raw(r, 1, now);
        let res = Validator.validate(&mut f, vec![], now);
        assert_eq!(res.status, FindingStatus::Informational);
        assert_eq!(f.severity, Severity::Informational);
    }

    #[test]
    fn evidence_integrity() {
        let ev = Evidence::new(
            EvidenceKind::Configuration,
            "src",
            "sum",
            "hello world",
            true,
        );
        assert!(ev.verify_integrity("hello world"));
        assert!(!ev.verify_integrity("tampered"));
        assert!(verify_evidence_integrity(&[(ev, "hello world".into())]).is_ok());
    }

    #[test]
    fn no_evidence_needs_review() {
        let now = Utc::now();
        let f = Finding {
            id: "F-001".into(),
            title: "t".into(),
            description: "d".into(),
            asset: "a".into(),
            component: "c".into(),
            status: FindingStatus::NeedsReview,
            confidence: 30,
            severity: Severity::Informational,
            cvss_base: None,
            evidence: vec![],
            references: vec![],
            remediation: String::new(),
            scanner_label: None,
            source_tool: None,
            verification_history: vec![],
            risk_rationale: None,
            risk_factors: vec![],
        };
        let mut f = f;
        let res = Validator.validate(&mut f, vec![], now);
        assert_eq!(res.status, FindingStatus::NeedsReview);
        assert_eq!(res.confidence, 10);
    }
}
