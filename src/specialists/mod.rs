//! Specialist reasoning modules. Each specialist is deterministic, defensive,
//! and independently unit-tested. Static specialists never contact a target;
//! network/infrastructure tool runs go through the policy-gated execution
//! engine in the orchestrator.

pub mod api;
pub mod evidence;
pub mod research;
pub mod source_code;
pub mod web;

use crate::core::validation::EvidenceKind;
use crate::integrations::RawFinding;

/// Shared constructor for a specialist observation. Specialist output is
/// evidence-bearing but still flows through validation and risk scoring.
pub(crate) fn raw_finding(
    tool: &str,
    rule_id: &str,
    title: impl Into<String>,
    description: impl Into<String>,
    asset: &str,
    location: &str,
    severity_label: Option<&str>,
    references: Vec<String>,
    informational: bool,
    evidence_kind: EvidenceKind,
    remediation: impl Into<String>,
    raw: serde_json::Value,
) -> RawFinding {
    RawFinding {
        tool: tool.into(),
        rule_id: Some(rule_id.into()),
        title: title.into(),
        description: description.into(),
        asset: asset.into(),
        location: Some(location.into()),
        severity_label: severity_label.map(|s| s.to_string()),
        references,
        informational,
        evidence_kind,
        supporting_evidence: vec![],
        remediation: remediation.into(),
        raw,
    }
}
