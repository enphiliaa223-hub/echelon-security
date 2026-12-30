use crate::core::validation::{Finding, FindingStatus};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn from_score(score: f32) -> Self {
        if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else if score >= 4.0 {
            Severity::Medium
        } else if score >= 0.1 {
            Severity::Low
        } else {
            Severity::Informational
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Severity::Informational => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    InternetFacing,
    Internal,
    Local,
}

impl Exposure {
    pub fn as_str(&self) -> &'static str {
        match self {
            Exposure::InternetFacing => "internet_facing",
            Exposure::Internal => "internal",
            Exposure::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetCriticality {
    Low,
    Medium,
    High,
}

impl AssetCriticality {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssetCriticality::Low => "low",
            AssetCriticality::Medium => "medium",
            AssetCriticality::High => "high",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskAssessment {
    pub severity: Severity,
    pub score: f32,
    pub confidence: u8,
    pub rationale: String,
    pub factors: Vec<String>,
}

fn scanner_label_score(label: &str) -> Option<f32> {
    match label.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(9.0),
        "high" | "error" => Some(7.5),
        "medium" | "warning" => Some(5.0),
        "low" => Some(2.5),
        "informational" | "info" | "note" => Some(0.0),
        _ => None,
    }
}

/// Hybrid, explainable risk model.
///
/// - Severity and confidence are separate outputs.
/// - A scanner label is never trusted blindly: an unconfirmed finding cannot be
///   rated Critical from a scanner label alone (score is capped at 7.5 -> High).
/// - CVSS base score is used when provided, but still caps unconfirmed findings.
/// - Confirmed findings can be adjusted for exposure and asset criticality.
pub fn assess_risk(
    finding: &Finding,
    exposure: Exposure,
    criticality: AssetCriticality,
) -> RiskAssessment {
    let mut factors: Vec<String> = Vec::new();
    factors.push(format!("status={}", finding.status.as_str()));
    factors.push(format!("confidence={}", finding.confidence));
    factors.push(format!("exposure={}", exposure.as_str()));
    factors.push(format!("asset_criticality={}", criticality.as_str()));

    if finding.status == FindingStatus::FalsePositive {
        return RiskAssessment {
            severity: Severity::Informational,
            score: 0.0,
            confidence: finding.confidence,
            rationale: "False positive: no security risk is assigned because the evidence does not support the finding.".into(),
            factors,
        };
    }
    if finding.status == FindingStatus::Informational {
        return RiskAssessment {
            severity: Severity::Informational,
            score: 0.0,
            confidence: finding.confidence,
            rationale: "Informational observation: recorded for inventory/awareness, not a vulnerability claim.".into(),
            factors,
        };
    }

    let (mut score, source) = if let Some(cvss) = finding.cvss_base {
        (cvss.clamp(0.0, 10.0), format!("cvss_base={cvss:.1}"))
    } else if let Some(label) = &finding.scanner_label {
        match scanner_label_score(label) {
            Some(s) => (s, format!("scanner_label_untrusted={label}")),
            None => (3.0, format!("unknown_label={label}; default low")),
        }
    } else {
        (3.0, "no_cvss_or_label; default low".to_string())
    };
    factors.push(source);
    if finding.cvss_base.is_none() && !finding.references.is_empty() {
        factors.push(format!("references={}", finding.references.len()));
    }

    // Guard: unconfirmed findings cannot reach Critical from label/CVSS alone.
    if finding.status != FindingStatus::Confirmed && score >= 9.0 {
        factors.push("capped_at_high_because_unconfirmed".into());
        score = 7.5;
    }

    if finding.status == FindingStatus::Confirmed {
        match exposure {
            Exposure::InternetFacing => {
                score = (score + 0.5).min(10.0);
                factors.push("confirmed_internet_facing_plus_0.5".into());
            }
            Exposure::Internal | Exposure::Local => {}
        }
        match criticality {
            AssetCriticality::High => {
                score = (score + 0.5).min(10.0);
                factors.push("confirmed_high_criticality_asset_plus_0.5".into());
            }
            AssetCriticality::Medium => {
                score = (score + 0.25).min(10.0);
                factors.push("confirmed_medium_criticality_asset_plus_0.25".into());
            }
            AssetCriticality::Low => {}
        }
    }

    let final_score = (score * 10.0).round() / 10.0;
    let severity = Severity::from_score(final_score);
    let rationale = format!(
        "status={}; base/score before modifiers accounted in factors; final score {:.1} -> {}; confidence {} (separate from severity).",
        finding.status.as_str(),
        final_score,
        severity.as_str(),
        finding.confidence
    );

    RiskAssessment {
        severity,
        score: final_score,
        confidence: finding.confidence,
        rationale,
        factors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::validation::{Finding, FindingStatus};

    fn finding(
        status: FindingStatus,
        label: Option<&str>,
        cvss: Option<f32>,
        confidence: u8,
    ) -> Finding {
        Finding {
            id: "F-001".into(),
            title: "t".into(),
            description: "d".into(),
            asset: "a".into(),
            component: "c".into(),
            status,
            confidence,
            severity: Severity::Informational,
            cvss_base: cvss,
            evidence: vec![],
            references: vec!["https://owasp.org/".into()],
            remediation: String::new(),
            scanner_label: label.map(|s| s.to_string()),
            source_tool: Some("scanner".into()),
            verification_history: vec![],
            risk_rationale: None,
            risk_factors: vec![],
        }
    }

    #[test]
    fn unconfirmed_critical_label_is_capped_to_high() {
        let f = finding(FindingStatus::NeedsReview, Some("critical"), None, 30);
        let r = assess_risk(&f, Exposure::InternetFacing, AssetCriticality::High);
        assert!(
            r.severity <= Severity::High,
            "unconfirmed must not be Critical"
        );
        assert_eq!(r.severity, Severity::High);
        assert!(r.factors.iter().any(|x| x.contains("capped_at_high")));
    }

    #[test]
    fn confirmed_cvss_9_8_is_critical() {
        let f = finding(FindingStatus::Confirmed, None, Some(9.8), 85);
        let r = assess_risk(&f, Exposure::InternetFacing, AssetCriticality::High);
        assert_eq!(r.severity, Severity::Critical);
        assert!(r.score > 9.8);
    }

    #[test]
    fn false_positive_is_informational_zero() {
        let f = finding(
            FindingStatus::FalsePositive,
            Some("critical"),
            Some(9.8),
            85,
        );
        let r = assess_risk(&f, Exposure::InternetFacing, AssetCriticality::High);
        assert_eq!(r.severity, Severity::Informational);
        assert_eq!(r.score, 0.0);
    }

    #[test]
    fn confidence_is_kept_separate() {
        let f = finding(FindingStatus::Likely, Some("medium"), None, 55);
        let r = assess_risk(&f, Exposure::Internal, AssetCriticality::Medium);
        assert_eq!(r.confidence, 55);
        assert_eq!(r.severity, Severity::Medium);
    }
}
