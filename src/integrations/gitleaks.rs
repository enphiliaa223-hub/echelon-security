use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use serde_json::{Value, json};

/// Gitleaks adapter (local secret scan). Parsed raw output never retains secrets.
pub struct GitleaksAdapter;

impl ToolAdapter for GitleaksAdapter {
    fn id(&self) -> &'static str {
        "gitleaks"
    }
    fn display_name(&self) -> &'static str {
        "Gitleaks"
    }
    fn description(&self) -> &'static str {
        "Local secret detection in source trees. Findings redact the secret value."
    }
    fn binary(&self) -> &'static str {
        "gitleaks"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["version"]
    }
    fn activity(&self) -> Activity {
        Activity::SourceCodeReview
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        Ok(vec![
            "gitleaks".into(),
            "detect".into(),
            "--source".into(),
            target.to_string(),
            "--report-format".into(),
            "json".into(),
            "--report-path".into(),
            "-".into(),
            "--no-banner".into(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_gitleaks_json(output)
    }
}

/// Parse gitleaks JSON. Secret/Match values are deliberately dropped.
pub fn parse_gitleaks_json(output: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let trimmed = output.trim();
    let start = match trimmed.find('[') {
        Some(i) => i,
        None => return findings,
    };
    let end = match trimmed.rfind(']') {
        Some(i) if i >= start => i,
        _ => return findings,
    };
    let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) else {
        return findings;
    };
    let Some(arr) = v.as_array() else {
        return findings;
    };
    for item in arr {
        let rule_id = item
            .get("RuleID")
            .and_then(|x| x.as_str())
            .unwrap_or("secret")
            .to_string();
        let description = item
            .get("Description")
            .and_then(|x| x.as_str())
            .unwrap_or("Potential secret detected")
            .to_string();
        let file = item
            .get("File")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let line = item.get("StartLine").and_then(|x| x.as_u64()).unwrap_or(0);
        findings.push(RawFinding {
            tool: "gitleaks".into(),
            rule_id: Some(rule_id.clone()),
            title: format!("Potential secret detected: {rule_id}"),
            description: format!("{description}. Secret value redacted."),
            asset: file.clone(),
            location: Some(format!("{file}:{line}")),
            severity_label: Some("high".into()),
            references: vec!["https://github.com/gitleaks/gitleaks".into()],
            informational: false,
            evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
            supporting_evidence: vec![],
            remediation:
                "Remove the secret from the repository, rotate it, and purge it from history."
                    .into(),
            raw: json!({
                "RuleID": rule_id,
                "File": file,
                "StartLine": line,
                "StartColumn": item.get("StartColumn"),
                "Commit": item.get("Commit"),
                "Secret": "[REDACTED]",
                "Match": "[REDACTED]",
            }),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_redacts_secret() {
        let sample = r#"[
          {"RuleID":"aws-access-token","Description":"AWS Access Key","File":"src/config.rs","StartLine":42,"StartColumn":9,"Match":"AKIAIOSFODNN7EXAMPLE","Secret":"AKIAIOSFODNN7EXAMPLE","Commit":"abc123"}
        ]"#;
        let f = parse_gitleaks_json(sample);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id.as_deref(), Some("aws-access-token"));
        assert_eq!(f[0].location.as_deref(), Some("src/config.rs:42"));
        let raw = f[0].raw.to_string();
        assert!(
            !raw.contains("AKIAIOSFODNN7EXAMPLE"),
            "secret leaked into raw output"
        );
        assert!(raw.contains("[REDACTED]"));
    }

    #[test]
    fn tolerates_noise() {
        assert!(parse_gitleaks_json("no findings").is_empty());
        assert!(parse_gitleaks_json("[]").is_empty());
    }
}
