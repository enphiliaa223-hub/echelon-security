use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use serde_json::Value;

/// Trivy adapter for local filesystem/dependency vulnerability scanning.
pub struct TrivyAdapter;

impl ToolAdapter for TrivyAdapter {
    fn id(&self) -> &'static str {
        "trivy"
    }
    fn display_name(&self) -> &'static str {
        "Trivy"
    }
    fn description(&self) -> &'static str {
        "Local dependency and filesystem vulnerability scanning (fs mode)."
    }
    fn binary(&self) -> &'static str {
        "trivy"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["--version"]
    }
    fn activity(&self) -> Activity {
        Activity::InfrastructureReview
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        Ok(vec![
            "trivy".into(),
            "fs".into(),
            "--format".into(),
            "json".into(),
            "--quiet".into(),
            target.to_string(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_trivy_json(output)
    }
}

pub fn parse_trivy_json(output: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let Ok(v) = serde_json::from_str::<Value>(output.trim()) else {
        return findings;
    };
    let Some(results) = v.get("Results").and_then(|r| r.as_array()) else {
        return findings;
    };
    for result in results {
        let target_name = result
            .get("Target")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let Some(vulns) = result.get("Vulnerabilities").and_then(|x| x.as_array()) else {
            continue;
        };
        for vuln in vulns {
            let id = vuln
                .get("VulnerabilityID")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let pkg = vuln
                .get("PkgName")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let installed = vuln
                .get("InstalledVersion")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let fixed = vuln
                .get("FixedVersion")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            let severity = vuln
                .get("Severity")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase());
            let title = vuln
                .get("Title")
                .and_then(|x| x.as_str())
                .unwrap_or(&id)
                .to_string();
            let description = vuln
                .get("Description")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let mut refs: Vec<String> = Vec::new();
            if let Some(p) = vuln.get("PrimaryURL").and_then(|x| x.as_str()) {
                refs.push(p.to_string());
            }
            if let Some(arr) = vuln.get("References").and_then(|x| x.as_array()) {
                for r in arr {
                    if let Some(s) = r.as_str() {
                        if !refs.iter().any(|x| x == s) {
                            refs.push(s.to_string());
                        }
                    }
                }
            }
            let remediation = match &fixed {
                Some(f) => format!("Upgrade {pkg} from {installed} to {f} or later."),
                None => format!("No fixed version listed; evaluate whether {pkg} is required."),
            };
            findings.push(RawFinding {
                tool: "trivy".into(),
                rule_id: Some(id.clone()),
                title: format!("{id}: {title}"),
                description,
                asset: target_name.clone(),
                location: Some(format!("{target_name}:{pkg}@{installed}")),
                severity_label: severity,
                references: refs,
                informational: false,
                evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
                supporting_evidence: vec![],
                remediation,
                raw: serde_json::json!({
                    "VulnerabilityID": id,
                    "PkgName": pkg,
                    "InstalledVersion": installed,
                    "FixedVersion": fixed,
                }),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "SchemaVersion": 2,
      "Results": [
        {
          "Target": "requirements.txt",
          "Vulnerabilities": [
            {
              "VulnerabilityID": "CVE-2023-0001",
              "PkgName": "examplelib",
              "InstalledVersion": "1.0.0",
              "FixedVersion": "1.0.2",
              "Severity": "HIGH",
              "Title": "Example issue",
              "Description": "desc",
              "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2023-0001",
              "References": ["https://example.com/advisory"]
            }
          ]
        },
        {"Target": "go.mod"}
      ]
    }"#;

    #[test]
    fn parses_vulnerabilities() {
        let f = parse_trivy_json(SAMPLE);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id.as_deref(), Some("CVE-2023-0001"));
        assert_eq!(f[0].severity_label.as_deref(), Some("high"));
        assert!(
            f[0].location
                .as_deref()
                .unwrap()
                .contains("examplelib@1.0.0")
        );
        assert!(f[0].remediation.contains("1.0.2"));
        assert_eq!(f[0].references.len(), 2);
    }

    #[test]
    fn tolerates_bad_json() {
        assert!(parse_trivy_json("nope").is_empty());
        assert!(parse_trivy_json("{\"Results\":[]}").is_empty());
    }
}
