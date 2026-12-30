use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use serde_json::Value;

/// Semgrep static analysis adapter (JSON output).
pub struct SemgrepAdapter;

impl ToolAdapter for SemgrepAdapter {
    fn id(&self) -> &'static str {
        "semgrep"
    }
    fn display_name(&self) -> &'static str {
        "Semgrep"
    }
    fn description(&self) -> &'static str {
        "Static application security testing on local source code. Passive, no target traffic."
    }
    fn binary(&self) -> &'static str {
        "semgrep"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["--version"]
    }
    fn activity(&self) -> Activity {
        Activity::SourceCodeReview
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        Ok(vec![
            "semgrep".into(),
            "--json".into(),
            "--config".into(),
            "auto".into(),
            "--quiet".into(),
            target.to_string(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_semgrep_json(output)
    }
}

pub fn parse_semgrep_json(output: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let Ok(v) = serde_json::from_str::<Value>(output.trim()) else {
        return findings;
    };
    let Some(results) = v.get("results").and_then(|r| r.as_array()) else {
        return findings;
    };
    for result in results {
        let check_id = result
            .get("check_id")
            .and_then(|x| x.as_str())
            .unwrap_or("semgrep")
            .to_string();
        let path = result
            .get("path")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let line = result
            .pointer("/start/line")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let extra = result.get("extra").cloned().unwrap_or(Value::Null);
        let message = extra
            .get("message")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let severity = extra
            .get("severity")
            .and_then(|x| x.as_str())
            .map(|s| s.to_ascii_lowercase());
        let mut refs: Vec<String> = Vec::new();
        if let Some(meta) = extra.get("metadata") {
            if let Some(r) = meta.get("references") {
                match r {
                    Value::Array(arr) => {
                        refs.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())))
                    }
                    Value::String(s) => refs.push(s.clone()),
                    _ => {}
                }
            }
        }
        let informational = severity.as_deref() == Some("info");
        findings.push(RawFinding {
            tool: "semgrep".into(),
            rule_id: Some(check_id),
            title: format!(
                "Semgrep rule matched: {}",
                result
                    .get("check_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unknown")
            ),
            description: message,
            asset: path.clone(),
            location: Some(format!("{path}:{line}")),
            severity_label: severity,
            references: refs,
            informational,
            evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
            supporting_evidence: vec![],
            remediation: "Review the matching code path and apply the rule guidance.".into(),
            raw: serde_json::json!({
                "check_id": result.get("check_id"),
                "path": path,
                "start": result.get("start"),
                "end": result.get("end"),
            }),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "results": [
        {
          "check_id": "python.lang.security.audit.eval-detected.eval-detected",
          "path": "app/main.py",
          "start": {"line": 12, "col": 5},
          "end": {"line": 12, "col": 20},
          "extra": {
            "message": "Detected use of eval on potentially untrusted input",
            "severity": "ERROR",
            "metadata": {"references": ["https://cwe.mitre.org/data/definitions/95.html"]}
          }
        },
        {
          "check_id": "generic.info",
          "path": "README.md",
          "start": {"line": 1},
          "extra": {"message": "note", "severity": "INFO"}
        }
      ],
      "errors": []
    }"#;

    #[test]
    fn parses_results() {
        let f = parse_semgrep_json(SAMPLE);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].location.as_deref(), Some("app/main.py:12"));
        assert_eq!(f[0].severity_label.as_deref(), Some("error"));
        assert_eq!(f[0].references.len(), 1);
        assert!(f[1].informational);
        assert!(!f[0].informational);
    }

    #[test]
    fn tolerates_invalid_json() {
        assert!(parse_semgrep_json("oops").is_empty());
        assert!(parse_semgrep_json("{}").is_empty());
    }
}
