use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use serde_json::Value;

/// Nuclei adapter (JSONL output). Templates are whatever the local installation has.
pub struct NucleiAdapter;

impl ToolAdapter for NucleiAdapter {
    fn id(&self) -> &'static str {
        "nuclei"
    }
    fn display_name(&self) -> &'static str {
        "Nuclei"
    }
    fn description(&self) -> &'static str {
        "Template-based web checks. Active testing; requires authorization and human approval."
    }
    fn binary(&self) -> &'static str {
        "nuclei"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["-version"]
    }
    fn activity(&self) -> Activity {
        Activity::WebAssessment
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        Ok(vec![
            "nuclei".into(),
            "-u".into(),
            target.to_string(),
            "-jsonl".into(),
            "-silent".into(),
            "-severity".into(),
            "info,low,medium,high,critical".into(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_nuclei_jsonl(output)
    }
}

pub fn parse_nuclei_jsonl(output: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let template_id = v
            .get("template-id")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        let info = v.get("info").cloned().unwrap_or(Value::Null);
        let name = info
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or(&template_id)
            .to_string();
        let severity = info
            .get("severity")
            .and_then(|x| x.as_str())
            .map(|s| s.to_ascii_lowercase());
        let description = info
            .get("description")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let references = match info.get("reference") {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => vec![],
        };
        let matched = v
            .get("matched-at")
            .or_else(|| v.get("url"))
            .or_else(|| v.get("host"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let asset = v
            .get("host")
            .and_then(|x| x.as_str())
            .unwrap_or(&matched)
            .to_string();
        let informational = severity.as_deref() == Some("info");
        findings.push(RawFinding {
            tool: "nuclei".into(),
            rule_id: Some(template_id.clone()),
            title: name,
            description,
            asset,
            location: Some(matched),
            severity_label: severity,
            references,
            informational,
            evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
            supporting_evidence: vec![],
            remediation: "Review the matched template reference and fix the underlying exposure or misconfiguration.".into(),
            raw: v,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"template-id":"http-missing-security-headers","info":{"name":"HTTP Missing Security Headers","severity":"info","description":"Some security headers are missing","reference":["https://owasp.org/www-project-secure-headers/"]},"host":"https://example.com","matched-at":"https://example.com/"}
{"template-id":"exposed-panel","info":{"name":"Exposed Admin Panel","severity":"high","description":"Panel reachable","reference":"https://example.com/ref"},"host":"https://example.com","matched-at":"https://example.com/admin"}
not json at all
{"template-id":"tls-version","info":{"name":"Old TLS","severity":"medium"},"host":"example.com:443"}"#;

    #[test]
    fn parses_jsonl_and_ignores_garbage() {
        let f = parse_nuclei_jsonl(SAMPLE);
        assert_eq!(f.len(), 3);
        assert_eq!(
            f[0].rule_id.as_deref(),
            Some("http-missing-security-headers")
        );
        assert!(f[0].informational);
        assert_eq!(f[0].severity_label.as_deref(), Some("info"));
        assert_eq!(f[1].severity_label.as_deref(), Some("high"));
        assert!(!f[1].informational);
        assert_eq!(f[1].references, vec!["https://example.com/ref".to_string()]);
        assert_eq!(f[2].asset, "example.com:443");
    }

    #[test]
    fn command_guards_target() {
        assert!(NucleiAdapter.build_command("https://example.com").is_ok());
        assert!(NucleiAdapter.build_command("-target").is_err());
    }
}
