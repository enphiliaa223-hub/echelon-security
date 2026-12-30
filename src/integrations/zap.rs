use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use serde_json::{Value, json};

/// OWASP ZAP baseline adapter. Uses the passive baseline script.
pub struct ZapAdapter;

impl ToolAdapter for ZapAdapter {
    fn id(&self) -> &'static str {
        "zap"
    }
    fn display_name(&self) -> &'static str {
        "OWASP ZAP (baseline)"
    }
    fn description(&self) -> &'static str {
        "Passive baseline web scan via zap-baseline.py; active scanning is not implemented."
    }
    fn binary(&self) -> &'static str {
        "zap-baseline.py"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["--version"]
    }
    fn activity(&self) -> Activity {
        Activity::WebAssessment
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        Ok(vec![
            "zap-baseline.py".into(),
            "-t".into(),
            target.to_string(),
            "-J".into(),
            "-".into(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_zap_json(output)
    }
}

/// Parse the JSON report produced by ZAP baseline (`-J`).
pub fn parse_zap_json(output: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let trimmed = output.trim();
    let start = match trimmed.find('{') {
        Some(i) => i,
        None => return findings,
    };
    let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..]) else {
        return findings;
    };
    let sites = match v.get("site").and_then(|s| s.as_array()) {
        Some(s) => s,
        None => return findings,
    };
    for site in sites {
        let site_name = site
            .get("@name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let Some(alerts) = site.get("alerts").and_then(|a| a.as_array()) else {
            continue;
        };
        for alert in alerts {
            let name = alert
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("ZAP alert")
                .to_string();
            let desc = alert
                .get("desc")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let riskdesc = alert.get("riskdesc").and_then(|x| x.as_str()).unwrap_or("");
            let confidence = alert
                .get("confidence")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let severity = riskdesc
                .split_whitespace()
                .next()
                .map(|s| s.to_ascii_lowercase());
            let refs: Vec<String> = alert
                .get("reference")
                .and_then(|x| x.as_str())
                .map(|s| s.split_whitespace().map(|r| r.to_string()).collect())
                .unwrap_or_default();
            let instances = alert.get("instances").and_then(|x| x.as_array());
            let mut uris: Vec<String> = Vec::new();
            let mut evidences: Vec<String> = Vec::new();
            if let Some(inst) = instances {
                for i in inst {
                    if let Some(u) = i.get("uri").and_then(|x| x.as_str()) {
                        uris.push(u.to_string());
                    }
                    if let Some(e) = i.get("evidence").and_then(|x| x.as_str()) {
                        evidences.push(e.to_string());
                    }
                }
            }
            let location = uris.first().cloned().or_else(|| Some(site_name.clone()));
            let asset = location.clone().unwrap_or_default();
            let informational = severity.as_deref() == Some("informational");
            findings.push(RawFinding {
                tool: "zap".into(),
                rule_id: alert
                    .get("pluginid")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string()),
                title: name,
                description: desc,
                asset,
                location,
                severity_label: severity,
                references: refs,
                informational,
                evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
                supporting_evidence: vec![],
                remediation: alert
                    .get("solution")
                    .and_then(|x| x.as_str())
                    .unwrap_or("Review the ZAP alert and apply the recommended fix.")
                    .to_string(),
                raw: json!({
                    "riskdesc": riskdesc,
                    "confidence": confidence,
                    "uris": uris,
                    "evidence": evidences,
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
      "site": [{
        "@name": "https://example.com",
        "alerts": [{
          "pluginid": "10038",
          "name": "Content Security Policy (CSP) Header Not Set",
          "desc": "CSP is missing.",
          "riskdesc": "Medium (High)",
          "confidence": "High",
          "reference": "https://owasp.org/www-project-secure-headers/\nhttps://developer.mozilla.org/docs/Web/HTTP/CSP",
          "solution": "Add a Content-Security-Policy header.",
          "instances": [{"uri": "https://example.com/", "evidence": ""}]
        }, {
          "pluginid": "10021",
          "name": "X-Content-Type-Options Header Missing",
          "desc": "Header missing.",
          "riskdesc": "Low (Medium)",
          "confidence": "Medium",
          "reference": "https://owasp.org/www-project-secure-headers/",
          "instances": [{"uri": "https://example.com/a"}]
        }]
      }]
    }"#;

    #[test]
    fn parses_alerts_and_risk_labels() {
        let f = parse_zap_json(SAMPLE);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity_label.as_deref(), Some("medium"));
        assert_eq!(f[0].references.len(), 2);
        assert_eq!(f[0].location.as_deref(), Some("https://example.com/"));
        assert!(f[0].description.contains("CSP"));
        assert_eq!(f[1].severity_label.as_deref(), Some("low"));
    }

    #[test]
    fn tolerates_garbage() {
        assert!(parse_zap_json("not a report").is_empty());
        assert!(parse_zap_json("{}").is_empty());
    }
}
