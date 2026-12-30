//! Static API specification reviewer (OpenAPI / Swagger JSON).
//!
//! Purely a review of a user-supplied specification file; no API calls are
//! made. Findings describe what the specification declares.

use super::raw_finding;
use crate::core::validation::EvidenceKind;
use crate::integrations::RawFinding;
use serde_json::{Value, json};

const API1: &str =
    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/";
const API2: &str = "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/";
const API8: &str =
    "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/";

#[derive(Debug, Clone, Default)]
pub struct ApiAnalysis {
    pub findings: Vec<RawFinding>,
    pub limitations: Vec<String>,
    pub paths_count: usize,
}

pub fn analyze_openapi(input: &str, asset: &str) -> ApiAnalysis {
    let mut result = ApiAnalysis::default();
    let value: Value = match serde_json::from_str(input) {
        Ok(v) => v,
        Err(e) => {
            result.limitations.push(format!(
                "API specification is not valid JSON ({e}); no API review findings were produced."
            ));
            return result;
        }
    };
    if !value.is_object() {
        result.limitations.push(
            "API specification root is not a JSON object; no API review findings were produced."
                .into(),
        );
        return result;
    }
    let version = value
        .get("openapi")
        .or_else(|| value.get("swagger"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let has_paths = value.get("paths").and_then(|p| p.as_object()).is_some();
    result.paths_count = value
        .get("paths")
        .and_then(|p| p.as_object())
        .map(|p| p.len())
        .unwrap_or(0);
    if !has_paths {
        result.limitations.push(
            "API specification has no `paths` object; it may not be an OpenAPI/Swagger document."
                .into(),
        );
    }
    if version == "unknown" {
        result.limitations.push(
            "API specification does not declare an `openapi` or `swagger` version field.".into(),
        );
    }

    // 1. Plaintext HTTP servers.
    if let Some(servers) = value.get("servers").and_then(|s| s.as_array()) {
        for server in servers {
            if let Some(url) = server.get("url").and_then(|u| u.as_str()) {
                if url.trim().to_ascii_lowercase().starts_with("http://") {
                    result.findings.push(raw_finding(
                        "api-analyzer",
                        "api-plaintext-server",
                        "API server URL is declared over plaintext HTTP",
                        format!("The specification lists server URL '{url}' using http://, which transmits credentials and data without transport encryption."),
                        asset,
                        asset,
                        Some("medium"),
                        vec![API8.into()],
                        false,
                        EvidenceKind::IndependentAnalysis,
                        "Serve the API exclusively over HTTPS and update the servers entry to https://.",
                        json!({"server_url": url, "spec_version": version}),
                    ));
                }
            }
        }
    } else {
        result.limitations.push(
            "API specification has no `servers` array; transport security could not be reviewed."
                .into(),
        );
    }

    // 2. Security schemes.
    let schemes = value
        .pointer("/components/securitySchemes")
        .and_then(|s| s.as_object());
    match schemes {
        None => result.findings.push(raw_finding(
            "api-analyzer",
            "api-no-security-schemes",
            "No security schemes are declared in the API specification",
            "The specification does not declare components.securitySchemes, so authentication requirements are undocumented.",
            asset,
            asset,
            Some("low"),
            vec![API2.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Document the authentication mechanisms (for example OAuth2 or bearer tokens) under components.securitySchemes.",
            json!({"components.securitySchemes": "<absent>", "spec_version": version}),
        )),
        Some(map) => {
            if map.is_empty() {
                result.findings.push(raw_finding(
                    "api-analyzer",
                    "api-no-security-schemes",
                    "Security schemes object is empty",
                    "components.securitySchemes exists but declares no authentication scheme.",
                    asset,
                    asset,
                    Some("low"),
                    vec![API2.into()],
                    false,
                    EvidenceKind::IndependentAnalysis,
                    "Declare and reference the intended authentication scheme.",
                    json!({"components.securitySchemes": {}, "spec_version": version}),
                ));
            }
            for (name, scheme) in map {
                let kind = scheme.get("type").and_then(|t| t.as_str()).unwrap_or("");
                let location = scheme.get("in").and_then(|v| v.as_str()).unwrap_or("");
                if kind.eq_ignore_ascii_case("apiKey") && location.eq_ignore_ascii_case("query") {
                    result.findings.push(raw_finding(
                        "api-analyzer",
                        "api-key-in-query",
                        format!("API key security scheme '{name}' is carried in a query parameter"),
                        "API keys placed in URL query strings are easily recorded in logs, browser history and referrer headers. Prefer an Authorization header or a cookie with appropriate protections.",
                        asset,
                        asset,
                        Some("medium"),
                        vec![API2.into()],
                        false,
                        EvidenceKind::IndependentAnalysis,
                        "Change the security scheme to an HTTP bearer/Authorization header (or an appropriately protected cookie) instead of a query parameter.",
                        json!({"scheme": name, "type": kind, "in": location, "spec_version": version}),
                    ));
                }
            }
        }
    }

    // 3. Global security requirement.
    match value.get("security") {
        None => {
            if schemes.is_some() {
                result.findings.push(raw_finding(
                    "api-analyzer",
                    "api-no-global-security",
                    "No global security requirement is declared",
                    "Security schemes are defined but no top-level `security` requirement applies them globally; individual operations may therefore be undocumented as protected.",
                    asset,
                    asset,
                    Some("low"),
                    vec![API1.into(), API2.into()],
                    false,
                    EvidenceKind::IndependentAnalysis,
                    "Add a top-level `security` requirement referencing the intended scheme and override only public operations explicitly.",
                    json!({"security": "<absent>", "spec_version": version}),
                ));
            }
        }
        Some(Value::Array(arr)) if arr.is_empty() => {
            result.findings.push(raw_finding(
                "api-analyzer",
                "api-global-security-disabled",
                "Global security requirement is explicitly empty",
                "The top-level `security: []` disables authentication for every operation unless overridden individually.",
                asset,
                asset,
                Some("medium"),
                vec![API2.into()],
                false,
                EvidenceKind::IndependentAnalysis,
                "Require authentication globally and mark only intentionally public operations with `security: []`.",
                json!({"security": [], "spec_version": version}),
            ));
        }
        _ => {}
    }

    result.limitations.push(
        "API findings are derived from static inspection of the supplied specification only; runtime authentication and authorization behavior were not tested."
            .into(),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_plaintext_missing_schemes_and_empty_security() {
        let spec = r#"{
          "openapi": "3.0.3",
          "info": {"title": "t", "version": "1"},
          "servers": [{"url": "http://api.example.com/v1"}],
          "paths": {"/items": {"get": {}}}
        }"#;
        let res = analyze_openapi(spec, "/tmp/openapi.json");
        let ids: Vec<&str> = res
            .findings
            .iter()
            .map(|f| f.rule_id.as_deref().unwrap())
            .collect();
        assert!(ids.contains(&"api-plaintext-server"));
        assert!(ids.contains(&"api-no-security-schemes"));
        assert_eq!(res.paths_count, 1);

        let spec2 = r#"{
          "openapi": "3.0.3",
          "servers": [{"url": "https://api.example.com"}],
          "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "query", "name": "key"}}},
          "security": [],
          "paths": {}
        }"#;
        let res2 = analyze_openapi(spec2, "/tmp/openapi.json");
        let ids2: Vec<&str> = res2
            .findings
            .iter()
            .map(|f| f.rule_id.as_deref().unwrap())
            .collect();
        assert!(ids2.contains(&"api-key-in-query"));
        assert!(ids2.contains(&"api-global-security-disabled"));
        assert!(!ids2.contains(&"api-no-global-security"));
    }

    #[test]
    fn clean_spec_has_no_findings() {
        let spec = r#"{
          "openapi": "3.0.3",
          "servers": [{"url": "https://api.example.com"}],
          "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
          "security": [{"bearer": []}],
          "paths": {"/items": {"get": {}}}
        }"#;
        let res = analyze_openapi(spec, "openapi.json");
        assert!(res.findings.is_empty(), "unexpected: {:?}", res.findings);
    }

    #[test]
    fn invalid_json_is_a_limitation_not_a_finding() {
        let res = analyze_openapi("not json", "openapi.json");
        assert!(res.findings.is_empty());
        assert!(res.limitations.iter().any(|l| l.contains("not valid JSON")));
    }

    #[test]
    fn missing_global_security_with_schemes_flagged() {
        let spec = r#"{
          "openapi": "3.0.3",
          "servers": [{"url": "https://api.example.com"}],
          "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
          "paths": {}
        }"#;
        let res = analyze_openapi(spec, "openapi.json");
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id.as_deref() == Some("api-no-global-security"))
        );
    }
}
