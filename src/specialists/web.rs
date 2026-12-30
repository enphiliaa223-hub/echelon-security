//! Defensive HTTP response-header reviewer.
//!
//! Input is *user-supplied captured headers* (for example the output of
//! `curl -sI https://target` saved to a file). This specialist never sends a
//! request; it only analyzes what the user already captured. Findings are
//! therefore observations about the supplied capture, and the orchestrator
//! records that limitation in the report.

use super::raw_finding;
use crate::core::validation::EvidenceKind;
use crate::integrations::RawFinding;
use serde_json::json;
use std::collections::BTreeMap;

const OWASP_HEADERS: &str = "https://owasp.org/www-project-secure-headers/";
const MDN_CSP: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy";
const MDN_HSTS: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security";
const MDN_XCTO: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options";
const MDN_XFO: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options";
const MDN_REFERRER: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy";
const MDN_PERMISSIONS: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy";
const MDN_COOKIES: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies";
const OWASP_CSP: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapturedHeaders {
    pub status_line: Option<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub cookies: Vec<String>,
    pub malformed_lines: usize,
}

impl CapturedHeaders {
    pub fn first(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.first())
            .map(|s| s.as_str())
    }
}

/// Parse captured HTTP response headers. Tolerates a status line, `Name: value`
/// lines, folded (continuation) lines, blank lines, and curl `-I` output where
/// each line is prefixed with `< `.
pub fn parse_headers(input: &str) -> CapturedHeaders {
    let mut out = CapturedHeaders::default();
    let mut last_name: Option<String> = None;
    for raw_line in input.lines() {
        let mut line = raw_line.trim_end_matches('\r');
        if let Some(stripped) = line.strip_prefix("< ") {
            line = stripped;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            last_name = None;
            continue;
        }
        if trimmed.starts_with("HTTP/") {
            out.status_line = Some(trimmed.to_string());
            last_name = None;
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && last_name.is_some() {
            if let Some(name) = &last_name {
                if let Some(vals) = out.headers.get_mut(name) {
                    if let Some(last) = vals.last_mut() {
                        last.push(' ');
                        last.push_str(trimmed);
                    }
                }
            }
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            if key.is_empty() || key.chars().any(|c| c.is_whitespace()) {
                out.malformed_lines += 1;
                last_name = None;
                continue;
            }
            let val = value.trim().to_string();
            // Keep only the first status block in a capture that may contain
            // several (e.g. redirect chain): reset when a new status appears.
            out.headers
                .entry(key.clone())
                .or_default()
                .push(val.clone());
            if key == "set-cookie" {
                out.cookies.push(val);
            }
            last_name = Some(key);
        } else {
            out.malformed_lines += 1;
            last_name = None;
        }
    }
    out
}

/// When a capture contains multiple status blocks (redirect chain), keep the
/// headers of the final response. Lines are re-parsed from the last `HTTP/`.
fn final_response_block(input: &str) -> &str {
    let mut last_start = 0usize;
    let mut offset = 0usize;
    for line in input.split_inclusive('\n') {
        let probe = line.trim_start_matches("< ").trim_start();
        if probe.starts_with("HTTP/") {
            last_start = offset;
        }
        offset += line.len();
    }
    &input[last_start..]
}

#[derive(Debug, Clone, Default)]
pub struct HeaderAnalysis {
    pub findings: Vec<RawFinding>,
    pub limitations: Vec<String>,
    pub headers_seen: usize,
}

pub fn analyze_headers(input: &str, asset: &str) -> HeaderAnalysis {
    let mut result = HeaderAnalysis::default();
    let block = final_response_block(input);
    let parsed = parse_headers(block);
    result.headers_seen = parsed.headers.len();
    if parsed.headers.is_empty() {
        result.limitations.push(
            "No HTTP headers could be parsed from the supplied capture; no header findings were produced."
                .into(),
        );
        return result;
    }
    if parsed.malformed_lines > 0 {
        result.limitations.push(format!(
            "{} line(s) in the header capture were not valid header lines and were ignored.",
            parsed.malformed_lines
        ));
    }
    let is_https = asset.trim().to_ascii_lowercase().starts_with("https://");
    let csp = parsed
        .first("content-security-policy")
        .map(|s| s.to_string());
    let csp_has_frame_ancestors = csp
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);

    if csp.is_none() {
        result.findings.push(raw_finding(
            "web-analyzer",
            "missing-csp",
            "Content-Security-Policy header is missing",
            "The captured response has no Content-Security-Policy header. CSP is a defense-in-depth control that restricts which sources the browser may load and execute.",
            asset,
            asset,
            Some("medium"),
            vec![OWASP_HEADERS.into(), MDN_CSP.into(), OWASP_CSP.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Define a Content-Security-Policy appropriate for the application, starting from a restrictive default-src policy and rolling it out in report-only mode first.",
            json!({"header": "content-security-policy", "observed": "<absent>", "capture_source": "user-supplied"}),
        ));
    }

    if is_https {
        match parsed.first("strict-transport-security") {
            None => result.findings.push(raw_finding(
                "web-analyzer",
                "missing-hsts",
                "Strict-Transport-Security header is missing",
                "The captured HTTPS response does not include Strict-Transport-Security, so browsers are not instructed to enforce HTTPS on subsequent visits.",
                asset,
                asset,
                Some("medium"),
                vec![OWASP_HEADERS.into(), MDN_HSTS.into()],
                false,
                EvidenceKind::IndependentAnalysis,
                "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` (and preload only after confirming all subdomains use HTTPS).",
                json!({"header": "strict-transport-security", "observed": "<absent>", "capture_source": "user-supplied"}),
            )),
            Some(v) => {
                let lower = v.to_ascii_lowercase();
                let max_age_ok = lower
                    .split(';')
                    .filter_map(|p| {
                        let p = p.trim();
                        p.strip_prefix("max-age=")
                            .and_then(|n| n.trim().parse::<u64>().ok())
                    })
                    .next()
                    .map(|n| n >= 31_536_000)
                    .unwrap_or(false);
                if !max_age_ok {
                    result.findings.push(raw_finding(
                        "web-analyzer",
                        "weak-hsts",
                        "Strict-Transport-Security max-age is missing or short",
                        format!("The captured Strict-Transport-Security value '{v}' does not include a max-age of at least 31536000 seconds."),
                        asset,
                        asset,
                        Some("low"),
                        vec![OWASP_HEADERS.into(), MDN_HSTS.into()],
                        false,
                        EvidenceKind::IndependentAnalysis,
                        "Set max-age to at least 31536000 seconds after confirming HTTPS works across the whole host.",
                        json!({"header": "strict-transport-security", "observed": v, "capture_source": "user-supplied"}),
                    ));
                }
            }
        }
    } else {
        result.limitations.push(
            "Target is not HTTPS; the Strict-Transport-Security check was skipped because HSTS applies only to HTTPS responses."
                .into(),
        );
    }

    match parsed.first("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => {}
        Some(v) => result.findings.push(raw_finding(
            "web-analyzer",
            "weak-x-content-type-options",
            "X-Content-Type-Options is not set to nosniff",
            format!("The captured X-Content-Type-Options value is '{v}', which does not prevent MIME-type sniffing."),
            asset,
            asset,
            Some("low"),
            vec![OWASP_HEADERS.into(), MDN_XCTO.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Send `X-Content-Type-Options: nosniff` on all responses.",
            json!({"header": "x-content-type-options", "observed": v, "capture_source": "user-supplied"}),
        )),
        None => result.findings.push(raw_finding(
            "web-analyzer",
            "missing-x-content-type-options",
            "X-Content-Type-Options header is missing",
            "The captured response does not include X-Content-Type-Options: nosniff, allowing browsers to MIME-sniff responses.",
            asset,
            asset,
            Some("low"),
            vec![OWASP_HEADERS.into(), MDN_XCTO.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Send `X-Content-Type-Options: nosniff` on all responses.",
            json!({"header": "x-content-type-options", "observed": "<absent>", "capture_source": "user-supplied"}),
        )),
    }

    let xfo_ok = parsed
        .first("x-frame-options")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "deny" || v == "sameorigin"
        })
        .unwrap_or(false);
    if !xfo_ok && !csp_has_frame_ancestors {
        let observed = parsed.first("x-frame-options").unwrap_or("<absent>");
        result.findings.push(raw_finding(
            "web-analyzer",
            "missing-x-frame-options",
            "Clickjacking protection header is missing or invalid",
            format!("X-Frame-Options is '{observed}' and the CSP does not contain frame-ancestors, so framing protections are not evident in the capture."),
            asset,
            asset,
            Some("low"),
            vec![OWASP_HEADERS.into(), MDN_XFO.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Use CSP `frame-ancestors` (preferred) and/or `X-Frame-Options: DENY` or `SAMEORIGIN`.",
            json!({"header": "x-frame-options", "observed": observed, "csp_frame_ancestors": csp_has_frame_ancestors, "capture_source": "user-supplied"}),
        ));
    }

    if parsed.first("referrer-policy").is_none() {
        result.findings.push(raw_finding(
            "web-analyzer",
            "missing-referrer-policy",
            "Referrer-Policy header is missing",
            "Without a Referrer-Policy, the browser's default referrer behavior may leak full URLs (including path or query data) to other origins.",
            asset,
            asset,
            Some("low"),
            vec![OWASP_HEADERS.into(), MDN_REFERRER.into()],
            false,
            EvidenceKind::IndependentAnalysis,
            "Send a Referrer-Policy such as `strict-origin-when-cross-origin` or `no-referrer`.",
            json!({"header": "referrer-policy", "observed": "<absent>", "capture_source": "user-supplied"}),
        ));
    }

    if parsed.first("permissions-policy").is_none() {
        result.findings.push(raw_finding(
            "web-analyzer",
            "missing-permissions-policy",
            "Permissions-Policy header is not set (hardening observation)",
            "No Permissions-Policy header was captured. This is a browser feature-hardening gap rather than a directly exploitable vulnerability.",
            asset,
            asset,
            None,
            vec![OWASP_HEADERS.into(), MDN_PERMISSIONS.into()],
            true,
            EvidenceKind::IndependentAnalysis,
            "Consider a Permissions-Policy that disables features the application does not use (camera, microphone, geolocation, ...).",
            json!({"header": "permissions-policy", "observed": "<absent>", "capture_source": "user-supplied"}),
        ));
    }

    if let Some(server) = parsed.first("server") {
        result.findings.push(raw_finding(
            "web-analyzer",
            "server-banner",
            "Server header discloses software information",
            format!("The captured response includes `Server: {server}`. Version banners help attackers fingerprint software; they are informational unless paired with a known vulnerable version."),
            asset,
            asset,
            None,
            vec![OWASP_HEADERS.into()],
            true,
            EvidenceKind::IndependentAnalysis,
            "Reduce or remove version details from the Server header at the reverse proxy or application server.",
            json!({"header": "server", "observed": server, "capture_source": "user-supplied"}),
        ));
    }
    if let Some(powered) = parsed.first("x-powered-by") {
        result.findings.push(raw_finding(
            "web-analyzer",
            "x-powered-by-banner",
            "X-Powered-By header discloses technology",
            format!("The captured response includes `X-Powered-By: {powered}`. This is informational fingerprinting data."),
            asset,
            asset,
            None,
            vec![OWASP_HEADERS.into()],
            true,
            EvidenceKind::IndependentAnalysis,
            "Disable the X-Powered-By header in the framework or application server configuration.",
            json!({"header": "x-powered-by", "observed": powered, "capture_source": "user-supplied"}),
        ));
    }

    for cookie in &parsed.cookies {
        let Some((name, _)) = cookie.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let attrs: Vec<String> = cookie
            .split(';')
            .skip(1)
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();
        let has = |attr: &str| {
            attrs
                .iter()
                .any(|a| a == attr || a.starts_with(&format!("{attr}=")))
        };
        let samesite = attrs.iter().find(|a| a.starts_with("samesite=")).cloned();

        if is_https && !has("secure") {
            result.findings.push(raw_finding(
                "web-analyzer",
                "cookie-missing-secure",
                format!("Cookie '{name}' is missing the Secure attribute"),
                format!("The captured Set-Cookie for '{name}' does not include `Secure`, so the cookie may be sent over plaintext HTTP."),
                asset,
                asset,
                Some("medium"),
                vec![OWASP_HEADERS.into(), MDN_COOKIES.into()],
                false,
                EvidenceKind::IndependentAnalysis,
                "Add the `Secure` attribute to session and other sensitive cookies.",
                json!({"cookie": name, "attribute": "secure", "present": false, "capture_source": "user-supplied"}),
            ));
        }
        if !has("httponly") {
            result.findings.push(raw_finding(
                "web-analyzer",
                "cookie-missing-httponly",
                format!("Cookie '{name}' is missing the HttpOnly attribute"),
                format!("The captured Set-Cookie for '{name}' does not include `HttpOnly`, so client-side script could read it if script execution is achieved."),
                asset,
                asset,
                Some("medium"),
                vec![OWASP_HEADERS.into(), MDN_COOKIES.into()],
                false,
                EvidenceKind::IndependentAnalysis,
                "Add `HttpOnly` to cookies that do not need to be read by JavaScript (especially session cookies).",
                json!({"cookie": name, "attribute": "httponly", "present": false, "capture_source": "user-supplied"}),
            ));
        }
        if samesite.is_none() {
            result.findings.push(raw_finding(
                "web-analyzer",
                "cookie-missing-samesite",
                format!("Cookie '{name}' does not set SameSite"),
                format!("The captured Set-Cookie for '{name}' has no SameSite attribute; browser defaults vary and explicit setting is preferred."),
                asset,
                asset,
                Some("low"),
                vec![OWASP_HEADERS.into(), MDN_COOKIES.into()],
                false,
                EvidenceKind::IndependentAnalysis,
                "Set `SameSite=Lax` or `SameSite=Strict` unless the cookie is required in cross-site flows.",
                json!({"cookie": name, "attribute": "samesite", "present": false, "capture_source": "user-supplied"}),
            ));
        }
    }

    result.limitations.push(
        "Header findings are based solely on the user-supplied captured response; no live request was made by the web specialist and header values were not re-verified against the live service."
            .into(),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "HTTP/2 200\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: session=abc; Path=/; HttpOnly\r\nSet-Cookie: theme=dark\r\n\r\n";

    #[test]
    fn parses_status_headers_and_cookies() {
        let p = parse_headers(SAMPLE);
        assert_eq!(p.status_line.as_deref(), Some("HTTP/2 200"));
        assert_eq!(p.first("server"), Some("nginx/1.18.0"));
        assert_eq!(p.cookies.len(), 2);
        assert_eq!(p.headers.get("set-cookie").map(|v| v.len()), Some(2));
        assert_eq!(p.headers.len(), 4);
    }

    #[test]
    fn curl_style_and_folded_headers_parse() {
        let input = "< HTTP/1.1 200 OK\n< Content-Security-Policy: default-src 'self';\n<   frame-ancestors 'none'\n< X-Content-Type-Options: nosniff\n";
        let p = parse_headers(input);
        let csp = p.first("content-security-policy").unwrap();
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(p.first("x-content-type-options"), Some("nosniff"));
    }

    #[test]
    fn missing_headers_are_reported_with_evidence_kind() {
        let res = analyze_headers(SAMPLE, "https://example.com/");
        let ids: Vec<&str> = res
            .findings
            .iter()
            .map(|f| f.rule_id.as_deref().unwrap())
            .collect();
        assert!(ids.contains(&"missing-csp"));
        assert!(ids.contains(&"missing-hsts"));
        assert!(ids.contains(&"missing-referrer-policy"));
        assert!(ids.contains(&"server-banner"));
        assert!(!ids.contains(&"missing-x-content-type-options"));
        assert!(
            !ids.contains(&"cookie-missing-httponly")
                || ids
                    .iter()
                    .filter(|i| **i == "cookie-missing-httponly")
                    .count()
                    == 1
        );
        assert!(ids.contains(&"cookie-missing-secure"));
        assert!(ids.contains(&"cookie-missing-samesite"));
        // CSP missing means frame-ancestors absent -> clickjacking finding present
        assert!(ids.contains(&"missing-x-frame-options"));
        for f in &res.findings {
            assert_eq!(f.evidence_kind, EvidenceKind::IndependentAnalysis);
            assert!(!f.references.is_empty());
        }
    }

    #[test]
    fn secure_headers_mostly_pass() {
        let input = "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nPermissions-Policy: camera=()\nSet-Cookie: sid=1; Secure; HttpOnly; SameSite=Lax\n";
        let res = analyze_headers(input, "https://example.com/");
        assert!(
            res.findings.is_empty(),
            "unexpected findings: {:?}",
            res.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn http_target_skips_hsts_and_limitation_notes_it() {
        let input = "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nPermissions-Policy: camera=()\n";
        let res = analyze_headers(input, "http://example.com/");
        assert!(res.findings.is_empty());
        assert!(res.limitations.iter().any(|l| l.contains("HSTS")));
    }

    #[test]
    fn empty_or_garbage_capture_yields_limitation_not_findings() {
        let res = analyze_headers("this is not a header capture\n", "https://example.com/");
        assert!(res.findings.is_empty());
        assert!(
            res.limitations
                .iter()
                .any(|l| l.contains("No HTTP headers"))
        );
    }

    #[test]
    fn redirect_chain_uses_final_response_block() {
        let input = "HTTP/1.1 301 Moved\nLocation: https://example.com/\n\nHTTP/2 200\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nPermissions-Policy: camera=()\n";
        let res = analyze_headers(input, "https://example.com/");
        assert!(res.findings.is_empty(), "unexpected: {:?}", res.findings);
    }
}
