use super::{RawFinding, ToolAdapter, validate_target_arg};
use crate::core::authorization::Activity;
use crate::error::Result;
use regex::Regex;
use serde_json::json;

/// Nmap adapter: non-destructive version detection over an authorized target.
pub struct NmapAdapter;

impl ToolAdapter for NmapAdapter {
    fn id(&self) -> &'static str {
        "nmap"
    }
    fn display_name(&self) -> &'static str {
        "Nmap"
    }
    fn description(&self) -> &'static str {
        "Network inventory and lightweight service version detection on authorized targets."
    }
    fn binary(&self) -> &'static str {
        "nmap"
    }
    fn version_args(&self) -> Vec<&'static str> {
        vec!["--version"]
    }
    fn activity(&self) -> Activity {
        Activity::NetworkInventory
    }
    fn build_command(&self, target: &str) -> Result<Vec<String>> {
        validate_target_arg(target)?;
        // Fixed, non-destructive flags. No NSE scripts, no OS detection, no brute force.
        Ok(vec![
            "nmap".into(),
            "-sV".into(),
            "--version-light".into(),
            "-T3".into(),
            "-oX".into(),
            "-".into(),
            target.to_string(),
        ])
    }
    fn parse_output(&self, output: &str) -> Vec<RawFinding> {
        parse_nmap_xml(output, "unknown")
    }
}

/// Parse Nmap XML output. `fallback_asset` is used when no `<address>` is found.
pub fn parse_nmap_xml(output: &str, fallback_asset: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let address_re = Regex::new(r#"<address addr="([^"]+)""#).unwrap();
    let asset = address_re
        .captures(output)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| fallback_asset.to_string());
    let port_re =
        Regex::new(r#"(?s)<port protocol="([^"]+)" portid="([^"]+)">(.*?)</port>"#).unwrap();
    let state_re = Regex::new(r#"<state state="([^"]+)""#).unwrap();
    let service_re = Regex::new(r#"<service name="([^"]*)"([^>]*)/?>"#).unwrap();
    let product_re = Regex::new(r#"product="([^"]*)""#).unwrap();
    let version_re = Regex::new(r#"version="([^"]*)""#).unwrap();

    for cap in port_re.captures_iter(output) {
        let protocol = &cap[1];
        let portid = &cap[2];
        let body = &cap[3];
        let state = state_re
            .captures(body)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| "unknown".into());
        if state != "open" && state != "open|filtered" {
            continue;
        }
        let (service, product, version) = match service_re.captures(body) {
            Some(c) => {
                let name = c[1].to_string();
                let attrs = &c[2];
                let prod = product_re.captures(attrs).map(|m| m[1].to_string());
                let ver = version_re.captures(attrs).map(|m| m[1].to_string());
                (name, prod, ver)
            }
            None => ("unknown".into(), None, None),
        };
        let mut desc = format!("Port {portid}/{protocol} is open with service '{service}'");
        if let Some(p) = &product {
            desc.push_str(&format!(" ({p}"));
            if let Some(v) = &version {
                desc.push_str(&format!(" {v}"));
            }
            desc.push(')');
        }
        if service.is_empty() || service == "unknown" {
            // fallthrough, still inventory-worthy
        }
        findings.push(RawFinding {
            tool: "nmap".into(),
            rule_id: None,
            title: format!("Open port {portid}/{protocol} ({service})"),
            description: desc,
            asset: asset.clone(),
            location: Some(format!("{asset}:{portid}/{protocol}")),
            severity_label: None,
            references: vec!["https://nmap.org/book/man-port-scanning-techniques.html".into()],
            informational: true,
            evidence_kind: crate::core::validation::EvidenceKind::ToolOutput,
            supporting_evidence: vec![],
            remediation: format!(
                "Confirm that {portid}/{protocol} ({service}) is intentionally exposed; close or firewall it if not needed."
            ),
            raw: json!({
                "protocol": protocol,
                "port": portid,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
            }),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV --version-light -T3 -oX - 192.168.10.5">
<host starttime="1" endtime="2">
<status state="up" reason="syn-ack"/>
<address addr="192.168.10.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu-4ubuntu0.5" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.18.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="closed" reason="reset"/><service name="https" method="table" conf="3"/></port>
</ports>
</host>
</nmaprun>"#;

    #[test]
    fn parses_only_open_ports_with_service_details() {
        let findings = parse_nmap_xml(SAMPLE, "fallback");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].asset, "192.168.10.5");
        assert!(findings[0].title.contains("22/tcp"));
        assert!(findings[0].description.contains("OpenSSH 8.2p1"));
        assert!(findings[0].informational);
        assert!(findings[1].description.contains("nginx 1.18.0"));
    }

    #[test]
    fn command_is_fixed_and_guards_target() {
        let args = NmapAdapter.build_command("192.168.10.5").unwrap();
        assert_eq!(args[0], "nmap");
        assert!(args.contains(&"192.168.10.5".to_string()));
        assert!(
            !args
                .iter()
                .any(|a| a.contains("script") || a.contains("-O"))
        );
        assert!(NmapAdapter.build_command("--script=exploit").is_err());
    }

    #[test]
    fn empty_output_is_tolerated() {
        assert!(parse_nmap_xml("", "x").is_empty());
    }
}
