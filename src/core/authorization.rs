use crate::error::{EchelonError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Activities Echelon is allowed to reason about. Every one is defensive.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    PassiveResearch,
    HttpHeaderReview,
    ApiSpecReview,
    SourceCodeReview,
    InfrastructureReview,
    EvidenceManagement,
    NetworkInventory,
    ServiceDetection,
    WebAssessment,
    Validation,
    RiskAssessment,
    Reporting,
}

impl Activity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Activity::PassiveResearch => "passive_research",
            Activity::HttpHeaderReview => "http_header_review",
            Activity::ApiSpecReview => "api_spec_review",
            Activity::SourceCodeReview => "source_code_review",
            Activity::InfrastructureReview => "infrastructure_review",
            Activity::EvidenceManagement => "evidence_management",
            Activity::NetworkInventory => "network_inventory",
            Activity::ServiceDetection => "service_detection",
            Activity::WebAssessment => "web_assessment",
            Activity::Validation => "validation",
            Activity::RiskAssessment => "risk_assessment",
            Activity::Reporting => "reporting",
        }
    }

    /// Active activities send packets / requests to a target and therefore need
    /// explicit permission plus human approval.
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Activity::NetworkInventory | Activity::ServiceDetection | Activity::WebAssessment
        )
    }
}

/// Operation tags that Echelon will never execute, regardless of scope.
pub const PROHIBITED_OPERATIONS: &[&str] = &[
    "exploit",
    "exploitation",
    "credential_theft",
    "credential_dumping",
    "credential_access",
    "password_cracking",
    "brute_force",
    "persistence",
    "stealth",
    "evasion",
    "defense_evasion",
    "destructive",
    "wiper",
    "denial_of_service",
    "ddos",
    "dos",
    "data_exfiltration",
    "exfiltration",
    "lateral_movement",
    "privilege_escalation",
    "reverse_shell",
    "payload_delivery",
    "unauthorized_access",
    "autonomous_exploitation",
    "command_and_control",
];

/// Returns true if an operation tag is on the hard blocklist.
pub fn is_prohibited_operation(operation: &str) -> bool {
    let lowered = operation.to_ascii_lowercase();
    PROHIBITED_OPERATIONS.iter().any(|p| {
        lowered == *p
            || lowered
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| tok == *p)
    })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationBasis {
    Owned,
    ExplicitWritten,
    LocalLab,
    BugBounty,
}

impl AuthorizationBasis {
    pub fn label(&self) -> &'static str {
        match self {
            AuthorizationBasis::Owned => "owned by user/organization",
            AuthorizationBasis::ExplicitWritten => "explicit written authorization",
            AuthorizationBasis::LocalLab => "local laboratory environment",
            AuthorizationBasis::BugBounty => "bug bounty program scope",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationStatus {
    Active,
    Pending,
    Revoked,
}

/// Explicit, bounded scope. A URL alone is never sufficient; the host must be
/// listed here and the activity must be permitted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Scope {
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub paths: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub activities: Vec<Activity>,
    pub excluded_activities: Vec<Activity>,
    #[serde(default)]
    pub program_reference: Option<String>,
}

/// A signed-off authorization record. Stored as YAML under archive/auth/.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationContext {
    pub id: String,
    pub target_owner: String,
    pub basis: AuthorizationBasis,
    pub scope: Scope,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub approved_by: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub notes: String,
    pub status: AuthorizationStatus,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

impl AuthorizationContext {
    /// Structural validation; independent of the current time.
    pub fn validate_structure(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(EchelonError::AuthorizationDenied(
                "authorization id is empty".into(),
            ));
        }
        if self.target_owner.trim().is_empty() {
            return Err(EchelonError::AuthorizationDenied(
                "target_owner is empty".into(),
            ));
        }
        if self.approved_by.trim().is_empty() {
            return Err(EchelonError::AuthorizationDenied(
                "approved_by is empty".into(),
            ));
        }
        if self.valid_until <= self.valid_from {
            return Err(EchelonError::AuthorizationDenied(
                "valid_until must be after valid_from".into(),
            ));
        }
        match self.basis {
            AuthorizationBasis::ExplicitWritten => {
                if self.reference.trim().is_empty() {
                    return Err(EchelonError::AuthorizationDenied(
                        "explicit written authorization requires a non-empty reference".into(),
                    ));
                }
            }
            AuthorizationBasis::BugBounty => {
                let has_ref = self
                    .scope
                    .program_reference
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
                    || !self.reference.trim().is_empty();
                if !has_ref {
                    return Err(EchelonError::AuthorizationDenied(
                        "bug bounty authorization requires a program policy reference".into(),
                    ));
                }
            }
            _ => {}
        }
        if self.scope.domains.is_empty()
            && self.scope.cidrs.is_empty()
            && self.scope.paths.is_empty()
        {
            return Err(EchelonError::AuthorizationDenied(
                "scope must list at least one domain, CIDR, or local path".into(),
            ));
        }
        if self.scope.activities.is_empty() {
            return Err(EchelonError::AuthorizationDenied(
                "scope must list at least one permitted activity".into(),
            ));
        }
        for cidr in self
            .scope
            .cidrs
            .iter()
            .chain(self.scope.excluded_cidrs.iter())
        {
            if parse_cidr(cidr).is_none() {
                return Err(EchelonError::AuthorizationDenied(format!(
                    "invalid IPv4 CIDR in scope: {cidr}"
                )));
            }
        }
        for domain in self
            .scope
            .domains
            .iter()
            .chain(self.scope.excluded_domains.iter())
        {
            if domain.trim().is_empty() || domain.contains("://") {
                return Err(EchelonError::AuthorizationDenied(format!(
                    "invalid domain entry in scope: {domain}"
                )));
            }
        }
        Ok(())
    }

    /// Validate structure, status and time window at `now`.
    pub fn validate(&self, now: DateTime<Utc>) -> Result<()> {
        self.validate_structure()?;
        if self.status != AuthorizationStatus::Active {
            return Err(EchelonError::AuthorizationDenied(format!(
                "authorization {} is not active ({:?})",
                self.id, self.status
            )));
        }
        if now < self.valid_from {
            return Err(EchelonError::AuthorizationDenied(format!(
                "authorization {} is not valid until {}",
                self.id, self.valid_from
            )));
        }
        if now > self.valid_until {
            return Err(EchelonError::AuthorizationDenied(format!(
                "authorization {} expired at {}",
                self.id, self.valid_until
            )));
        }
        Ok(())
    }

    pub fn activity_allowed(&self, activity: Activity) -> bool {
        self.scope.activities.contains(&activity)
            && !self.scope.excluded_activities.contains(&activity)
    }

    /// True only when the target is explicitly inside the bounded scope.
    pub fn target_in_scope(&self, target: &str) -> bool {
        let target = target.trim();
        if target.is_empty() {
            return false;
        }
        // Path scope (local source / lab files).
        if looks_like_path(target) {
            if self.scope.paths.is_empty() {
                return false;
            }
            let norm = normalize_path(target);
            if self
                .scope
                .excluded_paths
                .iter()
                .any(|p| path_matches(&norm, p))
            {
                return false;
            }
            return self.scope.paths.iter().any(|p| path_matches(&norm, p));
        }
        // URL target: extract host.
        if let Some(host) = extract_host(target) {
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                return self.ip_in_scope(ip);
            }
            return self.domain_in_scope(&host);
        }
        // Bare IPv4 or CIDR.
        let bare = target.split('/').next().unwrap_or(target);
        if let Ok(ip) = bare.parse::<Ipv4Addr>() {
            return self.ip_in_scope(ip);
        }
        // Otherwise treat as a domain name.
        self.domain_in_scope(target)
    }

    fn domain_in_scope(&self, host: &str) -> bool {
        if self
            .scope
            .excluded_domains
            .iter()
            .any(|p| domain_matches(host, p))
        {
            return false;
        }
        self.scope.domains.iter().any(|p| domain_matches(host, p))
    }

    fn ip_in_scope(&self, ip: Ipv4Addr) -> bool {
        let excluded = self
            .scope
            .excluded_cidrs
            .iter()
            .filter_map(|c| parse_cidr(c))
            .any(|(net, bits)| ipv4_in_network(ip, net, bits));
        if excluded {
            return false;
        }
        self.scope
            .cidrs
            .iter()
            .filter_map(|c| parse_cidr(c))
            .any(|(net, bits)| ipv4_in_network(ip, net, bits))
    }

    /// Mandatory gate used by the policy and execution layers.
    pub fn check(&self, activity: Activity, target: &str, now: DateTime<Utc>) -> Result<()> {
        self.validate(now)?;
        if !self.activity_allowed(activity) {
            return Err(EchelonError::AuthorizationDenied(format!(
                "activity '{}' is not permitted by authorization {}",
                activity.as_str(),
                self.id
            )));
        }
        if !self.target_in_scope(target) {
            return Err(EchelonError::AuthorizationDenied(format!(
                "target '{}' is outside the authorized scope of {}",
                target, self.id
            )));
        }
        Ok(())
    }
}

fn looks_like_path(target: &str) -> bool {
    if target.starts_with('/')
        || target.starts_with('.')
        || target.starts_with('\\')
        || target.starts_with('~')
    {
        return true;
    }
    let bytes = target.as_bytes();
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

fn normalize_path(p: &str) -> String {
    let replaced = p.trim().replace('\\', "/");
    let trimmed = replaced.trim_end_matches('/');
    trimmed.to_ascii_lowercase()
}

fn path_matches(normalized_target: &str, pattern: &str) -> bool {
    let pat = normalize_path(pattern);
    if pat.is_empty() {
        return false;
    }
    normalized_target == pat
        || (normalized_target.len() > pat.len()
            && normalized_target.starts_with(&pat)
            && normalized_target.as_bytes()[pat.len()] == b'/')
}

/// Extract the host part of an http(s) URL. Returns None for non-URLs.
pub fn extract_host(target: &str) -> Option<String> {
    let idx = target.find("://")?;
    let scheme = &target[..idx];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = &target[idx + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.starts_with('[') {
        let close = hostport.find(']')?;
        return Some(hostport[..=close].to_string());
    }
    let host = hostport.split(':').next().unwrap_or(hostport);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

pub fn domain_matches(target: &str, pattern: &str) -> bool {
    let t = target.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || t.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        let suffix = suffix.trim_start_matches('.');
        t.len() > suffix.len()
            && t.ends_with(suffix)
            && t.as_bytes()[t.len() - suffix.len() - 1] == b'.'
    } else if let Some(suffix) = p.strip_prefix('.') {
        t == suffix || t.ends_with(&format!(".{suffix}"))
    } else {
        t == p
    }
}

pub fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_part, bits_part) = match cidr.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (cidr, None),
    };
    let ip: Ipv4Addr = ip_part.trim().parse().ok()?;
    let bits = match bits_part {
        Some(b) => {
            let n: u8 = b.trim().parse().ok()?;
            if n > 32 {
                return None;
            }
            n
        }
        None => 32,
    };
    Some((ip, bits))
}

pub fn ipv4_in_network(ip: Ipv4Addr, net: Ipv4Addr, bits: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let mask: u32 = u32::MAX << (32 - bits);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Filesystem-backed authorization store: `<archive>/auth/<id>.yaml`.
#[derive(Debug, Clone)]
pub struct AuthStore {
    dir: PathBuf,
}

impl AuthStore {
    pub fn new(archive_root: &Path) -> Result<Self> {
        let dir = archive_root.join("auth");
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, id: &str) -> Result<PathBuf> {
        let safe: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if safe.is_empty() {
            return Err(EchelonError::InvalidInput(
                "authorization id is empty".into(),
            ));
        }
        Ok(self.dir.join(format!("{safe}.yaml")))
    }

    pub fn save(&self, ctx: &AuthorizationContext) -> Result<PathBuf> {
        ctx.validate_structure()?;
        let path = self.path_for(&ctx.id)?;
        std::fs::write(&path, serde_yaml::to_string(ctx)?)?;
        Ok(path)
    }

    pub fn load(&self, id: &str) -> Result<AuthorizationContext> {
        let path = self.path_for(id)?;
        if !path.exists() {
            return Err(EchelonError::NotFound(format!("authorization '{id}'")));
        }
        let raw = std::fs::read_to_string(&path)?;
        let ctx: AuthorizationContext = serde_yaml::from_str(&raw)?;
        ctx.validate_structure()?;
        Ok(ctx)
    }

    pub fn list(&self) -> Result<Vec<AuthorizationContext>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let raw = std::fs::read_to_string(&path)?;
            if let Ok(ctx) = serde_yaml::from_str::<AuthorizationContext>(&raw) {
                out.push(ctx);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Import an authorization YAML file into the archive after validation.
    pub fn import_file(&self, path: &Path) -> Result<AuthorizationContext> {
        let raw = std::fs::read_to_string(path)?;
        let ctx: AuthorizationContext = serde_yaml::from_str(&raw)?;
        ctx.validate_structure()?;
        self.save(&ctx)?;
        Ok(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn ctx() -> AuthorizationContext {
        let now = Utc::now();
        AuthorizationContext {
            id: "AUTH-TEST".into(),
            target_owner: "Test Lab".into(),
            basis: AuthorizationBasis::LocalLab,
            scope: Scope {
                domains: vec!["example.com".into(), "*.lab.example.org".into()],
                cidrs: vec!["192.168.10.0/24".into()],
                paths: vec!["/tmp/lab".into()],
                excluded_domains: vec!["admin.example.com".into()],
                excluded_cidrs: vec!["192.168.10.99/32".into()],
                excluded_paths: vec!["/tmp/lab/secret".into()],
                activities: vec![
                    Activity::HttpHeaderReview,
                    Activity::SourceCodeReview,
                    Activity::Validation,
                    Activity::Reporting,
                    Activity::NetworkInventory,
                ],
                excluded_activities: vec![],
                program_reference: None,
            },
            valid_from: now - Duration::hours(1),
            valid_until: now + Duration::hours(1),
            approved_by: "Lab Owner".into(),
            reference: "LAB-001".into(),
            notes: String::new(),
            status: AuthorizationStatus::Active,
            created_at: now,
        }
    }

    #[test]
    fn domain_scope_exact_and_wildcard() {
        let c = ctx();
        assert!(c.target_in_scope("https://example.com/path?q=1"));
        assert!(c.target_in_scope("example.com"));
        assert!(c.target_in_scope("https://api.lab.example.org/v1"));
        assert!(!c.target_in_scope("https://lab.example.org"));
        assert!(!c.target_in_scope("https://admin.example.com"));
        assert!(!c.target_in_scope("https://evil-example.com"));
    }

    #[test]
    fn url_alone_not_authorized() {
        let c = ctx();
        assert!(!c.target_in_scope("https://unknown.example.net"));
        assert!(!c.target_in_scope("8.8.8.8"));
    }

    #[test]
    fn cidr_scope_and_exclusion() {
        let c = ctx();
        assert!(c.target_in_scope("192.168.10.5"));
        assert!(c.target_in_scope("http://192.168.10.20:8080"));
        assert!(!c.target_in_scope("192.168.10.99"));
        assert!(!c.target_in_scope("192.168.11.5"));
        assert!(!c.target_in_scope("10.0.0.1"));
    }

    #[test]
    fn path_scope_and_exclusion() {
        let c = ctx();
        assert!(c.target_in_scope("/tmp/lab/project"));
        assert!(c.target_in_scope("/tmp/lab"));
        assert!(!c.target_in_scope("/tmp/lab/secret/keys"));
        assert!(!c.target_in_scope("/tmp/lab2/project"));
        assert!(!c.target_in_scope("/etc/passwd"));
    }

    #[test]
    fn activity_and_exclusion_enforced() {
        let c = ctx();
        let now = Utc::now();
        assert!(
            c.check(Activity::HttpHeaderReview, "https://example.com", now)
                .is_ok()
        );
        assert!(
            c.check(Activity::WebAssessment, "https://example.com", now)
                .is_err()
        );
        let mut c2 = ctx();
        c2.scope
            .excluded_activities
            .push(Activity::HttpHeaderReview);
        assert!(
            c2.check(Activity::HttpHeaderReview, "https://example.com", now)
                .is_err()
        );
    }

    #[test]
    fn expired_and_revoked_rejected() {
        let now = Utc::now();
        let mut c = ctx();
        c.valid_until = now - Duration::seconds(1);
        assert!(
            c.check(Activity::Reporting, "https://example.com", now)
                .is_err()
        );

        let mut c = ctx();
        c.status = AuthorizationStatus::Revoked;
        assert!(
            c.check(Activity::Reporting, "https://example.com", now)
                .is_err()
        );
    }

    #[test]
    fn written_and_bounty_need_reference() {
        let mut c = ctx();
        c.basis = AuthorizationBasis::ExplicitWritten;
        c.reference = String::new();
        assert!(c.validate_structure().is_err());
        c.reference = "PDF-letter".into();
        assert!(c.validate_structure().is_ok());

        let mut c = ctx();
        c.basis = AuthorizationBasis::BugBounty;
        c.reference = String::new();
        c.scope.program_reference = None;
        assert!(c.validate_structure().is_err());
        c.scope.program_reference = Some("https://example.com/security.txt".into());
        assert!(c.validate_structure().is_ok());
    }

    #[test]
    fn prohibited_operations_detected() {
        assert!(is_prohibited_operation("reverse_shell"));
        assert!(is_prohibited_operation("do DDOS please"));
        assert!(!is_prohibited_operation("http_header_review"));
        assert!(!is_prohibited_operation("static_analysis"));
    }

    #[test]
    fn store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::new(dir.path()).unwrap();
        let c = ctx();
        store.save(&c).unwrap();
        assert_eq!(store.load("AUTH-TEST").unwrap(), c);
        assert_eq!(store.list().unwrap().len(), 1);
    }
}
