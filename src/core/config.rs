use crate::error::{EchelonError, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Top-level configuration. Defaults are deliberately restrictive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub platform: String,
    pub enabled_agents: Vec<String>,
    pub tools: ToolsConfig,
    pub storage: StorageConfig,
    pub research: ResearchConfig,
    pub permissions: PermissionsConfig,
    pub logging: LoggingConfig,
    pub data_retention: RetentionConfig,
    pub assessment: AssessmentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsConfig {
    pub enabled: Vec<String>,
    pub default_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub root: String,
    pub archive_jobs: bool,
    pub keep_evidence: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ResearchConfig {
    pub depth: String,
    pub max_results: usize,
    pub offline_only: bool,
    pub allowed_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PermissionsConfig {
    /// Human approval is mandatory for tool execution and cannot be disabled.
    pub require_human_approval: bool,
    /// Active testing (packets sent to a target) is off by default.
    pub allow_active_testing: bool,
    /// Echelon never installs software automatically.
    pub allow_auto_install: bool,
    /// Maximum runtime for a single external tool invocation.
    pub max_tool_runtime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub audit_log: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub days: u64,
    pub redact_secrets: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AssessmentConfig {
    pub max_concurrency: usize,
    pub max_tasks: usize,
    pub default_report_kind: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            platform: "universal".into(),
            enabled_agents: vec![
                "research".into(),
                "web".into(),
                "api".into(),
                "network".into(),
                "source_code".into(),
                "infrastructure".into(),
                "evidence".into(),
                "validator".into(),
                "risk".into(),
                "reporting".into(),
            ],
            tools: ToolsConfig::default(),
            storage: StorageConfig::default(),
            research: ResearchConfig::default(),
            permissions: PermissionsConfig::default(),
            logging: LoggingConfig::default(),
            data_retention: RetentionConfig::default(),
            assessment: AssessmentConfig::default(),
        }
    }
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            enabled: vec![
                "nmap".into(),
                "nuclei".into(),
                "zap".into(),
                "semgrep".into(),
                "trivy".into(),
                "gitleaks".into(),
            ],
            default_timeout_secs: 120,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            root: "archive".into(),
            archive_jobs: true,
            keep_evidence: true,
        }
    }
}

impl Default for ResearchConfig {
    fn default() -> Self {
        Self {
            depth: "standard".into(),
            max_results: 20,
            offline_only: true,
            allowed_sources: vec![
                "nvd.nist.gov".into(),
                "cve.org".into(),
                "cwe.mitre.org".into(),
                "owasp.org".into(),
                "attack.mitre.org".into(),
            ],
        }
    }
}

impl Default for PermissionsConfig {
    fn default() -> Self {
        Self {
            require_human_approval: true,
            allow_active_testing: false,
            allow_auto_install: false,
            max_tool_runtime_secs: 120,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            audit_log: "audit.jsonl".into(),
        }
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            days: 90,
            redact_secrets: true,
        }
    }
}

impl Default for AssessmentConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 2,
            max_tasks: 64,
            default_report_kind: "technical".into(),
        }
    }
}

impl Config {
    /// Validate that security-critical invariants hold. Never silently weaken them.
    pub fn validate(&self) -> Result<()> {
        if !self.permissions.require_human_approval {
            return Err(EchelonError::InvalidConfig(
                "permissions.require_human_approval must remain true".into(),
            ));
        }
        if self.permissions.allow_auto_install {
            return Err(EchelonError::InvalidConfig(
                "permissions.allow_auto_install must remain false; Echelon never installs software"
                    .into(),
            ));
        }
        if self.permissions.max_tool_runtime_secs == 0
            || self.permissions.max_tool_runtime_secs > 3600
        {
            return Err(EchelonError::InvalidConfig(
                "permissions.max_tool_runtime_secs must be between 1 and 3600".into(),
            ));
        }
        if self.storage.root.trim().is_empty() {
            return Err(EchelonError::InvalidConfig(
                "storage.root must not be empty".into(),
            ));
        }
        if self.assessment.max_tasks == 0 || self.assessment.max_concurrency == 0 {
            return Err(EchelonError::InvalidConfig(
                "assessment.max_tasks and max_concurrency must be > 0".into(),
            ));
        }
        if !self.assessment.default_report_kind.is_empty()
            && !["simple", "technical", "bounty", "enterprise", "research"]
                .contains(&self.assessment.default_report_kind.as_str())
        {
            return Err(EchelonError::InvalidConfig(format!(
                "unknown default_report_kind: {}",
                self.assessment.default_report_kind
            )));
        }
        Ok(())
    }

    /// Load configuration from YAML. Missing file yields defaults.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            let cfg = Config::default();
            cfg.validate()?;
            return Ok(cfg);
        }
        let raw = std::fs::read_to_string(path)?;
        let cfg: Config = serde_yaml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, serde_yaml::to_string(self)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let c = Config::default();
        assert!(c.validate().is_ok());
        assert!(c.permissions.require_human_approval);
        assert!(!c.permissions.allow_active_testing);
        assert!(!c.permissions.allow_auto_install);
        assert!(c.research.offline_only);
    }

    #[test]
    fn rejects_weakened_permissions() {
        let mut c = Config::default();
        c.permissions.require_human_approval = false;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.permissions.allow_auto_install = true;
        assert!(c.validate().is_err());
    }

    #[test]
    fn yaml_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("echelon.yaml");
        let cfg = Config::default();
        cfg.save(&path).unwrap();
        let loaded = Config::load_or_default(&path).unwrap();
        assert_eq!(cfg, loaded);
    }

    #[test]
    fn unknown_fields_rejected() {
        let yaml = "platform: universal\nunknown_key: 1\n";
        assert!(serde_yaml::from_str::<Config>(yaml).is_err());
    }
}
