//! Modular, independently testable adapters for legitimate defensive tools.
//!
//! Design rules:
//! - Adapters only build fixed, non-destructive command lines (never a shell).
//! - Target handling rejects leading "-" so a target cannot become a flag.
//! - Parsers are pure functions tested against fixtures; no tool is required
//!   to run the test suite.
//! - Tool availability is detected, never fabricated.

use crate::core::authorization::Activity;
use crate::core::validation::EvidenceKind;
use crate::error::{EchelonError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

pub mod gitleaks;
pub mod nmap;
pub mod nuclei;
pub mod semgrep;
pub mod trivy;
pub mod zap;

/// Tool-agnostic finding produced by a scanner or by an internal analyzer.
/// A RawFinding is never a confirmed vulnerability by itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RawFinding {
    pub tool: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub asset: String,
    #[serde(default)]
    pub location: Option<String>,
    /// Scanner-provided label. Treated as untrusted metadata for risk scoring.
    #[serde(default)]
    pub severity_label: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub informational: bool,
    #[serde(default = "default_evidence_kind")]
    pub evidence_kind: EvidenceKind,
    /// Optional independent verification evidence (e.g. analyzer observation).
    #[serde(default)]
    pub supporting_evidence: Vec<crate::core::validation::Evidence>,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub raw: serde_json::Value,
}

fn default_evidence_kind() -> EvidenceKind {
    EvidenceKind::ToolOutput
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolDetection {
    pub tool: String,
    pub binary: String,
    pub installed: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

impl ToolDetection {
    pub fn summary(&self) -> String {
        if self.installed {
            format!(
                "{}: installed at {} (version: {})",
                self.tool,
                self.path.clone().unwrap_or_else(|| "unknown".into()),
                self.version.clone().unwrap_or_else(|| "unknown".into())
            )
        } else {
            format!(
                "{}: not installed (binary '{}' not found in PATH)",
                self.tool, self.binary
            )
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ToolOptions {
    pub timeout_secs: Option<u64>,
}

/// Contract implemented by every tool integration.
pub trait ToolAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn binary(&self) -> &'static str;
    fn version_args(&self) -> Vec<&'static str>;
    /// The single activity this adapter performs when executed.
    fn activity(&self) -> Activity;
    /// Build the exact argument vector (argv[0] = binary).
    fn build_command(&self, target: &str) -> Result<Vec<String>>;
    /// Parse tool output into raw findings. Must be pure and tolerant.
    fn parse_output(&self, output: &str) -> Vec<RawFinding>;

    fn detect(&self) -> ToolDetection {
        detect_tool(self.id(), self.binary(), &self.version_args())
    }
}

/// Shared argument safety check for targets passed to external tools.
pub fn validate_target_arg(target: &str) -> Result<()> {
    if target.trim().is_empty() {
        return Err(EchelonError::InvalidInput("target is empty".into()));
    }
    if target.starts_with('-') {
        return Err(EchelonError::InvalidInput(
            "target must not start with '-' (argument injection guard)".into(),
        ));
    }
    if target.chars().any(|c| c.is_control()) {
        return Err(EchelonError::InvalidInput(
            "target contains control characters".into(),
        ));
    }
    Ok(())
}

/// All built-in adapters.
pub fn default_adapters() -> Vec<Box<dyn ToolAdapter>> {
    vec![
        Box::new(nmap::NmapAdapter),
        Box::new(nuclei::NucleiAdapter),
        Box::new(zap::ZapAdapter),
        Box::new(semgrep::SemgrepAdapter),
        Box::new(trivy::TrivyAdapter),
        Box::new(gitleaks::GitleaksAdapter),
    ]
}

pub fn find_adapter(id: &str) -> Option<Box<dyn ToolAdapter>> {
    default_adapters()
        .into_iter()
        .find(|a| a.id() == id.to_ascii_lowercase())
}

/// Locate a binary on PATH without executing a shell.
pub fn which_binary(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let mut candidates: Vec<String> = vec![binary.to_string()];
    if cfg!(windows) && !binary.to_ascii_lowercase().ends_with(".exe") {
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into());
        for ext in exts.split(';').filter(|s| !s.trim().is_empty()) {
            candidates.push(format!("{binary}{}", ext.to_ascii_lowercase()));
            candidates.push(format!("{binary}{ext}"));
        }
    }
    for dir in std::env::split_paths(&path_var) {
        for cand in &candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Detect a tool: presence on PATH and its version string (best effort).
pub fn detect_tool(tool_id: &str, binary: &str, version_args: &[&str]) -> ToolDetection {
    let found = which_binary(binary);
    match found {
        None => ToolDetection {
            tool: tool_id.into(),
            binary: binary.into(),
            installed: false,
            path: None,
            version: None,
        },
        Some(path) => {
            let version = read_version(&path, version_args);
            ToolDetection {
                tool: tool_id.into(),
                binary: binary.into(),
                installed: true,
                path: Some(path.to_string_lossy().to_string()),
                version,
            }
        }
    }
}

fn read_version(path: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(path).args(args).output().ok()?;
    let combined = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).to_string()
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    let first = combined
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())?
        .to_string();
    if first.len() > 160 {
        Some(format!("{}…", &first[..160]))
    } else {
        Some(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_binary_is_not_reported_installed() {
        let d = detect_tool(
            "definitely-not-real",
            "echelon-definitely-not-real-binary-xyz",
            &["--version"],
        );
        assert!(!d.installed);
        assert!(d.path.is_none());
        assert!(d.summary().contains("not installed"));
    }

    #[test]
    fn target_argument_guard() {
        assert!(validate_target_arg("example.com").is_ok());
        assert!(validate_target_arg("https://example.com").is_ok());
        assert!(validate_target_arg("-oN").is_err());
        assert!(validate_target_arg("").is_err());
        assert!(validate_target_arg("a\nb").is_err());
    }
}
