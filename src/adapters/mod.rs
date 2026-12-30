//! Platform adapters and skill packs.
//!
//! Honesty rule: a platform is listed as runtime-verified only when its
//! executable behavior has actually been exercised by this project's tests.
//! Everything else is a portable Markdown/YAML skill export — not a native
//! integration and not a compatibility claim.

use crate::error::{EchelonError, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationMode {
    /// First-party compiled CLI; no AI host involved.
    NativeCli,
    /// Native host configuration: agents/commands/skills in the host's own format.
    NativeAgent,
    /// Adapter package installed into the host's documented skill/instruction locations.
    AdapterPackage,
    /// Portable Markdown/YAML pack exported for manual placement.
    SkillExport,
    /// Guidance only; the host cannot load local files or execute local binaries.
    ManualSetup,
}

impl IntegrationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            IntegrationMode::NativeCli => "native_cli",
            IntegrationMode::NativeAgent => "native_agent",
            IntegrationMode::AdapterPackage => "adapter_package",
            IntegrationMode::SkillExport => "skill_export",
            IntegrationMode::ManualSetup => "manual_setup",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformProfile {
    pub id: String,
    pub name: String,
    pub integration_mode: IntegrationMode,
    /// True only when the runtime integration was verified by real execution.
    pub runtime_verified: bool,
    pub runtime_note: String,
    pub export_hint: String,
}

pub fn platforms() -> Vec<PlatformProfile> {
    vec![
        PlatformProfile {
            id: "echelon-cli".into(),
            name: "Echelon CLI (local terminal)".into(),
            integration_mode: IntegrationMode::NativeCli,
            runtime_verified: true,
            runtime_note: "Verified by the project's own test suite and CLI runs in a local terminal on Windows (Rust toolchain). No external AI host is required.".into(),
            export_hint: "Run `echelon` directly; the skill pack documents each specialist.".into(),
        },
        PlatformProfile {
            id: "openbot".into(),
            name: "OpenBot".into(),
            integration_mode: IntegrationMode::AdapterPackage,
            runtime_verified: false,
            runtime_note: "Adapter package: five echelon-* home skills installed in %USERPROFILE%\\.agents\\skills (OpenBot 0.95.0 home-skill location) and validated against OpenBot's frontmatter rules; an agent instruction file is provided for an OpenBot agent. Discovery inside a live OpenBot session was not observed (OpenBot automation/local scripts were not enabled), so runtime loading is NOT VERIFIED.".into(),
            export_hint: "Run integrations\\openbot\\install.ps1 (optionally with -AgentDir for a dedicated OpenBot agent); see integrations/openbot/README.md.".into(),
        },
        PlatformProfile {
            id: "opencode".into(),
            name: "OpenCode".into(),
            integration_mode: IntegrationMode::NativeAgent,
            runtime_verified: false,
            runtime_note: "Project adapter (.opencode/agents, .opencode/commands, .opencode/skills). OpenCode v2.0.26 discovery/loading was verified on Windows: `opencode debug agents` lists the echelon primary agent and three echelon-* subagents with parsed permission rules, and the five echelon-* skills are listed. A full model turn (running /start and invoking the CLI through the agent) was not executed, so end-to-end runtime is NOT VERIFIED.".into(),
            export_hint: "Run integrations\\opencode\\install.ps1 to copy agents/commands/skills into the project's .opencode directory; see integrations/opencode/README.md.".into(),
        },
        PlatformProfile {
            id: "claude-code".into(),
            name: "Claude Code".into(),
            integration_mode: IntegrationMode::SkillExport,
            runtime_verified: false,
            runtime_note: "Skill pack export only. Native Claude Code agent/skill runtime was not executed here; compatibility is not verified.".into(),
            export_hint: "Export the pack and review it before importing into a Claude Code skills directory (manual setup).".into(),
        },
        PlatformProfile {
            id: "chatgpt".into(),
            name: "ChatGPT".into(),
            integration_mode: IntegrationMode::ManualSetup,
            runtime_verified: false,
            runtime_note: "Manual setup only. ChatGPT is a conversational host and does not execute local binaries; use the pack as guidance and run the CLI locally.".into(),
            export_hint: "Keep the pack as reference material; run `echelon` from a local terminal for any real assessment.".into(),
        },
        PlatformProfile {
            id: "antigravity".into(),
            name: "Antigravity".into(),
            integration_mode: IntegrationMode::SkillExport,
            runtime_verified: false,
            runtime_note: "Skill pack export only. Native Antigravity runtime behavior was not executed or verified here.".into(),
            export_hint: "Export the pack and adapt paths/instructions to your workspace manually.".into(),
        },
        PlatformProfile {
            id: "generic".into(),
            name: "Generic Markdown agent".into(),
            integration_mode: IntegrationMode::SkillExport,
            runtime_verified: false,
            runtime_note: "Portable skill pack export; host runtime not verified.".into(),
            export_hint: "Provide integrations/skills/*/SKILL.md and integrations/manifest.yaml to your agent runner, or export skills/manifest.yaml + skills/*.md with `echelon skills export`.".into(),
        },
    ]
}

pub fn find_platform(id: &str) -> Option<PlatformProfile> {
    let wanted = id.trim().to_ascii_lowercase();
    platforms().into_iter().find(|p| p.id == wanted)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportResult {
    pub platform: String,
    pub integration_mode: String,
    pub runtime_verified: bool,
    pub runtime_note: String,
    pub out_dir: String,
    pub files: Vec<String>,
}

/// Export the Markdown/YAML skill pack for a platform. Never modifies the
/// platform itself, never installs anything, and never claims verified runtime.
pub fn export_skill_pack(
    skills_dir: &Path,
    out_dir: &Path,
    platform_id: &str,
) -> Result<ExportResult> {
    let profile = find_platform(platform_id)
        .ok_or_else(|| EchelonError::InvalidInput(format!("unknown platform '{platform_id}'")))?;
    if !skills_dir.is_dir() {
        return Err(EchelonError::NotFound(format!(
            "skills directory '{}'",
            skills_dir.display()
        )));
    }
    std::fs::create_dir_all(out_dir)?;
    let mut files = Vec::new();
    for entry in std::fs::read_dir(skills_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let allowed = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("md") | Some("yaml") | Some("yml")
        );
        if !allowed {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| EchelonError::InvalidInput("non-UTF8 skill filename".into()))?;
        std::fs::copy(&path, out_dir.join(name))?;
        files.push(name.to_string());
    }
    if files.is_empty() {
        return Err(EchelonError::InvalidInput(format!(
            "no skill files (*.md, *.yaml) found in '{}'",
            skills_dir.display()
        )));
    }
    files.sort();
    let readme = format!(
        "# ECHELON SECURITY skill pack — {name}\n\n\
         - Platform id: `{id}`\n\
         - Integration mode: `{mode}`\n\
         - Runtime verified: `{verified}`\n\
         - Note: {note}\n\
         - Suggested use: {hint}\n\n\
         ## Boundary\n\n\
         Skills are instructions for planning and reporting. Enforcement lives in the compiled \
         `echelon` binary (authorization, policy, execution records, audit hash chain). An agent \
         host must never be treated as the security boundary.\n",
        name = profile.name,
        id = profile.id,
        mode = profile.integration_mode.as_str(),
        verified = profile.runtime_verified,
        note = profile.runtime_note,
        hint = profile.export_hint,
    );
    std::fs::write(out_dir.join("ECHELON-EXPORT.md"), &readme)?;
    files.push("ECHELON-EXPORT.md".into());
    Ok(ExportResult {
        platform: profile.id,
        integration_mode: profile.integration_mode.as_str().to_string(),
        runtime_verified: profile.runtime_verified,
        runtime_note: profile.runtime_note,
        out_dir: out_dir.to_string_lossy().to_string(),
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cli_is_marked_runtime_verified() {
        let all = platforms();
        let verified: Vec<_> = all.iter().filter(|p| p.runtime_verified).collect();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].id, "echelon-cli");
        for p in all.iter().filter(|p| p.id != "echelon-cli") {
            assert!(
                !p.runtime_verified,
                "{} must not claim runtime verification",
                p.id
            );
        }
        // Integration modes are classified per platform, not rubber-stamped.
        let by_id = |id: &str| find_platform(id).unwrap();
        assert_eq!(
            by_id("openbot").integration_mode,
            IntegrationMode::AdapterPackage
        );
        assert_eq!(
            by_id("opencode").integration_mode,
            IntegrationMode::NativeAgent
        );
        assert_eq!(
            by_id("claude-code").integration_mode,
            IntegrationMode::SkillExport
        );
        assert_eq!(
            by_id("chatgpt").integration_mode,
            IntegrationMode::ManualSetup
        );
    }

    #[test]
    fn export_writes_pack_with_honest_metadata() {
        let skills = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(skills.path().join("web.md"), "# web skill").unwrap();
        std::fs::write(skills.path().join("manifest.yaml"), "skills: []").unwrap();
        std::fs::write(skills.path().join("ignored.txt"), "nope").unwrap();
        let res = export_skill_pack(skills.path(), out.path(), "opencode").unwrap();
        assert!(!res.runtime_verified);
        assert!(res.files.contains(&"web.md".to_string()));
        assert!(res.files.contains(&"manifest.yaml".to_string()));
        assert!(res.files.contains(&"ECHELON-EXPORT.md".to_string()));
        assert!(!res.files.contains(&"ignored.txt".to_string()));
        let readme = std::fs::read_to_string(out.path().join("ECHELON-EXPORT.md")).unwrap();
        assert!(readme.contains("Runtime verified: `false`"));
        assert!(export_skill_pack(skills.path(), out.path(), "unknown-host").is_err());
    }
}
