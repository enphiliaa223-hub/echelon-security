use crate::core::audit::AuditLog;
use crate::core::authorization::{Activity, AuthorizationContext};
use crate::core::config::Config;
use crate::core::policy::PolicyEngine;
use crate::error::{EchelonError, Result};
use crate::integrations::{RawFinding, ToolAdapter};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEnvironment {
    LocalTerminal,
    ConversationalOnly,
    AiControlledTerminal,
    PlatformToolEnv,
    ExternalIntegration,
}

impl ExecutionEnvironment {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecutionEnvironment::LocalTerminal => "local_terminal",
            ExecutionEnvironment::ConversationalOnly => "conversational_only",
            ExecutionEnvironment::AiControlledTerminal => "ai_controlled_terminal",
            ExecutionEnvironment::PlatformToolEnv => "platform_tool_env",
            ExecutionEnvironment::ExternalIntegration => "external_integration",
        }
    }

    /// The CLI runs in a local terminal. Other environments are recorded when
    /// the framework is driven from those hosts.
    pub fn detect() -> Self {
        ExecutionEnvironment::LocalTerminal
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionResult {
    Success,
    Failed,
    Unavailable,
    Denied,
    Skipped,
}

impl ExecutionResult {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecutionResult::Success => "success",
            ExecutionResult::Failed => "failed",
            ExecutionResult::Unavailable => "unavailable",
            ExecutionResult::Denied => "denied",
            ExecutionResult::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    Allowed,
    Denied,
}

impl PermissionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PermissionStatus::Allowed => "allowed",
            PermissionStatus::Denied => "denied",
        }
    }
}

/// Every attempted tool invocation gets one of these records, including
/// denied and unavailable ones. Nothing is ever reported as executed falsely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionRecord {
    pub id: String,
    pub operation: String,
    pub requested_command: Option<Vec<String>>,
    pub actual_command: Option<Vec<String>>,
    pub environment: ExecutionEnvironment,
    pub permission_status: PermissionStatus,
    pub tool: Option<String>,
    pub result: ExecutionResult,
    pub error: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub parsed_findings: Vec<RawFinding>,
}

#[derive(Debug, Clone)]
pub struct ExecutionEngine {
    pub environment: ExecutionEnvironment,
}

impl Default for ExecutionEngine {
    fn default() -> Self {
        Self {
            environment: ExecutionEnvironment::detect(),
        }
    }
}

impl ExecutionEngine {
    pub fn new(environment: ExecutionEnvironment) -> Self {
        Self { environment }
    }

    /// Policy-gated tool execution. Returns an execution record for every
    /// outcome; errors are reserved for infrastructure failures (e.g. audit I/O).
    pub fn run_tool(
        &self,
        adapter: &dyn ToolAdapter,
        activity: Activity,
        target: &str,
        auth: &AuthorizationContext,
        config: &Config,
        human_approved: bool,
        audit: &mut AuditLog,
    ) -> Result<ExecutionRecord> {
        let now = Utc::now();
        let record_id = format!("EXEC-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let operation = format!("{}:{}", adapter.id(), activity.as_str());

        let policy = PolicyEngine.check_assessment(
            config,
            auth,
            activity,
            target,
            true,
            human_approved,
            now,
        );
        if let Err(denied) = policy {
            let record = ExecutionRecord {
                id: record_id.clone(),
                operation,
                requested_command: None,
                actual_command: None,
                environment: self.environment,
                permission_status: PermissionStatus::Denied,
                tool: Some(adapter.id().to_string()),
                result: ExecutionResult::Denied,
                error: Some(denied.to_string()),
                timestamp: now,
                exit_code: None,
                parsed_findings: vec![],
            };
            audit.append(
                "execution-engine",
                "tool_execution_denied",
                Some(target),
                json!({
                    "record_id": record_id,
                    "tool": adapter.id(),
                    "activity": activity.as_str(),
                    "reason": record.error,
                }),
            )?;
            return Ok(record);
        }

        let detection = adapter.detect();
        if !detection.installed {
            let record = ExecutionRecord {
                id: record_id.clone(),
                operation,
                requested_command: None,
                actual_command: None,
                environment: self.environment,
                permission_status: PermissionStatus::Allowed,
                tool: Some(adapter.id().to_string()),
                result: ExecutionResult::Unavailable,
                error: Some(format!(
                    "tool '{}' (binary '{}') is not installed; nothing was executed",
                    adapter.id(),
                    adapter.binary()
                )),
                timestamp: now,
                exit_code: None,
                parsed_findings: vec![],
            };
            audit.append(
                "execution-engine",
                "tool_unavailable",
                Some(target),
                json!({
                    "record_id": record_id,
                    "tool": adapter.id(),
                    "activity": activity.as_str(),
                }),
            )?;
            return Ok(record);
        }

        let command = match adapter.build_command(target) {
            Ok(c) => c,
            Err(e) => {
                let record = ExecutionRecord {
                    id: record_id.clone(),
                    operation,
                    requested_command: None,
                    actual_command: None,
                    environment: self.environment,
                    permission_status: PermissionStatus::Allowed,
                    tool: Some(adapter.id().to_string()),
                    result: ExecutionResult::Failed,
                    error: Some(format!("failed to build command: {e}")),
                    timestamp: now,
                    exit_code: None,
                    parsed_findings: vec![],
                };
                audit.append(
                    "execution-engine",
                    "tool_execution_failed",
                    Some(target),
                    json!({"record_id": record_id, "tool": adapter.id(), "reason": record.error}),
                )?;
                return Ok(record);
            }
        };

        // Execute directly (no shell) so arguments cannot be interpreted.
        let timeout = Duration::from_secs(config.permissions.max_tool_runtime_secs);
        let spawned = Command::new(&command[0])
            .args(&command[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                let record = ExecutionRecord {
                    id: record_id.clone(),
                    operation,
                    requested_command: Some(command.clone()),
                    actual_command: None,
                    environment: self.environment,
                    permission_status: PermissionStatus::Allowed,
                    tool: Some(adapter.id().to_string()),
                    result: ExecutionResult::Failed,
                    error: Some(format!("failed to start process: {e}")),
                    timestamp: now,
                    exit_code: None,
                    parsed_findings: vec![],
                };
                audit.append(
                    "execution-engine",
                    "tool_execution_failed",
                    Some(target),
                    json!({"record_id": record_id, "tool": adapter.id(), "reason": record.error}),
                )?;
                return Ok(record);
            }
        };

        let started = Instant::now();
        let mut timed_out = false;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if started.elapsed() > timeout {
                        let _ = child.kill();
                        timed_out = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let record = ExecutionRecord {
                        id: record_id.clone(),
                        operation,
                        requested_command: Some(command.clone()),
                        actual_command: Some(command.clone()),
                        environment: self.environment,
                        permission_status: PermissionStatus::Allowed,
                        tool: Some(adapter.id().to_string()),
                        result: ExecutionResult::Failed,
                        error: Some(format!("wait failed: {e}")),
                        timestamp: now,
                        exit_code: None,
                        parsed_findings: vec![],
                    };
                    audit.append(
                        "execution-engine",
                        "tool_execution_failed",
                        Some(target),
                        json!({"record_id": record_id, "tool": adapter.id(), "reason": record.error}),
                    )?;
                    return Ok(record);
                }
            }
        }

        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let exit_code = output.status.code();
        let parsed_findings = adapter.parse_output(&stdout);
        let (result, error) = if timed_out {
            (
                ExecutionResult::Failed,
                Some(format!(
                    "tool exceeded timeout of {}s and was killed",
                    timeout.as_secs()
                )),
            )
        } else if output.status.success() {
            (ExecutionResult::Success, None)
        } else {
            let excerpt: String = stderr.chars().take(400).collect();
            (
                ExecutionResult::Failed,
                Some(format!("exit code {:?}: {}", exit_code, excerpt.trim())),
            )
        };

        let record = ExecutionRecord {
            id: record_id.clone(),
            operation,
            requested_command: Some(command.clone()),
            actual_command: Some(command.clone()),
            environment: self.environment,
            permission_status: PermissionStatus::Allowed,
            tool: Some(adapter.id().to_string()),
            result,
            error,
            timestamp: now,
            exit_code,
            parsed_findings,
        };
        audit.append(
            "execution-engine",
            "tool_executed",
            Some(target),
            json!({
                "record_id": record_id,
                "tool": adapter.id(),
                "activity": activity.as_str(),
                "command": command,
                "result": record.result.as_str(),
                "exit_code": exit_code,
                "findings_parsed": record.parsed_findings.len(),
            }),
        )?;
        Ok(record)
    }
}

/// Execution records may also be serialized for the assessment job history.
pub fn record_to_json(record: &ExecutionRecord) -> Result<serde_json::Value> {
    serde_json::to_value(record).map_err(EchelonError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::authorization::{AuthorizationBasis, AuthorizationStatus, Scope};
    use crate::integrations::nmap::NmapAdapter;
    use chrono::Duration;

    fn auth(activities: Vec<Activity>) -> AuthorizationContext {
        let now = Utc::now();
        AuthorizationContext {
            id: "AUTH-EXEC".into(),
            target_owner: "Lab".into(),
            basis: AuthorizationBasis::LocalLab,
            scope: Scope {
                domains: vec!["example.com".into()],
                cidrs: vec![],
                paths: vec!["/tmp/lab".into()],
                excluded_domains: vec![],
                excluded_cidrs: vec![],
                excluded_paths: vec![],
                activities,
                excluded_activities: vec![],
                program_reference: None,
            },
            valid_from: now - Duration::hours(1),
            valid_until: now + Duration::hours(1),
            approved_by: "Owner".into(),
            reference: "LAB".into(),
            notes: String::new(),
            status: AuthorizationStatus::Active,
            created_at: now,
        }
    }

    #[test]
    fn denied_execution_is_recorded_not_executed() {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = AuditLog::open(&dir.path().join("audit.jsonl")).unwrap();
        let cfg = Config::default();
        let a = auth(vec![Activity::NetworkInventory]);
        let engine = ExecutionEngine::default();
        let rec = engine
            .run_tool(
                &NmapAdapter,
                Activity::NetworkInventory,
                "https://not-in-scope.example",
                &a,
                &cfg,
                true,
                &mut audit,
            )
            .unwrap();
        assert_eq!(rec.result, ExecutionResult::Denied);
        assert_eq!(rec.permission_status, PermissionStatus::Denied);
        assert!(rec.actual_command.is_none());
        assert!(
            rec.error
                .as_deref()
                .unwrap()
                .contains("outside the authorized scope")
        );
        assert_eq!(
            audit.entries().last().unwrap().action,
            "tool_execution_denied"
        );
    }

    #[test]
    fn unavailable_tool_is_reported_honestly() {
        struct FakeTool;
        impl ToolAdapter for FakeTool {
            fn id(&self) -> &'static str {
                "fake-tool"
            }
            fn display_name(&self) -> &'static str {
                "Fake"
            }
            fn description(&self) -> &'static str {
                "test"
            }
            fn binary(&self) -> &'static str {
                "echelon-nonexistent-binary-xyz"
            }
            fn version_args(&self) -> Vec<&'static str> {
                vec!["--version"]
            }
            fn activity(&self) -> Activity {
                Activity::SourceCodeReview
            }
            fn build_command(&self, _t: &str) -> Result<Vec<String>> {
                Ok(vec!["echelon-nonexistent-binary-xyz".into()])
            }
            fn parse_output(&self, _o: &str) -> Vec<RawFinding> {
                vec![]
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut audit = AuditLog::open(&dir.path().join("audit.jsonl")).unwrap();
        let cfg = Config::default();
        let a = auth(vec![Activity::SourceCodeReview]);
        let engine = ExecutionEngine::default();
        let rec = engine
            .run_tool(
                &FakeTool,
                Activity::SourceCodeReview,
                "/tmp/lab/project",
                &a,
                &cfg,
                true,
                &mut audit,
            )
            .unwrap();
        assert_eq!(rec.result, ExecutionResult::Unavailable);
        assert_eq!(rec.permission_status, PermissionStatus::Allowed);
        assert!(rec.actual_command.is_none());
        assert!(rec.error.as_deref().unwrap().contains("not installed"));
        assert_eq!(audit.entries().last().unwrap().action, "tool_unavailable");
    }

    #[test]
    fn missing_human_approval_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = AuditLog::open(&dir.path().join("audit.jsonl")).unwrap();
        let cfg = Config::default();
        let a = auth(vec![Activity::SourceCodeReview]);
        let engine = ExecutionEngine::default();
        let rec = engine
            .run_tool(
                &NmapAdapter,
                Activity::SourceCodeReview,
                "https://example.com",
                &a,
                &cfg,
                false,
                &mut audit,
            )
            .unwrap();
        // activity mismatch / approval missing -> denied before execution
        assert_eq!(rec.result, ExecutionResult::Denied);
        assert!(rec.actual_command.is_none());
    }
}
