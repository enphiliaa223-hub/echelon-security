use crate::core::authorization::Activity;
use crate::core::execution::ExecutionRecord;
use crate::core::validation::{Evidence, Finding, FindingStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentKind {
    Web,
    Api,
    SourceCode,
    Network,
    Infrastructure,
    Full,
}

impl AssessmentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssessmentKind::Web => "web",
            AssessmentKind::Api => "api",
            AssessmentKind::SourceCode => "source_code",
            AssessmentKind::Network => "network",
            AssessmentKind::Infrastructure => "infrastructure",
            AssessmentKind::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "web" => Some(AssessmentKind::Web),
            "api" => Some(AssessmentKind::Api),
            "source_code" | "source" | "code" => Some(AssessmentKind::SourceCode),
            "network" => Some(AssessmentKind::Network),
            "infrastructure" | "infra" => Some(AssessmentKind::Infrastructure),
            "full" => Some(AssessmentKind::Full),
            _ => None,
        }
    }

    pub fn all() -> &'static [AssessmentKind] {
        &[
            AssessmentKind::Web,
            AssessmentKind::Api,
            AssessmentKind::SourceCode,
            AssessmentKind::Network,
            AssessmentKind::Infrastructure,
            AssessmentKind::Full,
        ]
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Planned,
    Running,
    Completed,
    Failed,
    Denied,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Planned => "planned",
            JobStatus::Running => "running",
            JobStatus::Completed => "completed",
            JobStatus::Failed => "failed",
            JobStatus::Denied => "denied",
        }
    }
}

/// Persistent workflow stage. Each stage transition is saved to the archive so
/// an interrupted job can be resumed without repeating completed analysis.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Plan,
    Collect,
    Validate,
    Risk,
    Report,
    Done,
}

impl Stage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Stage::Plan => "plan",
            Stage::Collect => "collect",
            Stage::Validate => "validate",
            Stage::Risk => "risk",
            Stage::Report => "report",
            Stage::Done => "done",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Completed,
    Skipped,
    Denied,
    Failed,
    Unavailable,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::Completed => "completed",
            TaskStatus::Skipped => "skipped",
            TaskStatus::Denied => "denied",
            TaskStatus::Failed => "failed",
            TaskStatus::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskRecord {
    pub id: String,
    pub name: String,
    pub specialist: String,
    pub activity: Option<Activity>,
    pub status: TaskStatus,
    pub summary: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct JobInputs {
    #[serde(default)]
    pub headers_file: Option<String>,
    #[serde(default)]
    pub spec_file: Option<String>,
    #[serde(default)]
    pub run_tools: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationSnapshot {
    pub id: String,
    pub target_owner: String,
    pub basis: String,
    pub approved_by: String,
    pub reference: String,
    pub valid_from: String,
    pub valid_until: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub paths: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub activities: Vec<String>,
}

/// Full persisted assessment job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Job {
    pub id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub kind: AssessmentKind,
    pub target: String,
    pub authorization_id: String,
    #[serde(default)]
    pub authorization: Option<AuthorizationSnapshot>,
    pub report_kind: String,
    #[serde(default)]
    pub inputs: JobInputs,
    #[serde(default)]
    pub human_approved_tools: bool,
    pub status: JobStatus,
    pub stage: Stage,
    #[serde(default)]
    pub tasks: Vec<TaskRecord>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub execution_records: Vec<ExecutionRecord>,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub report_path: Option<String>,
}

impl Job {
    pub fn status_counts(&self) -> BTreeMap<FindingStatus, usize> {
        let mut map = BTreeMap::new();
        for f in &self.findings {
            *map.entry(f.status).or_insert(0) += 1;
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_parsing() {
        assert_eq!(AssessmentKind::parse("web"), Some(AssessmentKind::Web));
        assert_eq!(
            AssessmentKind::parse("SOURCE"),
            Some(AssessmentKind::SourceCode)
        );
        assert_eq!(AssessmentKind::parse("bogus"), None);
    }
}
