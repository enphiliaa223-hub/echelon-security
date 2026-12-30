//! Workflow orchestrator: authorization gate → plan → collect → validate →
//! risk → report. Every stage persists the job so an interrupted workflow can
//! be resumed. Every state change is written to the hash-chained audit log.

use crate::archive::Archive;
use crate::core::audit::AuditLog;
use crate::core::authorization::{
    Activity, AuthStore, AuthorizationBasis, AuthorizationContext, extract_host,
};
use crate::core::config::Config;
use crate::core::execution::{ExecutionEngine, ExecutionResult};
use crate::core::policy::PolicyEngine;
use crate::core::risk::{AssetCriticality, Exposure, assess_risk};
use crate::core::validation::{Evidence, EvidenceKind, Finding, FindingStatus, Validator};
use crate::core::workflow::{
    AssessmentKind, AuthorizationSnapshot, Job, JobInputs, JobStatus, Stage, TaskRecord, TaskStatus,
};
use crate::error::{EchelonError, Result};
use crate::integrations::{RawFinding, find_adapter};
use crate::intelligence::KnowledgeBase;
use crate::reporting;
use crate::specialists::{api, evidence as evidence_specialist, source_code, web};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const BUNDLE_SOURCE: &str = "evidence-specialist";

/// Caller-provided assessment parameters. These are stored on the job so a
/// resumed job uses the same inputs.
#[derive(Debug, Clone)]
pub struct AssessRequest {
    pub auth_id: String,
    pub target: String,
    pub kind: AssessmentKind,
    pub report_kind: Option<String>,
    pub headers_file: Option<PathBuf>,
    pub spec_file: Option<PathBuf>,
    pub run_tools: bool,
}

#[derive(Debug, Clone)]
struct TaskDef {
    name: &'static str,
    specialist: &'static str,
    activity: Activity,
}

pub struct Orchestrator {
    pub root: PathBuf,
    pub config: Config,
    pub data_dir: PathBuf,
    pub archive: Archive,
    pub audit: AuditLog,
    pub kb: KnowledgeBase,
    pub engine: ExecutionEngine,
}

impl Orchestrator {
    /// Open an Echelon workspace rooted at `root`. Configuration is read from
    /// `<root>/config/echelon.yaml` (defaults when absent); archive and audit
    /// live under the configured storage root (relative to `root`).
    pub fn open(root: &Path) -> Result<Self> {
        let config_path = root.join("config").join("echelon.yaml");
        let config = Config::load_or_default(&config_path)?;
        let data_dir = {
            let configured = PathBuf::from(&config.storage.root);
            if configured.is_absolute() {
                configured
            } else {
                root.join(configured)
            }
        };
        std::fs::create_dir_all(&data_dir)?;
        let archive = Archive::new(&data_dir)?;
        let audit = AuditLog::open(&data_dir.join(&config.logging.audit_log))?;
        let kb = KnowledgeBase::load_with_store(Some(
            &data_dir.join("intelligence").join("catalog.json"),
        ))?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
            data_dir,
            archive,
            audit,
            kb,
            engine: ExecutionEngine::default(),
        })
    }

    pub fn auth_store(&self) -> Result<AuthStore> {
        AuthStore::new(&self.data_dir)
    }

    fn load_auth(&self, id: &str) -> Result<AuthorizationContext> {
        self.auth_store()?.load(id)
    }

    /// Validate authorization and policy, then create and persist a new job.
    /// A denied request is still archived (status `denied`) and audited so the
    /// attempt is traceable; nothing is executed.
    pub fn prepare_job(&mut self, req: AssessRequest) -> Result<Job> {
        if req.target.trim().is_empty() {
            return Err(EchelonError::InvalidInput(
                "target must not be empty".into(),
            ));
        }
        let report_kind = match req.report_kind.clone() {
            Some(k) => k,
            None => {
                let configured = &self.config.assessment.default_report_kind;
                if configured.is_empty() {
                    "technical".to_string()
                } else {
                    configured.clone()
                }
            }
        };
        if !reporting::is_valid_kind(&report_kind) {
            return Err(EchelonError::InvalidInput(format!(
                "unknown report kind '{report_kind}' (expected one of: {})",
                reporting::REPORT_KINDS.join(", ")
            )));
        }
        let auth = self.load_auth(&req.auth_id)?;
        let now = Utc::now();
        let job_id = format!(
            "JOB-{}-{}",
            now.format("%Y%m%d-%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let target = req.target.trim().to_string();
        let activity = primary_activity(req.kind, &target);
        let snapshot = Some(snapshot_auth(&auth));
        let inputs = JobInputs {
            headers_file: req
                .headers_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            spec_file: req
                .spec_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            run_tools: req.run_tools,
        };
        let mut job = Job {
            id: job_id.clone(),
            created_at: now,
            updated_at: now,
            kind: req.kind,
            target: target.clone(),
            authorization_id: auth.id.clone(),
            authorization: snapshot,
            report_kind,
            inputs,
            human_approved_tools: false,
            status: JobStatus::Planned,
            stage: Stage::Plan,
            tasks: vec![],
            evidence: vec![],
            findings: vec![],
            execution_records: vec![],
            limitations: vec![],
            report_path: None,
        };

        match PolicyEngine.check_prepare(&self.config, &auth, activity, &target, now) {
            Ok(()) => {
                self.archive.save_job(&job)?;
                self.audit.append(
                    "orchestrator",
                    "assessment_created",
                    Some(&job.id),
                    json!({
                        "kind": job.kind.as_str(),
                        "target": target,
                        "authorization_id": auth.id,
                        "activity": activity.as_str(),
                        "run_tools": job.inputs.run_tools,
                        "report_kind": job.report_kind,
                    }),
                )?;
            }
            Err(e) => {
                job.status = JobStatus::Denied;
                job.stage = Stage::Done;
                job.limitations
                    .push(format!("Assessment denied before planning: {e}"));
                self.archive.save_job(&job)?;
                self.audit.append(
                    "policy-engine",
                    "assessment_denied",
                    Some(&target),
                    json!({
                        "job_id": job.id,
                        "kind": job.kind.as_str(),
                        "authorization_id": auth.id,
                        "activity": activity.as_str(),
                        "reason": e.to_string(),
                    }),
                )?;
            }
        }
        Ok(job)
    }

    /// Resume the persistent workflow from the saved stage.
    pub fn resume_job(&mut self, job_id: &str, approve_tools: bool) -> Result<Job> {
        let job = self.archive.load_job(job_id)?;
        self.run_job(job, approve_tools)
    }

    fn finish_denied(&mut self, job: &mut Job, reason: String) -> Result<()> {
        job.status = JobStatus::Denied;
        job.stage = Stage::Done;
        job.updated_at = Utc::now();
        job.limitations.push(reason.clone());
        self.archive.save_job(job)?;
        self.audit.append(
            "policy-engine",
            "assessment_denied",
            Some(&job.id),
            json!({"reason": reason}),
        )?;
        Ok(())
    }

    /// Drive the job through remaining stages. Tool execution is only ever
    /// attempted with `approve_tools == true` AND policy/config permitting it.
    pub fn run_job(&mut self, mut job: Job, approve_tools: bool) -> Result<Job> {
        job.human_approved_tools = approve_tools;
        loop {
            match job.stage {
                Stage::Done => break,
                Stage::Plan => {
                    if job.status == JobStatus::Denied {
                        job.stage = Stage::Done;
                        job.updated_at = Utc::now();
                        self.archive.save_job(&job)?;
                        break;
                    }
                    let auth = match self.load_auth(&job.authorization_id) {
                        Ok(a) => a,
                        Err(e) => {
                            self.finish_denied(
                                &mut job,
                                format!("Authorization unavailable at plan stage: {e}"),
                            )?;
                            break;
                        }
                    };
                    let now = Utc::now();
                    self.plan_stage(&mut job, &auth, now);
                    if job.status != JobStatus::Denied {
                        job.status = JobStatus::Running;
                        job.stage = Stage::Collect;
                    } else {
                        job.stage = Stage::Done;
                    }
                    job.updated_at = Utc::now();
                    self.archive.save_job(&job)?;
                    self.audit.append(
                        "orchestrator",
                        "stage_completed",
                        Some(&job.id),
                        json!({"stage": "plan", "tasks": job.tasks.len(), "status": job.status.as_str()}),
                    )?;
                    if job.stage == Stage::Done {
                        break;
                    }
                }
                Stage::Collect => {
                    let now = Utc::now();
                    let auth = match self.load_auth(&job.authorization_id) {
                        Ok(a) => a,
                        Err(e) => {
                            self.finish_denied(
                                &mut job,
                                format!("Authorization unavailable at collect stage: {e}"),
                            )?;
                            break;
                        }
                    };
                    if let Err(e) = auth.validate(now) {
                        self.finish_denied(
                            &mut job,
                            format!("Authorization no longer valid at collect stage: {e}"),
                        )?;
                        break;
                    }
                    let before = job.tasks.len();
                    if let Err(e) = self.collect_stage(&mut job, &auth, approve_tools, now) {
                        job.status = JobStatus::Failed;
                        job.stage = Stage::Done;
                        job.updated_at = Utc::now();
                        job.limitations
                            .push(format!("Collection stage failed: {e}"));
                        self.archive.save_job(&job)?;
                        self.audit.append(
                            "orchestrator",
                            "stage_failed",
                            Some(&job.id),
                            json!({"stage": "collect", "reason": e.to_string()}),
                        )?;
                        break;
                    }
                    job.stage = Stage::Validate;
                    job.updated_at = Utc::now();
                    self.archive.save_job(&job)?;
                    self.audit.append(
                        "orchestrator",
                        "stage_completed",
                        Some(&job.id),
                        json!({
                            "stage": "collect",
                            "tasks": job.tasks.len(),
                            "tasks_processed": before,
                            "findings": job.findings.len(),
                            "execution_records": job.execution_records.len(),
                        }),
                    )?;
                }
                Stage::Validate => {
                    let now = Utc::now();
                    self.validate_stage(&mut job, now);
                    job.stage = Stage::Risk;
                    job.updated_at = Utc::now();
                    self.archive.save_job(&job)?;
                    self.audit.append(
                        "orchestrator",
                        "stage_completed",
                        Some(&job.id),
                        json!({"stage": "validate", "findings": job.findings.len()}),
                    )?;
                }
                Stage::Risk => {
                    self.risk_stage(&mut job);
                    job.stage = Stage::Report;
                    job.updated_at = Utc::now();
                    self.archive.save_job(&job)?;
                    self.audit.append(
                        "orchestrator",
                        "stage_completed",
                        Some(&job.id),
                        json!({"stage": "risk", "findings": job.findings.len()}),
                    )?;
                }
                Stage::Report => match self.report_stage(&mut job) {
                    Ok(path) => {
                        job.stage = Stage::Done;
                        job.status = JobStatus::Completed;
                        job.updated_at = Utc::now();
                        self.archive.save_job(&job)?;
                        self.audit.append(
                                "orchestrator",
                                "stage_completed",
                                Some(&job.id),
                                json!({"stage": "report", "report_path": path, "report_kind": job.report_kind}),
                            )?;
                    }
                    Err(e) => {
                        job.status = JobStatus::Failed;
                        job.stage = Stage::Done;
                        job.updated_at = Utc::now();
                        job.limitations.push(format!("Report stage failed: {e}"));
                        self.archive.save_job(&job)?;
                        self.audit.append(
                            "orchestrator",
                            "stage_failed",
                            Some(&job.id),
                            json!({"stage": "report", "reason": e.to_string()}),
                        )?;
                        break;
                    }
                },
            }
        }
        Ok(job)
    }

    fn plan_stage(&mut self, job: &mut Job, auth: &AuthorizationContext, now: DateTime<Utc>) {
        let (defs, limitations) = task_defs(job.kind, &job.target, &job.inputs);
        job.limitations.extend(limitations);
        let mut records = Vec::new();
        for (i, def) in defs.into_iter().enumerate() {
            let id = format!("T-{:02}", i + 1);
            match auth.check(def.activity, &job.target, now) {
                Ok(()) => records.push(TaskRecord {
                    id,
                    name: def.name.to_string(),
                    specialist: def.specialist.to_string(),
                    activity: Some(def.activity),
                    status: TaskStatus::Pending,
                    summary: String::new(),
                    evidence_ids: vec![],
                }),
                Err(e) => {
                    job.limitations
                        .push(format!("Task '{}' denied at planning: {e}", def.name));
                    records.push(TaskRecord {
                        id,
                        name: def.name.to_string(),
                        specialist: def.specialist.to_string(),
                        activity: Some(def.activity),
                        status: TaskStatus::Denied,
                        summary: e.to_string(),
                        evidence_ids: vec![],
                    });
                }
            }
        }
        let all_denied =
            !records.is_empty() && records.iter().all(|t| t.status == TaskStatus::Denied);
        job.tasks = records;
        if all_denied {
            job.status = JobStatus::Denied;
            job.limitations.push(
                "All planned tasks were denied by the authorization scope for this target; no analysis was performed."
                    .into(),
            );
        }
    }

    fn collect_stage(
        &mut self,
        job: &mut Job,
        auth: &AuthorizationContext,
        approve_tools: bool,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let pending: Vec<usize> = job
            .tasks
            .iter()
            .enumerate()
            .filter(|(_, t)| t.status == TaskStatus::Pending)
            .map(|(i, _)| i)
            .collect();

        for idx in pending {
            let name = job.tasks[idx].name.clone();
            let activity = job.tasks[idx]
                .activity
                .unwrap_or(Activity::EvidenceManagement);
            match name.as_str() {
                "web.headers" => self.task_web(job, idx, auth, now)?,
                "api.spec" => self.task_api(job, idx, auth, now)?,
                "source_code.static" => self.task_source(job, idx, auth, now)?,
                _ if name.starts_with("tool.") => {
                    self.task_tool(job, idx, &name, activity, auth, approve_tools, now)?;
                }
                other => {
                    job.tasks[idx].status = TaskStatus::Failed;
                    job.tasks[idx].summary = format!("Unknown task '{other}'");
                    job.limitations
                        .push(format!("Unknown planned task '{other}' was not executed."));
                }
            }
        }
        Ok(())
    }

    fn task_web(
        &self,
        job: &mut Job,
        idx: usize,
        auth: &AuthorizationContext,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if let Err(e) = auth.check(Activity::HttpHeaderReview, &job.target, now) {
            job.tasks[idx].status = TaskStatus::Denied;
            job.tasks[idx].summary = e.to_string();
            job.limitations.push(format!("web.headers denied: {e}"));
            return Ok(());
        }
        let Some(path) = job.inputs.headers_file.clone() else {
            job.tasks[idx].status = TaskStatus::Skipped;
            job.tasks[idx].summary = "No headers file supplied".into();
            return Ok(());
        };
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                job.tasks[idx].status = TaskStatus::Failed;
                job.tasks[idx].summary = format!("Could not read headers file '{path}': {e}");
                job.limitations
                    .push(format!("Web header review could not read '{path}': {e}"));
                return Ok(());
            }
        };
        let analysis = web::analyze_headers(&content, &job.target);
        let n_headers = analysis.headers_seen;
        job.limitations.extend(analysis.limitations);
        let ids = push_raw_findings(job, analysis.findings, now);
        job.tasks[idx].status = TaskStatus::Completed;
        job.tasks[idx].summary = format!(
            "Reviewed user-supplied header capture ({n_headers} header fields); {} finding(s) recorded",
            ids.len()
        );
        job.tasks[idx].evidence_ids = ids;
        Ok(())
    }

    fn task_api(
        &self,
        job: &mut Job,
        idx: usize,
        auth: &AuthorizationContext,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if let Err(e) = auth.check(Activity::ApiSpecReview, &job.target, now) {
            job.tasks[idx].status = TaskStatus::Denied;
            job.tasks[idx].summary = e.to_string();
            job.limitations.push(format!("api.spec denied: {e}"));
            return Ok(());
        }
        let Some(path) = job.inputs.spec_file.clone() else {
            job.tasks[idx].status = TaskStatus::Skipped;
            job.tasks[idx].summary = "No API spec file supplied".into();
            return Ok(());
        };
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                job.tasks[idx].status = TaskStatus::Failed;
                job.tasks[idx].summary = format!("Could not read API spec file '{path}': {e}");
                job.limitations
                    .push(format!("API spec review could not read '{path}': {e}"));
                return Ok(());
            }
        };
        let analysis = api::analyze_openapi(&content, &job.target);
        let paths_count = analysis.paths_count;
        job.limitations.extend(analysis.limitations);
        let ids = push_raw_findings(job, analysis.findings, now);
        job.tasks[idx].status = TaskStatus::Completed;
        job.tasks[idx].summary = format!(
            "Reviewed API specification ({paths_count} path(s)); {} finding(s) recorded",
            ids.len()
        );
        job.tasks[idx].evidence_ids = ids;
        Ok(())
    }

    fn task_source(
        &self,
        job: &mut Job,
        idx: usize,
        auth: &AuthorizationContext,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if let Err(e) = auth.check(Activity::SourceCodeReview, &job.target, now) {
            job.tasks[idx].status = TaskStatus::Denied;
            job.tasks[idx].summary = e.to_string();
            job.limitations
                .push(format!("source_code.static denied: {e}"));
            return Ok(());
        }
        let analysis = source_code::analyze_source(Path::new(&job.target))?;
        let files = analysis.files_scanned;
        let bytes = analysis.bytes_scanned;
        job.limitations.extend(analysis.limitations);
        let ids = push_raw_findings(job, analysis.findings, now);
        job.tasks[idx].status = TaskStatus::Completed;
        job.tasks[idx].summary = format!(
            "Scanned {files} text file(s) ({bytes} bytes) in read-only mode; {} finding(s) recorded",
            ids.len()
        );
        job.tasks[idx].evidence_ids = ids;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn task_tool(
        &mut self,
        job: &mut Job,
        idx: usize,
        name: &str,
        _activity: Activity,
        auth: &AuthorizationContext,
        approve_tools: bool,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let Some(adapter_id) = name.strip_prefix("tool.") else {
            return Ok(());
        };
        let Some(adapter) = find_adapter(adapter_id) else {
            job.tasks[idx].status = TaskStatus::Failed;
            job.tasks[idx].summary = format!("No adapter registered for '{adapter_id}'");
            job.limitations.push(format!(
                "Tool '{adapter_id}' has no registered adapter; nothing was executed."
            ));
            return Ok(());
        };
        let activity = adapter.activity();
        let tool_target = tool_target_for(adapter.id(), &job.target);
        let record = self.engine.run_tool(
            adapter.as_ref(),
            activity,
            &tool_target,
            auth,
            &self.config,
            approve_tools,
            &mut self.audit,
        )?;
        let record_id = record.id.clone();
        let status = &record.result;
        let error = record.error.clone();
        let exit_code = record.exit_code;
        let raws: Vec<RawFinding> = record.parsed_findings.clone();
        let ids = push_raw_findings(job, raws, now);
        let parsed = ids.len();
        job.tasks[idx].evidence_ids = ids;
        job.tasks[idx].status = match status {
            ExecutionResult::Success => TaskStatus::Completed,
            ExecutionResult::Unavailable => TaskStatus::Unavailable,
            ExecutionResult::Denied => TaskStatus::Denied,
            ExecutionResult::Failed => TaskStatus::Failed,
            ExecutionResult::Skipped => TaskStatus::Skipped,
        };
        job.tasks[idx].summary = match status {
            ExecutionResult::Success => format!(
                "Tool '{}' completed (exit {:?}); {parsed} finding(s) parsed",
                adapter.id(),
                exit_code
            ),
            _ => format!(
                "Tool '{}' result={} (exit {:?}): {}",
                adapter.id(),
                status.as_str(),
                exit_code,
                error.clone().unwrap_or_default()
            ),
        };
        if *status != ExecutionResult::Success {
            job.limitations.push(format!(
                "Tool '{}' ({record_id}) did not complete successfully: {} — {}",
                adapter.id(),
                status.as_str(),
                error.clone().unwrap_or_else(|| "no error detail".into())
            ));
        }
        job.execution_records.push(record);
        Ok(())
    }

    fn validate_stage(&self, job: &mut Job, now: DateTime<Utc>) {
        let validator = Validator;
        let mut lines = Vec::new();
        for f in &mut job.findings {
            let result = validator.validate(f, vec![], now);
            lines.push(format!(
                "{}|{}|{}|{}",
                result.finding_id,
                result.status.as_str(),
                result.confidence,
                result.note
            ));
        }
        let counts = job.status_counts();
        let summary = format!(
            "Independent validation pass over {} finding(s): confirmed={}, likely={}, needs_review={}, false_positive={}, informational={}",
            job.findings.len(),
            counts.get(&FindingStatus::Confirmed).copied().unwrap_or(0),
            counts.get(&FindingStatus::Likely).copied().unwrap_or(0),
            counts
                .get(&FindingStatus::NeedsReview)
                .copied()
                .unwrap_or(0),
            counts
                .get(&FindingStatus::FalsePositive)
                .copied()
                .unwrap_or(0),
            counts
                .get(&FindingStatus::Informational)
                .copied()
                .unwrap_or(0),
        );
        let body = if lines.is_empty() {
            "No findings to validate.".to_string()
        } else {
            lines.join("\n")
        };
        job.evidence.push(Evidence::new(
            EvidenceKind::Documentation,
            "independent-validator",
            summary,
            &body,
            true,
        ));
        refresh_bundle(job);
    }

    fn risk_stage(&self, job: &mut Job) {
        let (exposure, criticality) = risk_context(&job.target);
        for f in &mut job.findings {
            let r = assess_risk(f, exposure, criticality);
            f.severity = r.severity;
            f.risk_rationale = Some(r.rationale);
            f.risk_factors = r.factors;
        }
    }

    fn report_stage(&mut self, job: &mut Job) -> Result<PathBuf> {
        let content = reporting::render(job, &job.report_kind)?;
        let path = self
            .archive
            .write_report(&job.id, &job.report_kind, &content)?;
        job.evidence.push(Evidence::new(
            EvidenceKind::Documentation,
            "reporting-specialist",
            format!(
                "{} report for job {} ({} bytes, sha256 {})",
                reporting::kind_title(&job.report_kind),
                job.id,
                content.len(),
                evidence_specialist::content_digest(&content)
            ),
            &content,
            true,
        ));
        refresh_bundle(job);
        job.report_path = Some(path.to_string_lossy().to_string());
        Ok(path)
    }

    /// Re-render a report of another kind from the archived job and save it.
    pub fn render_extra_report(&self, job_id: &str, kind: &str) -> Result<(PathBuf, String)> {
        let mut job = self.archive.load_job(job_id)?;
        let content = reporting::render(&job, kind)?;
        let path = self.archive.write_report(job_id, kind, &content)?;
        job.updated_at = Utc::now();
        Ok((path, content))
    }

    /// Write a responsible-disclosure draft for human review. Never sends it.
    pub fn write_disclosure_draft(&mut self, job_id: &str) -> Result<PathBuf> {
        let job = self.archive.load_job(job_id)?;
        let content = reporting::render_disclosure(&job);
        let path = self.archive.write_draft(job_id, &content)?;
        self.audit.append(
            "reporting-specialist",
            "disclosure_draft_written",
            Some(job_id),
            json!({"path": path.to_string_lossy(), "sent": false}),
        )?;
        Ok(path)
    }

    /// Re-verify evidence integrity and the stored bundle digest for a job.
    /// Returns human-readable check lines; errors indicate a failed check.
    pub fn verify_job(&self, job_id: &str) -> Result<Vec<String>> {
        let job = self.archive.load_job(job_id)?;
        let mut lines = Vec::new();
        let all: Vec<&Evidence> = job
            .evidence
            .iter()
            .chain(job.findings.iter().flat_map(|f| f.evidence.iter()))
            .collect();
        evidence_specialist::verify_bundle_shape(
            &all.iter().map(|e| (*e).clone()).collect::<Vec<_>>(),
        )
        .map_err(EchelonError::Validation)?;
        lines.push(format!("evidence items checked: {}", all.len()));
        let stored = job.evidence.iter().find(|e| e.source == BUNDLE_SOURCE);
        let base: Vec<Evidence> = job
            .evidence
            .iter()
            .filter(|e| e.source != BUNDLE_SOURCE)
            .cloned()
            .chain(job.findings.iter().flat_map(|f| f.evidence.iter().cloned()))
            .collect();
        let expected = evidence_specialist::bundle_evidence(&base);
        match stored {
            Some(bundle) => {
                if bundle.content_hash != expected.content_hash {
                    return Err(EchelonError::Validation(format!(
                        "evidence bundle digest mismatch for job {} (stored {}…, expected {}…); evidence may have been altered",
                        job.id,
                        &bundle.content_hash[..12.min(bundle.content_hash.len())],
                        &expected.content_hash[..12]
                    )));
                }
                lines.push(format!(
                    "evidence bundle digest matches: {}",
                    bundle.content_hash
                ));
            }
            None => {
                lines.push("no evidence bundle digest stored on this job".into());
            }
        }
        Ok(lines)
    }
}

fn refresh_bundle(job: &mut Job) {
    let base: Vec<Evidence> = job
        .evidence
        .iter()
        .filter(|e| e.source != BUNDLE_SOURCE)
        .cloned()
        .chain(job.findings.iter().flat_map(|f| f.evidence.iter().cloned()))
        .collect();
    let bundle = evidence_specialist::bundle_evidence(&base);
    if let Some(slot) = job.evidence.iter_mut().find(|e| e.source == BUNDLE_SOURCE) {
        *slot = bundle;
    } else {
        job.evidence.push(bundle);
    }
}

fn push_raw_findings(job: &mut Job, raws: Vec<RawFinding>, now: DateTime<Utc>) -> Vec<String> {
    let mut ids = Vec::new();
    for raw in raws {
        let index = job.findings.len() + 1;
        let finding = Finding::from_raw(raw, index, now);
        ids.extend(finding.evidence.iter().map(|e| e.id.clone()));
        job.findings.push(finding);
    }
    ids
}

fn snapshot_auth(auth: &AuthorizationContext) -> AuthorizationSnapshot {
    AuthorizationSnapshot {
        id: auth.id.clone(),
        target_owner: auth.target_owner.clone(),
        basis: basis_label(auth.basis),
        approved_by: auth.approved_by.clone(),
        reference: auth.reference.clone(),
        valid_from: auth.valid_from.to_rfc3339(),
        valid_until: auth.valid_until.to_rfc3339(),
        domains: auth.scope.domains.clone(),
        cidrs: auth.scope.cidrs.clone(),
        paths: auth.scope.paths.clone(),
        excluded_domains: auth.scope.excluded_domains.clone(),
        excluded_cidrs: auth.scope.excluded_cidrs.clone(),
        excluded_paths: auth.scope.excluded_paths.clone(),
        activities: auth
            .scope
            .activities
            .iter()
            .map(|a| a.as_str().to_string())
            .collect(),
    }
}

fn basis_label(basis: AuthorizationBasis) -> String {
    format!(
        "{} — {}",
        serde_json::to_value(basis)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "unknown".into()),
        basis.label()
    )
}

fn primary_activity(kind: AssessmentKind, target: &str) -> Activity {
    match kind {
        AssessmentKind::Web => Activity::HttpHeaderReview,
        AssessmentKind::Api => Activity::ApiSpecReview,
        AssessmentKind::SourceCode => Activity::SourceCodeReview,
        AssessmentKind::Network => Activity::NetworkInventory,
        AssessmentKind::Infrastructure => Activity::InfrastructureReview,
        AssessmentKind::Full => {
            if looks_like_path(target) {
                Activity::SourceCodeReview
            } else if is_url(target) {
                Activity::HttpHeaderReview
            } else if is_ip_or_cidr(target) {
                Activity::NetworkInventory
            } else {
                Activity::HttpHeaderReview
            }
        }
    }
}

fn task_defs(
    kind: AssessmentKind,
    target: &str,
    inputs: &JobInputs,
) -> (Vec<TaskDef>, Vec<String>) {
    let mut defs: Vec<TaskDef> = Vec::new();
    let mut limits: Vec<String> = Vec::new();
    let web = TaskDef {
        name: "web.headers",
        specialist: "web",
        activity: Activity::HttpHeaderReview,
    };
    let api_def = TaskDef {
        name: "api.spec",
        specialist: "api",
        activity: Activity::ApiSpecReview,
    };
    let source = TaskDef {
        name: "source_code.static",
        specialist: "source_code",
        activity: Activity::SourceCodeReview,
    };
    let tool = |name: &'static str, specialist: &'static str, activity: Activity| TaskDef {
        name,
        specialist,
        activity,
    };

    match kind {
        AssessmentKind::Web => {
            if inputs.headers_file.is_some() {
                defs.push(web);
            } else {
                limits.push("No captured HTTP header file was provided (--headers-file); web header review was not performed, and no live request is made by this specialist.".into());
            }
            if inputs.run_tools {
                defs.push(tool("tool.nuclei", "nuclei", Activity::WebAssessment));
                defs.push(tool("tool.zap", "zap", Activity::WebAssessment));
            } else {
                limits.push("External tool execution was not requested (--run-tools absent); nuclei and zap were not run.".into());
            }
        }
        AssessmentKind::Api => {
            if inputs.spec_file.is_some() {
                defs.push(api_def);
            } else {
                limits.push("No OpenAPI/Swagger JSON specification file was provided (--spec-file); API specification review was not performed.".into());
            }
        }
        AssessmentKind::SourceCode => {
            defs.push(source);
            if inputs.run_tools {
                defs.push(tool("tool.semgrep", "semgrep", Activity::SourceCodeReview));
                defs.push(tool(
                    "tool.gitleaks",
                    "gitleaks",
                    Activity::SourceCodeReview,
                ));
            } else {
                limits.push("External tool execution was not requested (--run-tools absent); semgrep and gitleaks were not run.".into());
            }
        }
        AssessmentKind::Network => {
            if inputs.run_tools {
                defs.push(tool("tool.nmap", "nmap", Activity::NetworkInventory));
            } else {
                limits.push("External tool execution was not requested (--run-tools absent); network assessment performs no scanning without it.".into());
            }
        }
        AssessmentKind::Infrastructure => {
            if inputs.run_tools {
                defs.push(tool("tool.trivy", "trivy", Activity::InfrastructureReview));
            } else {
                limits.push("External tool execution was not requested (--run-tools absent); trivy was not run.".into());
            }
        }
        AssessmentKind::Full => {
            let url = is_url(target);
            let path = looks_like_path(target);
            let ip = is_ip_or_cidr(target);
            if inputs.headers_file.is_some() {
                defs.push(web.clone());
            } else if url {
                limits.push("Full assessment: no captured header file was provided (--headers-file); static header review was skipped.".into());
            }
            if inputs.spec_file.is_some() {
                defs.push(api_def.clone());
            }
            if path {
                defs.push(source.clone());
                if inputs.run_tools {
                    defs.push(tool("tool.semgrep", "semgrep", Activity::SourceCodeReview));
                    defs.push(tool(
                        "tool.gitleaks",
                        "gitleaks",
                        Activity::SourceCodeReview,
                    ));
                    defs.push(tool("tool.trivy", "trivy", Activity::InfrastructureReview));
                }
            } else if url && inputs.run_tools {
                defs.push(tool("tool.nuclei", "nuclei", Activity::WebAssessment));
                defs.push(tool("tool.zap", "zap", Activity::WebAssessment));
            } else if ip && inputs.run_tools {
                defs.push(tool("tool.nmap", "nmap", Activity::NetworkInventory));
            }
            if !inputs.run_tools {
                limits.push("External tool execution was not requested (--run-tools absent); no external tool was run.".into());
            }
            if defs.is_empty() {
                limits.push("Full assessment: no specialist task matched the supplied target and inputs (target must be a URL, IP/CIDR, or local path with --run-tools or --headers-file/--spec-file).".into());
            }
        }
    }

    // Deduplicate by task name, preserving order.
    let mut seen: Vec<&'static str> = Vec::new();
    defs.retain(|d| {
        if seen.contains(&d.name) {
            false
        } else {
            seen.push(d.name);
            true
        }
    });
    (defs, limits)
}

fn tool_target_for(adapter_id: &str, target: &str) -> String {
    match adapter_id {
        "nmap" => extract_host(target).unwrap_or_else(|| target.trim().to_string()),
        _ => target.trim().to_string(),
    }
}

fn is_url(target: &str) -> bool {
    extract_host(target).is_some()
}

fn looks_like_path(target: &str) -> bool {
    let t = target.trim();
    if t.starts_with('/') || t.starts_with('.') || t.starts_with('\\') || t.starts_with('~') {
        return true;
    }
    let b = t.as_bytes();
    b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()
}

fn is_ip_or_cidr(target: &str) -> bool {
    let bare = target.trim().split('/').next().unwrap_or("");
    bare.parse::<Ipv4Addr>().is_ok()
}

fn is_private_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

/// Exposure/criticality context derived only from the target's form.
fn risk_context(target: &str) -> (Exposure, AssetCriticality) {
    let t = target.trim();
    if looks_like_path(t) {
        return (Exposure::Local, AssetCriticality::Medium);
    }
    let host = extract_host(t).unwrap_or_else(|| t.split('/').next().unwrap_or(t).to_string());
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if ip.is_loopback() {
            return (Exposure::Local, AssetCriticality::Medium);
        }
        if is_private_ip(ip) {
            return (Exposure::Internal, AssetCriticality::Medium);
        }
        return (Exposure::InternetFacing, AssetCriticality::Medium);
    }
    if host == "localhost" {
        return (Exposure::Local, AssetCriticality::Medium);
    }
    if is_url(t) {
        (Exposure::InternetFacing, AssetCriticality::Medium)
    } else if host.is_empty() {
        (Exposure::Internal, AssetCriticality::Medium)
    } else {
        (Exposure::InternetFacing, AssetCriticality::Medium)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_url_detection() {
        assert!(looks_like_path("/tmp/lab"));
        assert!(looks_like_path("./lab"));
        assert!(looks_like_path("C:\\lab"));
        assert!(!looks_like_path("https://example.com"));
        assert!(is_url("https://example.com/x"));
        assert!(!is_url("example.com"));
        assert!(is_ip_or_cidr("192.168.1.10"));
        assert!(is_ip_or_cidr("192.168.1.0/24"));
        assert!(!is_ip_or_cidr("example.com"));
    }

    #[test]
    fn risk_context_by_target_form() {
        assert_eq!(risk_context("/tmp/lab").0, Exposure::Local);
        assert_eq!(
            risk_context("https://example.com").0,
            Exposure::InternetFacing
        );
        assert_eq!(risk_context("192.168.10.5").0, Exposure::Internal);
        assert_eq!(risk_context("http://127.0.0.1:8080").0, Exposure::Local);
        assert_eq!(risk_context("8.8.8.8").0, Exposure::InternetFacing);
    }

    #[test]
    fn task_defs_reflect_inputs_truthfully() {
        let inputs = JobInputs::default();
        let (defs, limits) = task_defs(AssessmentKind::Web, "https://example.com", &inputs);
        assert!(defs.is_empty());
        assert!(
            limits
                .iter()
                .any(|l| l.contains("No captured HTTP header file"))
        );
        assert!(
            limits
                .iter()
                .any(|l| l.contains("nuclei and zap were not run"))
        );

        let inputs = JobInputs {
            headers_file: Some("h.txt".into()),
            spec_file: None,
            run_tools: false,
        };
        let (defs, limits) = task_defs(AssessmentKind::Web, "https://example.com", &inputs);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name, "web.headers");
        assert!(
            limits
                .iter()
                .any(|l| l.contains("nuclei and zap were not run"))
        );

        let inputs = JobInputs {
            headers_file: None,
            spec_file: None,
            run_tools: true,
        };
        let (defs, _) = task_defs(AssessmentKind::SourceCode, "/tmp/lab", &inputs);
        let names: Vec<&str> = defs.iter().map(|d| d.name).collect();
        assert_eq!(
            names,
            vec!["source_code.static", "tool.semgrep", "tool.gitleaks"]
        );

        let (defs, _) = task_defs(AssessmentKind::Full, "https://example.com", &inputs);
        let names: Vec<&str> = defs.iter().map(|d| d.name).collect();
        assert_eq!(names, vec!["tool.nuclei", "tool.zap"]);

        let (defs, _) = task_defs(AssessmentKind::Full, "/tmp/lab", &inputs);
        let names: Vec<&str> = defs.iter().map(|d| d.name).collect();
        assert_eq!(
            names,
            vec![
                "source_code.static",
                "tool.semgrep",
                "tool.gitleaks",
                "tool.trivy"
            ]
        );
    }
}
