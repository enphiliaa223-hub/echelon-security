//! Fixture-based parser tests and end-to-end workflow tests.
//! No test starts a real network scan: tool execution paths exercised here are
//! either policy-denied, unavailable, or not requested.

use chrono::{Duration, Utc};
use echelon_security::archive::Archive;
use echelon_security::core::audit::AuditLog;
use echelon_security::core::authorization::{
    Activity, AuthorizationBasis, AuthorizationContext, AuthorizationStatus, Scope,
};
use echelon_security::core::execution::{ExecutionResult, PermissionStatus};
use echelon_security::core::risk::Severity;
use echelon_security::core::validation::{FindingStatus, sha256_hex};
use echelon_security::core::workflow::{AssessmentKind, JobStatus, Stage};
use echelon_security::integrations::{
    gitleaks::parse_gitleaks_json, nmap::parse_nmap_xml, nuclei::parse_nuclei_jsonl,
    semgrep::parse_semgrep_json, trivy::parse_trivy_json, zap::parse_zap_json,
};
use echelon_security::orchestrator::{AssessRequest, Orchestrator};
use echelon_security::reporting;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn make_auth(
    id: &str,
    domains: &[&str],
    cidrs: &[&str],
    paths: &[String],
    activities: Vec<Activity>,
) -> AuthorizationContext {
    let now = Utc::now();
    AuthorizationContext {
        id: id.into(),
        target_owner: "Fixture Owner".into(),
        basis: AuthorizationBasis::LocalLab,
        scope: Scope {
            domains: domains.iter().map(|s| s.to_string()).collect(),
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            paths: paths.to_vec(),
            excluded_domains: vec![],
            excluded_cidrs: vec![],
            excluded_paths: vec![],
            activities,
            excluded_activities: vec![],
            program_reference: None,
        },
        valid_from: now - Duration::hours(2),
        valid_until: now + Duration::hours(2),
        approved_by: "Fixture Approver".into(),
        reference: "FIXTURE-AUTH-001".into(),
        notes: "Synthetic authorization used only by tests".into(),
        status: AuthorizationStatus::Active,
        created_at: now,
    }
}

fn web_activities() -> Vec<Activity> {
    vec![
        Activity::HttpHeaderReview,
        Activity::Validation,
        Activity::Reporting,
    ]
}

fn copy_headers(root: &Path) -> PathBuf {
    let dst = root.join("captured_headers.txt");
    std::fs::copy(fixture("http_headers.txt"), &dst).unwrap();
    dst
}

// ------------------------------------------------------------------ fixtures

#[test]
fn tool_fixture_parsers_are_consistent() {
    let nmap = parse_nmap_xml(
        &std::fs::read_to_string(fixture("nmap.xml")).unwrap(),
        "fallback",
    );
    assert_eq!(nmap.len(), 2, "only open ports are reported");
    assert!(nmap.iter().all(|f| f.tool == "nmap" && f.informational));
    assert!(nmap[0].description.contains("OpenSSH"));

    let nuclei = parse_nuclei_jsonl(&std::fs::read_to_string(fixture("nuclei.jsonl")).unwrap());
    assert_eq!(nuclei.len(), 3);
    assert!(nuclei[0].informational);
    assert_eq!(nuclei[1].severity_label.as_deref(), Some("high"));
    assert_eq!(nuclei[2].asset, "example.com:443");

    let zap = parse_zap_json(&std::fs::read_to_string(fixture("zap.json")).unwrap());
    assert_eq!(zap.len(), 2);
    assert_eq!(zap[0].severity_label.as_deref(), Some("medium"));
    assert_eq!(zap[0].references.len(), 2);

    let semgrep = parse_semgrep_json(&std::fs::read_to_string(fixture("semgrep.json")).unwrap());
    assert_eq!(semgrep.len(), 2);
    assert_eq!(semgrep[0].location.as_deref(), Some("app/main.py:12"));
    assert!(semgrep[1].informational);

    let trivy = parse_trivy_json(&std::fs::read_to_string(fixture("trivy.json")).unwrap());
    assert_eq!(trivy.len(), 1);
    assert_eq!(trivy[0].rule_id.as_deref(), Some("CVE-2023-0001"));
    assert!(trivy[0].remediation.contains("1.0.2"));

    let gitleaks = parse_gitleaks_json(&std::fs::read_to_string(fixture("gitleaks.json")).unwrap());
    assert_eq!(gitleaks.len(), 1);
    let serialized = serde_json::to_string(&gitleaks).unwrap();
    assert!(
        !serialized.contains("AKIAIOSFODNN7EXAMPLE"),
        "secret value must be redacted"
    );
    assert!(serialized.contains("[REDACTED]"));
}

// ------------------------------------------------------------------ web flow

#[test]
fn web_assessment_end_to_end_is_persisted_audited_and_verified() {
    let root = tempfile::tempdir().unwrap();
    let headers = copy_headers(root.path());
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth("AUTH-WEB", &["example.com"], &[], &[], web_activities());
    orch.auth_store().unwrap().save(&auth).unwrap();

    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-WEB".into(),
            target: "https://example.com".into(),
            kind: AssessmentKind::Web,
            report_kind: None,
            headers_file: Some(headers),
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    assert_eq!(job.status, JobStatus::Planned);
    assert_eq!(job.stage, Stage::Plan);
    assert_eq!(job.report_kind, "technical");
    let job_id = job.id.clone();

    let job = orch.run_job(job, false).unwrap();
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "limitations: {:?}",
        job.limitations
    );
    assert_eq!(job.stage, Stage::Done);
    assert!(!job.findings.is_empty());
    let confirmed = job
        .findings
        .iter()
        .filter(|f| f.status == FindingStatus::Confirmed)
        .count();
    assert!(
        confirmed > 0,
        "static header findings backed by analysis evidence and references should be Confirmed"
    );
    assert!(job.findings.iter().all(|f| !f.references.is_empty()));
    assert!(
        job.findings.iter().all(
            |f| !f.evidence.is_empty() && f.evidence.iter().all(|e| e.content_hash.len() == 64)
        )
    );
    assert!(job.findings.iter().any(|f| f.severity == Severity::Medium));
    assert!(
        job.execution_records.is_empty(),
        "run_tools was not requested"
    );
    assert!(
        job.limitations
            .iter()
            .any(|l| l.contains("not requested") || l.contains("nuclei and zap were not run"))
    );
    assert!(
        job.tasks
            .iter()
            .all(|t| t.status == echelon_security::core::workflow::TaskStatus::Completed)
    );

    // Report file exists and is technical.
    let report_path = job.report_path.clone().expect("report path");
    let report = std::fs::read_to_string(&report_path).unwrap();
    assert!(report.contains("ECHELON SECURITY — Technical Assessment Report"));
    assert!(report.contains("## 2. Authorization and scope"));
    assert!(report.contains("Content-Security-Policy header is missing"));
    assert!(report.contains("Confirmed"));

    // Persisted job round-trips through the archive.
    let archive = Archive::new(&orch.data_dir).unwrap();
    let loaded = archive.load_job(&job_id).unwrap();
    assert_eq!(loaded.status, JobStatus::Completed);
    assert_eq!(loaded.findings.len(), job.findings.len());
    assert_eq!(loaded.stage, Stage::Done);
    assert_eq!(archive.list_jobs().unwrap().len(), 1);

    // Evidence integrity re-verification succeeds.
    let lines = orch.verify_job(&job_id).unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("evidence bundle digest matches"))
    );

    // Audit chain is intact and contains the workflow transitions.
    let actions: Vec<&str> = orch
        .audit
        .entries()
        .iter()
        .map(|e| e.action.as_str())
        .collect();
    for expected in ["assessment_created", "stage_completed"] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}"
        );
    }
    assert!(orch.audit.verify_chain().is_ok());

    // Every report kind renders from archived data.
    for kind in reporting::REPORT_KINDS {
        let text = reporting::render(&loaded, kind).unwrap();
        assert!(text.contains("ECHELON SECURITY"), "kind {kind}");
        assert!(text.contains(&job_id), "kind {kind}");
    }
    let bounty = reporting::render(&loaded, "bounty").unwrap();
    assert!(bounty.contains("NOT SENT"));
    assert!(bounty.contains("never sends disclosures automatically"));
    let enterprise = reporting::render(&loaded, "enterprise").unwrap();
    assert!(enterprise.contains("Governance and assurance notes"));
    let research = reporting::render(&loaded, "research").unwrap();
    assert!(research.contains("evidence chain"));
    let simple = reporting::render(&loaded, "simple").unwrap();
    assert!(
        simple.len() < report.len(),
        "simple report should be shorter than technical"
    );

    // Disclosure draft is written and marked unsent.
    let draft_path = orch.write_disclosure_draft(&job_id).unwrap();
    let draft = std::fs::read_to_string(&draft_path).unwrap();
    assert!(draft.contains("STATUS: DRAFT — NOT SENT"));
    let last = orch.audit.entries().last().unwrap();
    assert_eq!(last.action, "disclosure_draft_written");
    assert_eq!(last.details["sent"], false);

    // Resuming a completed job is a no-op: same findings, no duplicate tasks.
    let before = job.findings.len();
    let resumed = orch.resume_job(&job_id, false).unwrap();
    assert_eq!(resumed.findings.len(), before);
    assert_eq!(resumed.status, JobStatus::Completed);

    // Tampering with stored evidence is detected by verify_job.
    let mut tampered = archive.load_job(&job_id).unwrap();
    tampered.findings[0].evidence[0].content_hash = sha256_hex("different content");
    archive.save_job(&tampered).unwrap();
    let err = orch.verify_job(&job_id).unwrap_err();
    assert!(matches!(
        err,
        echelon_security::error::EchelonError::Validation(_)
    ));
    assert!(err.to_string().contains("bundle digest mismatch"));
}

// ------------------------------------------------------------------ denial paths

#[test]
fn out_of_scope_target_is_denied_and_archived_without_analysis() {
    let root = tempfile::tempdir().unwrap();
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth("AUTH-SCOPE", &["example.com"], &[], &[], web_activities());
    orch.auth_store().unwrap().save(&auth).unwrap();

    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-SCOPE".into(),
            target: "https://not-in-scope.example.net".into(),
            kind: AssessmentKind::Web,
            report_kind: None,
            headers_file: None,
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    assert_eq!(job.status, JobStatus::Denied);
    assert_eq!(job.stage, Stage::Done);
    assert!(
        job.limitations
            .iter()
            .any(|l| l.contains("outside the authorized scope"))
    );
    assert!(job.report_path.is_none());
    let last = orch.audit.entries().last().unwrap();
    assert_eq!(last.action, "assessment_denied");
    assert_eq!(
        last.target.as_deref(),
        Some("https://not-in-scope.example.net")
    );

    let job = orch.run_job(job, false).unwrap();
    assert_eq!(job.status, JobStatus::Denied);
    assert!(job.findings.is_empty());
    assert!(job.execution_records.is_empty());
    let archived = Archive::new(&orch.data_dir).unwrap().list_jobs().unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].status, JobStatus::Denied);
}

#[test]
fn active_tool_is_blocked_when_active_testing_disabled_even_with_approval() {
    let root = tempfile::tempdir().unwrap();
    let mut orch = Orchestrator::open(root.path()).unwrap();
    assert!(
        !orch.config.permissions.allow_active_testing,
        "default must be false"
    );
    let auth = make_auth(
        "AUTH-NET",
        &[],
        &["192.168.56.0/24"],
        &[],
        vec![
            Activity::NetworkInventory,
            Activity::Validation,
            Activity::Reporting,
        ],
    );
    orch.auth_store().unwrap().save(&auth).unwrap();

    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-NET".into(),
            target: "192.168.56.10".into(),
            kind: AssessmentKind::Network,
            report_kind: None,
            headers_file: None,
            spec_file: None,
            run_tools: true,
        })
        .unwrap();
    assert_eq!(job.status, JobStatus::Planned);
    let job = orch.run_job(job, true).unwrap();
    assert_eq!(job.execution_records.len(), 1);
    let rec = &job.execution_records[0];
    assert_eq!(rec.result, ExecutionResult::Denied);
    assert_eq!(rec.permission_status, PermissionStatus::Denied);
    assert!(
        rec.actual_command.is_none(),
        "denied tool must not have an actual command"
    );
    assert!(
        rec.error
            .as_deref()
            .unwrap_or("")
            .contains("allow_active_testing is false")
    );
    assert!(job.findings.is_empty());
    assert!(
        job.tasks
            .iter()
            .any(|t| t.status == echelon_security::core::workflow::TaskStatus::Denied)
    );
    assert!(
        orch.audit
            .entries()
            .iter()
            .any(|e| e.action == "tool_execution_denied")
    );
}

#[test]
fn network_job_without_run_tools_does_no_scanning() {
    let root = tempfile::tempdir().unwrap();
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth(
        "AUTH-NET2",
        &[],
        &["192.168.56.0/24"],
        &[],
        vec![
            Activity::NetworkInventory,
            Activity::Validation,
            Activity::Reporting,
        ],
    );
    orch.auth_store().unwrap().save(&auth).unwrap();
    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-NET2".into(),
            target: "192.168.56.10".into(),
            kind: AssessmentKind::Network,
            report_kind: None,
            headers_file: None,
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    let job = orch.run_job(job, false).unwrap();
    assert_eq!(job.status, JobStatus::Completed);
    assert!(job.execution_records.is_empty());
    assert!(job.findings.is_empty());
    assert!(
        job.limitations
            .iter()
            .any(|l| l.contains("performs no scanning"))
    );
    let report = std::fs::read_to_string(job.report_path.unwrap()).unwrap();
    assert!(report.contains("No external tool execution was attempted"));
}

#[test]
fn missing_inputs_are_reported_as_limitations_not_findings() {
    let root = tempfile::tempdir().unwrap();
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth("AUTH-EMPTY", &["example.com"], &[], &[], web_activities());
    orch.auth_store().unwrap().save(&auth).unwrap();
    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-EMPTY".into(),
            target: "https://example.com".into(),
            kind: AssessmentKind::Web,
            report_kind: Some("simple".into()),
            headers_file: None,
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    assert_eq!(job.stage, Stage::Plan);
    let job = orch.run_job(job, false).unwrap();
    assert_eq!(job.status, JobStatus::Completed);
    assert!(job.tasks.is_empty());
    assert!(job.findings.is_empty());
    assert!(
        job.limitations
            .iter()
            .any(|l| l.contains("No captured HTTP header file"))
    );
    let report = std::fs::read_to_string(job.report_path.unwrap()).unwrap();
    assert!(report.contains("No captured HTTP header file"));
    assert!(report.contains("Simple Assessment Report"));
}

// ------------------------------------------------------------------ source code

#[test]
fn source_code_assessment_detects_redacts_and_grades_findings() {
    let root = tempfile::tempdir().unwrap();
    let source_dir = fixture("source_sample");
    let auth = make_auth(
        "AUTH-SRC",
        &[],
        &[],
        &[source_dir.to_string_lossy().to_string()],
        vec![
            Activity::SourceCodeReview,
            Activity::Validation,
            Activity::Reporting,
        ],
    );
    let mut orch = Orchestrator::open(root.path()).unwrap();
    orch.auth_store().unwrap().save(&auth).unwrap();
    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-SRC".into(),
            target: source_dir.to_string_lossy().to_string(),
            kind: AssessmentKind::SourceCode,
            report_kind: None,
            headers_file: None,
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    let job = orch.run_job(job, false).unwrap();
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "limitations: {:?}",
        job.limitations
    );
    assert!(
        job.execution_records.is_empty(),
        "semgrep/gitleaks must not run without --run-tools"
    );
    assert_eq!(
        job.findings.len(),
        5,
        "findings: {:?}",
        job.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );

    let aws = job
        .findings
        .iter()
        .find(|f| f.title.contains("AWS access key"))
        .unwrap();
    assert_eq!(aws.status, FindingStatus::Confirmed);
    assert_eq!(aws.severity, Severity::High);
    assert!(aws.confidence >= 85);

    let generic = job
        .findings
        .iter()
        .find(|f| f.title.contains("Possible hardcoded secret"))
        .unwrap();
    assert_eq!(
        generic.status,
        FindingStatus::Likely,
        "heuristic pattern match must not be Confirmed"
    );
    assert_eq!(generic.severity, Severity::Medium);

    let unsafe_f = job
        .findings
        .iter()
        .find(|f| f.title.contains("unsafe"))
        .unwrap();
    assert_eq!(unsafe_f.status, FindingStatus::Informational);
    assert_eq!(unsafe_f.severity, Severity::Informational);

    let serialized = serde_json::to_string(&job).unwrap();
    for secret in [
        "AKIAIOSFODNN7EXAMPLE",
        "S3cr3t-Fixture-Value-9911",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        "MIIEowIBAAKCAQEA",
    ] {
        assert!(
            !serialized.contains(secret),
            "secret leaked into archived job: {secret}"
        );
    }
    let report = std::fs::read_to_string(&job.report_path.clone().unwrap()).unwrap();
    for secret in ["AKIAIOSFODNN7EXAMPLE", "S3cr3t-Fixture-Value-9911"] {
        assert!(
            !report.contains(secret),
            "secret leaked into report: {secret}"
        );
    }
    assert!(orch.verify_job(&job.id).is_ok());
}

// ------------------------------------------------------------------ api flow

#[test]
fn api_spec_assessment_produces_validated_findings() {
    let root = tempfile::tempdir().unwrap();
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth(
        "AUTH-API",
        &["api.example.com"],
        &[],
        &[],
        vec![
            Activity::ApiSpecReview,
            Activity::Validation,
            Activity::Reporting,
        ],
    );
    orch.auth_store().unwrap().save(&auth).unwrap();
    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-API".into(),
            target: "https://api.example.com".into(),
            kind: AssessmentKind::Api,
            report_kind: Some("bounty".into()),
            headers_file: None,
            spec_file: Some(fixture("openapi.json")),
            run_tools: false,
        })
        .unwrap();
    let job = orch.run_job(job, false).unwrap();
    assert_eq!(job.status, JobStatus::Completed);
    assert_eq!(
        job.findings.len(),
        3,
        "{:?}",
        job.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(
        job.findings
            .iter()
            .all(|f| f.status == FindingStatus::Confirmed)
    );
    let titles: Vec<&str> = job.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(titles.iter().any(|t| t.contains("plaintext HTTP")));
    assert!(titles.iter().any(|t| t.contains("query parameter")));
    assert!(titles.iter().any(|t| t.contains("explicitly empty")));
    assert!(job.report_path.as_ref().unwrap().ends_with("-bounty.md"));
}

// ------------------------------------------------------------------ audit tamper

#[test]
fn tampered_audit_log_blocks_reopen_and_verification() {
    let root = tempfile::tempdir().unwrap();
    let headers = copy_headers(root.path());
    let mut orch = Orchestrator::open(root.path()).unwrap();
    let auth = make_auth("AUTH-TAMPER", &["example.com"], &[], &[], web_activities());
    orch.auth_store().unwrap().save(&auth).unwrap();
    let job = orch
        .prepare_job(AssessRequest {
            auth_id: "AUTH-TAMPER".into(),
            target: "https://example.com".into(),
            kind: AssessmentKind::Web,
            report_kind: None,
            headers_file: Some(headers),
            spec_file: None,
            run_tools: false,
        })
        .unwrap();
    let _ = orch.run_job(job, false).unwrap();
    let audit_path = orch.audit.path().to_path_buf();
    drop(orch);

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let tampered = raw.replacen("\"assessment_created\"", "\"tampered_event\"", 1);
    assert_ne!(raw, tampered);
    std::fs::write(&audit_path, tampered).unwrap();
    assert!(
        AuditLog::open(&audit_path).is_err(),
        "tampered chain must fail to open"
    );
    assert!(
        Orchestrator::open(root.path()).is_err(),
        "orchestrator fails closed on tampered audit log"
    );
}
