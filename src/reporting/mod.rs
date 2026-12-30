//! Report generation for all five report kinds.
//!
//! Reports are generated only from archived job data. They keep confirmed and
//! unverified findings clearly separated, never invent evidence, and never send
//! anything anywhere. Disclosure output is a draft for human review only.

use crate::core::risk::Severity;
use crate::core::validation::{Finding, FindingStatus};
use crate::core::workflow::{Job, JobStatus};
use crate::error::{EchelonError, Result};
use chrono::Utc;
use std::fmt::Write as _;

pub const REPORT_KINDS: &[&str] = &["simple", "technical", "bounty", "enterprise", "research"];

pub fn is_valid_kind(kind: &str) -> bool {
    REPORT_KINDS.contains(&kind)
}

pub fn kind_title(kind: &str) -> &'static str {
    match kind {
        "simple" => "Simple",
        "technical" => "Technical",
        "bounty" => "Bug Bounty",
        "enterprise" => "Enterprise",
        "research" => "Research",
        _ => "Technical",
    }
}

fn status_label(s: FindingStatus) -> &'static str {
    match s {
        FindingStatus::Confirmed => "Confirmed",
        FindingStatus::Likely => "Likely",
        FindingStatus::NeedsReview => "Needs Review",
        FindingStatus::FalsePositive => "False Positive",
        FindingStatus::Informational => "Informational",
    }
}

fn status_key(s: FindingStatus) -> &'static str {
    s.as_str()
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ").replace('\r', " ")
}

fn sorted_findings(job: &Job) -> Vec<&Finding> {
    let mut v: Vec<&Finding> = job.findings.iter().collect();
    v.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.id.cmp(&b.id))
    });
    v
}

fn count_status(job: &Job, status: FindingStatus) -> usize {
    job.findings.iter().filter(|f| f.status == status).count()
}

fn count_severity(job: &Job, severity: Severity) -> usize {
    job.findings
        .iter()
        .filter(|f| {
            f.severity == severity
                && !matches!(
                    f.status,
                    FindingStatus::FalsePositive | FindingStatus::Informational
                )
        })
        .count()
}

fn metadata_block(job: &Job, kind: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "| Field | Value |");
    let _ = writeln!(s, "|---|---|");
    let _ = writeln!(s, "| Job ID | `{}` |", cell(&job.id));
    let _ = writeln!(s, "| Report kind | {} (`{}`) |", kind_title(kind), kind);
    let _ = writeln!(
        s,
        "| Report generated at (UTC) | {} |",
        Utc::now().to_rfc3339()
    );
    let _ = writeln!(s, "| Assessment kind | `{}` |", job.kind.as_str());
    let _ = writeln!(s, "| Target (as provided) | `{}` |", cell(&job.target));
    let _ = writeln!(
        s,
        "| Authorization ID | `{}` |",
        cell(&job.authorization_id)
    );
    let _ = writeln!(s, "| Job status | `{}` |", job.status.as_str());
    let _ = writeln!(
        s,
        "| Tools approved for execution | `{}` |",
        job.human_approved_tools
    );
    let _ = writeln!(s, "| Findings total | {} |", job.findings.len());
    let _ = writeln!(
        s,
        "| Evidence items | {} |",
        job.evidence.len() + job.findings.iter().map(|f| f.evidence.len()).sum::<usize>()
    );
    let _ = writeln!(s, "| Execution records | {} |", job.execution_records.len());
    s
}

fn summary_block(job: &Job) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "| Status | Count |");
    let _ = writeln!(s, "|---|---:|");
    for st in [
        FindingStatus::Confirmed,
        FindingStatus::Likely,
        FindingStatus::NeedsReview,
        FindingStatus::FalsePositive,
        FindingStatus::Informational,
    ] {
        let _ = writeln!(s, "| {} | {} |", status_label(st), count_status(job, st));
    }
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "| Severity (non-informational, non-false-positive findings) | Count |"
    );
    let _ = writeln!(s, "|---|---:|");
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Informational,
    ] {
        let _ = writeln!(s, "| {} | {} |", sev.as_str(), count_severity(job, sev));
    }
    s
}

fn scope_block(job: &Job) -> String {
    let mut s = String::new();
    match &job.authorization {
        Some(a) => {
            let _ = writeln!(s, "- Authorization: `{}`", a.id);
            let _ = writeln!(s, "- Target owner: {}", a.target_owner);
            let _ = writeln!(s, "- Authorization basis: {}", a.basis);
            let _ = writeln!(s, "- Approved by: {}", a.approved_by);
            let _ = writeln!(
                s,
                "- Reference: {}",
                if a.reference.is_empty() {
                    "(none)"
                } else {
                    &a.reference
                }
            );
            let _ = writeln!(
                s,
                "- Validity window (UTC): {} → {}",
                a.valid_from, a.valid_until
            );
            let _ = writeln!(
                s,
                "- Domains: {}",
                if a.domains.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.domains.join("`, `"))
                }
            );
            let _ = writeln!(
                s,
                "- CIDRs: {}",
                if a.cidrs.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.cidrs.join("`, `"))
                }
            );
            let _ = writeln!(
                s,
                "- Local paths: {}",
                if a.paths.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.paths.join("`, `"))
                }
            );
            let _ = writeln!(
                s,
                "- Excluded domains: {}",
                if a.excluded_domains.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.excluded_domains.join("`, `"))
                }
            );
            let _ = writeln!(
                s,
                "- Excluded CIDRs: {}",
                if a.excluded_cidrs.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.excluded_cidrs.join("`, `"))
                }
            );
            let _ = writeln!(
                s,
                "- Excluded paths: {}",
                if a.excluded_paths.is_empty() {
                    "(none)".into()
                } else {
                    format!("`{}`", a.excluded_paths.join("`, `"))
                }
            );
            let _ = writeln!(s, "- Permitted activities: `{}`", a.activities.join("`, `"));
        }
        None => {
            let _ = writeln!(
                s,
                "- Authorization snapshot not stored on this job (job may have been denied before execution)."
            );
        }
    }
    s
}

fn task_block(job: &Job) -> String {
    let mut s = String::new();
    if job.tasks.is_empty() {
        let _ = writeln!(
            s,
            "_No specialist tasks were planned or executed for this job._"
        );
        return s;
    }
    let _ = writeln!(s, "| Task | Specialist | Activity | Status | Summary |");
    let _ = writeln!(s, "|---|---|---|---|---|");
    for t in &job.tasks {
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} |",
            cell(&t.name),
            t.specialist,
            t.activity.map(|a| a.as_str()).unwrap_or("-"),
            t.status.as_str(),
            cell(&t.summary)
        );
    }
    s
}

fn execution_block(job: &Job) -> String {
    let mut s = String::new();
    if job.execution_records.is_empty() {
        let _ = writeln!(
            s,
            "No external tool execution was attempted during this job. Absence of tool output is not evidence that a target is secure."
        );
        return s;
    }
    let _ = writeln!(
        s,
        "| Record | Tool | Operation | Permission | Result | Exit | Error |"
    );
    let _ = writeln!(s, "|---|---|---|---|---|---|---|");
    for r in &job.execution_records {
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            r.id,
            r.tool.as_deref().unwrap_or("-"),
            cell(&r.operation),
            r.permission_status.as_str(),
            r.result.as_str(),
            r.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".into()),
            cell(r.error.as_deref().unwrap_or("-"))
        );
    }
    for r in &job.execution_records {
        if let Some(cmd) = &r.actual_command {
            let _ = writeln!(
                s,
                "\n- `{}` actual command: `{}` (environment: `{}`)",
                r.id,
                cell(&cmd.join(" ")),
                r.environment.as_str()
            );
        } else if let Some(cmd) = &r.requested_command {
            let _ = writeln!(
                s,
                "\n- `{}` requested command (not executed): `{}`",
                r.id,
                cell(&cmd.join(" "))
            );
        }
    }
    s
}

fn limitations_block(job: &Job) -> String {
    let mut s = String::new();
    if job.limitations.is_empty() {
        let _ = writeln!(
            s,
            "- No additional limitations were recorded by the pipeline."
        );
    } else {
        for l in &job.limitations {
            let _ = writeln!(s, "- {}", l);
        }
    }
    s
}

fn finding_table(job: &Job, status: FindingStatus) -> String {
    let mut s = String::new();
    let items: Vec<&Finding> = sorted_findings(job)
        .into_iter()
        .filter(|f| f.status == status)
        .collect();
    if items.is_empty() {
        let _ = writeln!(s, "_None._\n");
        return s;
    }
    let _ = writeln!(
        s,
        "| ID | Severity | Confidence | Title | Asset | Component | Source |"
    );
    let _ = writeln!(s, "|---|---|---:|---|---|---|---|");
    for f in items {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} |",
            f.id,
            f.severity.as_str(),
            f.confidence,
            cell(&f.title),
            cell(&f.asset),
            cell(&f.component),
            f.source_tool.as_deref().unwrap_or("-")
        );
    }
    s
}

fn finding_details(f: &Finding, include_history: bool) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "### {} — {}", f.id, f.title);
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "- **Status:** {} (`{}`)",
        status_label(f.status),
        status_key(f.status)
    );
    let _ = writeln!(s, "- **Severity:** {}", f.severity.as_str());
    let _ = writeln!(
        s,
        "- **Confidence (separate from severity):** {}/100",
        f.confidence
    );
    let _ = writeln!(s, "- **Asset:** `{}`", f.asset);
    let _ = writeln!(s, "- **Component / location:** `{}`", f.component);
    let _ = writeln!(
        s,
        "- **Source:** {}",
        f.source_tool.as_deref().unwrap_or("-")
    );
    if let Some(label) = &f.scanner_label {
        let _ = writeln!(
            s,
            "- **Untrusted scanner label:** `{}` (used only as a scoring input, not as a verdict)",
            label
        );
    }
    let _ = writeln!(s, "\n**Description**\n\n{}\n", f.description.trim());
    let _ = writeln!(s, "**Evidence**");
    let _ = writeln!(s);
    if f.evidence.is_empty() {
        let _ = writeln!(s, "- No evidence attached.");
    } else {
        let _ = writeln!(
            s,
            "| Evidence ID | Kind | Source | Supports finding | Content SHA-256 | Summary |"
        );
        let _ = writeln!(s, "|---|---|---|---|---|---|");
        for e in &f.evidence {
            let _ = writeln!(
                s,
                "| `{}` | {} | {} | {} | `{}` | {} |",
                e.id,
                e.kind.as_str(),
                cell(&e.source),
                e.supports_finding,
                e.content_hash,
                cell(&e.summary)
            );
        }
    }
    let _ = writeln!(
        s,
        "\n**Remediation**\n\n{}\n",
        if f.remediation.trim().is_empty() {
            "-"
        } else {
            f.remediation.trim()
        }
    );
    if !f.references.is_empty() {
        let _ = writeln!(s, "**References**\n");
        for r in &f.references {
            let _ = writeln!(s, "- {r}");
        }
        let _ = writeln!(s);
    }
    if let Some(rationale) = &f.risk_rationale {
        let _ = writeln!(s, "**Risk rationale**\n\n{rationale}\n");
        if !f.risk_factors.is_empty() {
            let _ = writeln!(s, "Risk factors: `{}`\n", f.risk_factors.join("`, `"));
        }
    }
    if include_history && !f.verification_history.is_empty() {
        let _ = writeln!(s, "**Verification history**\n");
        let _ = writeln!(
            s,
            "| Timestamp (UTC) | Actor | Action | Before | After | Note |"
        );
        let _ = writeln!(s, "|---|---|---|---|---|---|");
        for h in &f.verification_history {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} |",
                h.timestamp.to_rfc3339(),
                h.actor,
                h.action,
                status_label(h.status_before),
                status_label(h.status_after),
                cell(&h.note)
            );
        }
        let _ = writeln!(s);
    }
    s
}

fn disclosure_eligible(job: &Job) -> Vec<&Finding> {
    sorted_findings(job)
        .into_iter()
        .filter(|f| matches!(f.status, FindingStatus::Confirmed | FindingStatus::Likely))
        .collect()
}

fn disclosure_body(job: &Job) -> String {
    let mut s = String::new();
    let eligible = disclosure_eligible(job);
    let _ = writeln!(
        s,
        "# Responsible Disclosure Draft — {} — `{}`",
        job.id, job.target
    );
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "> **STATUS: DRAFT — NOT SENT.** This text was generated locally for human review. ECHELON SECURITY does not send disclosures, emails, or messages automatically."
    );
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "**To:** [security contact / bug bounty program — fill in manually]"
    );
    let _ = writeln!(
        s,
        "**From:** [reporter name and contact — fill in manually]"
    );
    let _ = writeln!(s, "**Authorization reference:** `{}`", job.authorization_id);
    if let Some(a) = &job.authorization {
        let _ = writeln!(s, "**Program / authorization basis:** {}", a.basis);
        if !a.reference.is_empty() {
            let _ = writeln!(s, "**Reference:** {}", a.reference);
        }
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "## Summary");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "During an authorized assessment of `{}` (job `{}`), ECHELON SECURITY recorded {} finding(s) that are Confirmed or Likely. Findings marked Needs Review or left as scanner-only observations are deliberately not included as claims.",
        job.target,
        job.id,
        eligible.len()
    );
    let _ = writeln!(s);
    if eligible.is_empty() {
        let _ = writeln!(
            s,
            "No Confirmed or Likely findings are available to report. This draft is intentionally empty of vulnerability claims."
        );
    }
    for (i, f) in eligible.iter().enumerate() {
        let _ = writeln!(s, "## {}. {} ({})", i + 1, f.title, status_label(f.status));
        let _ = writeln!(s);
        let _ = writeln!(s, "- **Finding ID:** {}", f.id);
        let _ = writeln!(s, "- **Affected asset:** `{}`", f.asset);
        let _ = writeln!(s, "- **Component:** `{}`", f.component);
        let _ = writeln!(
            s,
            "- **Severity:** {} | **Confidence:** {}/100",
            f.severity.as_str(),
            f.confidence
        );
        let _ = writeln!(s, "- **Status:** {}", status_label(f.status));
        let _ = writeln!(s, "\n**Description:** {}\n", f.description.trim());
        let _ = writeln!(
            s,
            "**Evidence references:** {}",
            if f.evidence.is_empty() {
                "none".into()
            } else {
                f.evidence
                    .iter()
                    .map(|e| format!("`{}` ({})", e.id, e.kind.as_str()))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        let _ = writeln!(s, "\n**Remediation:** {}\n", f.remediation.trim());
        if !f.references.is_empty() {
            let _ = writeln!(s, "**References:**\n");
            for r in &f.references {
                let _ = writeln!(s, "- {r}");
            }
            let _ = writeln!(s);
        }
    }
    let _ = writeln!(s, "## Notes for the recipient");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "- Reproduction steps: [add only non-destructive, minimal steps the owner can repeat on their own systems]."
    );
    let _ = writeln!(
        s,
        "- Requested remediation: apply the remediation described for each finding and confirm when fixed."
    );
    let _ = writeln!(
        s,
        "- This draft does not claim any finding is Critical unless the status is Confirmed and the risk model assigned Critical from confirmed evidence."
    );
    s
}

/// Render the full report for a job in the requested format.
pub fn render(job: &Job, kind: &str) -> Result<String> {
    if !is_valid_kind(kind) {
        return Err(EchelonError::InvalidInput(format!(
            "unknown report kind '{kind}' (expected one of: {})",
            REPORT_KINDS.join(", ")
        )));
    }
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# ECHELON SECURITY — {} Assessment Report",
        kind_title(kind)
    );
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "> Generated from archived job data only. DRAFT / internal use unless reviewed and released by the owner."
    );
    let _ = writeln!(s);

    // Metadata is present in every report kind.
    s.push_str(&metadata_block(job, kind));
    let _ = writeln!(s);

    if kind == "simple" {
        let _ = writeln!(s, "## Summary");
        let _ = writeln!(s);
        s.push_str(&summary_block(job));
        let _ = writeln!(s, "## Findings overview");
        let _ = writeln!(s);
        for st in [
            FindingStatus::Confirmed,
            FindingStatus::Likely,
            FindingStatus::NeedsReview,
            FindingStatus::FalsePositive,
            FindingStatus::Informational,
        ] {
            let _ = writeln!(s, "### {} ({})", status_label(st), count_status(job, st));
            let _ = writeln!(s);
            s.push_str(&finding_table(job, st));
        }
        let _ = writeln!(s, "## What to do next");
        let _ = writeln!(s);
        if count_status(job, FindingStatus::Confirmed) == 0 {
            let _ = writeln!(
                s,
                "- No findings are Confirmed yet. Treat Likely and Needs Review items as leads that need independent validation before remediation prioritization."
            );
        } else {
            let _ = writeln!(
                s,
                "- Prioritize Confirmed findings by severity; each confirmed item includes remediation guidance in the detailed report (`--report-kind technical`)."
            );
        }
        let _ = writeln!(
            s,
            "- Review the limitations section; this assessment did not test everything."
        );
        let _ = writeln!(s, "\n## Limitations\n");
        s.push_str(&limitations_block(job));
        return Ok(s);
    }

    // Non-simple reports: executive summary, scope, methodology, then details.
    let _ = writeln!(s, "## 1. Executive summary");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "Assessment job `{}` targeted `{}` using the `{}` workflow. Of {} recorded finding(s): {} Confirmed, {} Likely, {} Needs Review, {} False Positive, {} Informational. Severity and confidence are reported separately; an unconfirmed finding is never auto-classified Critical from a scanner label.",
        job.id,
        job.target,
        job.kind.as_str(),
        job.findings.len(),
        count_status(job, FindingStatus::Confirmed),
        count_status(job, FindingStatus::Likely),
        count_status(job, FindingStatus::NeedsReview),
        count_status(job, FindingStatus::FalsePositive),
        count_status(job, FindingStatus::Informational)
    );
    let _ = writeln!(s);
    if job.status == JobStatus::Denied {
        let _ = writeln!(
            s,
            "**The job was denied by the authorization/policy gate. No specialist analysis was performed and no findings exist.**"
        );
        let _ = writeln!(s);
    }
    s.push_str(&summary_block(job));
    let _ = writeln!(s);

    let _ = writeln!(s, "## 2. Authorization and scope");
    let _ = writeln!(s);
    s.push_str(&scope_block(job));
    let _ = writeln!(s);

    let _ = writeln!(s, "## 3. Methodology and tasks");
    let _ = writeln!(s);
    let method = match job.kind {
        crate::core::workflow::AssessmentKind::Web => {
            "Static analysis of user-supplied captured HTTP response headers (no live request by the specialist); optional approved execution of nuclei/zap through the policy-gated engine."
        }
        crate::core::workflow::AssessmentKind::Api => {
            "Static review of a user-supplied OpenAPI/Swagger JSON specification (no API calls)."
        }
        crate::core::workflow::AssessmentKind::SourceCode => {
            "Read-only pattern scan of an authorized local source tree with secret redaction; optional approved execution of semgrep/gitleaks."
        }
        crate::core::workflow::AssessmentKind::Network => {
            "Optional approved execution of nmap with fixed non-destructive flags (`-sV --version-light -T3`), producing informational inventory findings only."
        }
        crate::core::workflow::AssessmentKind::Infrastructure => {
            "Optional approved execution of `trivy fs` against an authorized local path; no remote infrastructure access."
        }
        crate::core::workflow::AssessmentKind::Full => {
            "Applies every applicable static specialist to the supplied inputs and optionally runs approved external tools whose target form and activity fit the authorization."
        }
    };
    let _ = writeln!(s, "{method}\n");
    s.push_str(&task_block(job));
    let _ = writeln!(s);

    let _ = writeln!(s, "## 4. Tool execution records");
    let _ = writeln!(s);
    s.push_str(&execution_block(job));
    let _ = writeln!(s);

    let _ = writeln!(s, "## 5. Findings");
    let _ = writeln!(s);
    let ordered = [
        FindingStatus::Confirmed,
        FindingStatus::Likely,
        FindingStatus::NeedsReview,
        FindingStatus::FalsePositive,
        FindingStatus::Informational,
    ];
    for st in ordered {
        let _ = writeln!(s, "### 5.{} {}", status_label(st), "");
        let _ = writeln!(s);
        let items: Vec<&Finding> = sorted_findings(job)
            .into_iter()
            .filter(|f| f.status == st)
            .collect();
        if items.is_empty() {
            let _ = writeln!(s, "_None._\n");
            continue;
        }
        // Enterprise reports focus detail on actionable items and summarize the rest.
        if kind == "enterprise"
            && matches!(
                st,
                FindingStatus::FalsePositive | FindingStatus::Informational
            )
        {
            s.push_str(&finding_table(job, st));
            let _ = writeln!(s);
            continue;
        }
        for f in items {
            s.push_str(&finding_details(
                f,
                kind == "technical" || kind == "research" || kind == "bounty",
            ));
        }
    }

    if kind == "enterprise" {
        let _ = writeln!(s, "## 6. Governance and assurance notes");
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "- Authorization is enforced in code at the execution layer; a URL or hostname alone is never treated as authorization."
        );
        let _ = writeln!(
            s,
            "- Prohibited operation classes (exploitation, credential theft, persistence, evasion, destructive actions, denial of service, exfiltration, lateral movement) are blocked regardless of scope."
        );
        let _ = writeln!(
            s,
            "- Every tool invocation attempt — denied, unavailable, failed, or successful — is recorded with permission status and result."
        );
        let _ = writeln!(
            s,
            "- Evidence carries SHA-256 content hashes; audit events are stored in a SHA-256 hash-chained JSONL log. Verify with `echelon audit verify` and re-check evidence integrity from the archived job."
        );
        let _ = writeln!(
            s,
            "- Platform adapters other than the local CLI are skill-pack exports only; runtime compatibility with third-party AI hosts is not claimed."
        );
        let _ = writeln!(s);
    }

    if kind == "research" {
        let _ = writeln!(s, "## 6. Research notes and evidence chain");
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "- Research mode treats every finding as a hypothesis to be tested. Confirmed requires independent non-scanner evidence plus at least one reference; scanner output alone can reach at most Likely."
        );
        let _ = writeln!(
            s,
            "- The local intelligence catalog is an offline curated seed; imported entries must pass reference/trust validation. No live feed sync was performed."
        );
        let _ = writeln!(
            s,
            "- Re-run `echelon validate <job-id>` to re-verify the archived evidence integrity and the evidence bundle digest."
        );
        let _ = writeln!(s, "\n### Findings with evidence chains\n");
        let with_evidence: Vec<&Finding> = sorted_findings(job)
            .into_iter()
            .filter(|f| !f.evidence.is_empty())
            .collect();
        if with_evidence.is_empty() {
            let _ = writeln!(s, "_No findings carry evidence._\n");
        } else {
            let _ = writeln!(
                s,
                "| Finding | Status | Evidence IDs | Evidence kinds | Content hashes (short) |"
            );
            let _ = writeln!(s, "|---|---|---|---|---|");
            for f in with_evidence {
                let ids = f
                    .evidence
                    .iter()
                    .map(|e| format!("`{}`", e.id))
                    .collect::<Vec<_>>()
                    .join(", ");
                let kinds = f
                    .evidence
                    .iter()
                    .map(|e| e.kind.as_str().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let hashes = f
                    .evidence
                    .iter()
                    .map(|e| {
                        format!(
                            "`{}…`",
                            &e.content_hash.chars().take(12).collect::<String>()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    s,
                    "| {} {} | {} | {} | {} | {} |",
                    f.id,
                    cell(&f.title),
                    status_label(f.status),
                    ids,
                    kinds,
                    hashes
                );
            }
            let _ = writeln!(s);
        }
        let _ = writeln!(s, "### Limitations and threats to validity\n");
        let _ = writeln!(
            s,
            "- Pattern/static analysis cannot prove absence of vulnerabilities; false negatives are expected."
        );
        let _ = writeln!(
            s,
            "- User-supplied captures and specifications may be stale or incomplete."
        );
        let _ = writeln!(
            s,
            "- Unverified scanner labels are inputs to scoring, not conclusions."
        );
        let _ = writeln!(s);
    }

    if kind == "bounty" {
        let _ = writeln!(s, "## 6. Responsible disclosure draft (NOT SENT)");
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "The text below is a draft. ECHELON SECURITY never sends disclosures automatically. Review scope rules, program policy, and evidence before any manual submission."
        );
        let _ = writeln!(s);
        let body = disclosure_body(job);
        for line in body.lines() {
            // Demote draft headings so the report structure stays readable.
            if let Some(rest) = line.strip_prefix("## ") {
                let _ = writeln!(s, "### {rest}");
            } else if let Some(rest) = line.strip_prefix("# ") {
                let _ = writeln!(s, "#### {rest}");
            } else {
                let _ = writeln!(s, "{line}");
            }
        }
        let _ = writeln!(s);
    }

    // `simple` returned early. `technical` has sections 1-5, so Limitations
    // is section 6; enterprise/research/bounty have an extra section 6 first.
    let n = if kind == "technical" { 6 } else { 7 };
    let _ = writeln!(s, "## {n}. Limitations");
    let _ = writeln!(s);
    s.push_str(&limitations_block(job));
    let _ = writeln!(s);

    let _ = writeln!(s, "## {}. Evidence register (job-level)", n + 1);
    let _ = writeln!(s);
    if job.evidence.is_empty() {
        let _ = writeln!(s, "_No job-level evidence items recorded._");
    } else {
        let _ = writeln!(
            s,
            "| Evidence ID | Kind | Source | Supports finding | Content SHA-256 | Summary |"
        );
        let _ = writeln!(s, "|---|---|---|---|---|---|");
        for e in &job.evidence {
            let _ = writeln!(
                s,
                "| `{}` | {} | {} | {} | `{}` | {} |",
                e.id,
                e.kind.as_str(),
                cell(&e.source),
                e.supports_finding,
                e.content_hash,
                cell(&e.summary)
            );
        }
    }
    let _ = writeln!(s);

    let _ = writeln!(s, "## {}. Audit and disclaimer", n + 2);
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "- Audit events for this job are recorded in the hash-chained audit log (`echelon audit verify`)."
    );
    let _ = writeln!(
        s,
        "- This report reflects only the evidence archived with job `{}`. Findings marked Likely, Needs Review, False Positive, or Informational must not be presented as confirmed vulnerabilities.",
        job.id
    );
    let _ = writeln!(s, "- No report is a guarantee that a system is secure.");
    Ok(s)
}

/// Standalone responsible-disclosure draft (never sent).
pub fn render_disclosure(job: &Job) -> String {
    let mut s = disclosure_body(job);
    let _ = writeln!(s, "\n## Evidence appendix\n");
    let eligible = disclosure_eligible(job);
    if eligible.is_empty() {
        let _ = writeln!(s, "No eligible findings.");
    }
    for f in eligible {
        let _ = writeln!(s, "### {} — {}", f.id, f.title);
        for e in &f.evidence {
            let _ = writeln!(
                s,
                "- `{}` ({}) source `{}` hash `{}` — {}",
                e.id,
                e.kind.as_str(),
                e.source,
                e.content_hash,
                e.summary
            );
        }
        let _ = writeln!(s);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_kinds_are_validated() {
        assert!(is_valid_kind("technical"));
        assert!(is_valid_kind("bounty"));
        assert!(!is_valid_kind("pdf"));
        let job = crate::core::workflow::Job {
            id: "JOB-T".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            kind: crate::core::workflow::AssessmentKind::Web,
            target: "https://example.com".into(),
            authorization_id: "AUTH-T".into(),
            authorization: None,
            report_kind: "technical".into(),
            inputs: Default::default(),
            human_approved_tools: false,
            status: JobStatus::Completed,
            stage: crate::core::workflow::Stage::Done,
            tasks: vec![],
            evidence: vec![],
            findings: vec![],
            execution_records: vec![],
            limitations: vec![],
            report_path: None,
        };
        assert!(render(&job, "pdf").is_err());
        for kind in REPORT_KINDS {
            let out = render(&job, kind).unwrap();
            assert!(out.contains("ECHELON SECURITY"));
            assert!(out.contains("JOB-T"));
        }
        let bounty = render(&job, "bounty").unwrap();
        assert!(bounty.contains("NOT SENT"));
        assert!(bounty.contains("never sends disclosures automatically"));
    }
}
