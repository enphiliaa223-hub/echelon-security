use chrono::Utc;
use clap::{Parser, Subcommand};
use echelon_security::FRAMEWORK_NAME;
use echelon_security::adapters;
use echelon_security::archive::Archive;
use echelon_security::core::audit::AuditLog;
use echelon_security::core::authorization::{
    Activity, AuthStore, AuthorizationBasis, AuthorizationContext, AuthorizationStatus, Scope,
};
use echelon_security::core::config::Config;
use echelon_security::core::workflow::{AssessmentKind, Job, JobStatus};
use echelon_security::error::{EchelonError, Result};
use echelon_security::integrations::default_adapters;
use echelon_security::intelligence::{KnowledgeBase, validate_entry};
use echelon_security::orchestrator::{AssessRequest, Orchestrator};
use echelon_security::reporting;
use echelon_security::specialists::research::research;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "echelon",
    version,
    about = "ECHELON SECURITY — Universal AI Security Research & Assessment Framework (defensive, authorization-gated)"
)]
struct Cli {
    /// Workspace root containing config/ and the archive (default: current directory)
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize config, archive directories, and an example authorization template
    Init {
        /// Overwrite existing config and example authorization file
        #[arg(long)]
        force: bool,
    },
    /// Show or validate configuration
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Import, list, show, validate, or template authorization contexts
    Scope {
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// Detect external tool integrations (never installs or runs scans)
    Tools {
        #[command(subcommand)]
        cmd: ToolsCmd,
    },
    /// Passive research against the local validated knowledge catalog
    Research {
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        #[arg(long, default_value_t = 5)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Plan and run an authorization-gated assessment job
    Assess {
        /// Target URL, domain, IP/CIDR, or local path
        target: String,
        /// Authorization context id (imported under archive/auth/)
        #[arg(long)]
        auth: String,
        /// web | api | source_code | network | infrastructure | full
        #[arg(long, default_value = "web")]
        kind: String,
        /// Captured HTTP response headers file (web / full)
        #[arg(long)]
        headers_file: Option<PathBuf>,
        /// OpenAPI/Swagger JSON file (api / full)
        #[arg(long)]
        spec_file: Option<PathBuf>,
        /// simple | technical | bounty | enterprise | research
        #[arg(long)]
        report_kind: Option<String>,
        /// Request execution of applicable external tools
        #[arg(long)]
        run_tools: bool,
        /// Explicit human approval for external tool execution
        #[arg(long)]
        approve_tools: bool,
    },
    /// Resume an interrupted or completed job from its saved stage
    Resume {
        job_id: String,
        #[arg(long)]
        approve_tools: bool,
    },
    /// List jobs or show one job in detail
    Status {
        job_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Render a report for an archived job
    Report {
        job_id: String,
        /// Report kind (defaults to the job's own report kind)
        #[arg(long)]
        kind: Option<String>,
        /// Write to a specific file instead of the archive reports directory
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Write a responsible-disclosure draft (never sent)
    Disclosure { job_id: String },
    /// Re-verify evidence integrity and bundle digest for a job
    Validate { job_id: String },
    /// Verify or inspect the hash-chained audit log
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// List platform adapters and their honest verification status
    Platforms,
    /// Export the Markdown/YAML skill pack for a platform
    Skills {
        #[command(subcommand)]
        cmd: SkillsCmd,
    },
    /// Verify local environment, config, audit chain, catalog, tools, and skills
    Selfcheck,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the effective configuration
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Validate the effective configuration
    Validate,
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Import an authorization YAML file after structural validation
    Import { file: PathBuf },
    /// List imported authorization contexts
    List,
    /// Show one authorization context as YAML
    Show { id: String },
    /// Validate an authorization YAML file without importing it
    Validate { file: PathBuf },
    /// Write an example authorization template (status Pending, placeholder owner)
    Template {
        #[arg(default_value = "auth-template.yaml")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum ToolsCmd {
    /// Detect each tool: installed?, path, version, fixed command template
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Recompute the hash chain and confirm it is intact
    Verify,
    /// Show recent audit entries
    Show {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Export skills/*.md + manifest for a platform into an output directory
    Export {
        #[arg(long)]
        platform: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let root = cli.root;
    match cli.command {
        Commands::Init { force } => cmd_init(&root, force),
        Commands::Config { cmd } => cmd_config(&root, cmd),
        Commands::Scope { cmd } => cmd_scope(&root, cmd),
        Commands::Tools { cmd } => cmd_tools(cmd),
        Commands::Research { query, limit, json } => {
            cmd_research(&root, &query.join(" "), limit, json)
        }
        Commands::Assess {
            target,
            auth,
            kind,
            headers_file,
            spec_file,
            report_kind,
            run_tools,
            approve_tools,
        } => cmd_assess(
            &root,
            target,
            auth,
            kind,
            headers_file,
            spec_file,
            report_kind,
            run_tools,
            approve_tools,
        ),
        Commands::Resume {
            job_id,
            approve_tools,
        } => cmd_resume(&root, &job_id, approve_tools),
        Commands::Status { job_id, json } => cmd_status(&root, job_id.as_deref(), json),
        Commands::Report { job_id, kind, out } => cmd_report(&root, &job_id, kind.as_deref(), out),
        Commands::Disclosure { job_id } => cmd_disclosure(&root, &job_id),
        Commands::Validate { job_id } => cmd_validate(&root, &job_id),
        Commands::Audit { cmd } => cmd_audit(&root, cmd),
        Commands::Platforms => cmd_platforms(),
        Commands::Skills { cmd } => cmd_skills(&root, cmd),
        Commands::Selfcheck => cmd_selfcheck(&root),
    }
}

// ---------------------------------------------------------------- init/config

fn example_auth_template() -> AuthorizationContext {
    let now = Utc::now();
    AuthorizationContext {
        id: "AUTH-EXAMPLE-TEMPLATE".into(),
        target_owner: "REPLACE WITH THE ACTUAL TARGET OWNER".into(),
        basis: AuthorizationBasis::LocalLab,
        scope: Scope {
            domains: vec!["lab.example.invalid".into()],
            cidrs: vec!["192.168.56.0/24".into()],
            paths: vec!["./lab-samples".into()],
            excluded_domains: vec![],
            excluded_cidrs: vec![],
            excluded_paths: vec![],
            activities: vec![
                Activity::PassiveResearch,
                Activity::HttpHeaderReview,
                Activity::ApiSpecReview,
                Activity::SourceCodeReview,
                Activity::InfrastructureReview,
                Activity::NetworkInventory,
                Activity::ServiceDetection,
                Activity::WebAssessment,
                Activity::Validation,
                Activity::RiskAssessment,
                Activity::Reporting,
            ],
            excluded_activities: vec![],
            program_reference: None,
        },
        valid_from: now - chrono::Duration::days(1),
        valid_until: now + chrono::Duration::days(365),
        approved_by: "REPLACE WITH THE APPROVING PERSON".into(),
        reference: "REPLACE-WITH-YOUR-TICKET-OR-LETTER".into(),
        notes: "TEMPLATE ONLY. Status is Pending so it cannot be used until you review scope, dates, owner, and approval, then set status: active. A URL alone is never authorization.".into(),
        status: AuthorizationStatus::Pending,
        created_at: now,
    }
}

fn cmd_init(root: &Path, force: bool) -> Result<()> {
    let config_path = root.join("config").join("echelon.yaml");
    let config = if config_path.exists() && !force {
        Config::load_or_default(&config_path)?
    } else {
        let cfg = Config::default();
        cfg.save(&config_path)?;
        println!("wrote config: {}", config_path.display());
        cfg
    };
    let data_dir = {
        let configured = PathBuf::from(&config.storage.root);
        if configured.is_absolute() {
            configured
        } else {
            root.join(configured)
        }
    };
    std::fs::create_dir_all(&data_dir)?;
    let _ = Archive::new(&data_dir)?;
    let store = AuthStore::new(&data_dir)?;
    let template_path = store.dir().join("AUTH-EXAMPLE-TEMPLATE.yaml");
    if !template_path.exists() || force {
        store.save(&example_auth_template())?;
        println!(
            "wrote example authorization template (status Pending): {}",
            template_path.display()
        );
    } else {
        println!(
            "kept existing example authorization template: {}",
            template_path.display()
        );
    }
    println!("data directory: {}", data_dir.display());
    println!(
        "next: review/edit the template, set status: active, then run `echelon scope import <file>`."
    );
    Ok(())
}

fn cmd_config(root: &Path, cmd: ConfigCmd) -> Result<()> {
    let config_path = root.join("config").join("echelon.yaml");
    match cmd {
        ConfigCmd::Show { json } => {
            let cfg = Config::load_or_default(&config_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                print!("{}", serde_yaml::to_string(&cfg)?);
            }
        }
        ConfigCmd::Validate => {
            let cfg = Config::load_or_default(&config_path)?;
            cfg.validate()?;
            println!(
                "config OK ({}; file: {})",
                if config_path.exists() {
                    "loaded"
                } else {
                    "built-in defaults"
                },
                config_path.display()
            );
            println!(
                "require_human_approval={} allow_active_testing={} allow_auto_install={}",
                cfg.permissions.require_human_approval,
                cfg.permissions.allow_active_testing,
                cfg.permissions.allow_auto_install
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- scope

fn summarize_auth(a: &AuthorizationContext) -> String {
    format!(
        "{:<24} status={:<8} owner={} basis={} domains={} cidrs={} paths={} valid_until={}",
        a.id,
        serde_json::to_value(a.status)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default(),
        a.target_owner,
        serde_json::to_value(a.basis)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default(),
        a.scope.domains.len(),
        a.scope.cidrs.len(),
        a.scope.paths.len(),
        a.valid_until.to_rfc3339()
    )
}

fn cmd_scope(root: &Path, cmd: ScopeCmd) -> Result<()> {
    let mut orch = Orchestrator::open(root)?;
    match cmd {
        ScopeCmd::Import { file } => {
            let store = orch.auth_store()?;
            let ctx = store.import_file(&file)?;
            orch.audit.append(
                "cli",
                "authorization_imported",
                Some(&ctx.id),
                serde_json::json!({"source": file.to_string_lossy(), "status": serde_json::to_value(ctx.status).ok()}),
            )?;
            println!("imported authorization: {}", ctx.id);
            println!("{}", summarize_auth(&ctx));
            if ctx.status != AuthorizationStatus::Active {
                println!(
                    "note: status is not active; assessments using this context will be denied until it is active."
                );
            }
            if let Err(e) = ctx.validate(Utc::now()) {
                println!("note: currently not usable: {e}");
            }
        }
        ScopeCmd::List => {
            let items = orch.auth_store()?.list()?;
            if items.is_empty() {
                println!("no authorization contexts imported (use `echelon scope import <file>`).");
            }
            for a in items {
                println!("{}", summarize_auth(&a));
            }
        }
        ScopeCmd::Show { id } => {
            let ctx = orch.auth_store()?.load(&id)?;
            print!("{}", serde_yaml::to_string(&ctx)?);
        }
        ScopeCmd::Validate { file } => {
            let raw = std::fs::read_to_string(&file)?;
            let ctx: AuthorizationContext = serde_yaml::from_str(&raw)?;
            ctx.validate_structure()?;
            println!("structure OK: {}", ctx.id);
            match ctx.validate(Utc::now()) {
                Ok(()) => println!("currently usable: active and within validity window"),
                Err(e) => println!("not currently usable: {e}"),
            }
        }
        ScopeCmd::Template { out } => {
            let yaml = serde_yaml::to_string(&example_auth_template())?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, yaml)?;
            println!(
                "wrote authorization template (status Pending): {}",
                out.display()
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- tools

fn cmd_tools(cmd: ToolsCmd) -> Result<()> {
    let ToolsCmd::List { json } = cmd;
    let adapters = default_adapters();
    let mut detections = Vec::new();
    for adapter in &adapters {
        let detection = adapter.detect();
        let template = adapter
            .build_command("TARGET")
            .map(|v| v.join(" "))
            .unwrap_or_else(|e| format!("<unavailable: {e}>"));
        if json {
            detections.push(serde_json::json!({
                "id": adapter.id(),
                "display_name": adapter.display_name(),
                "description": adapter.description(),
                "activity": adapter.activity().as_str(),
                "command_template": template,
                "detection": detection,
            }));
        } else {
            println!("{}: {}", adapter.display_name(), detection.summary());
            println!(
                "  id={} activity={} binary={}",
                adapter.id(),
                adapter.activity().as_str(),
                adapter.binary()
            );
            println!("  purpose: {}", adapter.description());
            println!("  fixed command (TARGET placeholder): {template}");
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&detections)?);
    }
    Ok(())
}

// ---------------------------------------------------------------- research

fn cmd_research(root: &Path, query: &str, limit: usize, json: bool) -> Result<()> {
    let orch = Orchestrator::open(root)?;
    if query.trim().is_empty() {
        return Err(EchelonError::InvalidInput("research query is empty".into()));
    }
    let out = research(&orch.kb, query, limit.clamp(1, 100));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "catalog_version": orch.kb.version,
                "query": query,
                "entries": out.entries,
                "evidence": out.evidence,
            }))?
        );
    } else {
        println!(
            "local catalog version: {} | query: {query:?} | matches: {}",
            orch.kb.version,
            out.entries.len()
        );
        for e in &out.entries {
            println!("- [{}] {} — {}", e.category.as_str(), e.id, e.title);
            println!("  {}", e.summary);
            println!(
                "  reputation={} verified={} refs={}",
                e.source_reputation,
                e.verified,
                e.references.join(", ")
            );
        }
        if out.entries.is_empty() {
            println!(
                "no matches in the local validated catalog; no external lookup was performed."
            );
        }
        println!(
            "evidence: {} ({})",
            out.evidence.id, out.evidence.content_hash
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- assess / resume

#[allow(clippy::too_many_arguments)]
fn cmd_assess(
    root: &Path,
    target: String,
    auth: String,
    kind: String,
    headers_file: Option<PathBuf>,
    spec_file: Option<PathBuf>,
    report_kind: Option<String>,
    run_tools: bool,
    approve_tools: bool,
) -> Result<()> {
    let Some(kind) = AssessmentKind::parse(&kind) else {
        return Err(EchelonError::InvalidInput(format!(
            "unknown assessment kind '{kind}' (expected one of: web, api, source_code, network, infrastructure, full)"
        )));
    };
    let mut orch = Orchestrator::open(root)?;
    if approve_tools && !run_tools {
        println!(
            "note: --approve-tools was given without --run-tools; no external tool will be executed."
        );
    }
    let job = orch.prepare_job(AssessRequest {
        auth_id: auth,
        target,
        kind,
        report_kind,
        headers_file,
        spec_file,
        run_tools,
    })?;
    println!(
        "job: {} | kind: {} | stage after prepare: {}",
        job.id,
        job.kind.as_str(),
        job.stage.as_str()
    );
    if job.status == JobStatus::Denied {
        print_denied(&job);
        std::process::exit(2);
    }
    let job = orch.run_job(job, approve_tools)?;
    print_job_result(&job);
    if job.status == JobStatus::Denied {
        std::process::exit(2);
    }
    Ok(())
}

fn cmd_resume(root: &Path, job_id: &str, approve_tools: bool) -> Result<()> {
    let mut orch = Orchestrator::open(root)?;
    let job = orch.resume_job(job_id, approve_tools)?;
    print_job_result(&job);
    if job.status == JobStatus::Denied {
        std::process::exit(2);
    }
    Ok(())
}

fn print_denied(job: &Job) {
    println!("status: DENIED");
    for l in &job.limitations {
        println!("reason: {l}");
    }
}

fn print_job_result(job: &Job) {
    println!(
        "status: {} | stage: {}",
        job.status.as_str(),
        job.stage.as_str()
    );
    if job.status == JobStatus::Denied {
        print_denied(job);
        return;
    }
    println!("tasks: {}", job.tasks.len());
    for t in &job.tasks {
        println!(
            "  {} [{}] {} — {}",
            t.id,
            t.status.as_str(),
            t.name,
            t.summary
        );
    }
    let counts = job.status_counts();
    let fmt =
        |s: echelon_security::core::validation::FindingStatus| counts.get(&s).copied().unwrap_or(0);
    println!(
        "findings: {} | confirmed={} likely={} needs_review={} false_positive={} informational={}",
        job.findings.len(),
        fmt(echelon_security::core::validation::FindingStatus::Confirmed),
        fmt(echelon_security::core::validation::FindingStatus::Likely),
        fmt(echelon_security::core::validation::FindingStatus::NeedsReview),
        fmt(echelon_security::core::validation::FindingStatus::FalsePositive),
        fmt(echelon_security::core::validation::FindingStatus::Informational),
    );
    for f in &job.findings {
        println!(
            "  {} [{} | severity={} | confidence={}] {}",
            f.id,
            f.status.as_str(),
            f.severity.as_str(),
            f.confidence,
            f.title
        );
    }
    if !job.execution_records.is_empty() {
        println!("execution records:");
        for r in &job.execution_records {
            println!(
                "  {} tool={} permission={} result={} exit={:?} error={}",
                r.id,
                r.tool.as_deref().unwrap_or("-"),
                r.permission_status.as_str(),
                r.result.as_str(),
                r.exit_code,
                r.error.as_deref().unwrap_or("-")
            );
        }
    }
    if !job.limitations.is_empty() {
        println!("limitations ({}):", job.limitations.len());
        for l in &job.limitations {
            println!("  - {l}");
        }
    }
    if let Some(p) = &job.report_path {
        println!("report: {p}");
    }
}

// ---------------------------------------------------------------- status / report / disclosure / validate

fn cmd_status(root: &Path, job_id: Option<&str>, json: bool) -> Result<()> {
    let orch = Orchestrator::open(root)?;
    match job_id {
        None => {
            let jobs = orch.archive.list_jobs()?;
            if json {
                let list: Vec<_> = jobs
                    .iter()
                    .map(|j| {
                        serde_json::json!({
                            "id": j.id,
                            "created_at": j.created_at,
                            "kind": j.kind.as_str(),
                            "target": j.target,
                            "status": j.status.as_str(),
                            "stage": j.stage.as_str(),
                            "findings": j.findings.len(),
                            "report_path": j.report_path,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if jobs.is_empty() {
                println!("no jobs archived yet.");
            } else {
                println!(
                    "{:<30} {:<20} {:<14} {:<10} {:<8} {}",
                    "JOB", "CREATED (UTC)", "KIND", "STATUS", "FINDINGS", "TARGET"
                );
                for j in &jobs {
                    println!(
                        "{:<30} {:<20} {:<14} {:<10} {:<8} {}",
                        j.id,
                        j.created_at.format("%Y-%m-%d %H:%M:%S"),
                        j.kind.as_str(),
                        j.status.as_str(),
                        j.findings.len(),
                        j.target
                    );
                }
            }
        }
        Some(id) => {
            let job = orch.archive.load_job(id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&job)?);
            } else {
                println!(
                    "job: {} | kind: {} | status: {} | stage: {}",
                    job.id,
                    job.kind.as_str(),
                    job.status.as_str(),
                    job.stage.as_str()
                );
                println!("target: {}", job.target);
                println!("authorization: {}", job.authorization_id);
                println!(
                    "report kind: {} | tools approved: {} | report: {}",
                    job.report_kind,
                    job.human_approved_tools,
                    job.report_path.as_deref().unwrap_or("(none)")
                );
                println!("tasks:");
                for t in &job.tasks {
                    println!(
                        "  {} [{}] {} — {}",
                        t.id,
                        t.status.as_str(),
                        t.name,
                        t.summary
                    );
                }
                println!("findings ({}):", job.findings.len());
                for f in &job.findings {
                    println!(
                        "  {} [{} | severity={} | confidence={}] {} @ {}",
                        f.id,
                        f.status.as_str(),
                        f.severity.as_str(),
                        f.confidence,
                        f.title,
                        f.asset
                    );
                }
                println!("execution records ({}):", job.execution_records.len());
                for r in &job.execution_records {
                    println!(
                        "  {} tool={} permission={} result={} exit={:?} error={}",
                        r.id,
                        r.tool.as_deref().unwrap_or("-"),
                        r.permission_status.as_str(),
                        r.result.as_str(),
                        r.exit_code,
                        r.error.as_deref().unwrap_or("-")
                    );
                }
                if !job.limitations.is_empty() {
                    println!("limitations ({}):", job.limitations.len());
                    for l in &job.limitations {
                        println!("  - {l}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn cmd_report(root: &Path, job_id: &str, kind: Option<&str>, out: Option<PathBuf>) -> Result<()> {
    let orch = Orchestrator::open(root)?;
    let job = orch.archive.load_job(job_id)?;
    let kind = kind.unwrap_or(job.report_kind.as_str());
    let content = reporting::render(&job, kind)?;
    let path = match out {
        Some(p) => {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&p, &content)?;
            p
        }
        None => orch.archive.write_report(job_id, kind, &content)?,
    };
    println!(
        "report written: {} ({} bytes, kind={}, job={})",
        path.display(),
        content.len(),
        kind,
        job.id
    );
    Ok(())
}

fn cmd_disclosure(root: &Path, job_id: &str) -> Result<()> {
    let mut orch = Orchestrator::open(root)?;
    let path = orch.write_disclosure_draft(job_id)?;
    println!("disclosure DRAFT written: {}", path.display());
    println!(
        "status: DRAFT ONLY — NOT SENT. ECHELON never sends disclosures automatically; review manually."
    );
    Ok(())
}

fn cmd_validate(root: &Path, job_id: &str) -> Result<()> {
    let orch = Orchestrator::open(root)?;
    let job = orch.archive.load_job(job_id)?;
    let lines = orch.verify_job(job_id)?;
    println!(
        "job: {} | findings: {} | tasks: {} | execution records: {}",
        job.id,
        job.findings.len(),
        job.tasks.len(),
        job.execution_records.len()
    );
    for l in &lines {
        println!("- {l}");
    }
    let counts = job.status_counts();
    for (status, n) in &counts {
        println!("  {}: {}", status.as_str(), n);
    }
    println!("OK: evidence integrity and bundle digest verified.");
    Ok(())
}

// ---------------------------------------------------------------- audit

fn audit_log_path(root: &Path) -> Result<PathBuf> {
    let config_path = root.join("config").join("echelon.yaml");
    let config = Config::load_or_default(&config_path)?;
    let configured = PathBuf::from(&config.storage.root);
    let data_dir = if configured.is_absolute() {
        configured
    } else {
        root.join(configured)
    };
    Ok(data_dir.join(&config.logging.audit_log))
}

fn cmd_audit(root: &Path, cmd: AuditCmd) -> Result<()> {
    let path = audit_log_path(root)?;
    match cmd {
        AuditCmd::Verify => match AuditLog::open(&path) {
            Ok(log) => {
                log.verify_chain()
                    .map_err(|e| EchelonError::Validation(format!("audit chain invalid: {e}")))?;
                println!(
                    "audit chain OK: {} entr{} verified (last hash: {}…)",
                    log.entries().len(),
                    if log.entries().len() == 1 { "y" } else { "ies" },
                    &log.last_hash()[..16]
                );
                Ok(())
            }
            Err(e) => {
                eprintln!("audit chain INVALID: {e}");
                std::process::exit(3);
            }
        },
        AuditCmd::Show { limit, json } => {
            let log = AuditLog::open(&path)?;
            let tail = log.tail(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(tail)?);
            } else {
                for e in tail {
                    println!(
                        "#{:<4} {} {:<24} {:<28} target={} hash={}…",
                        e.seq,
                        e.timestamp.to_rfc3339(),
                        e.actor,
                        e.action,
                        e.target.as_deref().unwrap_or("-"),
                        &e.hash[..12.min(e.hash.len())]
                    );
                }
                if tail.is_empty() {
                    println!("audit log is empty.");
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- platforms / skills / selfcheck

fn cmd_platforms() -> Result<()> {
    for p in adapters::platforms() {
        println!(
            "{:<14} {:<26} mode={:<16} runtime_verified={:<5} {}",
            p.id,
            p.name,
            p.integration_mode.as_str(),
            p.runtime_verified,
            p.runtime_note
        );
    }
    Ok(())
}

fn cmd_skills(root: &Path, cmd: SkillsCmd) -> Result<()> {
    let SkillsCmd::Export {
        platform,
        out,
        skills_dir,
    } = cmd;
    let resolved = if skills_dir.is_absolute() || skills_dir.exists() {
        skills_dir
    } else {
        root.join(&skills_dir)
    };
    let res = adapters::export_skill_pack(&resolved, &out, &platform)?;
    println!(
        "exported skill pack for platform '{}' → {}",
        res.platform, res.out_dir
    );
    println!(
        "integration_mode={} runtime_verified={}",
        res.integration_mode, res.runtime_verified
    );
    println!("note: {}", res.runtime_note);
    println!("files: {}", res.files.join(", "));
    Ok(())
}

fn cmd_selfcheck(root: &Path) -> Result<()> {
    println!(
        "{FRAMEWORK_NAME} v{} — selfcheck",
        echelon_security::VERSION
    );
    println!("root: {}", root.display());
    let config_path = root.join("config").join("echelon.yaml");
    let config = Config::load_or_default(&config_path)?;
    config.validate()?;
    println!(
        "[ok] config validated ({}), human approval required={}, active testing allowed={}, auto install={}",
        if config_path.exists() {
            config_path.display().to_string()
        } else {
            "built-in defaults".into()
        },
        config.permissions.require_human_approval,
        config.permissions.allow_active_testing,
        config.permissions.allow_auto_install
    );
    let configured = PathBuf::from(&config.storage.root);
    let data_dir = if configured.is_absolute() {
        configured
    } else {
        root.join(configured)
    };
    let audit_path = data_dir.join(&config.logging.audit_log);
    match AuditLog::open(&audit_path) {
        Ok(log) => {
            log.verify_chain().map_err(EchelonError::Validation)?;
            println!(
                "[ok] audit chain verified ({} entries) at {}",
                log.entries().len(),
                audit_path.display()
            );
        }
        Err(e) => {
            println!(
                "[FAIL] audit chain could not be verified at {}: {e}",
                audit_path.display()
            );
            return Err(EchelonError::Validation(format!(
                "audit chain check failed: {e}"
            )));
        }
    }
    let kb = KnowledgeBase::builtin();
    let mut invalid = 0usize;
    for e in &kb.entries {
        if validate_entry(e).is_err() {
            invalid += 1;
        }
    }
    if invalid == 0 {
        println!(
            "[ok] built-in knowledge catalog valid ({} entries, version {})",
            kb.entries.len(),
            kb.version
        );
    } else {
        println!("[FAIL] built-in knowledge catalog has {invalid} invalid entr(ies)");
        return Err(EchelonError::Validation("built-in catalog invalid".into()));
    }
    println!(
        "[info] external tool detection (nothing is installed or executed by selfcheck beyond --version):"
    );
    for adapter in default_adapters() {
        let d = adapter.detect();
        println!("  {}", d.summary());
    }
    let skills_dir = {
        let in_root = root.join("skills");
        if in_root.is_dir() {
            in_root
        } else {
            PathBuf::from("skills")
        }
    };
    let manifest = skills_dir.join("manifest.yaml");
    let md_count = std::fs::read_dir(&skills_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("md"))
                .count()
        })
        .unwrap_or(0);
    if md_count > 0 {
        println!(
            "[ok] skills directory {}: {} Markdown skill file(s); manifest {}",
            skills_dir.display(),
            md_count,
            if manifest.exists() {
                "present"
            } else {
                "missing (optional)"
            }
        );
    } else {
        println!(
            "[warn] skills directory not found or has no .md files at {}",
            skills_dir.display()
        );
    }
    println!(
        "[ok] selfcheck finished. External tools reported as not installed are optional; Echelon never installs them."
    );
    Ok(())
}
