//! End-to-end CLI test using the compiled `echelon` binary against a temporary
//! workspace. No external tool is ever executed by these tests.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn echelon(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_echelon"))
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .expect("failed to launch echelon binary")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

fn manifest_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn assert_ok(o: &Output, what: &str) {
    assert!(
        o.status.success(),
        "{what} failed with {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        stdout(o),
        stderr(o)
    );
}

fn parse_job_id(out: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix("job: "))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("no job id in output")
        .to_string()
}

#[test]
fn cli_full_lifecycle_and_tamper_detection() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();

    // init
    let o = echelon(r, &["init"]);
    assert_ok(&o, "init");
    assert!(stdout(&o).contains("wrote config"));
    assert!(r.join("config").join("echelon.yaml").exists());
    let template = r
        .join("archive")
        .join("auth")
        .join("AUTH-EXAMPLE-TEMPLATE.yaml");
    assert!(template.exists());

    // selfcheck
    let o = echelon(r, &["selfcheck"]);
    assert_ok(&o, "selfcheck");
    let sc = stdout(&o);
    assert!(sc.contains("selfcheck finished"));
    assert!(sc.contains("audit chain verified"));
    assert!(sc.contains("built-in knowledge catalog valid"));

    // config show / validate
    let o = echelon(r, &["config", "validate"]);
    assert_ok(&o, "config validate");
    assert!(stdout(&o).contains("require_human_approval=true"));
    let o = echelon(r, &["config", "show", "--json"]);
    assert_ok(&o, "config show");
    let cfg: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(cfg["permissions"]["allow_active_testing"], false);
    assert_eq!(cfg["permissions"]["allow_auto_install"], false);

    // scope list shows template as Pending and non-usable
    let o = echelon(r, &["scope", "list"]);
    assert_ok(&o, "scope list");
    assert!(stdout(&o).contains("AUTH-EXAMPLE-TEMPLATE"));
    assert!(stdout(&o).contains("status=pending"));

    // prepare an active copy of the template, with example.com in scope
    let custom = r.join("custom-auth.yaml");
    let yaml = std::fs::read_to_string(&template)
        .unwrap()
        .replace("status: pending", "status: active")
        .replace("lab.example.invalid", "example.com");
    std::fs::write(&custom, yaml).unwrap();

    let o = echelon(r, &["scope", "validate", custom.to_str().unwrap()]);
    assert_ok(&o, "scope validate");
    assert!(stdout(&o).contains("structure OK"));
    assert!(stdout(&o).contains("currently usable"));

    let o = echelon(r, &["scope", "import", custom.to_str().unwrap()]);
    assert_ok(&o, "scope import");
    assert!(stdout(&o).contains("imported authorization: AUTH-EXAMPLE-TEMPLATE"));

    // out-of-scope assessment is denied with exit code 2
    let o = echelon(
        r,
        &[
            "assess",
            "https://not-in-scope.example.net",
            "--auth",
            "AUTH-EXAMPLE-TEMPLATE",
            "--kind",
            "web",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "stdout: {} stderr: {}",
        stdout(&o),
        stderr(&o)
    );
    assert!(stdout(&o).contains("DENIED"));
    assert!(stdout(&o).contains("outside the authorized scope"));

    // authorized web assessment on the fixture capture
    let headers = fixture("http_headers.txt");
    let o = echelon(
        r,
        &[
            "assess",
            "https://example.com",
            "--auth",
            "AUTH-EXAMPLE-TEMPLATE",
            "--kind",
            "web",
            "--headers-file",
            &headers,
            "--report-kind",
            "simple",
        ],
    );
    assert_ok(&o, "assess web");
    let out = stdout(&o);
    assert!(out.contains("status: completed"), "{out}");
    assert!(out.contains("confirmed="), "{out}");
    let job_id = parse_job_id(&out);
    let r = r.to_path_buf();

    // status list + single (json)
    let o = echelon(&r, &["status"]);
    assert_ok(&o, "status list");
    assert!(stdout(&o).contains(&job_id));
    let o = echelon(&r, &["status", &job_id, "--json"]);
    assert_ok(&o, "status show json");
    let job: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(job["status"], "completed");
    assert_eq!(job["stage"], "done");
    assert_eq!(job["report_kind"], "simple");
    assert!(job["findings"].as_array().unwrap().len() >= 5);

    // extra report kind
    let o = echelon(&r, &["report", &job_id, "--kind", "enterprise"]);
    assert_ok(&o, "report enterprise");
    assert!(stdout(&o).contains("kind=enterprise"));
    let enterprise_path = r
        .join("archive")
        .join("reports")
        .join(format!("{job_id}-enterprise.md"));
    assert!(enterprise_path.exists());
    assert!(
        std::fs::read_to_string(&enterprise_path)
            .unwrap()
            .contains("Governance and assurance notes")
    );

    // disclosure draft (never sent)
    let o = echelon(&r, &["disclosure", &job_id]);
    assert_ok(&o, "disclosure");
    assert!(stdout(&o).contains("DRAFT ONLY"));
    let draft_path = r
        .join("archive")
        .join("drafts")
        .join(format!("{job_id}-disclosure.md"));
    let draft = std::fs::read_to_string(&draft_path).unwrap();
    assert!(draft.contains("STATUS: DRAFT — NOT SENT"));

    // validate evidence integrity
    let o = echelon(&r, &["validate", &job_id]);
    assert_ok(&o, "validate job");
    let v = stdout(&o);
    assert!(v.contains("evidence bundle digest matches"));
    assert!(v.contains("OK: evidence integrity"));

    // audit verify + show
    let o = echelon(&r, &["audit", "verify"]);
    assert_ok(&o, "audit verify");
    assert!(stdout(&o).contains("audit chain OK"));
    let o = echelon(&r, &["audit", "show", "--limit", "100"]);
    assert_ok(&o, "audit show");
    assert!(stdout(&o).contains("assessment_created"));

    // tools list is detection only
    let o = echelon(&r, &["tools", "list", "--json"]);
    assert_ok(&o, "tools list");
    let tools: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let arr = tools.as_array().unwrap();
    assert_eq!(arr.len(), 6);
    for t in arr {
        assert!(
            t["command_template"]
                .as_str()
                .unwrap()
                .starts_with(t["detection"]["binary"].as_str().unwrap())
        );
    }

    // research
    let o = echelon(&r, &["research", "log4j", "jndi"]);
    assert_ok(&o, "research");
    assert!(stdout(&o).contains("CVE-2021-44228"));

    // platforms and skill export
    let o = echelon(&r, &["platforms"]);
    assert_ok(&o, "platforms");
    let p = stdout(&o);
    assert!(p.contains("echelon-cli"));
    assert!(p.contains("runtime_verified=true"));
    assert!(
        p.lines()
            .any(|l| l.contains("opencode") && l.contains("runtime_verified=false"))
    );

    let out_dir = r.join("exported-skills");
    let skills_dir = manifest_path("skills");
    let o = echelon(
        &r,
        &[
            "skills",
            "export",
            "--platform",
            "opencode",
            "--out",
            out_dir.to_str().unwrap(),
            "--skills-dir",
            skills_dir.to_str().unwrap(),
        ],
    );
    assert_ok(&o, "skills export");
    let export_readme = std::fs::read_to_string(out_dir.join("ECHELON-EXPORT.md")).unwrap();
    assert!(export_readme.contains("Runtime verified: `false`"));
    assert!(out_dir.join("web.md").exists());
    assert!(out_dir.join("manifest.yaml").exists());

    // A pending template cannot be used: fresh root, import nothing -> error, not execution
    let o = echelon(
        &r,
        &[
            "assess",
            "https://example.com",
            "--auth",
            "NO-SUCH-AUTH",
            "--kind",
            "web",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("not found"));

    // Tamper with the audit chain: verification fails (exit 3) and other commands fail closed.
    let audit_path = r.join("archive").join("audit.jsonl");
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let tampered = raw.replacen("\"assessment_created\"", "\"tampered_event\"", 1);
    assert_ne!(raw, tampered);
    std::fs::write(&audit_path, tampered).unwrap();

    let o = echelon(&r, &["audit", "verify"]);
    assert_eq!(o.status.code(), Some(3), "stderr: {}", stderr(&o));
    assert!(stderr(&o).contains("INVALID"));

    let o = echelon(&r, &["status"]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "fail closed when audit chain is broken"
    );
    assert!(stderr(&o).contains("audit chain"));
}
