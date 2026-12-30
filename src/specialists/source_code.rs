//! Read-only static source review. Detects high-signal secret patterns and
//! informational `unsafe` usage in Rust. Secret values are never stored in
//! findings; every finding carries a redacted description plus a SHA-256 of
//! the reviewed file.

use super::raw_finding;
use crate::core::validation::{EvidenceKind, sha256_hex};
use crate::error::Result;
use crate::integrations::RawFinding;
use regex::Regex;
use serde_json::json;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 5_000;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
    ".vscode",
];

const CWE_798: &str = "https://cwe.mitre.org/data/definitions/798.html";
const CWE_522: &str = "https://cwe.mitre.org/data/definitions/522.html";

#[derive(Debug, Clone, Default)]
pub struct SourceAnalysis {
    pub findings: Vec<RawFinding>,
    pub limitations: Vec<String>,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>, limitations: &mut Vec<String>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                limitations.push(format!("Could not read directory '{}': {e}", dir.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let file_type = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                stack.push(path);
            } else if file_type.is_file() {
                if out.len() >= MAX_FILES {
                    limitations.push(format!(
                        "File limit of {MAX_FILES} reached; remaining files were not scanned."
                    ));
                    return;
                }
                out.push(path);
            }
        }
    }
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "example",
        "changeme",
        "change_me",
        "your_",
        "your-",
        "placeholder",
        "redacted",
        "dummy",
        "sample",
        "test",
        "fake",
        "xxxx",
        "****",
        "<",
        ">",
        "...",
        "todo",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Repeated single character like "aaaaaaaa".
    let mut chars = lower.chars();
    if let Some(first) = chars.next() {
        if lower.len() >= 8 && chars.all(|c| c == first) {
            return true;
        }
    }
    false
}

struct Patterns {
    private_key: Regex,
    aws_key: Regex,
    github_token: Regex,
    generic_secret: Regex,
    unsafe_block: Regex,
}

impl Patterns {
    fn new() -> Self {
        Self {
            private_key: Regex::new(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----").unwrap(),
            aws_key: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            github_token: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b").unwrap(),
            generic_secret: Regex::new(
                r#"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*["']([^"']{8,})["']"#,
            )
            .unwrap(),
            unsafe_block: Regex::new(r"\bunsafe\s*\{").unwrap(),
        }
    }
}

/// Analyze a local file or directory tree. Read-only.
pub fn analyze_source(root: &Path) -> Result<SourceAnalysis> {
    let mut result = SourceAnalysis::default();
    let mut files: Vec<PathBuf> = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else if root.is_dir() {
        collect_files(root, &mut files, &mut result.limitations);
        files.sort();
    } else {
        result.limitations.push(format!(
            "Source path '{}' does not exist; no source review was performed.",
            root.display()
        ));
        return Ok(result);
    }

    let patterns = Patterns::new();

    for file in files {
        let meta = match std::fs::metadata(&file) {
            Ok(m) => m,
            Err(e) => {
                result
                    .limitations
                    .push(format!("Could not stat '{}': {e}", file.display()));
                continue;
            }
        };
        if meta.len() > MAX_FILE_BYTES {
            result.limitations.push(format!(
                "Skipped '{}' because it exceeds the {} byte source-size limit.",
                display_rel(&file, root),
                MAX_FILE_BYTES
            ));
            continue;
        }
        let bytes = match std::fs::read(&file) {
            Ok(b) => b,
            Err(e) => {
                result.limitations.push(format!(
                    "Could not read '{}': {e}",
                    display_rel(&file, root)
                ));
                continue;
            }
        };
        if bytes.contains(&0) {
            continue; // binary file
        }
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        result.files_scanned += 1;
        result.bytes_scanned += meta.len();
        let file_hash = sha256_hex(&content);
        let display = display_rel(&file, root);
        let is_rust = file.extension().and_then(|e| e.to_str()) == Some("rs");

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            if patterns.private_key.is_match(line) {
                push_secret_finding(
                    &mut result.findings,
                    "source-private-key",
                    "Private key material detected in source tree",
                    "A line matches the header pattern of a PEM/OpenSSH private key. Key material is redacted from this finding.",
                    Some("high"),
                    CWE_522,
                    &display,
                    line_no,
                    &file_hash,
                    "private_key_block",
                    EvidenceKind::SourceCode,
                );
                continue;
            }
            if patterns.aws_key.is_match(line) {
                push_secret_finding(
                    &mut result.findings,
                    "source-aws-access-key-id",
                    "AWS access key identifier pattern detected",
                    "A line matches the AWS access key ID pattern (AKIA/ASIA followed by 16 uppercase alphanumerics). The value is redacted.",
                    Some("high"),
                    CWE_798,
                    &display,
                    line_no,
                    &file_hash,
                    "aws_access_key_id",
                    EvidenceKind::SourceCode,
                );
                continue;
            }
            if patterns.github_token.is_match(line) {
                push_secret_finding(
                    &mut result.findings,
                    "source-github-token",
                    "GitHub token pattern detected",
                    "A line matches the GitHub token pattern (ghp_/gho_/ghu_/ghs_/ghr_...). The value is redacted.",
                    Some("high"),
                    CWE_798,
                    &display,
                    line_no,
                    &file_hash,
                    "github_token",
                    EvidenceKind::SourceCode,
                );
                continue;
            }
            if let Some(caps) = patterns.generic_secret.captures(line) {
                let key = caps.get(1).map(|m| m.as_str()).unwrap_or("secret");
                let value = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                if !is_placeholder(value) {
                    push_secret_finding(
                        &mut result.findings,
                        "source-generic-secret-assignment",
                        "Possible hardcoded secret assignment",
                        &format!(
                            "A quoted value is assigned to '{key}'. This is a heuristic pattern; the value is redacted and requires human/independent validation."
                        ),
                        Some("medium"),
                        CWE_798,
                        &display,
                        line_no,
                        &file_hash,
                        "generic_secret_assignment",
                        EvidenceKind::PatternMatch,
                    );
                }
                continue;
            }
            if is_rust && patterns.unsafe_block.is_match(line) {
                result.findings.push(raw_finding(
                    "source-analyzer",
                    "rust-unsafe-block",
                    "Rust `unsafe` block used (informational)",
                    "An `unsafe` block was found. Unsafe Rust is not a vulnerability by itself, but its safety invariants deserve review.",
                    &display,
                    &format!("{display}:{line_no}"),
                    None,
                    vec!["https://doc.rust-lang.org/book/ch19-01-unsafe-rust.html".into()],
                    true,
                    EvidenceKind::SourceCode,
                    "Document the safety invariants of each `unsafe` block and keep the block as small as possible.",
                    json!({"file": display, "line": line_no, "file_sha256": file_hash}),
                ));
            }
        }
    }

    result.limitations.push(
        "Source review is pattern-based and limited to text files under the size/file limits; it is not a full semantic data-flow analysis. Absence of findings does not prove absence of secrets."
            .into(),
    );
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn push_secret_finding(
    findings: &mut Vec<RawFinding>,
    rule_id: &str,
    title: &str,
    description: &str,
    severity_label: Option<&str>,
    cwe: &str,
    file: &str,
    line: usize,
    file_hash: &str,
    pattern: &str,
    evidence_kind: EvidenceKind,
) {
    findings.push(raw_finding(
        "source-analyzer",
        rule_id,
        title,
        description,
        file,
        &format!("{file}:{line}"),
        severity_label,
        vec![cwe.into()],
        false,
        evidence_kind,
        "Remove the secret from the code, rotate/revoke it, and load it from a secret manager or environment-specific configuration.",
        json!({
            "file": file,
            "line": line,
            "pattern": pattern,
            "file_sha256": file_hash,
            "redacted": true
        }),
    ));
}

fn display_rel(file: &Path, root: &Path) -> String {
    if root.is_file() {
        return file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
    }
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn detects_secrets_and_redacts_values() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "src/config.rs",
            "const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\nlet password = \"super-secret-real-value\";\nlet fake = \"changeme12345\";\n",
        );
        write(
            dir.path(),
            "keys/key.pem",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n",
        );
        let res = analyze_source(dir.path()).unwrap();
        let ids: Vec<&str> = res
            .findings
            .iter()
            .map(|f| f.rule_id.as_deref().unwrap())
            .collect();
        assert!(ids.contains(&"source-aws-access-key-id"));
        assert!(ids.contains(&"source-generic-secret-assignment"));
        assert!(ids.contains(&"source-private-key"));
        // placeholder "changeme12345" is ignored -> only one generic finding
        assert_eq!(
            ids.iter()
                .filter(|i| **i == "source-generic-secret-assignment")
                .count(),
            1
        );
        let all = serde_json::to_string(&res.findings).unwrap();
        assert!(!all.contains("super-secret-real-value"));
        assert!(!all.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!all.contains("MIIEowIBAAKCAQEA"));
        assert!(res.files_scanned >= 2);
    }

    #[test]
    fn skips_placeholder_values_and_marks_unsafe_informational() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "src/lib.rs",
            "fn f() { unsafe { std::ptr::null::<u8>(); } }\nconst API_KEY: &str = \"your_api_key_here\";\n",
        );
        let res = analyze_source(dir.path()).unwrap();
        assert_eq!(res.findings.len(), 1);
        assert_eq!(
            res.findings[0].rule_id.as_deref(),
            Some("rust-unsafe-block")
        );
        assert!(res.findings[0].informational);
        assert_eq!(res.findings[0].evidence_kind, EvidenceKind::SourceCode);
    }

    #[test]
    fn skips_vendor_dirs_binaries_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "node_modules/x/leak.js",
            "password = \"real-secret-value-123\";\n",
        );
        write(
            dir.path(),
            "target/debug/x.rs",
            "password = \"real-secret-value-123\";\n",
        );
        std::fs::write(
            dir.path().join("bin.dat"),
            [0u8, 1, 2, 3, b'p', b'a', b's', b's'],
        )
        .unwrap();
        let big = "a".repeat((MAX_FILE_BYTES + 10) as usize);
        write(dir.path(), "big.txt", &big);
        write(dir.path(), "ok.txt", "nothing to see here\n");
        let res = analyze_source(dir.path()).unwrap();
        assert!(res.findings.is_empty());
        assert_eq!(res.files_scanned, 1);
        assert!(
            res.limitations
                .iter()
                .any(|l| l.contains("source-size limit"))
        );
    }

    #[test]
    fn nonexistent_path_is_a_limitation() {
        let res = analyze_source(Path::new("/definitely/not/a/real/path/echelon")).unwrap();
        assert!(res.findings.is_empty());
        assert!(res.limitations.iter().any(|l| l.contains("does not exist")));
    }
}
