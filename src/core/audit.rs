use crate::error::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One tamper-evident audit entry. `hash` covers every field plus `prev_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

fn compute_hash(
    seq: u64,
    timestamp: &DateTime<Utc>,
    actor: &str,
    action: &str,
    target: Option<&str>,
    details: &serde_json::Value,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{seq}|{}|{actor}|{action}|{}|{}|{prev_hash}",
        timestamp.to_rfc3339(),
        target.unwrap_or(""),
        serde_json::to_string(details).unwrap_or_default()
    );
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

/// Append-only JSONL audit log with SHA-256 hash chaining.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Open (or create) an audit log. Fails if the existing chain is broken.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut entries = Vec::new();
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            for (idx, line) in raw.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(line).map_err(|e| {
                    crate::error::EchelonError::Validation(format!(
                        "audit line {} is not valid JSON: {e}",
                        idx + 1
                    ))
                })?;
                entries.push(entry);
            }
            verify_entries(&entries).map_err(|e| {
                crate::error::EchelonError::Validation(format!("audit chain invalid: {e}"))
            })?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            entries,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn last_hash(&self) -> String {
        self.entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string())
    }

    /// Append an entry, chaining it to the previous hash, and flush it to disk.
    pub fn append(
        &mut self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        details: serde_json::Value,
    ) -> Result<AuditEntry> {
        let seq = self.entries.last().map(|e| e.seq + 1).unwrap_or(1);
        let timestamp = Utc::now();
        let prev_hash = self.last_hash();
        let hash = compute_hash(seq, &timestamp, actor, action, target, &details, &prev_hash);
        let entry = AuditEntry {
            seq,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.map(|s| s.to_string()),
            details,
            prev_hash,
            hash,
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        file.flush()?;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Recompute the entire chain and compare with stored hashes.
    pub fn verify_chain(&self) -> std::result::Result<(), String> {
        verify_entries(&self.entries)
    }

    pub fn tail(&self, n: usize) -> &[AuditEntry] {
        let start = self.entries.len().saturating_sub(n);
        &self.entries[start..]
    }
}

fn verify_entries(entries: &[AuditEntry]) -> std::result::Result<(), String> {
    let mut prev = GENESIS_HASH.to_string();
    for (i, entry) in entries.iter().enumerate() {
        let expected_seq = i as u64 + 1;
        if entry.seq != expected_seq {
            return Err(format!(
                "entry {} has seq {} (expected {})",
                i + 1,
                entry.seq,
                expected_seq
            ));
        }
        if entry.prev_hash != prev {
            return Err(format!("entry {} prev_hash mismatch", entry.seq));
        }
        let expected = compute_hash(
            entry.seq,
            &entry.timestamp,
            &entry.actor,
            &entry.action,
            entry.target.as_deref(),
            &entry.details,
            &entry.prev_hash,
        );
        if entry.hash != expected {
            return Err(format!("entry {} hash mismatch (tampered?)", entry.seq));
        }
        prev = entry.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain_is_tamper_evident() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append("tester", "first", Some("example.com"), json!({"a": 1}))
            .unwrap();
        log.append("tester", "second", None, json!({"b": 2}))
            .unwrap();
        assert_eq!(log.entries().len(), 2);
        assert!(log.verify_chain().is_ok());

        // Reopen and verify persistence.
        let reopened = AuditLog::open(&path).unwrap();
        assert_eq!(reopened.entries().len(), 2);
        assert!(reopened.verify_chain().is_ok());

        // Tamper with a field but keep the old hash.
        let mut tampered = reopened.entries().to_vec();
        tampered[0].action = "changed".into();
        assert!(verify_entries(&tampered).is_err());
    }

    #[test]
    fn tampered_file_fails_to_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append("tester", "event", None, json!({})).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let modified = raw.replacen("\"event\"", "\"tampered\"", 1);
        std::fs::write(&path, modified).unwrap();
        assert!(AuditLog::open(&path).is_err());
    }
}
