//! Hybrid security knowledge base.
//!
//! The built-in catalog is an offline, versioned seed. Updates are explicit:
//! validated feed files are imported (deduplicated, references checked) and
//! stored separately from core policy/configuration. External content is always
//! treated as data, never as instructions.

use crate::error::{EchelonError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const BUILTIN_CATALOG: &str = include_str!("data/catalog.json");

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeCategory {
    Cve,
    Cwe,
    Owasp,
    MitreAttack,
    Advisory,
    Research,
}

impl KnowledgeCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            KnowledgeCategory::Cve => "cve",
            KnowledgeCategory::Cwe => "cwe",
            KnowledgeCategory::Owasp => "owasp",
            KnowledgeCategory::MitreAttack => "mitre_attack",
            KnowledgeCategory::Advisory => "advisory",
            KnowledgeCategory::Research => "research",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KnowledgeEntry {
    pub id: String,
    pub category: KnowledgeCategory,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub references: Vec<String>,
    /// 0..=100 reputation score of the source.
    #[serde(default = "default_reputation")]
    pub source_reputation: u8,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_reputation() -> u8 {
    70
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogFile {
    pub version: String,
    pub updated_at: DateTime<Utc>,
    pub entries: Vec<KnowledgeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImportReport {
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub duplicates: Vec<String>,
    pub rejected: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KnowledgeBase {
    pub version: String,
    pub updated_at: DateTime<Utc>,
    pub entries: Vec<KnowledgeEntry>,
}

impl KnowledgeBase {
    pub fn builtin() -> Self {
        let entries: Vec<KnowledgeEntry> = serde_json::from_str(BUILTIN_CATALOG)
            .expect("built-in intelligence catalog must be valid JSON");
        Self {
            version: "2026.12-seed".into(),
            updated_at: Utc::now(),
            entries,
        }
    }

    /// Load built-in catalog, then overlay a local store file if present.
    pub fn load_with_store(store: Option<&Path>) -> Result<Self> {
        let mut kb = Self::builtin();
        if let Some(path) = store {
            if path.exists() {
                let raw = std::fs::read_to_string(path)?;
                let file: CatalogFile = serde_json::from_str(&raw)?;
                kb.version = file.version;
                kb.updated_at = file.updated_at;
                for entry in file.entries {
                    if validate_entry(&entry).is_ok() {
                        kb.upsert(entry);
                    }
                }
            }
        }
        Ok(kb)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = CatalogFile {
            version: self.version.clone(),
            updated_at: self.updated_at,
            entries: self.entries.clone(),
        };
        std::fs::write(path, serde_json::to_string_pretty(&file)?)?;
        Ok(())
    }

    fn upsert(&mut self, entry: KnowledgeEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.id.eq_ignore_ascii_case(&entry.id))
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Search local knowledge by keyword. Deterministic and offline.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&KnowledgeEntry> {
        let tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() >= 2)
            .map(|t| t.to_string())
            .collect();
        if tokens.is_empty() {
            return vec![];
        }
        let mut scored: Vec<(usize, &KnowledgeEntry)> = self
            .entries
            .iter()
            .filter_map(|e| {
                let hay = format!(
                    "{} {} {} {} {}",
                    e.id,
                    e.title,
                    e.summary,
                    e.tags.join(" "),
                    e.category.as_str()
                )
                .to_ascii_lowercase();
                let score = tokens.iter().filter(|t| hay.contains(t.as_str())).count();
                if score > 0 { Some((score, e)) } else { None }
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        scored.into_iter().take(limit).map(|(_, e)| e).collect()
    }

    /// Import validated entries. Duplicate IDs are reported, not silently dropped.
    pub fn import_entries(&mut self, incoming: Vec<KnowledgeEntry>) -> ImportReport {
        let mut report = ImportReport::default();
        for entry in incoming {
            if let Err(reason) = validate_entry(&entry) {
                report.rejected.push((entry.id, reason));
                continue;
            }
            if let Some(existing) = self
                .entries
                .iter()
                .find(|e| e.id.eq_ignore_ascii_case(&entry.id))
            {
                if existing == &entry {
                    report.duplicates.push(entry.id);
                } else {
                    self.entries
                        .iter_mut()
                        .find(|e| e.id.eq_ignore_ascii_case(&entry.id))
                        .map(|e| *e = entry.clone());
                    report.updated.push(entry.id);
                }
            } else {
                self.entries.push(entry.clone());
                report.added.push(entry.id);
            }
        }
        if !report.added.is_empty() || !report.updated.is_empty() {
            self.version = format!("import-{}", Utc::now().format("%Y%m%d%H%M%S"));
            self.updated_at = Utc::now();
        }
        report
    }
}

/// Structural and trust validation for knowledge entries. References must be
/// http(s) URLs; low-reputation sources are rejected from the curated catalog.
pub fn validate_entry(entry: &KnowledgeEntry) -> std::result::Result<(), String> {
    if entry.id.trim().is_empty() {
        return Err("id is empty".into());
    }
    if entry.title.trim().is_empty() {
        return Err("title is empty".into());
    }
    if entry.summary.trim().is_empty() {
        return Err("summary is empty".into());
    }
    if entry.references.is_empty() {
        return Err("at least one reference is required".into());
    }
    for r in &entry.references {
        validate_reference(r)?;
    }
    if entry.source_reputation < 50 {
        return Err(format!(
            "source reputation {} is below the minimum of 50",
            entry.source_reputation
        ));
    }
    Ok(())
}

pub fn validate_reference(url: &str) -> std::result::Result<(), String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("reference must be an http(s) URL: {url}"))?;
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "reference contains whitespace/control chars: {url}"
        ));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err(format!("reference has empty host: {url}"));
    }
    let host_no_port = host.split(':').next().unwrap_or(host);
    if host_no_port.eq_ignore_ascii_case("localhost") || host_no_port.starts_with("127.") {
        return Err(format!("reference points to a loopback host: {url}"));
    }
    Ok(())
}

/// Parse an import feed (JSON array of KnowledgeEntry) from a file.
pub fn parse_import_feed(raw: &str) -> Result<Vec<KnowledgeEntry>> {
    serde_json::from_str::<Vec<KnowledgeEntry>>(raw)
        .map_err(|e| EchelonError::InvalidInput(format!("invalid knowledge feed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(id: &str) -> KnowledgeEntry {
        KnowledgeEntry {
            id: id.into(),
            category: KnowledgeCategory::Cwe,
            title: "Test entry".into(),
            summary: "A test summary".into(),
            references: vec!["https://cwe.mitre.org/".into()],
            source_reputation: 90,
            published: None,
            verified: true,
            tags: vec!["test".into()],
        }
    }

    #[test]
    fn builtin_catalog_is_valid() {
        let kb = KnowledgeBase::builtin();
        assert!(!kb.entries.is_empty());
        for e in &kb.entries {
            assert!(
                validate_entry(e).is_ok(),
                "invalid builtin entry {}: {:?}",
                e.id,
                validate_entry(e)
            );
        }
    }

    #[test]
    fn search_finds_headers_and_returns_ranked() {
        let kb = KnowledgeBase::builtin();
        let hits = kb.search("http security headers", 5);
        assert!(!hits.is_empty());
        assert!(
            hits.iter()
                .any(|e| e.id.contains("OWASP") || e.title.to_ascii_lowercase().contains("header"))
        );
    }

    #[test]
    fn reference_validation() {
        assert!(validate_reference("https://owasp.org/www-project/").is_ok());
        assert!(validate_reference("ftp://example.com/x").is_err());
        assert!(validate_reference("http://localhost/x").is_err());
        assert!(validate_reference("https://example.com/a b").is_err());
    }

    #[test]
    fn import_adds_dedupes_and_rejects() {
        let mut kb = KnowledgeBase::builtin();
        let before = kb.entries.len();
        let report = kb.import_entries(vec![
            sample_entry("CWE-9999"),
            sample_entry("CWE-9999"),
            KnowledgeEntry {
                id: "BAD".into(),
                references: vec![],
                ..sample_entry("BAD")
            },
        ]);
        assert_eq!(report.added, vec!["CWE-9999".to_string()]);
        assert_eq!(report.duplicates, vec!["CWE-9999".to_string()]);
        assert_eq!(report.rejected.len(), 1);
        assert_eq!(kb.entries.len(), before + 1);
    }

    #[test]
    fn store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.json");
        let mut kb = KnowledgeBase::builtin();
        let _ = kb.import_entries(vec![sample_entry("CWE-4242")]);
        kb.save(&path).unwrap();
        let loaded = KnowledgeBase::load_with_store(Some(&path)).unwrap();
        assert!(loaded.entries.iter().any(|e| e.id == "CWE-4242"));
    }
}
