//! Research specialist: deterministic, offline lookup in the validated local
//! knowledge catalog. Produces documentation evidence only; never contacts a
//! target and never invents references.

use crate::core::validation::{Evidence, EvidenceKind};
use crate::intelligence::{KnowledgeBase, KnowledgeEntry};

#[derive(Debug, Clone)]
pub struct ResearchOutcome {
    pub entries: Vec<KnowledgeEntry>,
    pub evidence: Evidence,
}

pub fn research(kb: &KnowledgeBase, query: &str, limit: usize) -> ResearchOutcome {
    let entries: Vec<KnowledgeEntry> = kb.search(query, limit).into_iter().cloned().collect();
    let mut lines = vec![format!(
        "query={query:?} catalog_version={} matches={}",
        kb.version,
        entries.len()
    )];
    for e in &entries {
        lines.push(format!(
            "{}|{}|{}|reputation={}|refs={}",
            e.id,
            e.category.as_str(),
            e.title,
            e.source_reputation,
            e.references.join(",")
        ));
    }
    if entries.is_empty() {
        lines.push(
            "No matching entries in the local catalog. No external lookup was performed.".into(),
        );
    }
    let summary = if entries.is_empty() {
        format!("Research query '{query}': no local catalog matches")
    } else {
        format!(
            "Research query '{query}': {} local catalog match(es)",
            entries.len()
        )
    };
    let evidence = Evidence::new(
        EvidenceKind::Documentation,
        format!("intelligence-catalog@{}", kb.version),
        summary,
        &lines.join("\n"),
        true,
    );
    ResearchOutcome { entries, evidence }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn research_returns_entries_with_references_and_evidence() {
        let kb = KnowledgeBase::builtin();
        let out = research(&kb, "log4j jndi", 5);
        assert!(out.entries.iter().any(|e| e.id == "CVE-2021-44228"));
        assert!(out.evidence.source.starts_with("intelligence-catalog@"));
        assert!(!out.evidence.content_hash.is_empty());
        let joined = out
            .entries
            .iter()
            .flat_map(|e| e.references.iter())
            .collect::<Vec<_>>();
        assert!(joined.iter().all(|r| r.starts_with("http")));
    }

    #[test]
    fn no_match_is_recorded_honestly() {
        let kb = KnowledgeBase::builtin();
        let out = research(&kb, "zzzqqq unmatchablexyz", 5);
        assert!(out.entries.is_empty());
        assert!(out.evidence.summary.contains("no local catalog matches"));
    }
}
