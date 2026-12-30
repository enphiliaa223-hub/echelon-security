//! Evidence consolidation: computes a deterministic bundle digest over every
//! evidence item collected for a job so tampering is detectable.

use crate::core::validation::{Evidence, EvidenceKind, sha256_hex};

/// Canonical digest over evidence metadata + content hashes, sorted by ID.
pub fn bundle_evidence(items: &[Evidence]) -> Evidence {
    let mut lines: Vec<String> = items
        .iter()
        .map(|e| {
            format!(
                "{}|{}|{}|{}|{}",
                e.id,
                e.kind.as_str(),
                e.source,
                e.content_hash,
                e.supports_finding
            )
        })
        .collect();
    lines.sort();
    lines.dedup();
    let canonical = lines.join("\n");
    let summary = format!(
        "Evidence bundle digest over {} item(s) (sorted by id,kind,source,hash,flag)",
        lines.len()
    );
    Evidence::new(
        EvidenceKind::Documentation,
        "evidence-specialist",
        summary,
        &canonical,
        true,
    )
}

/// Verify that every evidence item has a well-formed SHA-256 content hash.
pub fn verify_bundle_shape(items: &[Evidence]) -> Result<(), String> {
    for item in items {
        if item.content_hash.len() != 64
            || !item.content_hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!("evidence {} has an invalid content hash", item.id));
        }
        if item.id.trim().is_empty() {
            return Err("evidence item has an empty id".into());
        }
    }
    Ok(())
}

/// Compute the digest of a report/draft body for evidence linking.
pub fn content_digest(content: &str) -> String {
    sha256_hex(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: &str, content: &str) -> Evidence {
        Evidence::new(
            EvidenceKind::Configuration,
            "test",
            "summary",
            content,
            true,
        )
        .with_id(id)
    }

    #[test]
    fn bundle_is_deterministic_and_order_independent() {
        let a = ev("EV-B", "bbb");
        let b = ev("EV-A", "aaa");
        let first = bundle_evidence(&[a.clone(), b.clone()]);
        let second = bundle_evidence(&[b, a]);
        assert_eq!(first.content_hash, second.content_hash);
        assert!(first.summary.contains("2 item"));
    }

    #[test]
    fn bundle_changes_when_evidence_changes() {
        let a = ev("EV-A", "aaa");
        let b = ev("EV-A", "tampered");
        assert_ne!(
            bundle_evidence(&[a]).content_hash,
            bundle_evidence(&[b]).content_hash
        );
    }

    #[test]
    fn bundle_shape_validation() {
        let good = ev("EV-A", "aaa");
        assert!(verify_bundle_shape(&[good]).is_ok());
        let mut bad = ev("EV-A", "aaa");
        bad.content_hash = "xyz".into();
        assert!(verify_bundle_shape(&[bad]).is_err());
    }
}
