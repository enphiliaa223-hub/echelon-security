use crate::core::workflow::Job;
use crate::error::{EchelonError, Result};
use std::path::{Path, PathBuf};

/// Filesystem archive for jobs, reports and disclosure drafts.
///
/// Layout under `<data_dir>`:
/// - `jobs/<job-id>.json`
/// - `reports/<job-id>-<kind>.md`
/// - `drafts/<job-id>-disclosure.md`
pub struct Archive {
    data_dir: PathBuf,
    jobs_dir: PathBuf,
    reports_dir: PathBuf,
    drafts_dir: PathBuf,
}

pub fn safe_id(id: &str) -> Result<String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(EchelonError::InvalidInput("id is empty".into()));
    }
    if trimmed.len() > 96 {
        return Err(EchelonError::InvalidInput("id is too long (max 96)".into()));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(EchelonError::InvalidInput(format!(
            "id contains unsupported characters (allowed: A-Z a-z 0-9 - _): {id}"
        )));
    }
    Ok(trimmed.to_string())
}

impl Archive {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let jobs_dir = data_dir.join("jobs");
        let reports_dir = data_dir.join("reports");
        let drafts_dir = data_dir.join("drafts");
        for dir in [&jobs_dir, &reports_dir, &drafts_dir] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            jobs_dir,
            reports_dir,
            drafts_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn jobs_dir(&self) -> &Path {
        &self.jobs_dir
    }

    fn job_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.jobs_dir.join(format!("{}.json", safe_id(id)?)))
    }

    pub fn save_job(&self, job: &Job) -> Result<PathBuf> {
        let path = self.job_path(&job.id)?;
        let tmp = self
            .jobs_dir
            .join(format!("{}.json.tmp", safe_id(&job.id)?));
        std::fs::write(&tmp, serde_json::to_string_pretty(job)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(path)
    }

    pub fn load_job(&self, id: &str) -> Result<Job> {
        let path = self.job_path(id)?;
        if !path.exists() {
            return Err(EchelonError::NotFound(format!("job '{}'", id.trim())));
        }
        let raw = std::fs::read_to_string(&path)?;
        let job: Job = serde_json::from_str(&raw)?;
        Ok(job)
    }

    pub fn list_jobs(&self) -> Result<Vec<Job>> {
        let mut jobs = Vec::new();
        for entry in std::fs::read_dir(&self.jobs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = std::fs::read_to_string(&path)?;
            if let Ok(job) = serde_json::from_str::<Job>(&raw) {
                jobs.push(job);
            }
        }
        jobs.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(jobs)
    }

    pub fn write_report(&self, job_id: &str, kind: &str, content: &str) -> Result<PathBuf> {
        let job = safe_id(job_id)?;
        let kind = safe_id(kind)?;
        let path = self.reports_dir.join(format!("{job}-{kind}.md"));
        std::fs::write(&path, content)?;
        Ok(path)
    }

    pub fn write_draft(&self, job_id: &str, content: &str) -> Result<PathBuf> {
        let job = safe_id(job_id)?;
        let path = self.drafts_dir.join(format!("{job}-disclosure.md"));
        std::fs::write(&path, content)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(safe_id("../evil").is_err());
        assert!(safe_id("a/b").is_err());
        assert!(safe_id("a\\b").is_err());
        assert!(safe_id("").is_err());
        assert!(safe_id("JOB-2026_ok").is_ok());
    }

    #[test]
    fn missing_job_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let archive = Archive::new(dir.path()).unwrap();
        assert!(matches!(
            archive.load_job("JOB-NOPE"),
            Err(EchelonError::NotFound(_))
        ));
        assert!(archive.list_jobs().unwrap().is_empty());
    }
}
