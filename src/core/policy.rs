use crate::core::authorization::{Activity, AuthorizationContext, is_prohibited_operation};
use crate::core::config::Config;
use crate::error::{EchelonError, Result};
use chrono::{DateTime, Utc};

/// Central policy gate. The execution layer calls this before any tool runs.
#[derive(Debug, Default, Clone, Copy)]
pub struct PolicyEngine;

impl PolicyEngine {
    /// Check whether an assessment action is permitted. Active activities need
    /// `allow_active_testing = true` AND explicit human approval. Any tool
    /// execution needs explicit human approval while that requirement is on.
    pub fn check_assessment(
        &self,
        config: &Config,
        auth: &AuthorizationContext,
        activity: Activity,
        target: &str,
        executes_tool: bool,
        human_approved: bool,
        now: DateTime<Utc>,
    ) -> Result<()> {
        config
            .validate()
            .map_err(|e| EchelonError::PolicyDenied(format!("configuration rejected: {e}")))?;
        auth.check(activity, target, now)
            .map_err(|e| EchelonError::PolicyDenied(e.to_string()))?;

        if activity.is_active() && !config.permissions.allow_active_testing {
            return Err(EchelonError::PolicyDenied(format!(
                "activity '{}' is active and permissions.allow_active_testing is false",
                activity.as_str()
            )));
        }
        if executes_tool && config.permissions.require_human_approval && !human_approved {
            return Err(EchelonError::PolicyDenied(format!(
                "tool execution for '{}' requires explicit human approval (--approve-tools)",
                activity.as_str()
            )));
        }
        Ok(())
    }

    /// Prepare-stage gate: validate configuration and the authorization scope
    /// (activity, target, time window). Active-testing and human-approval gates
    /// are deliberately NOT applied here because no tool runs at prepare time;
    /// they are enforced again by the execution layer for every tool call, so a
    /// job planned with `run_tools` still records a denied execution attempt
    /// rather than being rejected before anything is recorded.
    pub fn check_prepare(
        &self,
        config: &Config,
        auth: &AuthorizationContext,
        activity: Activity,
        target: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        config
            .validate()
            .map_err(|e| EchelonError::PolicyDenied(format!("configuration rejected: {e}")))?;
        auth.check(activity, target, now)
            .map_err(|e| EchelonError::PolicyDenied(e.to_string()))?;
        Ok(())
    }

    /// Reject prohibited operation tags outright. This is independent of scope.
    pub fn check_operation(&self, operation: &str) -> Result<()> {
        if is_prohibited_operation(operation) {
            return Err(EchelonError::PolicyDenied(format!(
                "operation '{operation}' is permanently prohibited"
            )));
        }
        Ok(())
    }

    /// Passive research (reading local references, no target interaction) is
    /// allowed without a target authorization context.
    pub fn check_research(&self, query: &str) -> Result<()> {
        if query.trim().is_empty() {
            return Err(EchelonError::InvalidInput("research query is empty".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::authorization::{AuthorizationBasis, AuthorizationStatus, Scope};
    use chrono::Duration;

    fn auth(activities: Vec<Activity>) -> AuthorizationContext {
        let now = Utc::now();
        AuthorizationContext {
            id: "AUTH-POL".into(),
            target_owner: "Lab".into(),
            basis: AuthorizationBasis::LocalLab,
            scope: Scope {
                domains: vec!["example.com".into()],
                cidrs: vec![],
                paths: vec![],
                excluded_domains: vec![],
                excluded_cidrs: vec![],
                excluded_paths: vec![],
                activities,
                excluded_activities: vec![],
                program_reference: None,
            },
            valid_from: now - Duration::hours(1),
            valid_until: now + Duration::hours(1),
            approved_by: "Owner".into(),
            reference: "LAB".into(),
            notes: String::new(),
            status: AuthorizationStatus::Active,
            created_at: now,
        }
    }

    #[test]
    fn out_of_scope_denied() {
        let cfg = Config::default();
        let a = auth(vec![Activity::HttpHeaderReview]);
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::HttpHeaderReview,
                    "https://example.com",
                    false,
                    false,
                    Utc::now()
                )
                .is_ok()
        );
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::HttpHeaderReview,
                    "https://other.example",
                    false,
                    false,
                    Utc::now()
                )
                .is_err()
        );
    }

    #[test]
    fn active_activity_needs_config_and_approval() {
        let mut cfg = Config::default();
        let a = auth(vec![Activity::NetworkInventory]);
        // default: active testing disabled
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::NetworkInventory,
                    "https://example.com",
                    true,
                    true,
                    Utc::now()
                )
                .is_err()
        );
        cfg.permissions.allow_active_testing = true;
        // no human approval
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::NetworkInventory,
                    "https://example.com",
                    true,
                    false,
                    Utc::now()
                )
                .is_err()
        );
        // with approval
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::NetworkInventory,
                    "https://example.com",
                    true,
                    true,
                    Utc::now()
                )
                .is_ok()
        );
    }

    #[test]
    fn tool_execution_requires_approval_even_when_passive() {
        let cfg = Config::default();
        let a = auth(vec![Activity::SourceCodeReview]);
        let now = Utc::now();
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::SourceCodeReview,
                    "https://example.com",
                    true,
                    false,
                    now
                )
                .is_err()
        );
        assert!(
            PolicyEngine
                .check_assessment(
                    &cfg,
                    &a,
                    Activity::SourceCodeReview,
                    "https://example.com",
                    true,
                    true,
                    now
                )
                .is_ok()
        );
    }

    #[test]
    fn prohibited_operations_blocked() {
        assert!(PolicyEngine.check_operation("exploit").is_err());
        assert!(PolicyEngine.check_operation("static_analysis").is_ok());
    }
}
