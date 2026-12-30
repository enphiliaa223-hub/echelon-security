//! ECHELON SECURITY — Universal AI Security Research & Assessment Framework.
//!
//! Defensive-by-design and authorization-gated. No exploitation, no credential
//! theft, no persistence, no evasion, no destructive actions, and no autonomous
//! tool execution without explicit human approval.

pub mod adapters;
pub mod archive;
pub mod core;
pub mod error;
pub mod integrations;
pub mod intelligence;
pub mod orchestrator;
pub mod reporting;
pub mod specialists;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const FRAMEWORK_NAME: &str = "ECHELON SECURITY";
