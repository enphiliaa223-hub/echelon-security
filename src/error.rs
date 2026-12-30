use thiserror::Error;

/// Unified error type for the Echelon core.
#[derive(Debug, Error)]
pub enum EchelonError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("authorization denied: {0}")]
    AuthorizationDenied(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("tool integration error: {0}")]
    Tool(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("workflow error: {0}")]
    Workflow(String),
}

pub type Result<T> = std::result::Result<T, EchelonError>;
