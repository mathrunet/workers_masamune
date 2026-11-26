use thiserror::Error;

/// Errors produced by `masamune-cloudflare-model`.
#[derive(Debug, Error)]
pub enum ModelError {
    #[error("invalid rules configuration: {0}")]
    InvalidRules(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("unsupported HTTP method for rules: {0}")]
    UnsupportedHttpMethod(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type ModelResult<T> = Result<T, ModelError>;
