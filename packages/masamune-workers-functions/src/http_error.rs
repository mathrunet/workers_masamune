use serde_json::{Value, json};
use thiserror::Error;

/// HTTP error with an explicit status code.
#[derive(Debug, Clone, Error)]
#[error("HTTP {status}: {message}")]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl HttpError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, message)
    }

    pub fn to_json_body(&self) -> Value {
        json!({ "error": self.message })
    }
}

/// Errors produced by `masamune-workers-functions`.
#[derive(Debug, Error)]
pub enum FunctionsError {
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error("auth error: {0}")]
    Auth(#[from] masamune_workers_auth::AuthError),
    #[error("model error: {0}")]
    Model(#[from] masamune_workers_model::ModelError),
    #[error("network error: {0}")]
    Network(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("configuration error: {0}")]
    Configuration(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl FunctionsError {
    pub fn to_http_error(&self) -> HttpError {
        match self {
            Self::Http(err) => err.clone(),
            Self::Auth(masamune_workers_auth::AuthError::Unauthorized(msg)) => {
                HttpError::unauthorized(msg.clone())
            }
            other => HttpError::internal(other.to_string()),
        }
    }
}

impl From<masamune_workers_crypto::CryptoError> for FunctionsError {
    fn from(err: masamune_workers_crypto::CryptoError) -> Self {
        Self::Crypto(err.to_string())
    }
}

pub type FunctionsResult<T> = Result<T, FunctionsError>;
