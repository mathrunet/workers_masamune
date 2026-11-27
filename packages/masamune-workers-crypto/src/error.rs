use thiserror::Error;

/// Errors produced by `masamune-workers-crypto`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("invalid encoding: {0}")]
    Encoding(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    #[error("invalid JWS: {0}")]
    InvalidJws(String),
    #[error("signature verification failed: {0}")]
    VerificationFailed(String),
    #[error("crypto operation failed: {0}")]
    Operation(String),
}

pub type CryptoResult<T> = Result<T, CryptoError>;
