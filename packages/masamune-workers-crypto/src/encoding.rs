use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::error::{CryptoError, CryptoResult};

/// Encode bytes as unpadded base64url.
pub fn base64_url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode unpadded or padded base64url into bytes.
pub fn base64_url_decode(data: &str) -> CryptoResult<Vec<u8>> {
    let trimmed = data.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| CryptoError::Encoding(format!("invalid base64url: {e}")))
}

/// Decode standard base64 into bytes.
pub fn base64_std_decode(data: &str) -> CryptoResult<Vec<u8>> {
    STANDARD
        .decode(data.as_bytes())
        .map_err(|e| CryptoError::Encoding(format!("invalid base64: {e}")))
}

/// Normalize escaped `\n` sequences in PEM keys/certificates.
pub fn normalize_private_key(private_key: &str) -> String {
    private_key.replace("\\n", "\n")
}

/// Convert a PEM-encoded key or certificate into raw DER bytes.
pub fn pem_to_der(pem: &str) -> CryptoResult<Vec<u8>> {
    let normalized = normalize_private_key(pem);
    let body: String = normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----BEGIN ") && !line.starts_with("-----END "))
        .collect();
    if body.is_empty() {
        return Err(CryptoError::Encoding("empty PEM body".into()));
    }
    base64_std_decode(&body)
}
