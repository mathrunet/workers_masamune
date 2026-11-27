use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{CryptoError, CryptoResult};

type HmacSha256 = Hmac<Sha256>;

/// Compute raw 32-byte HMAC-SHA256.
pub fn hmac_sha256(secret: &[u8], message: &[u8]) -> CryptoResult<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| CryptoError::InvalidKey(format!("HMAC key error: {e}")))?;
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Compute lowercase hex-encoded HMAC-SHA256.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> CryptoResult<String> {
    Ok(hex::encode(hmac_sha256(secret, message)?))
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Verify a hex-encoded HMAC-SHA256 tag in constant time (case-insensitive hex via decoding).
pub fn verify_hmac_sha256_hex(secret: &[u8], message: &[u8], signature_hex: &str) -> bool {
    let Ok(provided) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(expected) = hmac_sha256(secret, message) else {
        return false;
    };
    constant_time_eq(&expected, &provided)
}

/// Compute lowercase hex-encoded SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}
