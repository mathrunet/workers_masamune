use async_trait::async_trait;

use crate::error::CryptoResult;

/// Supported ECDSA curves for WebCrypto SPKI verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    /// NIST P-256 (`prime256v1`) with SHA-256 (64-byte IEEE P1363 signature).
    P256,
    /// NIST P-384 (`secp384r1`) with SHA-384 (96-byte IEEE P1363 signature).
    P384,
}

impl EcdsaCurve {
    pub fn named_curve(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    pub fn hash_name(self) -> &'static str {
        match self {
            Self::P256 => "SHA-256",
            Self::P384 => "SHA-384",
        }
    }

    /// Coordinate length in bytes (32 for P-256, 48 for P-384).
    pub fn coord_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    /// IEEE P1363 (`r || s`) signature length in bytes (64 for P-256, 96 for P-384).
    pub fn signature_len(self) -> usize {
        self.coord_len() * 2
    }
}

/// Trait for signing JWT payloads (RS256 / ES256), enabling WebCrypto on `wasm32`
/// and deterministic test signers on host.
#[async_trait(?Send)]
pub trait JwtSigner {
    async fn sign_rs256(&self, private_key_pem: &str, signing_input: &[u8]) -> CryptoResult<Vec<u8>>;

    async fn sign_es256(&self, private_key_pem: &str, signing_input: &[u8]) -> CryptoResult<Vec<u8>> {
        let _ = (private_key_pem, signing_input);
        Err(crate::error::CryptoError::Operation(
            "sign_es256 is not implemented for this signer".into(),
        ))
    }
}

/// Deterministic test signer for host unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeJwtSigner;

#[async_trait(?Send)]
impl JwtSigner for RuntimeJwtSigner {
    async fn sign_rs256(
        &self,
        _private_key_pem: &str,
        signing_input: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let mut out = b"runtime-rs256-sig:".to_vec();
        out.extend_from_slice(&signing_input[..signing_input.len().min(32)]);
        Ok(out)
    }

    async fn sign_es256(
        &self,
        _private_key_pem: &str,
        signing_input: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let mut out = b"runtime-es256-sig:".to_vec();
        out.extend_from_slice(&signing_input[..signing_input.len().min(32)]);
        Ok(out)
    }
}

/// WebCrypto (`crypto.subtle`) JWT signer for Cloudflare Workers (`wasm32`).
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WebCryptoJwtSigner;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl JwtSigner for WebCryptoJwtSigner {
    async fn sign_rs256(
        &self,
        private_key_pem: &str,
        signing_input: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let der = crate::encoding::pem_to_der(private_key_pem)?;
        crate::wasm_crypto::sign_rs256(&der, signing_input).await
    }

    async fn sign_es256(
        &self,
        private_key_pem: &str,
        signing_input: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let der = crate::encoding::pem_to_der(private_key_pem)?;
        crate::wasm_crypto::sign_es256(&der, signing_input).await
    }
}

/// Trait for verifying RS256 signatures against RSA JWK (`n`, `e`).
#[async_trait(?Send)]
pub trait Rs256JwkCryptoVerifier {
    async fn verify_rs256_jwk(
        &self,
        n_b64u: &str,
        e_b64u: &str,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<bool>;
}

/// Host test verifier for RS256 JWK signatures.
#[derive(Debug, Clone, Default)]
pub struct RuntimeRs256JwkCryptoVerifier {
    pub accept_all: bool,
}

#[async_trait(?Send)]
impl Rs256JwkCryptoVerifier for RuntimeRs256JwkCryptoVerifier {
    async fn verify_rs256_jwk(
        &self,
        _n_b64u: &str,
        _e_b64u: &str,
        _message: &[u8],
        _signature: &[u8],
    ) -> CryptoResult<bool> {
        Ok(self.accept_all)
    }
}

/// WebCrypto (`crypto.subtle`) RS256 JWK verifier for `wasm32`.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WebCryptoRs256JwkCryptoVerifier;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl Rs256JwkCryptoVerifier for WebCryptoRs256JwkCryptoVerifier {
    async fn verify_rs256_jwk(
        &self,
        n_b64u: &str,
        e_b64u: &str,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<bool> {
        crate::wasm_crypto::verify_rs256_jwk(n_b64u, e_b64u, message, signature).await
    }
}

/// Trait for verifying ECDSA signatures (P-256 / P-384) against SPKI DER public keys
/// using IEEE P1363 (`r || s`) raw signatures.
#[async_trait(?Send)]
pub trait EcdsaSpkiVerifier {
    async fn verify_ecdsa_spki(
        &self,
        curve: EcdsaCurve,
        spki_der: &[u8],
        message: &[u8],
        signature_p1363: &[u8],
    ) -> CryptoResult<bool>;
}

/// Host test verifier for ECDSA SPKI signatures.
#[derive(Debug, Clone, Default)]
pub struct RuntimeEcdsaSpkiVerifier {
    pub accept_all: bool,
}

#[async_trait(?Send)]
impl EcdsaSpkiVerifier for RuntimeEcdsaSpkiVerifier {
    async fn verify_ecdsa_spki(
        &self,
        curve: EcdsaCurve,
        _spki_der: &[u8],
        _message: &[u8],
        signature_p1363: &[u8],
    ) -> CryptoResult<bool> {
        if signature_p1363.len() != curve.signature_len() {
            return Ok(false);
        }
        Ok(self.accept_all)
    }
}

/// WebCrypto (`crypto.subtle`) ECDSA SPKI verifier for `wasm32`.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WebCryptoEcdsaSpkiVerifier;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl EcdsaSpkiVerifier for WebCryptoEcdsaSpkiVerifier {
    async fn verify_ecdsa_spki(
        &self,
        curve: EcdsaCurve,
        spki_der: &[u8],
        message: &[u8],
        signature_p1363: &[u8],
    ) -> CryptoResult<bool> {
        crate::wasm_crypto::verify_ecdsa_spki(curve, spki_der, message, signature_p1363).await
    }
}
