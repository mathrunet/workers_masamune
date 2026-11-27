//! Re-exports of `masamune-workers-crypto` for backwards compatibility across
//! `masamune-workers-functions` callers.

pub use masamune_workers_crypto::{
    APPLE_ROOT_G3_PEM, AppStoreJwsVerifier, CryptoError, CryptoResult, EcdsaCurve,
    EcdsaSpkiVerifier, JwtSigner, Rs256JwkCryptoVerifier, RuntimeEcdsaSpkiVerifier,
    RuntimeJwtSigner, RuntimeRs256JwkCryptoVerifier, base64_url_decode, base64_url_encode,
    normalize_private_key, pem_to_der,
};
#[cfg(target_arch = "wasm32")]
pub use masamune_workers_crypto::{
    WebCryptoEcdsaSpkiVerifier, WebCryptoJwtSigner, WebCryptoRs256JwkCryptoVerifier, wasm_crypto,
};
