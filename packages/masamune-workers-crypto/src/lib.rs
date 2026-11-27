//! Cryptographic primitives for Masamune Cloudflare Workers:
//! - WebCrypto (`SubtleCrypto`) delegation on `wasm32` (`wasm_crypto`)
//! - Testable signer/verifier traits (`JwtSigner`, `Rs256JwkCryptoVerifier`, `EcdsaSpkiVerifier`)
//! - Shared HMAC-SHA256 / SHA-256 / constant-time equality (`hmac`)
//! - Lightweight ASN.1 DER / X.509 certificate parser (`x509`)
//! - App Store Server API / StoreKit 2 JWS (`x5c`) verification (`app_store_jws`)

pub mod app_store_jws;
pub mod encoding;
pub mod error;
pub mod hmac;
pub mod traits;
#[cfg(target_arch = "wasm32")]
pub mod wasm_crypto;
pub mod x509;

pub use app_store_jws::{APPLE_ROOT_G3_PEM, AppStoreJwsVerifier};
pub use encoding::{
    base64_std_decode, base64_url_decode, base64_url_encode, normalize_private_key, pem_to_der,
};
pub use error::{CryptoError, CryptoResult};
pub use hmac::{
    constant_time_eq, hmac_sha256, hmac_sha256_hex, sha256_hex, verify_hmac_sha256_hex,
};
pub use traits::{
    EcdsaCurve, EcdsaSpkiVerifier, JwtSigner, Rs256JwkCryptoVerifier, RuntimeEcdsaSpkiVerifier,
    RuntimeJwtSigner, RuntimeRs256JwkCryptoVerifier,
};
#[cfg(target_arch = "wasm32")]
pub use traits::{WebCryptoEcdsaSpkiVerifier, WebCryptoJwtSigner, WebCryptoRs256JwkCryptoVerifier};
pub use x509::{DerElement, ParsedX509, der_ecdsa_sig_to_p1363};
