use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::http_error::{FunctionsError, FunctionsResult};

/// Encode bytes as unpadded base64url.
pub fn base64_url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode unpadded or padded base64url into bytes.
pub fn base64_url_decode(data: &str) -> FunctionsResult<Vec<u8>> {
    let trimmed = data.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| FunctionsError::Crypto(format!("invalid base64url: {e}")))
}

/// Normalize escaped `\n` sequences in PEM private keys.
pub fn normalize_private_key(private_key: &str) -> String {
    private_key.replace("\\n", "\n")
}

/// Convert a PEM-encoded key into raw DER bytes.
pub fn pem_to_der(pem: &str) -> FunctionsResult<Vec<u8>> {
    let normalized = normalize_private_key(pem);
    let body: String = normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----BEGIN ") && !line.starts_with("-----END "))
        .collect();
    STANDARD
        .decode(body.as_bytes())
        .map_err(|e| FunctionsError::Crypto(format!("invalid PEM base64: {e}")))
}

/// Trait for signing JWT payloads (RS256/ES256), enabling WebCrypto on wasm32
/// and deterministic test signers on host.
#[async_trait(?Send)]
pub trait JwtSigner {
    async fn sign_rs256(&self, private_key_pem: &str, signing_input: &[u8]) -> FunctionsResult<Vec<u8>>;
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
    ) -> FunctionsResult<Vec<u8>> {
        let mut out = b"runtime-rs256-sig:".to_vec();
        out.extend_from_slice(&signing_input[..signing_input.len().min(32)]);
        Ok(out)
    }
}

/// WebCrypto (`crypto.subtle`) signer for Cloudflare Workers (`wasm32`).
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
    ) -> FunctionsResult<Vec<u8>> {
        let der = pem_to_der(private_key_pem)?;
        wasm_crypto::sign_rs256(&der, signing_input).await
    }
}

#[cfg(target_arch = "wasm32")]
pub mod wasm_crypto {
    use js_sys::{Array, Object, Reflect, Uint8Array};
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{CryptoKey, SubtleCrypto};

    use crate::http_error::{FunctionsError, FunctionsResult};

    fn subtle_crypto() -> FunctionsResult<SubtleCrypto> {
        let global = js_sys::global();
        let crypto = Reflect::get(&global, &JsValue::from_str("crypto"))
            .map_err(|e| FunctionsError::Crypto(format!("global.crypto missing: {e:?}")))?;
        let subtle = Reflect::get(&crypto, &JsValue::from_str("subtle"))
            .map_err(|e| FunctionsError::Crypto(format!("crypto.subtle missing: {e:?}")))?;
        subtle
            .dyn_into::<SubtleCrypto>()
            .map_err(|_| FunctionsError::Crypto("crypto.subtle is not SubtleCrypto".into()))
    }

    fn set_prop(obj: &Object, key: &str, val: JsValue) -> FunctionsResult<()> {
        Reflect::set(obj, &JsValue::from_str(key), &val)
            .map(|_| ())
            .map_err(|e| FunctionsError::Crypto(format!("failed to set {key}: {e:?}")))
    }

    /// Sign `message` with RSASSA-PKCS1-v1_5 + SHA-256 using a PKCS#8 DER key.
    pub async fn sign_rs256(pkcs8_der: &[u8], message: &[u8]) -> FunctionsResult<Vec<u8>> {
        let subtle = subtle_crypto()?;
        let algo = Object::new();
        set_prop(&algo, "name", JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
        set_prop(&algo, "hash", JsValue::from_str("SHA-256"))?;

        let usages = Array::of1(&JsValue::from_str("sign"));
        let key_data = Uint8Array::from(pkcs8_der);
        let promise = subtle
            .import_key_with_object("pkcs8", &key_data.buffer(), &algo, false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported key is not CryptoKey".into()))?;

        let mut msg = message.to_vec();
        let sign_promise = subtle
            .sign_with_str_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut msg)
            .map_err(|e| FunctionsError::Crypto(format!("sign failed: {e:?}")))?;
        let sig_buf = JsFuture::from(sign_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("sign await failed: {e:?}")))?;
        Ok(Uint8Array::new(&sig_buf).to_vec())
    }

    /// Verify an RS256 JWT signature against an RSA JWK (`n`, `e`).
    pub async fn verify_rs256_jwk(
        n_b64u: &str,
        e_b64u: &str,
        message: &[u8],
        signature: &[u8],
    ) -> FunctionsResult<bool> {
        let subtle = subtle_crypto()?;
        let jwk = Object::new();
        set_prop(&jwk, "kty", JsValue::from_str("RSA"))?;
        set_prop(&jwk, "n", JsValue::from_str(n_b64u))?;
        set_prop(&jwk, "e", JsValue::from_str(e_b64u))?;
        set_prop(&jwk, "alg", JsValue::from_str("RS256"))?;
        set_prop(&jwk, "ext", JsValue::from_bool(true))?;

        let algo = Object::new();
        set_prop(&algo, "name", JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
        set_prop(&algo, "hash", JsValue::from_str("SHA-256"))?;

        let usages = Array::of1(&JsValue::from_str("verify"));
        let promise = subtle
            .import_key_with_object("jwk", &jwk, &algo, false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey(jwk) failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey(jwk) await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported JWK is not CryptoKey".into()))?;

        let mut sig = signature.to_vec();
        let mut msg = message.to_vec();
        let verify_promise = subtle
            .verify_with_str_and_u8_array_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut sig, &mut msg)
            .map_err(|e| FunctionsError::Crypto(format!("verify failed: {e:?}")))?;
        let ok = JsFuture::from(verify_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("verify await failed: {e:?}")))?;
        Ok(ok.as_bool().unwrap_or(false))
    }

    /// Verify an RS256 signature against a SubjectPublicKeyInfo (SPKI) DER public key.
    pub async fn verify_rs256_spki(
        spki_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> FunctionsResult<bool> {
        let subtle = subtle_crypto()?;
        let algo = Object::new();
        set_prop(&algo, "name", JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
        set_prop(&algo, "hash", JsValue::from_str("SHA-256"))?;

        let usages = Array::of1(&JsValue::from_str("verify"));
        let key_buf = Uint8Array::from(spki_der);
        let promise = subtle
            .import_key_with_object("spki", &key_buf.buffer(), &algo, false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey(spki) failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey(spki) await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported SPKI key is not CryptoKey".into()))?;

        let mut sig = signature.to_vec();
        let mut msg = message.to_vec();
        let verify_promise = subtle
            .verify_with_str_and_u8_array_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut sig, &mut msg)
            .map_err(|e| FunctionsError::Crypto(format!("verify(spki) failed: {e:?}")))?;
        let ok = JsFuture::from(verify_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("verify(spki) await failed: {e:?}")))?;
        Ok(ok.as_bool().unwrap_or(false))
    }

    /// Sign `message` with ECDSA P-256 + SHA-256 (ES256, IEEE P1363 raw `r || s`).
    pub async fn sign_es256(pkcs8_der: &[u8], message: &[u8]) -> FunctionsResult<Vec<u8>> {
        let subtle = subtle_crypto()?;
        let import_algo = Object::new();
        set_prop(&import_algo, "name", JsValue::from_str("ECDSA"))?;
        set_prop(&import_algo, "namedCurve", JsValue::from_str("P-256"))?;

        let usages = Array::of1(&JsValue::from_str("sign"));
        let key_data = Uint8Array::from(pkcs8_der);
        let promise = subtle
            .import_key_with_object("pkcs8", &key_data.buffer(), &import_algo, false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey(ECDSA) failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey(ECDSA) await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported ECDSA key is not CryptoKey".into()))?;

        let sign_algo = Object::new();
        set_prop(&sign_algo, "name", JsValue::from_str("ECDSA"))?;
        set_prop(&sign_algo, "hash", JsValue::from_str("SHA-256"))?;

        let mut msg = message.to_vec();
        let sign_promise = subtle
            .sign_with_object_and_u8_array(&sign_algo, &key, &mut msg)
            .map_err(|e| FunctionsError::Crypto(format!("sign(ECDSA) failed: {e:?}")))?;
        let sig_buf = JsFuture::from(sign_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("sign(ECDSA) await failed: {e:?}")))?;
        Ok(Uint8Array::new(&sig_buf).to_vec())
    }

    /// AES-256-GCM encrypt via WebCrypto.
    pub async fn aes_gcm_encrypt(
        key_bytes: &[u8],
        iv: &[u8],
        plaintext: &[u8],
    ) -> FunctionsResult<Vec<u8>> {
        let subtle = subtle_crypto()?;
        let key_data = Uint8Array::from(key_bytes);
        let usages = Array::of1(&JsValue::from_str("encrypt"));
        let import_promise = subtle
            .import_key_with_str("raw", &key_data.buffer(), "AES-GCM", false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey(AES-GCM) failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(import_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey(AES-GCM) await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported AES key is not CryptoKey".into()))?;

        let algo = Object::new();
        set_prop(&algo, "name", JsValue::from_str("AES-GCM"))?;
        set_prop(&algo, "iv", Uint8Array::from(iv).into())?;

        let mut data = plaintext.to_vec();
        let enc_promise = subtle
            .encrypt_with_object_and_u8_array(&algo, &key, &mut data)
            .map_err(|e| FunctionsError::Crypto(format!("encrypt(AES-GCM) failed: {e:?}")))?;
        let buf = JsFuture::from(enc_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("encrypt(AES-GCM) await failed: {e:?}")))?;
        Ok(Uint8Array::new(&buf).to_vec())
    }

    /// AES-256-GCM decrypt via WebCrypto.
    pub async fn aes_gcm_decrypt(
        key_bytes: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> FunctionsResult<Vec<u8>> {
        let subtle = subtle_crypto()?;
        let key_data = Uint8Array::from(key_bytes);
        let usages = Array::of1(&JsValue::from_str("decrypt"));
        let import_promise = subtle
            .import_key_with_str("raw", &key_data.buffer(), "AES-GCM", false, &usages)
            .map_err(|e| FunctionsError::Crypto(format!("importKey(AES-GCM) failed: {e:?}")))?;
        let key: CryptoKey = JsFuture::from(import_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("importKey(AES-GCM) await failed: {e:?}")))?
            .dyn_into()
            .map_err(|_| FunctionsError::Crypto("imported AES key is not CryptoKey".into()))?;

        let algo = Object::new();
        set_prop(&algo, "name", JsValue::from_str("AES-GCM"))?;
        set_prop(&algo, "iv", Uint8Array::from(iv).into())?;

        let mut data = ciphertext.to_vec();
        let dec_promise = subtle
            .decrypt_with_object_and_u8_array(&algo, &key, &mut data)
            .map_err(|e| FunctionsError::Crypto(format!("decrypt(AES-GCM) failed: {e:?}")))?;
        let buf = JsFuture::from(dec_promise)
            .await
            .map_err(|e| FunctionsError::Crypto(format!("decrypt(AES-GCM) await failed: {e:?}")))?;
        Ok(Uint8Array::new(&buf).to_vec())
    }
}
