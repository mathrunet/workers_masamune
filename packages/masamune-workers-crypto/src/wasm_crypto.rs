use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;
use web_sys::{CryptoKey, SubtleCrypto};

use crate::error::{CryptoError, CryptoResult};
use crate::traits::EcdsaCurve;

fn subtle_crypto() -> CryptoResult<SubtleCrypto> {
    let global = js_sys::global();
    let crypto = Reflect::get(&global, &JsValue::from_str("crypto"))
        .map_err(|e| CryptoError::Operation(format!("global.crypto missing: {e:?}")))?;
    let subtle = Reflect::get(&crypto, &JsValue::from_str("subtle"))
        .map_err(|e| CryptoError::Operation(format!("crypto.subtle missing: {e:?}")))?;
    subtle
        .dyn_into::<SubtleCrypto>()
        .map_err(|_| CryptoError::Operation("crypto.subtle is not SubtleCrypto".into()))
}

fn set_prop(obj: &Object, key: &str, val: JsValue) -> CryptoResult<()> {
    Reflect::set(obj, &JsValue::from_str(key), &val)
        .map(|_| ())
        .map_err(|e| CryptoError::Operation(format!("failed to set {key}: {e:?}")))
}

/// Sign `message` with RSASSA-PKCS1-v1_5 + SHA-256 using a PKCS#8 DER key.
pub async fn sign_rs256(pkcs8_der: &[u8], message: &[u8]) -> CryptoResult<Vec<u8>> {
    let subtle = subtle_crypto()?;
    let algo = Object::new();
    set_prop(&algo, "name", JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
    set_prop(&algo, "hash", JsValue::from_str("SHA-256"))?;

    let usages = Array::of1(&JsValue::from_str("sign"));
    let key_data = Uint8Array::from(pkcs8_der);
    let promise = subtle
        .import_key_with_object("pkcs8", &key_data.buffer(), &algo, false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported key is not CryptoKey".into()))?;

    let mut msg = message.to_vec();
    let sign_promise = subtle
        .sign_with_str_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut msg)
        .map_err(|e| CryptoError::Operation(format!("sign failed: {e:?}")))?;
    let sig_buf = JsFuture::from(sign_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("sign await failed: {e:?}")))?;
    Ok(Uint8Array::new(&sig_buf).to_vec())
}

/// Verify an RS256 JWT signature against an RSA JWK (`n`, `e`).
pub async fn verify_rs256_jwk(
    n_b64u: &str,
    e_b64u: &str,
    message: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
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
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(jwk) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(jwk) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported JWK is not CryptoKey".into()))?;

    let mut sig = signature.to_vec();
    let mut msg = message.to_vec();
    let verify_promise = subtle
        .verify_with_str_and_u8_array_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut sig, &mut msg)
        .map_err(|e| CryptoError::Operation(format!("verify failed: {e:?}")))?;
    let ok = JsFuture::from(verify_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("verify await failed: {e:?}")))?;
    Ok(ok.as_bool().unwrap_or(false))
}

/// Verify an RS256 signature against a SubjectPublicKeyInfo (SPKI) DER public key.
pub async fn verify_rs256_spki(
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
    let subtle = subtle_crypto()?;
    let algo = Object::new();
    set_prop(&algo, "name", JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
    set_prop(&algo, "hash", JsValue::from_str("SHA-256"))?;

    let usages = Array::of1(&JsValue::from_str("verify"));
    let key_buf = Uint8Array::from(spki_der);
    let promise = subtle
        .import_key_with_object("spki", &key_buf.buffer(), &algo, false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(spki) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(spki) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported SPKI key is not CryptoKey".into()))?;

    let mut sig = signature.to_vec();
    let mut msg = message.to_vec();
    let verify_promise = subtle
        .verify_with_str_and_u8_array_and_u8_array("RSASSA-PKCS1-v1_5", &key, &mut sig, &mut msg)
        .map_err(|e| CryptoError::Operation(format!("verify(spki) failed: {e:?}")))?;
    let ok = JsFuture::from(verify_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("verify(spki) await failed: {e:?}")))?;
    Ok(ok.as_bool().unwrap_or(false))
}

/// Sign `message` with ECDSA P-256 + SHA-256 (ES256, IEEE P1363 raw `r || s`).
pub async fn sign_es256(pkcs8_der: &[u8], message: &[u8]) -> CryptoResult<Vec<u8>> {
    let subtle = subtle_crypto()?;
    let import_algo = Object::new();
    set_prop(&import_algo, "name", JsValue::from_str("ECDSA"))?;
    set_prop(&import_algo, "namedCurve", JsValue::from_str("P-256"))?;

    let usages = Array::of1(&JsValue::from_str("sign"));
    let key_data = Uint8Array::from(pkcs8_der);
    let promise = subtle
        .import_key_with_object("pkcs8", &key_data.buffer(), &import_algo, false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(ECDSA) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(ECDSA) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported ECDSA key is not CryptoKey".into()))?;

    let sign_algo = Object::new();
    set_prop(&sign_algo, "name", JsValue::from_str("ECDSA"))?;
    set_prop(&sign_algo, "hash", JsValue::from_str("SHA-256"))?;

    let mut msg = message.to_vec();
    let sign_promise = subtle
        .sign_with_object_and_u8_array(&sign_algo, &key, &mut msg)
        .map_err(|e| CryptoError::Operation(format!("sign(ECDSA) failed: {e:?}")))?;
    let sig_buf = JsFuture::from(sign_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("sign(ECDSA) await failed: {e:?}")))?;
    Ok(Uint8Array::new(&sig_buf).to_vec())
}

/// Verify an ECDSA signature (IEEE P1363 `r || s`) against a SubjectPublicKeyInfo (SPKI) DER key
/// using WebCrypto (`SubtleCrypto`). Supports P-256/SHA-256 and P-384/SHA-384.
pub async fn verify_ecdsa_spki(
    curve: EcdsaCurve,
    spki_der: &[u8],
    message: &[u8],
    signature_p1363: &[u8],
) -> CryptoResult<bool> {
    if signature_p1363.len() != curve.signature_len() {
        return Ok(false);
    }
    let subtle = subtle_crypto()?;
    let import_algo = Object::new();
    set_prop(&import_algo, "name", JsValue::from_str("ECDSA"))?;
    set_prop(&import_algo, "namedCurve", JsValue::from_str(curve.named_curve()))?;

    let usages = Array::of1(&JsValue::from_str("verify"));
    let key_data = Uint8Array::from(spki_der);
    let promise = subtle
        .import_key_with_object("spki", &key_data.buffer(), &import_algo, false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(ECDSA spki) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(ECDSA spki) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported ECDSA SPKI key is not CryptoKey".into()))?;

    let verify_algo = Object::new();
    set_prop(&verify_algo, "name", JsValue::from_str("ECDSA"))?;
    set_prop(&verify_algo, "hash", JsValue::from_str(curve.hash_name()))?;

    let mut sig = signature_p1363.to_vec();
    let mut msg = message.to_vec();
    let verify_promise = subtle
        .verify_with_object_and_u8_array_and_u8_array(&verify_algo, &key, &mut sig, &mut msg)
        .map_err(|e| CryptoError::Operation(format!("verify(ECDSA) failed: {e:?}")))?;
    let ok = JsFuture::from(verify_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("verify(ECDSA) await failed: {e:?}")))?;
    Ok(ok.as_bool().unwrap_or(false))
}

/// Convenience wrapper for ECDSA P-256 + SHA-256 (ES256) SPKI verification.
pub async fn verify_es256_spki(
    spki_der: &[u8],
    message: &[u8],
    signature_p1363: &[u8],
) -> CryptoResult<bool> {
    verify_ecdsa_spki(EcdsaCurve::P256, spki_der, message, signature_p1363).await
}

/// AES-256-GCM encrypt via WebCrypto.
pub async fn aes_gcm_encrypt(
    key_bytes: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let subtle = subtle_crypto()?;
    let key_data = Uint8Array::from(key_bytes);
    let usages = Array::of1(&JsValue::from_str("encrypt"));
    let import_promise = subtle
        .import_key_with_str("raw", &key_data.buffer(), "AES-GCM", false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(AES-GCM) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(import_promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(AES-GCM) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported AES key is not CryptoKey".into()))?;

    let algo = Object::new();
    set_prop(&algo, "name", JsValue::from_str("AES-GCM"))?;
    set_prop(&algo, "iv", Uint8Array::from(iv).into())?;

    let mut data = plaintext.to_vec();
    let enc_promise = subtle
        .encrypt_with_object_and_u8_array(&algo, &key, &mut data)
        .map_err(|e| CryptoError::Operation(format!("encrypt(AES-GCM) failed: {e:?}")))?;
    let buf = JsFuture::from(enc_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("encrypt(AES-GCM) await failed: {e:?}")))?;
    Ok(Uint8Array::new(&buf).to_vec())
}

/// AES-256-GCM decrypt via WebCrypto.
pub async fn aes_gcm_decrypt(
    key_bytes: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let subtle = subtle_crypto()?;
    let key_data = Uint8Array::from(key_bytes);
    let usages = Array::of1(&JsValue::from_str("decrypt"));
    let import_promise = subtle
        .import_key_with_str("raw", &key_data.buffer(), "AES-GCM", false, &usages)
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(AES-GCM) failed: {e:?}")))?;
    let key: CryptoKey = JsFuture::from(import_promise)
        .await
        .map_err(|e| CryptoError::InvalidKey(format!("importKey(AES-GCM) await failed: {e:?}")))?
        .dyn_into()
        .map_err(|_| CryptoError::Operation("imported AES key is not CryptoKey".into()))?;

    let algo = Object::new();
    set_prop(&algo, "name", JsValue::from_str("AES-GCM"))?;
    set_prop(&algo, "iv", Uint8Array::from(iv).into())?;

    let mut data = ciphertext.to_vec();
    let dec_promise = subtle
        .decrypt_with_object_and_u8_array(&algo, &key, &mut data)
        .map_err(|e| CryptoError::Operation(format!("decrypt(AES-GCM) failed: {e:?}")))?;
    let buf = JsFuture::from(dec_promise)
        .await
        .map_err(|e| CryptoError::Operation(format!("decrypt(AES-GCM) await failed: {e:?}")))?;
    Ok(Uint8Array::new(&buf).to_vec())
}
