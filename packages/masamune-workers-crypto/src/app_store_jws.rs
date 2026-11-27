//! App Store Server API / StoreKit 2 JWS verification using lightweight X.509 DER parsing
//! and `EcdsaSpkiVerifier` (delegating all ECDSA math to WebCrypto `SubtleCrypto` on `wasm32`).

use std::rc::Rc;

use serde_json::{Map, Value};

use crate::encoding::{base64_std_decode, base64_url_decode, pem_to_der};
use crate::error::{CryptoError, CryptoResult};
use crate::traits::{EcdsaCurve, EcdsaSpkiVerifier};
use crate::x509::ParsedX509;

/// Apple Root CA - G3 (https://www.apple.com/certificateauthority/).
pub const APPLE_ROOT_G3_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u
IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN
MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS
b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49
AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf
TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517
IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA
MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4
at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM
6BgD56KyKA==
-----END CERTIFICATE-----";

/// Apple App Store leaf signing certificate extension OID `1.2.840.113635.100.6.11.1`.
const APPLE_SIGNING_EXTENSION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01];
/// Apple App Store intermediate issuing certificate extension OID `1.2.840.113635.100.6.2.1`.
const APPLE_ISSUING_EXTENSION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01];

const MAX_JWS_LEN: usize = 128 * 1024;
const CLOCK_SKEW_MS: i64 = 60_000;

/// Verifies App Store Server Notifications V2 and StoreKit 2 JWS tokens.
pub struct AppStoreJwsVerifier {
    root_der: Vec<u8>,
    verifier: Rc<dyn EcdsaSpkiVerifier>,
}

impl AppStoreJwsVerifier {
    /// Create a verifier anchored at the official Apple Root CA - G3.
    pub fn with_apple_root(verifier: Rc<dyn EcdsaSpkiVerifier>) -> CryptoResult<Self> {
        Self::with_root_pem(APPLE_ROOT_G3_PEM, verifier)
    }

    /// Create a verifier anchored at a custom root certificate PEM (useful for tests).
    pub fn with_root_pem(root_pem: &str, verifier: Rc<dyn EcdsaSpkiVerifier>) -> CryptoResult<Self> {
        let root_der = pem_to_der(root_pem)?;
        Self::with_root_der(root_der, verifier)
    }

    /// Create a verifier anchored at a custom root certificate DER.
    pub fn with_root_der(root_der: Vec<u8>, verifier: Rc<dyn EcdsaSpkiVerifier>) -> CryptoResult<Self> {
        let parsed = ParsedX509::parse(&root_der)?;
        if !parsed.is_ca || parsed.public_key_curve.is_none() {
            return Err(CryptoError::InvalidCertificate(
                "root certificate must be an ECDSA CA certificate".into(),
            ));
        }
        Ok(Self { root_der, verifier })
    }

    /// Verify the `x5c` certificate chain, Apple extension OIDs, `signedDate` validity,
    /// and ES256 signature of an App Store JWS, returning the verified JSON payload object.
    pub async fn verify(
        &self,
        token: &str,
        now_epoch_ms: i64,
    ) -> CryptoResult<Map<String, Value>> {
        if token.len() > MAX_JWS_LEN {
            return Err(CryptoError::InvalidJws("App Store JWS exceeds maximum length".into()));
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3
            || parts.iter().any(|p| {
                p.is_empty()
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err(CryptoError::InvalidJws("malformed App Store JWS".into()));
        }

        let (protected_header, encoded_payload, encoded_signature) = (parts[0], parts[1], parts[2]);
        let header_bytes = base64_url_decode(protected_header)?;
        let header: Map<String, Value> = serde_json::from_slice(&header_bytes)
            .map_err(|e| CryptoError::InvalidJws(format!("invalid JWS header JSON: {e}")))?;

        if header.get("alg").and_then(Value::as_str) != Some("ES256")
            || header.contains_key("crit")
            || header.contains_key("b64")
        {
            return Err(CryptoError::InvalidJws("invalid App Store JWS header".into()));
        }

        let x5c = header
            .get("x5c")
            .and_then(Value::as_array)
            .filter(|arr| arr.len() == 3)
            .ok_or_else(|| CryptoError::InvalidJws("App Store JWS requires 3-certificate x5c chain".into()))?;

        let mut chain_der = Vec::with_capacity(3);
        for item in x5c {
            let b64 = item
                .as_str()
                .ok_or_else(|| CryptoError::InvalidJws("non-string entry in x5c".into()))?;
            chain_der.push(base64_std_decode(b64)?);
        }

        if chain_der[2] != self.root_der {
            return Err(CryptoError::VerificationFailed(
                "x5c root certificate does not match trusted Apple Root CA".into(),
            ));
        }

        let leaf = ParsedX509::parse(&chain_der[0])?;
        let intermediate = ParsedX509::parse(&chain_der[1])?;
        let root = ParsedX509::parse(&self.root_der)?;

        if leaf.is_ca
            || !intermediate.is_ca
            || !root.is_ca
            || leaf.issuer_der != intermediate.subject_der
            || intermediate.issuer_der != root.subject_der
            || !leaf.has_extension_oid(APPLE_SIGNING_EXTENSION_OID)
            || !intermediate.has_extension_oid(APPLE_ISSUING_EXTENSION_OID)
        {
            return Err(CryptoError::VerificationFailed(
                "invalid App Store signing certificate chain metadata".into(),
            ));
        }

        // Verify intermediate signed by root
        let root_curve = root.public_key_curve.ok_or_else(|| {
            CryptoError::InvalidCertificate("unsupported root ECDSA curve".into())
        })?;
        let inter_sig_p1363 = intermediate.signature_p1363(root_curve)?;
        if !self
            .verifier
            .verify_ecdsa_spki(root_curve, root.spki_der, intermediate.tbs_der, &inter_sig_p1363)
            .await?
        {
            return Err(CryptoError::VerificationFailed(
                "intermediate certificate signature invalid".into(),
            ));
        }

        // Verify leaf signed by intermediate
        let inter_curve = intermediate.public_key_curve.ok_or_else(|| {
            CryptoError::InvalidCertificate("unsupported intermediate ECDSA curve".into())
        })?;
        let leaf_sig_p1363 = leaf.signature_p1363(inter_curve)?;
        if !self
            .verifier
            .verify_ecdsa_spki(inter_curve, intermediate.spki_der, leaf.tbs_der, &leaf_sig_p1363)
            .await?
        {
            return Err(CryptoError::VerificationFailed(
                "leaf certificate signature invalid".into(),
            ));
        }

        // Verify JWS ES256 signature with leaf P-256 public key
        if leaf.public_key_curve != Some(EcdsaCurve::P256) {
            return Err(CryptoError::VerificationFailed(
                "App Store leaf certificate must use P-256".into(),
            ));
        }
        let jws_sig = base64_url_decode(encoded_signature)?;
        if jws_sig.len() != EcdsaCurve::P256.signature_len() {
            return Err(CryptoError::VerificationFailed(
                "invalid App Store JWS ES256 signature length".into(),
            ));
        }
        let signing_input = format!("{protected_header}.{encoded_payload}");
        if !self
            .verifier
            .verify_ecdsa_spki(
                EcdsaCurve::P256,
                leaf.spki_der,
                signing_input.as_bytes(),
                &jws_sig,
            )
            .await?
        {
            return Err(CryptoError::VerificationFailed(
                "App Store JWS signature invalid".into(),
            ));
        }

        // Decode payload and validate signedDate against all three certificates
        let payload_bytes = base64_url_decode(encoded_payload)?;
        let payload: Map<String, Value> = serde_json::from_slice(&payload_bytes)
            .map_err(|e| CryptoError::InvalidJws(format!("invalid JWS payload JSON: {e}")))?;

        let signed_date = payload
            .get("signedDate")
            .and_then(Value::as_i64)
            .ok_or_else(|| CryptoError::InvalidJws("App Store JWS missing signedDate".into()))?;
        if signed_date > now_epoch_ms + CLOCK_SKEW_MS
            || !leaf.is_valid_at(signed_date)
            || !intermediate.is_valid_at(signed_date)
            || !root.is_valid_at(signed_date)
        {
            return Err(CryptoError::VerificationFailed(
                "App Store JWS signedDate outside certificate validity".into(),
            ));
        }

        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::base64_url_encode;
    use crate::traits::RuntimeEcdsaSpkiVerifier;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else if value.len() <= 0xff {
            out.push(0x81);
            out.push(value.len() as u8);
        } else {
            out.push(0x82);
            out.push((value.len() >> 8) as u8);
            out.push((value.len() & 0xff) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn build_test_cert(
        issuer_cn: &str,
        subject_cn: &str,
        is_ca: bool,
        extra_oid: Option<&[u8]>,
        curve: EcdsaCurve,
    ) -> Vec<u8> {
        let oid_ec_pub = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        let oid_curve = match curve {
            EcdsaCurve::P256 => der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            EcdsaCurve::P384 => der_tlv(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]),
        };
        let sig_alg_oid = match curve {
            EcdsaCurve::P256 => der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
            EcdsaCurve::P384 => der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]),
        };
        let sig_alg = der_tlv(0x30, &sig_alg_oid);

        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let issuer = der_tlv(0x30, issuer_cn.as_bytes());
        let subject = der_tlv(0x30, subject_cn.as_bytes());
        let mut validity_body = der_tlv(0x17, b"200101000000Z");
        validity_body.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
        let validity = der_tlv(0x30, &validity_body);

        let mut spki_alg_body = oid_ec_pub;
        spki_alg_body.extend_from_slice(&oid_curve);
        let mut spki_body = der_tlv(0x30, &spki_alg_body);
        spki_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x04, 0x01, 0x02]));
        let spki = der_tlv(0x30, &spki_body);

        // Extensions: BasicConstraints + optional Apple OID
        let bc_val = if is_ca {
            der_tlv(0x30, &der_tlv(0x01, &[0xff]))
        } else {
            der_tlv(0x30, &[])
        };
        let mut bc_ext_body = der_tlv(0x06, &[0x55, 0x1d, 0x13]);
        bc_ext_body.extend_from_slice(&der_tlv(0x04, &bc_val));
        let mut exts_body = der_tlv(0x30, &bc_ext_body);

        if let Some(oid) = extra_oid {
            let mut extra_body = der_tlv(0x06, oid);
            extra_body.extend_from_slice(&der_tlv(0x04, &[0x05, 0x00]));
            exts_body.extend_from_slice(&der_tlv(0x30, &extra_body));
        }
        let extensions = der_tlv(0xa3, &der_tlv(0x30, &exts_body));

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki);
        tbs_body.extend_from_slice(&extensions);
        let tbs = der_tlv(0x30, &tbs_body);

        // Synthetic DER ECDSA signature: r=1, s=2
        let mut sig_seq_body = der_tlv(0x02, &[0x01]);
        sig_seq_body.extend_from_slice(&der_tlv(0x02, &[0x02]));
        let sig_der = der_tlv(0x30, &sig_seq_body);
        let mut bit_string = vec![0x00];
        bit_string.extend_from_slice(&sig_der);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_tlv(0x03, &bit_string));
        der_tlv(0x30, &cert_body)
    }

    fn build_jws(chain: &[Vec<u8>], payload: &Value) -> String {
        let header = json!({
            "alg": "ES256",
            "x5c": chain.iter().map(|c| STANDARD.encode(c)).collect::<Vec<_>>()
        });
        let h = base64_url_encode(&serde_json::to_vec(&header).unwrap());
        let p = base64_url_encode(&serde_json::to_vec(payload).unwrap());
        let s = base64_url_encode(&[0x42u8; 64]);
        format!("{h}.{p}.{s}")
    }

    #[tokio::test]
    async fn verifies_valid_app_store_jws_chain_and_rejects_tampering() {
        let root = build_test_cert("root", "root", true, None, EcdsaCurve::P384);
        let inter = build_test_cert("root", "inter", true, Some(APPLE_ISSUING_EXTENSION_OID), EcdsaCurve::P256);
        let leaf = build_test_cert("inter", "leaf", false, Some(APPLE_SIGNING_EXTENSION_OID), EcdsaCurve::P256);

        let signed_date = 1_750_000_000_000i64;
        let payload = json!({
            "transactionId": "tx-999",
            "productId": "nansuru_plus_monthly",
            "signedDate": signed_date,
        });
        let token = build_jws(&[leaf.clone(), inter.clone(), root.clone()], &payload);

        let verifier = AppStoreJwsVerifier::with_root_der(
            root.clone(),
            Rc::new(RuntimeEcdsaSpkiVerifier { accept_all: true }),
        )
        .unwrap();

        let verified = verifier.verify(&token, signed_date + 1000).await.unwrap();
        assert_eq!(verified.get("transactionId").and_then(Value::as_str), Some("tx-999"));

        // Rejects when cryptographic signature check returns false
        let rejecting = AppStoreJwsVerifier::with_root_der(
            root.clone(),
            Rc::new(RuntimeEcdsaSpkiVerifier { accept_all: false }),
        )
        .unwrap();
        assert!(rejecting.verify(&token, signed_date + 1000).await.is_err());

        // Rejects missing Apple signing OID on leaf
        let leaf_no_oid = build_test_cert("inter", "leaf", false, None, EcdsaCurve::P256);
        let bad_oid_token = build_jws(&[leaf_no_oid, inter.clone(), root.clone()], &payload);
        assert!(verifier.verify(&bad_oid_token, signed_date + 1000).await.is_err());

        // Rejects future signedDate beyond 60s skew
        assert!(verifier.verify(&token, signed_date - 120_000).await.is_err());
    }
}
