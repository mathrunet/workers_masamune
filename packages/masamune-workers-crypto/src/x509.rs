//! Lightweight ASN.1 DER and X.509 certificate parser with zero cryptographic
//! dependencies — extracts raw `tbsCertificate`, `SubjectPublicKeyInfo` (SPKI),
//! issuer/subject DER, validity timestamps, BasicConstraints `cA`, extension OIDs,
//! and converts ASN.1 DER ECDSA signatures to IEEE P1363 (`r || s`) for WebCrypto.

use chrono::NaiveDate;

use crate::error::{CryptoError, CryptoResult};
use crate::traits::EcdsaCurve;

/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / NIST P-256).
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID `1.3.132.0.34` (`secp384r1` / NIST P-384).
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// OID `1.2.840.10045.4.3.3` (`ecdsa-with-SHA384`).
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// OID `2.5.29.19` (`basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// A single ASN.1 DER TLV element.
#[derive(Debug, Clone, Copy)]
pub struct DerElement<'a> {
    pub tag: u8,
    /// Full Tag-Length-Value slice.
    pub raw: &'a [u8],
    /// Value payload slice (excluding tag and length).
    pub value: &'a [u8],
}

/// Read the next DER element from `input` starting at `offset`, advancing `offset`.
pub fn read_der_element<'a>(input: &'a [u8], offset: &mut usize) -> CryptoResult<DerElement<'a>> {
    let start = *offset;
    if start + 2 > input.len() {
        return Err(CryptoError::InvalidCertificate("truncated DER element".into()));
    }
    let tag = input[start];
    let first_len = input[start + 1];
    let (len, value_start) = if first_len < 0x80 {
        (first_len as usize, start + 2)
    } else {
        let len_bytes = (first_len & 0x7f) as usize;
        if len_bytes == 0 || len_bytes > 4 || start + 2 + len_bytes > input.len() {
            return Err(CryptoError::InvalidCertificate("invalid DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[start + 2..start + 2 + len_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, start + 2 + len_bytes)
    };
    let end = value_start
        .checked_add(len)
        .ok_or_else(|| CryptoError::InvalidCertificate("DER length overflow".into()))?;
    if end > input.len() {
        return Err(CryptoError::InvalidCertificate("DER element exceeds buffer".into()));
    }
    *offset = end;
    Ok(DerElement {
        tag,
        raw: &input[start..end],
        value: &input[value_start..end],
    })
}

/// Read all consecutive DER elements in `input`.
pub fn read_der_elements<'a>(input: &'a [u8]) -> CryptoResult<Vec<DerElement<'a>>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < input.len() {
        out.push(read_der_element(input, &mut offset)?);
    }
    Ok(out)
}

/// Parsed fields of an X.509 v3 certificate needed for chain verification via WebCrypto.
#[derive(Debug, Clone)]
pub struct ParsedX509<'a> {
    pub raw_der: &'a [u8],
    pub tbs_der: &'a [u8],
    pub signature_curve: Option<EcdsaCurve>,
    pub signature_der: &'a [u8],
    pub issuer_der: &'a [u8],
    pub subject_der: &'a [u8],
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub spki_der: &'a [u8],
    pub public_key_curve: Option<EcdsaCurve>,
    pub is_ca: bool,
    pub extension_oids: Vec<&'a [u8]>,
}

impl<'a> ParsedX509<'a> {
    /// Parse a single DER-encoded X.509 certificate.
    pub fn parse(der: &'a [u8]) -> CryptoResult<Self> {
        let mut outer_off = 0;
        let cert_seq = read_der_element(der, &mut outer_off)?;
        if cert_seq.tag != 0x30 || outer_off != der.len() {
            return Err(CryptoError::InvalidCertificate("expected top-level SEQUENCE".into()));
        }

        let mut cert_off = 0;
        let tbs = read_der_element(cert_seq.value, &mut cert_off)?;
        if tbs.tag != 0x30 {
            return Err(CryptoError::InvalidCertificate("expected tbsCertificate SEQUENCE".into()));
        }
        let sig_alg = read_der_element(cert_seq.value, &mut cert_off)?;
        if sig_alg.tag != 0x30 {
            return Err(CryptoError::InvalidCertificate("expected signatureAlgorithm SEQUENCE".into()));
        }
        let sig_bits = read_der_element(cert_seq.value, &mut cert_off)?;
        if sig_bits.tag != 0x03 || sig_bits.value.is_empty() || sig_bits.value[0] != 0x00 {
            return Err(CryptoError::InvalidCertificate("invalid signatureValue BIT STRING".into()));
        }

        let signature_curve = parse_signature_algorithm_curve(sig_alg.value)?;
        let signature_der = &sig_bits.value[1..];

        // Parse tbsCertificate fields
        let mut tbs_off = 0;
        let first = read_der_element(tbs.value, &mut tbs_off)?;
        let _serial = if first.tag == 0xa0 {
            // Optional [0] EXPLICIT version
            read_der_element(tbs.value, &mut tbs_off)?
        } else {
            first
        };
        let _tbs_sig_alg = read_der_element(tbs.value, &mut tbs_off)?;
        let issuer = read_der_element(tbs.value, &mut tbs_off)?;
        let validity = read_der_element(tbs.value, &mut tbs_off)?;
        let subject = read_der_element(tbs.value, &mut tbs_off)?;
        let spki = read_der_element(tbs.value, &mut tbs_off)?;

        if issuer.tag != 0x30 || validity.tag != 0x30 || subject.tag != 0x30 || spki.tag != 0x30 {
            return Err(CryptoError::InvalidCertificate("malformed tbsCertificate fields".into()));
        }

        let (not_before_ms, not_after_ms) = parse_validity(validity.value)?;
        let public_key_curve = parse_spki_ec_curve(spki.value)?;

        // Scan remaining optional fields for [3] EXPLICIT extensions (tag 0xa3)
        let mut is_ca = false;
        let mut extension_oids = Vec::new();
        while tbs_off < tbs.value.len() {
            let elem = read_der_element(tbs.value, &mut tbs_off)?;
            if elem.tag == 0xa3 {
                let mut ext_wrap_off = 0;
                let ext_seq = read_der_element(elem.value, &mut ext_wrap_off)?;
                if ext_seq.tag != 0x30 {
                    return Err(CryptoError::InvalidCertificate("invalid extensions SEQUENCE".into()));
                }
                for ext in read_der_elements(ext_seq.value)? {
                    if ext.tag != 0x30 {
                        return Err(CryptoError::InvalidCertificate("invalid extension entry".into()));
                    }
                    let fields = read_der_elements(ext.value)?;
                    let Some(oid_elem) = fields.first() else {
                        continue;
                    };
                    if oid_elem.tag != 0x06 {
                        continue;
                    }
                    extension_oids.push(oid_elem.value);
                    if oid_elem.value == OID_BASIC_CONSTRAINTS {
                        if let Some(octet) = fields.iter().find(|f| f.tag == 0x04) {
                            is_ca = parse_basic_constraints_is_ca(octet.value)?;
                        }
                    }
                }
            }
        }

        Ok(Self {
            raw_der: der,
            tbs_der: tbs.raw,
            signature_curve,
            signature_der,
            issuer_der: issuer.raw,
            subject_der: subject.raw,
            not_before_ms,
            not_after_ms,
            spki_der: spki.raw,
            public_key_curve,
            is_ca,
            extension_oids,
        })
    }

    /// Returns `true` if the certificate contains an extension with the exact DER OID bytes.
    pub fn has_extension_oid(&self, oid_der: &[u8]) -> bool {
        self.extension_oids.iter().any(|&oid| oid == oid_der)
    }

    /// Returns `true` if `timestamp_ms` falls within `[not_before_ms, not_after_ms]`.
    pub fn is_valid_at(&self, timestamp_ms: i64) -> bool {
        self.not_before_ms <= timestamp_ms && timestamp_ms <= self.not_after_ms
    }

    /// Convert this certificate's ASN.1 DER ECDSA signature into IEEE P1363 (`r || s`)
    /// matching `curve`.
    pub fn signature_p1363(&self, curve: EcdsaCurve) -> CryptoResult<Vec<u8>> {
        der_ecdsa_sig_to_p1363(self.signature_der, curve)
    }
}

fn parse_signature_algorithm_curve(alg_seq: &[u8]) -> CryptoResult<Option<EcdsaCurve>> {
    let mut off = 0;
    let oid = read_der_element(alg_seq, &mut off)?;
    if oid.tag != 0x06 {
        return Err(CryptoError::InvalidCertificate("missing algorithm OID".into()));
    }
    Ok(match oid.value {
        OID_ECDSA_SHA256 => Some(EcdsaCurve::P256),
        OID_ECDSA_SHA384 => Some(EcdsaCurve::P384),
        _ => None,
    })
}

fn parse_spki_ec_curve(spki_value: &[u8]) -> CryptoResult<Option<EcdsaCurve>> {
    let mut off = 0;
    let alg = read_der_element(spki_value, &mut off)?;
    if alg.tag != 0x30 {
        return Err(CryptoError::InvalidCertificate("invalid SPKI algorithm SEQUENCE".into()));
    }
    let items = read_der_elements(alg.value)?;
    if items.len() < 2 || items[0].tag != 0x06 || items[1].tag != 0x06 {
        return Ok(None);
    }
    if items[0].value != OID_EC_PUBLIC_KEY {
        return Ok(None);
    }
    Ok(match items[1].value {
        OID_PRIME256V1 => Some(EcdsaCurve::P256),
        OID_SECP384R1 => Some(EcdsaCurve::P384),
        _ => None,
    })
}

fn parse_basic_constraints_is_ca(octet_value: &[u8]) -> CryptoResult<bool> {
    let mut off = 0;
    let seq = read_der_element(octet_value, &mut off)?;
    if seq.tag != 0x30 {
        return Err(CryptoError::InvalidCertificate("invalid BasicConstraints SEQUENCE".into()));
    }
    if seq.value.is_empty() {
        return Ok(false);
    }
    let mut inner_off = 0;
    let first = read_der_element(seq.value, &mut inner_off)?;
    if first.tag == 0x01 && first.value.len() == 1 {
        Ok(first.value[0] != 0)
    } else {
        Ok(false)
    }
}

fn parse_validity(validity_value: &[u8]) -> CryptoResult<(i64, i64)> {
    let mut off = 0;
    let not_before = read_der_element(validity_value, &mut off)?;
    let not_after = read_der_element(validity_value, &mut off)?;
    Ok((parse_asn1_time_ms(not_before)?, parse_asn1_time_ms(not_after)?))
}

fn parse_asn1_time_ms(elem: DerElement<'_>) -> CryptoResult<i64> {
    let s = std::str::from_utf8(elem.value)
        .map_err(|_| CryptoError::InvalidCertificate("non-UTF8 ASN.1 time".into()))?;
    let (year, rest) = match elem.tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(CryptoError::InvalidCertificate(format!("invalid UTCTime: {s}")));
            }
            let yy: i32 = s[0..2]
                .parse()
                .map_err(|_| CryptoError::InvalidCertificate(format!("invalid UTCTime year: {s}")))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(CryptoError::InvalidCertificate(format!(
                    "invalid GeneralizedTime: {s}"
                )));
            }
            let year: i32 = s[0..4].parse().map_err(|_| {
                CryptoError::InvalidCertificate(format!("invalid GeneralizedTime year: {s}"))
            })?;
            (year, &s[4..14])
        }
        _ => {
            return Err(CryptoError::InvalidCertificate(format!(
                "unexpected ASN.1 time tag: 0x{:02x}",
                elem.tag
            )));
        }
    };
    let month: u32 = rest[0..2]
        .parse()
        .map_err(|_| CryptoError::InvalidCertificate("invalid month".into()))?;
    let day: u32 = rest[2..4]
        .parse()
        .map_err(|_| CryptoError::InvalidCertificate("invalid day".into()))?;
    let hour: u32 = rest[4..6]
        .parse()
        .map_err(|_| CryptoError::InvalidCertificate("invalid hour".into()))?;
    let min: u32 = rest[6..8]
        .parse()
        .map_err(|_| CryptoError::InvalidCertificate("invalid minute".into()))?;
    let sec: u32 = rest[8..10]
        .parse()
        .map_err(|_| CryptoError::InvalidCertificate("invalid second".into()))?;

    let dt = NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, min, sec))
        .ok_or_else(|| CryptoError::InvalidCertificate(format!("out-of-range ASN.1 time: {s}")))?;
    Ok(dt.and_utc().timestamp_millis())
}

/// Convert an ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`
/// into fixed-length IEEE P1363 (`r || s`) format expected by WebCrypto `SubtleCrypto`.
pub fn der_ecdsa_sig_to_p1363(der: &[u8], curve: EcdsaCurve) -> CryptoResult<Vec<u8>> {
    let mut off = 0;
    let seq = read_der_element(der, &mut off)?;
    if seq.tag != 0x30 || off != der.len() {
        return Err(CryptoError::InvalidCertificate("invalid DER ECDSA signature SEQUENCE".into()));
    }
    let mut inner = 0;
    let r = read_der_element(seq.value, &mut inner)?;
    let s = read_der_element(seq.value, &mut inner)?;
    if r.tag != 0x02 || s.tag != 0x02 || inner != seq.value.len() {
        return Err(CryptoError::InvalidCertificate("invalid DER ECDSA r/s INTEGERs".into()));
    }

    let coord_len = curve.coord_len();
    let mut out = vec![0u8; coord_len * 2];
    copy_der_uint(r.value, &mut out[..coord_len])?;
    copy_der_uint(s.value, &mut out[coord_len..])?;
    Ok(out)
}

fn copy_der_uint(int_bytes: &[u8], dst: &mut [u8]) -> CryptoResult<()> {
    if int_bytes.is_empty() {
        return Err(CryptoError::InvalidCertificate("empty DER INTEGER".into()));
    }
    // Reject negative DER integers
    if int_bytes[0] & 0x80 != 0 {
        return Err(CryptoError::InvalidCertificate("negative DER INTEGER in signature".into()));
    }
    let stripped = if int_bytes.len() > 1 && int_bytes[0] == 0x00 {
        &int_bytes[1..]
    } else {
        int_bytes
    };
    if stripped.len() > dst.len() {
        return Err(CryptoError::InvalidCertificate("DER INTEGER exceeds curve coordinate size".into()));
    }
    let pad = dst.len() - stripped.len();
    dst[pad..].copy_from_slice(stripped);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_store_jws::APPLE_ROOT_G3_PEM;
    use crate::encoding::pem_to_der;

    #[test]
    fn parses_real_apple_root_g3_certificate() {
        let der = pem_to_der(APPLE_ROOT_G3_PEM).unwrap();
        let cert = ParsedX509::parse(&der).unwrap();
        assert!(cert.is_ca);
        assert_eq!(cert.public_key_curve, Some(EcdsaCurve::P384));
        assert_eq!(cert.signature_curve, Some(EcdsaCurve::P384));
        assert_eq!(cert.issuer_der, cert.subject_der);
        assert!(!cert.spki_der.is_empty());
        // Valid between 2014-04-30 and 2039-04-30
        assert!(cert.is_valid_at(1_750_000_000_000));
        assert!(!cert.is_valid_at(1_000_000_000_000));
        let p1363 = cert.signature_p1363(EcdsaCurve::P384).unwrap();
        assert_eq!(p1363.len(), 96);
    }

    #[test]
    fn converts_der_ecdsa_signature_with_leading_zero_to_p1363() {
        // r = 33 bytes (0x00 + 32 bytes starting with 0x80), s = 31 bytes (needs 1 byte left pad)
        let mut r = vec![0x00, 0x80];
        r.extend_from_slice(&[0x11; 31]);
        let s = vec![0x22; 31];
        let mut body = Vec::new();
        body.push(0x02);
        body.push(r.len() as u8);
        body.extend_from_slice(&r);
        body.push(0x02);
        body.push(s.len() as u8);
        body.extend_from_slice(&s);
        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        let p1363 = der_ecdsa_sig_to_p1363(&der, EcdsaCurve::P256).unwrap();
        assert_eq!(p1363.len(), 64);
        assert_eq!(p1363[0], 0x80);
        assert_eq!(p1363[31], 0x11);
        assert_eq!(p1363[32], 0x00);
        assert_eq!(p1363[33], 0x22);
        assert_eq!(p1363[63], 0x22);
    }
}
