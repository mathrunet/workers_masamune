//! Authentication adapter traits, `RuntimeAuthAdapter`, `NoneAuthAdapter`, and
//! HMAC-SHA256 `InternalAuthAdapter` for Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use masamune_cloudflare_model::{DynamicMap, RulesAuthContext};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Default environment variable storing the shared secret for internal requests.
pub const MASAMUNE_INTERNAL_SECRET_ENV: &str = "MASAMUNE_INTERNAL_SECRET";
/// Header carrying the UNIX timestamp (seconds) of an internal request.
pub const MASAMUNE_INTERNAL_TIMESTAMP_HEADER: &str = "x-masamune-internal-timestamp";
/// Header carrying the hex-encoded HMAC-SHA256 signature of an internal request.
pub const MASAMUNE_INTERNAL_SIGNATURE_HEADER: &str = "x-masamune-internal-signature";
/// Default maximum allowed clock skew in seconds for internal requests.
pub const DEFAULT_INTERNAL_MAX_SKEW_SECONDS: i64 = 300;

/// Authentication errors.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("configuration error: {0}")]
    Configuration(String),
    #[error("internal auth error: {0}")]
    Internal(String),
}

pub type AuthResult<T> = Result<T, AuthError>;

/// Verified authentication context attached to a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthContext {
    pub uid: Option<String>,
    #[serde(default)]
    pub claims: DynamicMap,
    #[serde(default)]
    pub is_internal: bool,
}

impl AuthContext {
    pub fn to_rules_context(&self) -> RulesAuthContext {
        RulesAuthContext {
            uid: self.uid.clone(),
            claims: self.claims.clone(),
        }
    }
}

/// Minimal HTTP request metadata required by `AuthAdapter`.
#[derive(Debug, Clone, Default)]
pub struct AuthRequest {
    pub method: String,
    pub pathname: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub now_epoch_seconds: i64,
}

impl AuthRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn bearer_token(&self, header_name: &str) -> Option<&str> {
        let raw = self.header(header_name)?;
        let mut parts = raw.splitn(2, char::is_whitespace);
        let scheme = parts.next()?;
        let token = parts.next()?.trim();
        if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
            Some(token)
        } else {
            None
        }
    }
}

/// Authentication adapter trait implemented by `NoneAuthAdapter`, `InternalAuthAdapter`,
/// `RuntimeAuthAdapter`, and external providers such as `FirebaseAuthAdapter`.
#[async_trait(?Send)]
pub trait AuthAdapter {
    async fn authenticate(&self, request: &AuthRequest) -> AuthResult<AuthContext>;
}

/// Adapter that allows all requests without authentication.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoneAuthAdapter;

#[async_trait(?Send)]
impl AuthAdapter for NoneAuthAdapter {
    async fn authenticate(&self, _request: &AuthRequest) -> AuthResult<AuthContext> {
        Ok(AuthContext::default())
    }
}

/// In-memory test/runtime `AuthAdapter` mapping bearer tokens to `AuthContext`.
#[derive(Debug, Clone, Default)]
pub struct RuntimeAuthAdapter {
    tokens: Arc<Mutex<BTreeMap<String, AuthContext>>>,
    header_name: String,
}

impl RuntimeAuthAdapter {
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(Mutex::new(BTreeMap::new())),
            header_name: "authorization".to_string(),
        }
    }

    pub fn with_header_name(mut self, header_name: impl Into<String>) -> Self {
        self.header_name = header_name.into();
        self
    }

    pub fn register_token(&self, token: impl Into<String>, context: AuthContext) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.insert(token.into(), context);
        }
    }
}

#[async_trait(?Send)]
impl AuthAdapter for RuntimeAuthAdapter {
    async fn authenticate(&self, request: &AuthRequest) -> AuthResult<AuthContext> {
        let token = request
            .bearer_token(&self.header_name)
            .ok_or_else(|| AuthError::Unauthorized("missing bearer token".into()))?;
        let guard = self
            .tokens
            .lock()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        guard
            .get(token)
            .cloned()
            .ok_or_else(|| AuthError::Unauthorized("invalid bearer token".into()))
    }
}

type HmacSha256 = Hmac<Sha256>;

fn canonical_internal_message(
    timestamp: &str,
    method: &str,
    pathname: &str,
    body: &str,
) -> String {
    format!(
        "{timestamp}\n{}\n{pathname}\n{body}",
        method.to_ascii_uppercase()
    )
}

/// Sign an internal Worker-to-Worker request with HMAC-SHA256.
///
/// Matches `@mathrunet/masamune_cloudflare`'s `signInternalRequest` byte-for-byte.
pub fn sign_internal_request(
    secret: &str,
    method: &str,
    pathname: &str,
    body: &str,
    timestamp_seconds: i64,
) -> AuthResult<BTreeMap<String, String>> {
    if secret.is_empty() {
        return Err(AuthError::Configuration(
            "internal request secret must not be empty".into(),
        ));
    }
    let ts = timestamp_seconds.to_string();
    let msg = canonical_internal_message(&ts, method, pathname, body);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    mac.update(msg.as_bytes());
    let sig_hex = hex::encode(mac.finalize().into_bytes());

    let mut headers = BTreeMap::new();
    headers.insert(MASAMUNE_INTERNAL_TIMESTAMP_HEADER.to_string(), ts);
    headers.insert(MASAMUNE_INTERNAL_SIGNATURE_HEADER.to_string(), sig_hex);
    Ok(headers)
}

/// Verify an HMAC-SHA256 signed internal request in constant time.
pub fn verify_internal_request(
    request: &AuthRequest,
    secret: &str,
    max_skew_seconds: i64,
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(timestamp_str) = request.header(MASAMUNE_INTERNAL_TIMESTAMP_HEADER) else {
        return false;
    };
    let Some(signature_hex) = request.header(MASAMUNE_INTERNAL_SIGNATURE_HEADER) else {
        return false;
    };
    if timestamp_str.is_empty() || !timestamp_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(timestamp) = timestamp_str.parse::<i64>() else {
        return false;
    };
    if (request.now_epoch_seconds - timestamp).abs() > max_skew_seconds {
        return false;
    }
    let Ok(provided_sig) = hex::decode(signature_hex) else {
        return false;
    };
    let msg = canonical_internal_message(
        timestamp_str,
        &request.method,
        &request.pathname,
        &request.body,
    );
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    expected.len() == provided_sig.len() && bool::from(expected.as_slice().ct_eq(&provided_sig))
}

/// Adapter that accepts only HMAC-SHA256 signed internal requests.
#[derive(Debug, Clone)]
pub struct InternalAuthAdapter {
    secret: String,
    max_skew_seconds: i64,
}

impl InternalAuthAdapter {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            max_skew_seconds: DEFAULT_INTERNAL_MAX_SKEW_SECONDS,
        }
    }

    pub fn with_max_skew_seconds(mut self, seconds: i64) -> Self {
        self.max_skew_seconds = seconds;
        self
    }
}

#[async_trait(?Send)]
impl AuthAdapter for InternalAuthAdapter {
    async fn authenticate(&self, request: &AuthRequest) -> AuthResult<AuthContext> {
        if !verify_internal_request(request, &self.secret, self.max_skew_seconds) {
            return Err(AuthError::Unauthorized("invalid internal signature".into()));
        }
        Ok(AuthContext {
            uid: None,
            claims: DynamicMap::new(),
            is_internal: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn internal_hmac_sign_and_verify_round_trip() {
        let secret = "super-secret-key";
        let headers = sign_internal_request(
            secret,
            "POST",
            "/cron/cleanup",
            r#"{"cron":"0 * * * *"}"#,
            1_700_000_000,
        )
        .unwrap();

        let req = AuthRequest {
            method: "POST".into(),
            pathname: "/cron/cleanup".into(),
            headers,
            body: r#"{"cron":"0 * * * *"}"#.into(),
            now_epoch_seconds: 1_700_000_050,
        };

        let adapter = InternalAuthAdapter::new(secret);
        let ctx = adapter.authenticate(&req).await.unwrap();
        assert!(ctx.is_internal);

        // Expired timestamp fails
        let mut stale = req.clone();
        stale.now_epoch_seconds = 1_700_001_000;
        assert!(adapter.authenticate(&stale).await.is_err());

        // Tampered body fails
        let mut tampered = req;
        tampered.body = r#"{"cron":"tampered"}"#.into();
        assert!(adapter.authenticate(&tampered).await.is_err());
    }

    #[tokio::test]
    async fn runtime_auth_adapter_resolves_bearer() {
        let adapter = RuntimeAuthAdapter::new();
        adapter.register_token(
            "tok-1",
            AuthContext {
                uid: Some("u1".into()),
                claims: DynamicMap::new(),
                is_internal: false,
            },
        );
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer tok-1".into());
        let req = AuthRequest {
            method: "GET".into(),
            pathname: "/api".into(),
            headers,
            body: String::new(),
            now_epoch_seconds: 0,
        };
        let ctx = adapter.authenticate(&req).await.unwrap();
        assert_eq!(ctx.uid.as_deref(), Some("u1"));
    }
}
