//! `StripeAdapter`, `RuntimeStripeAdapter`, Stripe REST v1 client, and
//! Stripe webhook HMAC-SHA256 (`Stripe-Signature`) verification.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use masamune_workers_functions::{HttpClient, HttpRequest};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const STRIPE_API_BASE_URL: &str = "https://api.stripe.com/v1";

#[derive(Debug, Error)]
pub enum StripeError {
    #[error("stripe api error ({status}): {message}")]
    Api { status: u16, message: String },
    #[error("stripe signature error: {0}")]
    Signature(String),
    #[error("stripe network error: {0}")]
    Network(String),
}

pub type StripeResult<T> = Result<T, StripeError>;

type HmacSha256 = Hmac<Sha256>;

/// Verify a `Stripe-Signature` header (`t=...,v1=...`) in constant time.
pub fn verify_stripe_webhook_signature(
    header: &str,
    payload: &str,
    webhook_secret: &str,
    now_epoch_seconds: i64,
    tolerance_seconds: i64,
) -> StripeResult<()> {
    if webhook_secret.is_empty() {
        return Err(StripeError::Signature("Webhook secret is empty.".into()));
    }
    let mut timestamp: Option<i64> = None;
    let mut v1_sigs = Vec::new();
    for part in header.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        match k.trim() {
            "t" => timestamp = v.trim().parse::<i64>().ok(),
            "v1" => v1_sigs.push(v.trim().to_string()),
            _ => {}
        }
    }
    let ts = timestamp.ok_or_else(|| StripeError::Signature("Missing timestamp".into()))?;
    if (now_epoch_seconds - ts).abs() > tolerance_seconds {
        return Err(StripeError::Signature(
            "Webhook timestamp outside tolerance.".into(),
        ));
    }
    if v1_sigs.is_empty() {
        return Err(StripeError::Signature("Missing v1 signature.".into()));
    }

    let signed_payload = format!("{ts}.{payload}");
    let mut mac = HmacSha256::new_from_slice(webhook_secret.as_bytes())
        .map_err(|e| StripeError::Signature(e.to_string()))?;
    mac.update(signed_payload.as_bytes());
    let expected_hex = hex::encode(mac.finalize().into_bytes());

    let matched = v1_sigs.iter().any(|sig| {
        sig.len() == expected_hex.len() && bool::from(sig.as_bytes().ct_eq(expected_hex.as_bytes()))
    });
    if matched {
        Ok(())
    } else {
        Err(StripeError::Signature("Invalid Stripe webhook signature.".into()))
    }
}

/// Stripe API adapter trait.
#[async_trait(?Send)]
pub trait StripeAdapter {
    async fn post_form(&self, path: &str, params: &BTreeMap<String, String>) -> StripeResult<Value>;
    async fn get(&self, path: &str) -> StripeResult<Value>;
}

/// In-memory `StripeAdapter` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeStripeAdapter {
    responses: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl RuntimeStripeAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stub(&self, path: impl Into<String>, response: Value) {
        if let Ok(mut guard) = self.responses.lock() {
            guard.insert(path.into(), response);
        }
    }
}

#[async_trait(?Send)]
impl StripeAdapter for RuntimeStripeAdapter {
    async fn post_form(&self, path: &str, _params: &BTreeMap<String, String>) -> StripeResult<Value> {
        let guard = self
            .responses
            .lock()
            .map_err(|e| StripeError::Network(e.to_string()))?;
        guard
            .get(path)
            .cloned()
            .ok_or_else(|| StripeError::Api {
                status: 404,
                message: format!("No stubbed Stripe POST response for {path}"),
            })
    }

    async fn get(&self, path: &str) -> StripeResult<Value> {
        let guard = self
            .responses
            .lock()
            .map_err(|e| StripeError::Network(e.to_string()))?;
        guard
            .get(path)
            .cloned()
            .ok_or_else(|| StripeError::Api {
                status: 404,
                message: format!("No stubbed Stripe GET response for {path}"),
            })
    }
}

/// Production Stripe REST v1 adapter using `HttpClient`.
pub struct StripeHttpAdapter {
    secret_key: String,
    api_version: Option<String>,
    http: Rc<dyn HttpClient>,
}

impl StripeHttpAdapter {
    pub fn new(secret_key: impl Into<String>, http: Rc<dyn HttpClient>) -> Self {
        Self {
            secret_key: secret_key.into(),
            api_version: None,
            http,
        }
    }

    pub fn with_api_version(mut self, api_version: impl Into<String>) -> Self {
        self.api_version = Some(api_version.into());
        self
    }

    pub async fn post_form_with_idempotency(
        &self,
        path: &str,
        params: &BTreeMap<String, String>,
        idempotency_key: Option<&str>,
    ) -> StripeResult<Value> {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in params {
            ser.append_pair(k, v);
        }
        let body = ser.finish();
        let url = format!("{STRIPE_API_BASE_URL}/{}", path.trim_start_matches('/'));
        let mut req = HttpRequest::post(url, body.into_bytes())
            .with_header("Authorization", format!("Bearer {}", self.secret_key))
            .with_header("Content-Type", "application/x-www-form-urlencoded");
        if let Some(ref ver) = self.api_version {
            req = req.with_header("Stripe-Version", ver);
        }
        if let Some(idem) = idempotency_key {
            req = req.with_header("Idempotency-Key", idem);
        }
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| StripeError::Network(e.to_string()))?;
        if !resp.is_success() {
            return Err(StripeError::Api {
                status: resp.status,
                message: resp.text(),
            });
        }
        resp.json()
            .map_err(|e| StripeError::Network(e.to_string()))
    }
}

#[async_trait(?Send)]
impl StripeAdapter for StripeHttpAdapter {
    async fn post_form(&self, path: &str, params: &BTreeMap<String, String>) -> StripeResult<Value> {
        self.post_form_with_idempotency(path, params, None).await
    }

    async fn get(&self, path: &str) -> StripeResult<Value> {
        let url = format!("{STRIPE_API_BASE_URL}/{}", path.trim_start_matches('/'));
        let mut req = HttpRequest::get(url)
            .with_header("Authorization", format!("Bearer {}", self.secret_key));
        if let Some(ref ver) = self.api_version {
            req = req.with_header("Stripe-Version", ver);
        }
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| StripeError::Network(e.to_string()))?;
        if !resp.is_success() {
            return Err(StripeError::Api {
                status: resp.status,
                message: resp.text(),
            });
        }
        resp.json()
            .map_err(|e| StripeError::Network(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_stripe_webhook_hmac() {
        let secret = "whsec_test_123";
        let ts = 1_700_000_000i64;
        let payload = r#"{"id":"evt_1","type":"payment_intent.succeeded"}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{ts}.{payload}").as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let header = format!("t={ts},v1={sig}");

        verify_stripe_webhook_signature(&header, payload, secret, ts + 10, 300).unwrap();
        assert!(verify_stripe_webhook_signature(&header, payload, secret, ts + 500, 300).is_err());
        assert!(verify_stripe_webhook_signature(&header, "tampered", secret, ts + 10, 300).is_err());
    }

    #[tokio::test]
    async fn stripe_http_adapter_sends_version_and_idempotency_headers() {
        use masamune_workers_functions::{HttpResponse, RuntimeHttpClient};
        use serde_json::json;

        let http = Rc::new(RuntimeHttpClient::new());
        http.push_response(HttpResponse::ok_json(&json!({ "id": "cus_123" })));
        let adapter = StripeHttpAdapter::new("sk_test_123", http.clone())
            .with_api_version("2026-08-26.dahlia");
        let mut params = BTreeMap::new();
        params.insert("email".into(), "user@example.com".into());
        let res = adapter
            .post_form_with_idempotency("/customers", &params, Some("idem-1"))
            .await
            .unwrap();
        assert_eq!(res["id"], json!("cus_123"));
        let reqs = http.recorded_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("Stripe-Version").map(String::as_str),
            Some("2026-08-26.dahlia")
        );
        assert_eq!(
            reqs[0].headers.get("Idempotency-Key").map(String::as_str),
            Some("idem-1")
        );
    }
}
