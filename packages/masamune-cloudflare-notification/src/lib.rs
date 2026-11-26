//! `NotificationAdapter` trait, `RuntimeNotificationAdapter`, FCM HTTP v1 client,
//! and `SendNotificationHandler` for Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, GoogleServiceAccount, HttpClient, HttpError,
    HttpRequest, JwtSigner, RouteHandler, WorkerRequest, WorkerResponse,
    issue_google_access_token, parse_google_service_account, resolve_config,
};
use masamune_cloudflare_model::{DatabaseAdapter, DynamicMap};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub const FCM_MESSAGING_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

#[derive(Debug, Error)]
pub enum NotificationError {
    #[error("notification invalid input: {0}")]
    Invalid(String),
    #[error("notification delivery failed: {0}")]
    Delivery(String),
}

pub type NotificationResult<T> = Result<T, NotificationError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPayload {
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub sound: Option<String>,
    #[serde(default)]
    pub badge_count: Option<u32>,
    #[serde(default)]
    pub data: BTreeMap<String, String>,
    #[serde(default)]
    pub target_tokens: Vec<String>,
    #[serde(default)]
    pub target_topic: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSendResult {
    pub sent_count: usize,
    pub invalid_tokens: Vec<String>,
    pub message_ids: Vec<String>,
}

/// Push notification delivery adapter trait.
#[async_trait(?Send)]
pub trait NotificationAdapter {
    async fn send(&self, payload: &NotificationPayload) -> NotificationResult<NotificationSendResult>;
}

/// In-memory `NotificationAdapter` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeNotificationAdapter {
    sent: Arc<Mutex<Vec<NotificationPayload>>>,
}

impl RuntimeNotificationAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent_notifications(&self) -> Vec<NotificationPayload> {
        self.sent.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait(?Send)]
impl NotificationAdapter for RuntimeNotificationAdapter {
    async fn send(&self, payload: &NotificationPayload) -> NotificationResult<NotificationSendResult> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(payload.clone());
        }
        let count = payload.target_tokens.len() + usize::from(payload.target_topic.is_some());
        Ok(NotificationSendResult {
            sent_count: count,
            invalid_tokens: Vec::new(),
            message_ids: (0..count).map(|i| format!("runtime-fcm-{i}")).collect(),
        })
    }
}

/// FCM HTTP v1 `NotificationAdapter`.
pub struct FcmNotificationAdapter {
    project_id: String,
    service_account: GoogleServiceAccount,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
    now_epoch_ms: Rc<dyn Fn() -> i64>,
}

impl FcmNotificationAdapter {
    pub fn new(
        project_id: impl Into<String>,
        service_account: GoogleServiceAccount,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
        now_epoch_ms: Rc<dyn Fn() -> i64>,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            service_account,
            http,
            signer,
            now_epoch_ms,
        }
    }

    async fn send_single(
        &self,
        access_token: &str,
        message: Value,
        dry_run: bool,
    ) -> Result<String, (u16, String)> {
        let url = format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            self.project_id
        );
        let req = HttpRequest::post(url, Vec::new())
            .with_header("Authorization", format!("Bearer {access_token}"))
            .with_json(&json!({
                "validate_only": dry_run,
                "message": message,
            }))
            .map_err(|e| (500, e.to_string()))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| (500, e.to_string()))?;
        if !resp.is_success() {
            return Err((resp.status, resp.text()));
        }
        let val: Value = resp.json().unwrap_or(Value::Null);
        Ok(val
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }
}

#[async_trait(?Send)]
impl NotificationAdapter for FcmNotificationAdapter {
    async fn send(&self, payload: &NotificationPayload) -> NotificationResult<NotificationSendResult> {
        let tok = issue_google_access_token(
            self.http.as_ref(),
            self.signer.as_ref(),
            &self.service_account,
            &[FCM_MESSAGING_SCOPE],
            None,
            (self.now_epoch_ms)(),
        )
        .await
        .map_err(|e| NotificationError::Delivery(e.to_string()))?;

        let mut result = NotificationSendResult::default();
        if let Some(topic) = &payload.target_topic {
            let msg = json!({
                "topic": topic,
                "notification": { "title": payload.title, "body": payload.body },
                "data": payload.data,
            });
            match self.send_single(&tok.access_token, msg, payload.dry_run).await {
                Ok(id) => {
                    result.sent_count += 1;
                    result.message_ids.push(id);
                }
                Err((_, err)) => return Err(NotificationError::Delivery(err)),
            }
        }
        for token in &payload.target_tokens {
            let msg = json!({
                "token": token,
                "notification": { "title": payload.title, "body": payload.body },
                "data": payload.data,
            });
            match self.send_single(&tok.access_token, msg, payload.dry_run).await {
                Ok(id) => {
                    result.sent_count += 1;
                    result.message_ids.push(id);
                }
                Err((status, body))
                    if status == 404 || body.contains("UNREGISTERED") || body.contains("INVALID_ARGUMENT") =>
                {
                    result.invalid_tokens.push(token.clone());
                }
                Err((_, err)) => return Err(NotificationError::Delivery(err)),
            }
        }
        Ok(result)
    }
}

/// Route handler for `POST /send_notification`.
pub struct SendNotificationHandler {
    adapter: Option<Rc<dyn NotificationAdapter>>,
    database: Option<Rc<dyn DatabaseAdapter>>,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
    project_id: Option<String>,
}

impl SendNotificationHandler {
    pub fn with_adapter(
        adapter: Rc<dyn NotificationAdapter>,
        database: Option<Rc<dyn DatabaseAdapter>>,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
    ) -> Self {
        Self {
            adapter: Some(adapter),
            database,
            http,
            signer,
            project_id: None,
        }
    }

    pub fn with_fcm(
        project_id: Option<String>,
        database: Option<Rc<dyn DatabaseAdapter>>,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
    ) -> Self {
        Self {
            adapter: None,
            database,
            http,
            signer,
            project_id,
        }
    }
}

#[async_trait(?Send)]
impl RouteHandler for SendNotificationHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let query: DynamicMap = req.body_json()?;
        let title = query
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| FunctionsError::Http(HttpError::bad_request("Query parameter is invalid.")))?
            .to_string();
        let body = query
            .get("body")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| FunctionsError::Http(HttpError::bad_request("Query parameter is invalid.")))?
            .to_string();

        let mut tokens = Vec::new();
        if let Some(t) = query.get("targetToken") {
            match t {
                Value::String(s) if !s.is_empty() => tokens.push(s.clone()),
                Value::Array(arr) => {
                    for v in arr {
                        if let Some(s) = v.as_str() {
                            tokens.push(s.to_string());
                        }
                    }
                }
                Value::Object(obj) => {
                    if let Some(arr) = obj.get("@list").and_then(|v| v.as_array()) {
                        for v in arr {
                            if let Some(s) = v.as_str() {
                                tokens.push(s.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if let (Some(doc_path), Some(db)) = (
            query.get("targetDocumentPath").and_then(|v| v.as_str()),
            self.database.as_ref(),
        ) {
            if let Ok(Some(doc)) = db.get_document(doc_path).await {
                let field = query
                    .get("targetTokenField")
                    .and_then(|v| v.as_str())
                    .unwrap_or("token");
                if let Some(Value::String(s)) = doc.data.get(field) {
                    tokens.push(s.clone());
                }
            }
        }

        let payload = NotificationPayload {
            title,
            body,
            channel_id: query.get("channel_id").and_then(|v| v.as_str()).map(String::from),
            sound: query.get("sound").and_then(|v| v.as_str()).map(String::from),
            badge_count: query.get("badgeCount").and_then(|v| v.as_u64()).map(|n| n as u32),
            data: query
                .get("data")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            target_tokens: tokens,
            target_topic: query.get("targetTopic").and_then(|v| v.as_str()).map(String::from),
            dry_run: query.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false),
        };

        let result = if let Some(adapter) = &self.adapter {
            adapter
                .send(&payload)
                .await
                .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
        } else {
            let sa_json = resolve_config(env, None, "GOOGLE_SERVICE_ACCOUNT").ok_or_else(|| {
                FunctionsError::Http(HttpError::internal("GOOGLE_SERVICE_ACCOUNT is not set."))
            })?;
            let sa = parse_google_service_account(&sa_json)?;
            let pid = self
                .project_id
                .clone()
                .or_else(|| sa.project_id.clone())
                .ok_or_else(|| FunctionsError::Http(HttpError::internal("projectId is required")))?;
            let now_ms = req.now_epoch_seconds * 1000;
            let fcm = FcmNotificationAdapter::new(
                pid,
                sa,
                self.http.clone(),
                self.signer.clone(),
                Rc::new(move || now_ms),
            );
            fcm.send(&payload)
                .await
                .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
        };

        Ok(WorkerResponse::ok_json(&json!({
            "success": true,
            "results": [result],
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_auth::AuthContext;
    use masamune_cloudflare_functions::{RuntimeEnv, RuntimeHttpClient, RuntimeJwtSigner};

    #[tokio::test]
    async fn notification_handler_dispatches_to_adapter() {
        let adapter = Rc::new(RuntimeNotificationAdapter::new());
        let handler = SendNotificationHandler::with_adapter(
            adapter.clone(),
            None,
            Rc::new(RuntimeHttpClient::new()),
            Rc::new(RuntimeJwtSigner),
        );
        let resp = handler
            .handle(
                WorkerRequest {
                    method: "POST".into(),
                    path: "/send_notification".into(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&json!({
                        "title": "Hello",
                        "body": "World",
                        "targetToken": ["tok-1", "tok-2"]
                    }))
                    .unwrap(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_000,
                },
                &RuntimeEnv::new(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(adapter.sent_notifications().len(), 1);
        assert_eq!(adapter.sent_notifications()[0].target_tokens.len(), 2);
    }
}
