//! Foundation `MailAdapter` trait, `RuntimeMailAdapter`, message validation,
//! and `SendMailHandler` for Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerRequest,
    WorkerResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

pub const MAX_RECIPIENTS: usize = 50;

#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct MailError {
    pub message: String,
    pub status: Option<u16>,
    pub code: Option<String>,
    pub retryable: bool,
}

impl MailError {
    pub fn invalid_message(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: Some(400),
            code: Some("INVALID_MESSAGE".into()),
            retryable: false,
        }
    }

    pub fn invalid_transport(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: Some(500),
            code: Some("INVALID_TRANSPORT".into()),
            retryable: false,
        }
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: None,
            code: Some("NETWORK_ERROR".into()),
            retryable: true,
        }
    }
}

pub type MailResult<T> = Result<T, MailError>;

/// Email address with optional display name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAddress {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl MailAddress {
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            name: None,
        }
    }

    pub fn with_name(email: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            name: Some(name.into()),
        }
    }

    pub fn format_rfc5322(&self) -> String {
        match &self.name {
            Some(name) if !name.trim().is_empty() => {
                format!("{} <{}>", name.trim(), self.email.trim())
            }
            _ => self.email.trim().to_string(),
        }
    }
}

/// Outbound email message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMailMessage {
    pub from: MailAddress,
    pub to: Vec<MailAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cc: Vec<MailAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bcc: Vec<MailAddress>,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MailAddress>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

/// Result returned by `MailAdapter::send`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMailResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default)]
    pub delivered: Vec<String>,
    #[serde(default)]
    pub queued: Vec<String>,
    #[serde(default)]
    pub permanent_bounces: Vec<String>,
}

/// Validate a `SendMailMessage` before dispatch.
pub fn validate_mail_message(msg: &SendMailMessage) -> MailResult<()> {
    if msg.from.email.trim().is_empty() || !msg.from.email.contains('@') {
        return Err(MailError::invalid_message("from.email is invalid."));
    }
    if msg.to.is_empty() {
        return Err(MailError::invalid_message("At least one `to` recipient is required."));
    }
    let total = msg.to.len() + msg.cc.len() + msg.bcc.len();
    if total > MAX_RECIPIENTS {
        return Err(MailError::invalid_message(format!(
            "Too many recipients ({total} > {MAX_RECIPIENTS})."
        )));
    }
    for addr in msg.to.iter().chain(msg.cc.iter()).chain(msg.bcc.iter()) {
        if addr.email.trim().is_empty() || !addr.email.contains('@') {
            return Err(MailError::invalid_message(format!(
                "Invalid recipient email: {}",
                addr.email
            )));
        }
    }
    if msg.subject.trim().is_empty() {
        return Err(MailError::invalid_message("subject is required."));
    }
    let has_text = msg.text.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_html = msg.html.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_text && !has_html {
        return Err(MailError::invalid_message(
            "At least one of `text` or `html` is required.",
        ));
    }
    Ok(())
}

/// Mail delivery adapter trait.
#[async_trait(?Send)]
pub trait MailAdapter {
    async fn send(&self, message: &SendMailMessage) -> MailResult<SendMailResult>;
}

/// In-memory test/runtime `MailAdapter` recording all sent messages.
#[derive(Debug, Clone, Default)]
pub struct RuntimeMailAdapter {
    sent: Arc<Mutex<Vec<SendMailMessage>>>,
}

impl RuntimeMailAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent_messages(&self) -> Vec<SendMailMessage> {
        self.sent.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait(?Send)]
impl MailAdapter for RuntimeMailAdapter {
    async fn send(&self, message: &SendMailMessage) -> MailResult<SendMailResult> {
        validate_mail_message(message)?;
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(message.clone());
        }
        Ok(SendMailResult {
            message_id: Some("runtime-msg-id".into()),
            delivered: message.to.iter().map(|a| a.email.clone()).collect(),
            queued: Vec::new(),
            permanent_bounces: Vec::new(),
        })
    }
}

/// Common `POST /send_mail` route handler backed by any `MailAdapter`.
pub struct SendMailHandler {
    adapter: Rc<dyn MailAdapter>,
}

impl SendMailHandler {
    pub fn new(adapter: Rc<dyn MailAdapter>) -> Self {
        Self { adapter }
    }
}

#[async_trait(?Send)]
impl RouteHandler for SendMailHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let message: SendMailMessage = req.body_json()?;
        let result = self.adapter.send(&message).await.map_err(|e| {
            FunctionsError::Http(HttpError::new(e.status.unwrap_or(500), e.message))
        })?;
        Ok(WorkerResponse::ok_json(&json!({
            "success": true,
            "result": result,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runtime_mail_adapter_validates_and_records() {
        let adapter = RuntimeMailAdapter::new();
        let msg = SendMailMessage {
            from: MailAddress::new("noreply@mathru.net"),
            to: vec![MailAddress::new("user@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: "Welcome".into(),
            text: Some("Hello!".into()),
            html: None,
            reply_to: None,
            headers: BTreeMap::new(),
        };
        let res = adapter.send(&msg).await.unwrap();
        assert_eq!(res.delivered, vec!["user@example.com"]);
        assert_eq!(adapter.sent_messages().len(), 1);
    }
}
