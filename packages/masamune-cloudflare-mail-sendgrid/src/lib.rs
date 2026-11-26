//! SendGrid v3 REST API implementation of `MailAdapter`.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{HttpClient, HttpRequest};
use masamune_cloudflare_mail::{
    MailAdapter, MailAddress, MailError, MailResult, SendMailMessage, SendMailResult,
    validate_mail_message,
};
use serde_json::{Value, json};

pub const SENDGRID_MAIL_SEND_URL: &str = "https://api.sendgrid.com/v3/mail/send";

/// SendGrid v3 REST `MailAdapter`.
pub struct SendGridMailAdapter {
    api_key: String,
    http: Rc<dyn HttpClient>,
}

impl SendGridMailAdapter {
    pub fn new(api_key: impl Into<String>, http: Rc<dyn HttpClient>) -> Self {
        Self {
            api_key: api_key.into(),
            http,
        }
    }
}

fn sg_addr(a: &MailAddress) -> Value {
    match &a.name {
        Some(n) if !n.is_empty() => json!({ "email": a.email, "name": n }),
        _ => json!({ "email": a.email }),
    }
}

#[async_trait(?Send)]
impl MailAdapter for SendGridMailAdapter {
    async fn send(&self, message: &SendMailMessage) -> MailResult<SendMailResult> {
        validate_mail_message(message)?;
        if self.api_key.is_empty() {
            return Err(MailError::invalid_transport("SendGrid api_key is required."));
        }
        let mut content = Vec::new();
        if let Some(text) = &message.text {
            content.push(json!({ "type": "text/plain", "value": text }));
        }
        if let Some(html) = &message.html {
            content.push(json!({ "type": "text/html", "value": html }));
        }
        let mut personalization = json!({
            "to": message.to.iter().map(sg_addr).collect::<Vec<_>>(),
        });
        if !message.cc.is_empty() {
            personalization["cc"] = json!(message.cc.iter().map(sg_addr).collect::<Vec<_>>());
        }
        if !message.bcc.is_empty() {
            personalization["bcc"] = json!(message.bcc.iter().map(sg_addr).collect::<Vec<_>>());
        }
        let mut payload = json!({
            "personalizations": [personalization],
            "from": sg_addr(&message.from),
            "subject": message.subject,
            "content": content,
        });
        if let Some(reply_to) = &message.reply_to {
            payload["reply_to"] = sg_addr(reply_to);
        }
        if !message.headers.is_empty() {
            payload["headers"] = json!(message.headers);
        }

        let req = HttpRequest::post(SENDGRID_MAIL_SEND_URL, Vec::new())
            .with_header("Authorization", format!("Bearer {}", self.api_key))
            .with_json(&payload)
            .map_err(|e| MailError::invalid_message(e.to_string()))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| MailError::network(e.to_string()))?;
        if !resp.is_success() {
            return Err(MailError {
                message: format!("SendGrid returned {}: {}", resp.status, resp.text()),
                status: Some(resp.status),
                code: None,
                retryable: resp.status == 429 || resp.status >= 500,
            });
        }
        Ok(SendMailResult {
            message_id: resp.header("x-message-id").map(String::from),
            delivered: message.to.iter().map(|a| a.email.clone()).collect(),
            queued: Vec::new(),
            permanent_bounces: Vec::new(),
        })
    }
}
