//! Cloudflare Email Sending (`POST /accounts/{account_id}/email/sending/send`
//! REST API and `send_email` Workers binding) implementation of `MailAdapter`.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{HttpClient, HttpRequest};
use masamune_cloudflare_mail::{
    MailAdapter, MailError, MailResult, SendMailMessage, SendMailResult, validate_mail_message,
};
use serde_json::{Map, Value, json};

pub const CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare Email Sending REST API `MailAdapter`.
pub struct CloudflareEmailApiAdapter {
    account_id: String,
    api_token: String,
    http: Rc<dyn HttpClient>,
}

impl CloudflareEmailApiAdapter {
    pub fn new(
        account_id: impl Into<String>,
        api_token: impl Into<String>,
        http: Rc<dyn HttpClient>,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            api_token: api_token.into(),
            http,
        }
    }
}

#[async_trait(?Send)]
impl MailAdapter for CloudflareEmailApiAdapter {
    async fn send(&self, message: &SendMailMessage) -> MailResult<SendMailResult> {
        validate_mail_message(message)?;
        if self.account_id.is_empty() || self.api_token.is_empty() {
            return Err(MailError::invalid_transport(
                "account_id and api_token are required.",
            ));
        }

        let mut body = Map::new();
        body.insert(
            "to".into(),
            json!(message.to.iter().map(|a| a.format_rfc5322()).collect::<Vec<_>>()),
        );
        body.insert("from".into(), json!(message.from.format_rfc5322()));
        body.insert("subject".into(), json!(message.subject));
        if !message.cc.is_empty() {
            body.insert(
                "cc".into(),
                json!(message.cc.iter().map(|a| a.format_rfc5322()).collect::<Vec<_>>()),
            );
        }
        if !message.bcc.is_empty() {
            body.insert(
                "bcc".into(),
                json!(message.bcc.iter().map(|a| a.format_rfc5322()).collect::<Vec<_>>()),
            );
        }
        if let Some(text) = &message.text {
            body.insert("text".into(), json!(text));
        }
        if let Some(html) = &message.html {
            body.insert("html".into(), json!(html));
        }
        if let Some(reply_to) = &message.reply_to {
            body.insert("reply_to".into(), json!(reply_to.format_rfc5322()));
        }
        if !message.headers.is_empty() {
            body.insert("headers".into(), json!(message.headers));
        }

        let encoded_acct: String =
            url::form_urlencoded::byte_serialize(self.account_id.as_bytes()).collect();
        let url = format!("{CLOUDFLARE_API_BASE_URL}/accounts/{encoded_acct}/email/sending/send");
        let req = HttpRequest::post(url, Vec::new())
            .with_header("Authorization", format!("Bearer {}", self.api_token))
            .with_json(&Value::Object(body))
            .map_err(|e| MailError::invalid_message(e.to_string()))?;

        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| MailError::network(redact(&e.to_string(), &self.api_token)))?;

        let json_val: Value = resp.json().unwrap_or(Value::Null);
        if !resp.is_success() || json_val.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = redact(
                &format!(
                    "Failed to send mail through Cloudflare Email Sending API: {} {}",
                    resp.status,
                    resp.text()
                ),
                &self.api_token,
            );
            return Err(MailError {
                message: msg,
                status: Some(resp.status),
                code: None,
                retryable: resp.status == 429 || resp.status >= 500,
            });
        }

        let result = json_val.get("result").cloned().unwrap_or(Value::Null);
        Ok(SendMailResult {
            message_id: result
                .get("message_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            delivered: string_array(&result, "delivered"),
            queued: string_array(&result, "queued"),
            permanent_bounces: string_array(&result, "permanent_bounces"),
        })
    }
}

fn string_array(val: &Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_functions::{HttpResponse, RuntimeHttpClient};
    use masamune_cloudflare_mail::MailAddress;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn cloudflare_email_api_sends_and_parses_result() {
        let http = Rc::new(RuntimeHttpClient::new());
        http.push_response(HttpResponse::ok_json(&json!({
            "success": true,
            "result": {
                "message_id": "m-1",
                "delivered": ["a@example.com"],
                "queued": [],
                "permanent_bounces": []
            }
        })));
        let adapter = CloudflareEmailApiAdapter::new("acct-1", "tok-secret", http.clone());
        let msg = SendMailMessage {
            from: MailAddress::new("noreply@mathru.net"),
            to: vec![MailAddress::new("a@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: "Hi".into(),
            text: Some("Body".into()),
            html: None,
            reply_to: None,
            headers: BTreeMap::new(),
        };
        let res = adapter.send(&msg).await.unwrap();
        assert_eq!(res.message_id.as_deref(), Some("m-1"));
        assert_eq!(http.recorded_requests().len(), 1);
    }
}
