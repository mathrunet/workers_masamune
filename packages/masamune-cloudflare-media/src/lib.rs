//! `MediaAdapter`, `RuntimeMediaAdapter`, OpenAI Audio Transcriptions, and
//! Google Cloud Video Intelligence REST client for Masamune Cloudflare Workers.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{HttpClient, HttpRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("media provider error: {0}")]
    Provider(String),
}

pub type MediaResult<T> = Result<T, MediaError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TranscriptionResult {
    pub text: String,
    #[serde(default)]
    pub language: Option<String>,
}

#[async_trait(?Send)]
pub trait MediaAdapter {
    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        filename: &str,
        model: &str,
    ) -> MediaResult<TranscriptionResult>;

    async fn annotate_video(&self, input_uri: &str, features: &[&str]) -> MediaResult<Value>;
}

/// Deterministic `MediaAdapter` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeMediaAdapter {
    pub transcript: String,
}

#[async_trait(?Send)]
impl MediaAdapter for RuntimeMediaAdapter {
    async fn transcribe_audio(
        &self,
        _audio_bytes: &[u8],
        _filename: &str,
        _model: &str,
    ) -> MediaResult<TranscriptionResult> {
        Ok(TranscriptionResult {
            text: self.transcript.clone(),
            language: Some("en".into()),
        })
    }

    async fn annotate_video(&self, input_uri: &str, features: &[&str]) -> MediaResult<Value> {
        Ok(json!({ "inputUri": input_uri, "features": features, "done": true }))
    }
}

/// OpenAI Audio Transcriptions + GCP Video Intelligence REST adapter.
pub struct CloudMediaAdapter {
    openai_api_key: Option<String>,
    gcp_access_token: Option<String>,
    http: Rc<dyn HttpClient>,
}

impl CloudMediaAdapter {
    pub fn new(
        openai_api_key: Option<String>,
        gcp_access_token: Option<String>,
        http: Rc<dyn HttpClient>,
    ) -> Self {
        Self {
            openai_api_key,
            gcp_access_token,
            http,
        }
    }
}

#[async_trait(?Send)]
impl MediaAdapter for CloudMediaAdapter {
    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        filename: &str,
        model: &str,
    ) -> MediaResult<TranscriptionResult> {
        let key = self
            .openai_api_key
            .as_deref()
            .ok_or_else(|| MediaError::Provider("OPENAI_API_KEY is required".into()))?;
        let boundary = "----masamune-boundary-7MA4YWxkTrZu0gW";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(audio_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = HttpRequest::post("https://api.openai.com/v1/audio/transcriptions", body)
            .with_header("Authorization", format!("Bearer {key}"))
            .with_header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            );
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| MediaError::Provider(e.to_string()))?;
        if !resp.is_success() {
            return Err(MediaError::Provider(format!(
                "OpenAI transcription failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        resp.json().map_err(|e| MediaError::Provider(e.to_string()))
    }

    async fn annotate_video(&self, input_uri: &str, features: &[&str]) -> MediaResult<Value> {
        let tok = self
            .gcp_access_token
            .as_deref()
            .ok_or_else(|| MediaError::Provider("GCP access token is required".into()))?;
        let req = HttpRequest::post(
            "https://videointelligence.googleapis.com/v1/videos:annotate",
            Vec::new(),
        )
        .with_header("Authorization", format!("Bearer {tok}"))
        .with_json(&json!({
            "inputUri": input_uri,
            "features": features,
        }))
        .map_err(|e| MediaError::Provider(e.to_string()))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| MediaError::Provider(e.to_string()))?;
        if !resp.is_success() {
            return Err(MediaError::Provider(format!(
                "GCP Video Intelligence failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        resp.json().map_err(|e| MediaError::Provider(e.to_string()))
    }
}
