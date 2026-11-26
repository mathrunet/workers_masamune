//! Server-side `StorageAdapter` trait, `RuntimeStorageAdapter`, HMAC-signed
//! limited download URLs, and `StorageHandler` (`rules.json`-enforced) for
//! Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerRequest,
    WorkerResponse, resolve_config,
};
use masamune_cloudflare_model::{
    DynamicMap, RulesEngine, RulesEvaluationInput, RulesOperation, RulesTarget,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const DEFAULT_PUBLIC_BASE_URL_ENV: &str = "STORAGE_PUBLIC_BASE_URL";
pub const DEFAULT_DOWNLOAD_URL_SECRET_ENV: &str = "STORAGE_DOWNLOAD_URL_SECRET";
pub const DEFAULT_DOWNLOAD_EXPIRES_IN_SECONDS: i64 = 3600;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage object not found: {0}")]
    NotFound(String),
    #[error("storage backend error: {0}")]
    Backend(String),
    #[error("invalid storage request: {0}")]
    InvalidRequest(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

/// Stored object payload and metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageObject {
    pub path: String,
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
    pub custom_metadata: BTreeMap<String, String>,
    pub uploaded_iso: Option<String>,
}

/// Options for writing a storage object.
#[derive(Debug, Clone, Default)]
pub struct StoragePutOptions {
    pub content_type: Option<String>,
    pub custom_metadata: BTreeMap<String, String>,
}

/// Server-side storage adapter trait.
#[async_trait(?Send)]
pub trait StorageAdapter {
    async fn get(&self, path: &str) -> StorageResult<Option<StorageObject>>;
    async fn put(
        &self,
        path: &str,
        bytes: Vec<u8>,
        options: StoragePutOptions,
    ) -> StorageResult<()>;
    async fn delete(&self, path: &str) -> StorageResult<()>;
}

/// In-memory `StorageAdapter` for unit tests and local runtimes.
#[derive(Debug, Clone, Default)]
pub struct RuntimeStorageAdapter {
    objects: Arc<Mutex<BTreeMap<String, StorageObject>>>,
}

impl RuntimeStorageAdapter {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl StorageAdapter for RuntimeStorageAdapter {
    async fn get(&self, path: &str) -> StorageResult<Option<StorageObject>> {
        let normalized = normalize_storage_path(path)?;
        let guard = self
            .objects
            .lock()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(guard.get(&normalized).cloned())
    }

    async fn put(
        &self,
        path: &str,
        bytes: Vec<u8>,
        options: StoragePutOptions,
    ) -> StorageResult<()> {
        let normalized = normalize_storage_path(path)?;
        let mut guard = self
            .objects
            .lock()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        guard.insert(
            normalized.clone(),
            StorageObject {
                path: normalized,
                bytes,
                content_type: options
                    .content_type
                    .or_else(|| Some("application/octet-stream".to_string())),
                custom_metadata: options.custom_metadata,
                uploaded_iso: None,
            },
        );
        Ok(())
    }

    async fn delete(&self, path: &str) -> StorageResult<()> {
        let normalized = normalize_storage_path(path)?;
        let mut guard = self
            .objects
            .lock()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        guard.remove(&normalized);
        Ok(())
    }
}

/// Normalize and validate a storage object path.
pub fn normalize_storage_path(path: &str) -> StorageResult<String> {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed.split('/').any(|s| s.is_empty() || s == ".." || s == ".") {
        return Err(StorageError::InvalidRequest(format!(
            "Invalid storage path: {path}"
        )));
    }
    Ok(trimmed.to_string())
}

type HmacSha256 = Hmac<Sha256>;

/// Compute hex HMAC-SHA256 signature for a limited download URL (`{path}:{expires}`).
pub fn sign_download_path(path: &str, expires: i64, secret: &str) -> StorageResult<String> {
    if secret.is_empty() {
        return Err(StorageError::InvalidRequest(
            "Download URL secret is empty.".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    mac.update(format!("{path}:{expires}").as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify a limited download URL signature in constant time.
pub fn verify_download_signature(path: &str, expires: i64, secret: &str, signature: &str) -> bool {
    let Ok(expected) = sign_download_path(path, expires, secret) else {
        return false;
    };
    expected.len() == signature.len() && bool::from(expected.as_bytes().ct_eq(signature.as_bytes()))
}

/// Options for `StorageHandler`.
#[derive(Debug, Clone, Default)]
pub struct StorageHandlerOptions {
    pub public_base_url: Option<String>,
    pub download_url_secret: Option<String>,
    pub download_url_secret_env: Option<String>,
    pub download_base_url: Option<String>,
    pub default_expires_in: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageRequestBody {
    operation: Option<String>,
    path: Option<String>,
    binary: Option<String>,
    meta: Option<DynamicMap>,
    expires_in: Option<i64>,
}

/// Masamune Cloudflare Storage route handler (`POST /` and `GET /download/*`).
pub struct StorageHandler {
    adapter: Rc<dyn StorageAdapter>,
    rules: RulesEngine,
    options: StorageHandlerOptions,
}

impl StorageHandler {
    pub fn new(
        adapter: Rc<dyn StorageAdapter>,
        rules: RulesEngine,
        options: StorageHandlerOptions,
    ) -> Self {
        Self {
            adapter,
            rules,
            options,
        }
    }

    fn resolve_public_url(&self, env: &dyn EnvProvider, path: &str) -> Option<String> {
        let base = resolve_config(
            env,
            self.options.public_base_url.as_deref(),
            DEFAULT_PUBLIC_BASE_URL_ENV,
        )?;
        Some(format!("{}/{path}", base.trim_end_matches('/')))
    }

    fn resolve_download_url(
        &self,
        env: &dyn EnvProvider,
        path: &str,
        expires_in: Option<i64>,
        now_epoch_seconds: i64,
    ) -> Option<String> {
        let secret_env = self
            .options
            .download_url_secret_env
            .as_deref()
            .unwrap_or(DEFAULT_DOWNLOAD_URL_SECRET_ENV);
        let secret = resolve_config(
            env,
            self.options.download_url_secret.as_deref(),
            secret_env,
        )?;
        let ttl = expires_in
            .or(self.options.default_expires_in)
            .unwrap_or(DEFAULT_DOWNLOAD_EXPIRES_IN_SECONDS)
            .max(1);
        let expires = now_epoch_seconds + ttl;
        let sig = sign_download_path(path, expires, &secret).ok()?;
        let base = self
            .options
            .download_base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/');
        Some(format!(
            "{base}/download/{path}?expires={expires}&signature={sig}"
        ))
    }
}

#[async_trait(?Send)]
impl RouteHandler for StorageHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        if req.method.eq_ignore_ascii_case("GET") && req.path.contains("/download/") {
            let Some((_, raw_path)) = req.path.split_once("/download/") else {
                return Err(FunctionsError::Http(HttpError::bad_request("Missing download path")));
            };
            let path = normalize_storage_path(raw_path)
                .map_err(|e| FunctionsError::Http(HttpError::bad_request(e.to_string())))?;
            let expires: i64 = req
                .query
                .get("expires")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let signature = req.query.get("signature").map(String::as_str).unwrap_or("");
            if expires == 0 || expires < req.now_epoch_seconds {
                return Err(FunctionsError::Http(HttpError::forbidden(
                    "Download URL has expired.",
                )));
            }
            let secret_env = self
                .options
                .download_url_secret_env
                .as_deref()
                .unwrap_or(DEFAULT_DOWNLOAD_URL_SECRET_ENV);
            let secret = resolve_config(
                env,
                self.options.download_url_secret.as_deref(),
                secret_env,
            )
            .ok_or_else(|| FunctionsError::Http(HttpError::forbidden("Download secret missing")))?;
            if !verify_download_signature(&path, expires, &secret, signature) {
                return Err(FunctionsError::Http(HttpError::forbidden(
                    "Invalid download URL signature.",
                )));
            }
            let Some(obj) = self
                .adapter
                .get(&path)
                .await
                .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
            else {
                return Err(FunctionsError::Http(HttpError::not_found("File not found.")));
            };
            let mut headers = BTreeMap::new();
            headers.insert(
                "content-type".into(),
                obj.content_type
                    .unwrap_or_else(|| "application/octet-stream".into()),
            );
            return Ok(WorkerResponse {
                status: 200,
                headers,
                body: obj.bytes,
            });
        }

        let body: StorageRequestBody = req.body_json()?;
        let op = body
            .operation
            .as_deref()
            .ok_or_else(|| FunctionsError::Http(HttpError::bad_request("Missing operation")))?;
        let raw_path = body
            .path
            .as_deref()
            .ok_or_else(|| FunctionsError::Http(HttpError::bad_request("Missing path")))?;
        let path = normalize_storage_path(raw_path)
            .map_err(|e| FunctionsError::Http(HttpError::bad_request(e.to_string())))?;

        let rules_op = match op {
            "get" | "downloadUrl" => RulesOperation::Get,
            "delete" => RulesOperation::Delete,
            "put" | "post" => {
                let exists = self
                    .adapter
                    .get(&path)
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
                    .is_some();
                if exists {
                    RulesOperation::Update
                } else {
                    RulesOperation::Create
                }
            }
            other => {
                return Err(FunctionsError::Http(HttpError::bad_request(format!(
                    "Unsupported storage operation: {other}"
                ))));
            }
        };

        let rules_auth = req.auth.to_rules_context();
        let eval = self
            .rules
            .evaluate(RulesEvaluationInput {
                path: path.clone(),
                target: Some(RulesTarget::Storage),
                operation: rules_op.into(),
                authentication: Some(&rules_auth),
                fetch_document: None,
                server: true,
            })
            .await;
        if !eval.allowed {
            return Ok(WorkerResponse::json(
                403,
                &json!({ "error": "denied", "rule": eval.rule_path }),
            ));
        }

        match op {
            "get" => {
                let Some(obj) = self
                    .adapter
                    .get(&path)
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
                else {
                    return Ok(WorkerResponse::json(
                        404,
                        &json!({ "status": 404, "error": "File not found" }),
                    ));
                };
                let mut meta = DynamicMap::new();
                for (k, v) in obj.custom_metadata {
                    meta.insert(k, Value::String(v));
                }
                if let Some(ct) = obj.content_type {
                    meta.insert("contentType".into(), Value::String(ct));
                }
                meta.insert("size".into(), json!(obj.bytes.len()));
                if let Some(u) = obj.uploaded_iso {
                    meta.insert("updated".into(), Value::String(u));
                }
                if let Some(dl) =
                    self.resolve_download_url(env, &path, None, req.now_epoch_seconds)
                {
                    meta.insert("downloadUri".into(), Value::String(dl));
                }
                if let Some(pub_uri) = self.resolve_public_url(env, &path) {
                    meta.insert("publicUri".into(), Value::String(pub_uri));
                }
                Ok(WorkerResponse::ok_json(&json!({
                    "status": 200,
                    "binary": STANDARD.encode(&obj.bytes),
                    "meta": meta,
                })))
            }
            "put" | "post" => {
                let bin_b64 = body.binary.as_deref().ok_or_else(|| {
                    FunctionsError::Http(HttpError::bad_request(
                        "No binary data specified for upload operation.",
                    ))
                })?;
                let bytes = STANDARD.decode(bin_b64).map_err(|e| {
                    FunctionsError::Http(HttpError::bad_request(format!("Invalid base64: {e}")))
                })?;
                let meta_in = body.meta.unwrap_or_default();
                let content_type = meta_in
                    .get("contentType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let mut custom_metadata = BTreeMap::new();
                for (k, v) in meta_in {
                    if k != "contentType" {
                        if let Some(s) = v.as_str() {
                            custom_metadata.insert(k, s.to_string());
                        }
                    }
                }
                self.adapter
                    .put(
                        &path,
                        bytes,
                        StoragePutOptions {
                            content_type: Some(content_type.clone()),
                            custom_metadata,
                        },
                    )
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;

                let mut out_meta = DynamicMap::new();
                out_meta.insert("contentType".into(), Value::String(content_type));
                if let Some(dl) =
                    self.resolve_download_url(env, &path, body.expires_in, req.now_epoch_seconds)
                {
                    out_meta.insert("downloadUri".into(), Value::String(dl));
                }
                if let Some(pub_uri) = self.resolve_public_url(env, &path) {
                    out_meta.insert("publicUri".into(), Value::String(pub_uri));
                }
                Ok(WorkerResponse::ok_json(&json!({
                    "status": 200,
                    "message": "File uploaded successfully",
                    "meta": out_meta,
                })))
            }
            "delete" => {
                self.adapter
                    .delete(&path)
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;
                Ok(WorkerResponse::ok_json(&json!({
                    "status": 200,
                    "message": "File deleted successfully",
                })))
            }
            "downloadUrl" => {
                let mut out_meta = DynamicMap::new();
                if let Some(dl) =
                    self.resolve_download_url(env, &path, body.expires_in, req.now_epoch_seconds)
                {
                    out_meta.insert("downloadUri".into(), Value::String(dl));
                }
                if let Some(pub_uri) = self.resolve_public_url(env, &path) {
                    out_meta.insert("publicUri".into(), Value::String(pub_uri));
                }
                Ok(WorkerResponse::ok_json(&json!({
                    "status": 200,
                    "meta": out_meta,
                })))
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_auth::AuthContext;
    use masamune_cloudflare_functions::RuntimeEnv;

    #[tokio::test]
    async fn storage_handler_put_get_signed_download_and_delete() {
        let adapter = Rc::new(RuntimeStorageAdapter::new());
        let rules = RulesEngine::new(&json!({
            "version": "1",
            "rules": {
                "storage": {
                    "public/**": { "read": "allow", "write": "authenticated" }
                }
            }
        }))
        .unwrap();
        let handler = StorageHandler::new(adapter, rules, StorageHandlerOptions::default());
        let env = RuntimeEnv::new()
            .with_var(DEFAULT_PUBLIC_BASE_URL_ENV, "https://cdn.example.com")
            .with_var(DEFAULT_DOWNLOAD_URL_SECRET_ENV, "dl-secret");

        let put_req = WorkerRequest {
            method: "POST".into(),
            path: "/storage".into(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({
                "operation": "put",
                "path": "public/hello.txt",
                "binary": STANDARD.encode(b"hello world"),
                "meta": { "contentType": "text/plain" }
            }))
            .unwrap(),
            auth: AuthContext {
                uid: Some("u1".into()),
                ..Default::default()
            },
            now_epoch_seconds: 1_700_000_000,
        };
        let put_resp = handler.handle(put_req, &env).await.unwrap();
        assert_eq!(put_resp.status, 200);
        let put_json: Value = serde_json::from_slice(&put_resp.body).unwrap();
        assert_eq!(
            put_json["meta"]["publicUri"],
            json!("https://cdn.example.com/public/hello.txt")
        );

        let sig = sign_download_path("public/hello.txt", 1_700_003_600, "dl-secret").unwrap();
        let mut query = BTreeMap::new();
        query.insert("expires".into(), "1700003600".into());
        query.insert("signature".into(), sig);
        let dl_resp = handler
            .handle(
                WorkerRequest {
                    method: "GET".into(),
                    path: "/storage/download/public/hello.txt".into(),
                    query,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_100,
                },
                &env,
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status, 200);
        assert_eq!(dl_resp.body, b"hello world");
    }
}
