//! Short link store, `RuntimeShortLinkStore`, validation, redirect handler
//! (`GET /:prefix/:code`), and admin CRUD handler (`/short_link`).

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerRequest,
    WorkerResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;

pub const DEFAULT_SHORT_LINK_BINDING_NAME: &str = "SHORT_LINK_KV";
pub const DEFAULT_SHORT_LINK_KEY_PREFIX: &str = "short_link:";
pub const DEFAULT_SHORT_LINK_CODE_LENGTH: usize = 7;

const MAX_URL_LENGTH: usize = 2048;
const MAX_PARAM_VALUE_LENGTH: usize = 256;
const MAX_PARAMS: usize = 20;
const MAX_NOTE_LENGTH: usize = 500;

#[derive(Debug, Error)]
pub enum ShortLinkError {
    #[error("invalid short link: {0}")]
    Invalid(String),
    #[error("short link store error: {0}")]
    Store(String),
}

pub type ShortLinkResult<T> = Result<T, ShortLinkError>;

/// Stored short link record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortLinkRecord {
    pub code: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Input payload for creating/updating a short link.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortLinkInput {
    pub code: Option<String>,
    pub url: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    pub note: Option<String>,
    pub expires_at: Option<String>,
}

/// Options for short link validation and handlers.
#[derive(Debug, Clone, Default)]
pub struct ShortLinkOptions {
    pub allowed_hosts: Vec<String>,
    pub key_prefix: String,
    pub code_length: usize,
}

impl ShortLinkOptions {
    pub fn new(allowed_hosts: Vec<String>) -> Self {
        Self {
            allowed_hosts,
            key_prefix: DEFAULT_SHORT_LINK_KEY_PREFIX.to_string(),
            code_length: DEFAULT_SHORT_LINK_CODE_LENGTH,
        }
    }
}

/// Validate a short link code (`^[A-Za-z0-9_-]{3,64}$`).
pub fn is_valid_short_link_code(code: &str) -> bool {
    (3..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Generate a random URL-safe code.
pub fn generate_short_link_code(length: usize) -> String {
    let size = length.clamp(3, 64);
    let raw = uuid::Uuid::new_v4().simple().to_string();
    raw.chars().take(size).collect()
}

/// Check if `host` is permitted by `allowed_hosts` (supports `*.example.com`).
pub fn is_allowed_short_link_host(host: &str, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.is_empty() {
        return true;
    }
    let target = host.to_ascii_lowercase();
    allowed_hosts.iter().any(|pattern| {
        let allowed = pattern.trim().to_ascii_lowercase();
        if let Some(base) = allowed.strip_prefix("*.") {
            target == base || target.ends_with(&format!(".{base}"))
        } else {
            target == allowed
        }
    })
}

/// Validate input and construct a `ShortLinkRecord`.
pub fn validate_short_link_input(
    input: &ShortLinkInput,
    options: &ShortLinkOptions,
    code: String,
    now_epoch_seconds: i64,
    created_at: Option<String>,
) -> ShortLinkResult<ShortLinkRecord> {
    if !is_valid_short_link_code(&code) {
        return Err(ShortLinkError::Invalid("code is invalid.".into()));
    }
    if input.url.is_empty() || input.url.len() > MAX_URL_LENGTH {
        return Err(ShortLinkError::Invalid("url is invalid.".into()));
    }
    let parsed = Url::parse(&input.url)
        .map_err(|_| ShortLinkError::Invalid("url is invalid.".into()))?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ShortLinkError::Invalid(
            "url must be an https URL without credentials.".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ShortLinkError::Invalid("url is invalid.".into()))?;
    if !is_allowed_short_link_host(host, &options.allowed_hosts) {
        return Err(ShortLinkError::Invalid(format!(
            "The host \"{host}\" is not allowed."
        )));
    }
    if input.params.len() > MAX_PARAMS {
        return Err(ShortLinkError::Invalid("Too many params.".into()));
    }
    let mut clean_params = BTreeMap::new();
    for (k, v) in &input.params {
        let key_ok = (1..=64).contains(&k.len())
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !key_ok || v.len() > MAX_PARAM_VALUE_LENGTH {
            return Err(ShortLinkError::Invalid(format!("params.{k} is invalid.")));
        }
        if !v.is_empty() {
            clean_params.insert(k.clone(), v.clone());
        }
    }
    if let Some(note) = &input.note {
        if note.len() > MAX_NOTE_LENGTH {
            return Err(ShortLinkError::Invalid("note is invalid.".into()));
        }
    }
    let now_dt = DateTime::<Utc>::from_timestamp(now_epoch_seconds, 0)
        .unwrap_or_else(Utc::now);
    let expires_at = if let Some(exp_str) = input.expires_at.as_deref().filter(|s| !s.is_empty()) {
        let exp_dt = DateTime::parse_from_rfc3339(exp_str)
            .map_err(|_| {
                ShortLinkError::Invalid("expiresAt must be a future ISO 8601 date.".into())
            })?
            .with_timezone(&Utc);
        if exp_dt <= now_dt {
            return Err(ShortLinkError::Invalid(
                "expiresAt must be a future ISO 8601 date.".into(),
            ));
        }
        Some(exp_dt.to_rfc3339())
    } else {
        None
    };

    let now_iso = now_dt.to_rfc3339();
    Ok(ShortLinkRecord {
        code,
        url: parsed.to_string(),
        params: clean_params,
        note: input.note.clone().filter(|s| !s.is_empty()),
        expires_at,
        created_at: created_at.unwrap_or_else(|| now_iso.clone()),
        updated_at: now_iso,
    })
}

/// Check whether a `ShortLinkRecord` is expired.
pub fn is_short_link_expired(record: &ShortLinkRecord, now_epoch_seconds: i64) -> bool {
    let Some(exp_str) = &record.expires_at else {
        return false;
    };
    DateTime::parse_from_rfc3339(exp_str)
        .map(|dt| dt.timestamp() <= now_epoch_seconds)
        .unwrap_or(false)
}

/// Build the redirect destination URL with query params appended.
pub fn build_short_link_destination(record: &ShortLinkRecord) -> ShortLinkResult<String> {
    let mut url = Url::parse(&record.url)
        .map_err(|e| ShortLinkError::Invalid(format!("stored url invalid: {e}")))?;
    if !record.params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in &record.params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.to_string())
}

/// Storage abstraction for short link records.
#[async_trait(?Send)]
pub trait ShortLinkStoreAdapter {
    async fn get(&self, code: &str) -> ShortLinkResult<Option<ShortLinkRecord>>;
    async fn put(&self, record: &ShortLinkRecord) -> ShortLinkResult<()>;
    async fn delete(&self, code: &str) -> ShortLinkResult<()>;
    async fn list(&self) -> ShortLinkResult<Vec<ShortLinkRecord>>;
}

/// In-memory `ShortLinkStoreAdapter` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeShortLinkStore {
    records: Arc<Mutex<BTreeMap<String, ShortLinkRecord>>>,
}

impl RuntimeShortLinkStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl ShortLinkStoreAdapter for RuntimeShortLinkStore {
    async fn get(&self, code: &str) -> ShortLinkResult<Option<ShortLinkRecord>> {
        if !is_valid_short_link_code(code) {
            return Ok(None);
        }
        let guard = self
            .records
            .lock()
            .map_err(|e| ShortLinkError::Store(e.to_string()))?;
        Ok(guard.get(code).cloned())
    }

    async fn put(&self, record: &ShortLinkRecord) -> ShortLinkResult<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|e| ShortLinkError::Store(e.to_string()))?;
        guard.insert(record.code.clone(), record.clone());
        Ok(())
    }

    async fn delete(&self, code: &str) -> ShortLinkResult<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|e| ShortLinkError::Store(e.to_string()))?;
        guard.remove(code);
        Ok(())
    }

    async fn list(&self) -> ShortLinkResult<Vec<ShortLinkRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|e| ShortLinkError::Store(e.to_string()))?;
        Ok(guard.values().cloned().collect())
    }
}

/// Redirect route handler (`GET /:prefix/:code` -> 302).
pub struct ShortLinkRedirectHandler {
    store: Rc<dyn ShortLinkStoreAdapter>,
}

impl ShortLinkRedirectHandler {
    pub fn new(store: Rc<dyn ShortLinkStoreAdapter>) -> Self {
        Self { store }
    }
}

#[async_trait(?Send)]
impl RouteHandler for ShortLinkRedirectHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let code = req.path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let Some(record) = self
            .store
            .get(code)
            .await
            .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
        else {
            return Err(FunctionsError::Http(HttpError::not_found("Short link not found.")));
        };
        if is_short_link_expired(&record, req.now_epoch_seconds) {
            return Err(FunctionsError::Http(HttpError::new(410, "Short link has expired.")));
        }
        let dest = build_short_link_destination(&record)
            .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;
        Ok(WorkerResponse::redirect(302, dest))
    }
}

/// Admin CRUD handler (`/short_link` GET/POST/DELETE).
pub struct ShortLinkAdminHandler {
    store: Rc<dyn ShortLinkStoreAdapter>,
    options: ShortLinkOptions,
}

impl ShortLinkAdminHandler {
    pub fn new(store: Rc<dyn ShortLinkStoreAdapter>, options: ShortLinkOptions) -> Self {
        Self { store, options }
    }
}

#[async_trait(?Send)]
impl RouteHandler for ShortLinkAdminHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        match req.method.to_ascii_uppercase().as_str() {
            "GET" => {
                let links = self
                    .store
                    .list()
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;
                Ok(WorkerResponse::ok_json(&json!({ "links": links })))
            }
            "POST" => {
                let input: ShortLinkInput = req.body_json()?;
                let code = input
                    .code
                    .clone()
                    .unwrap_or_else(|| generate_short_link_code(self.options.code_length));
                let record = validate_short_link_input(
                    &input,
                    &self.options,
                    code,
                    req.now_epoch_seconds,
                    None,
                )
                .map_err(|e| FunctionsError::Http(HttpError::bad_request(e.to_string())))?;
                self.store
                    .put(&record)
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;
                Ok(WorkerResponse::json(201, &json!({ "link": record })))
            }
            "DELETE" => {
                let code = req.path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                self.store
                    .delete(code)
                    .await
                    .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?;
                Ok(WorkerResponse::ok_json(&json!({ "deleted": true })))
            }
            _ => Err(FunctionsError::Http(HttpError::new(
                405,
                "Method Not Allowed",
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_auth::AuthContext;
    use masamune_cloudflare_functions::RuntimeEnv;

    #[tokio::test]
    async fn short_link_create_and_redirect() {
        let store = Rc::new(RuntimeShortLinkStore::new());
        let opts = ShortLinkOptions::new(vec!["*.mathru.net".into()]);
        let admin = ShortLinkAdminHandler::new(store.clone(), opts);
        let redirect = ShortLinkRedirectHandler::new(store);
        let env = RuntimeEnv::new();

        let create_resp = admin
            .handle(
                WorkerRequest {
                    method: "POST".into(),
                    path: "/short_link".into(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&json!({
                        "code": "abc123",
                        "url": "https://app.mathru.net/home",
                        "params": { "ref": "mail" }
                    }))
                    .unwrap(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_000,
                },
                &env,
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status, 201);

        let redir_resp = redirect
            .handle(
                WorkerRequest {
                    method: "GET".into(),
                    path: "/l/abc123".into(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_010,
                },
                &env,
            )
            .await
            .unwrap();
        assert_eq!(redir_resp.status, 302);
        assert_eq!(
            redir_resp.header("location"),
            Some("https://app.mathru.net/home?ref=mail")
        );
    }
}
