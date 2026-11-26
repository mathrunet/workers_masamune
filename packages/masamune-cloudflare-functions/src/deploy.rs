use std::collections::BTreeMap;
use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_auth::{
    AuthAdapter, AuthContext, AuthRequest, InternalAuthAdapter, MASAMUNE_INTERNAL_SECRET_ENV,
    sign_internal_request,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http_client::{HttpClient, HttpRequest, HttpResponse};
use crate::http_error::{FunctionsError, FunctionsResult, HttpError};

/// Response header attached when `WorkerDeployType` is configured.
pub const X_MASAMUNE_WORKER_HEADER: &str = "x-masamune-worker";

/// Type of Worker deployment (`edge` or `region`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerDeployType {
    Edge,
    Region,
}

impl WorkerDeployType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Region => "region",
        }
    }
}

/// Environment lookup abstraction (backed by `RuntimeEnv` on host and `worker::Env` on wasm32).
pub trait EnvProvider {
    fn get_var(&self, name: &str) -> Option<String>;
}

/// In-memory environment provider for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeEnv {
    vars: BTreeMap<String, String>,
}

impl RuntimeEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }
}

impl EnvProvider for RuntimeEnv {
    fn get_var(&self, name: &str) -> Option<String> {
        self.vars.get(name).cloned().filter(|v| !v.is_empty())
    }
}

#[cfg(target_arch = "wasm32")]
impl EnvProvider for worker::Env {
    fn get_var(&self, name: &str) -> Option<String> {
        self.secret(name)
            .or_else(|_| self.var(name))
            .ok()
            .map(|v| v.to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Resolve a configuration value: explicit option takes precedence over env/secret.
pub fn resolve_config(
    env: &dyn EnvProvider,
    option_value: Option<&str>,
    env_name: &str,
) -> Option<String> {
    if let Some(val) = option_value.filter(|s| !s.is_empty()) {
        return Some(val.to_string());
    }
    env.get_var(env_name)
}

/// Incoming HTTP request passed to a `RouteHandler`.
#[derive(Debug, Clone)]
pub struct WorkerRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub auth: AuthContext,
    pub now_epoch_seconds: i64,
}

impl WorkerRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn body_json<T: serde::de::DeserializeOwned>(&self) -> FunctionsResult<T> {
        serde_json::from_slice(&self.body)
            .map_err(|e| FunctionsError::Http(HttpError::bad_request(format!("Invalid JSON: {e}"))))
    }
}

/// HTTP response returned by a `RouteHandler`.
#[derive(Debug, Clone)]
pub struct WorkerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl WorkerResponse {
    pub fn json(status: u16, value: &Value) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        Self {
            status,
            headers,
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    pub fn ok_json(value: &Value) -> Self {
        Self::json(200, value)
    }

    pub fn text(status: u16, text: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/plain; charset=utf-8".into());
        Self {
            status,
            headers,
            body: text.into().into_bytes(),
        }
    }

    pub fn redirect(status: u16, location: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("location".into(), location.into());
        Self {
            status,
            headers,
            body: Vec::new(),
        }
    }

    pub fn from_error(err: &FunctionsError) -> Self {
        let http_err = err.to_http_error();
        Self::json(http_err.status, &http_err.to_json_body())
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Scheduled cron event metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledEvent {
    pub cron: String,
    #[serde(default)]
    pub scheduled_time: Option<i64>,
}

/// Destination of an internal Worker-to-Worker request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalTarget {
    ServiceBinding {
        binding: String,
        secret_env: String,
    },
    Url {
        url: String,
        secret_env: String,
    },
}

impl Default for InternalTarget {
    fn default() -> Self {
        Self::ServiceBinding {
            binding: "SELF".to_string(),
            secret_env: MASAMUNE_INTERNAL_SECRET_ENV.to_string(),
        }
    }
}

/// Send a signed internal `POST` request via `HttpClient` (URL target).
pub async fn fetch_internal_http(
    http: &dyn HttpClient,
    env: &dyn EnvProvider,
    url_origin: &str,
    secret_env: &str,
    pathname: &str,
    body: &str,
    now_epoch_seconds: i64,
) -> FunctionsResult<HttpResponse> {
    let secret = env.get_var(secret_env).ok_or_else(|| {
        FunctionsError::Configuration(format!(
            "The internal request secret is not configured. Set `{secret_env}`."
        ))
    })?;
    let sig_headers = sign_internal_request(&secret, "POST", pathname, body, now_epoch_seconds)?;
    let full_url = format!("{}{}", url_origin.trim_end_matches('/'), pathname);
    let mut req = HttpRequest::post(full_url, body.as_bytes().to_vec())
        .with_header("content-type", "application/json");
    for (k, v) in sig_headers {
        req = req.with_header(k, v);
    }
    http.send(req).await
}

/// Send a signed internal `POST` request via a Cloudflare Service Binding (`SELF.fetch()`, etc.).
#[cfg(target_arch = "wasm32")]
pub async fn fetch_internal_binding(
    env: &worker::Env,
    binding_name: &str,
    secret_env: &str,
    pathname: &str,
    body: &str,
    now_epoch_seconds: i64,
) -> FunctionsResult<HttpResponse> {
    use worker::{Headers, Method, Request, RequestInit};

    let secret = env.get_var(secret_env).ok_or_else(|| {
        FunctionsError::Configuration(format!(
            "The internal request secret is not configured. Set `{secret_env}`."
        ))
    })?;
    let sig_headers = sign_internal_request(&secret, "POST", pathname, body, now_epoch_seconds)?;
    let service = env
        .service(binding_name)
        .map_err(|e| FunctionsError::Configuration(format!("Service binding `{binding_name}` missing: {e}")))?;

    let headers = Headers::new();
    headers
        .set("content-type", "application/json")
        .map_err(|e| FunctionsError::Network(e.to_string()))?;
    for (k, v) in sig_headers {
        headers
            .set(&k, &v)
            .map_err(|e| FunctionsError::Network(e.to_string()))?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(body)));
    let req = Request::new_with_init(&format!("https://internal{pathname}"), &init)
        .map_err(|e| FunctionsError::Network(e.to_string()))?;
    let http_resp = service
        .fetch_request(req)
        .await
        .map_err(|e| FunctionsError::Network(e.to_string()))?;
    let mut resp: worker::Response = http_resp
        .try_into()
        .map_err(|e: worker::Error| FunctionsError::Network(e.to_string()))?;

    let status = resp.status_code();
    let mut out_headers = BTreeMap::new();
    for (k, v) in resp.headers().entries() {
        out_headers.insert(k, v);
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| FunctionsError::Network(e.to_string()))?;
    Ok(HttpResponse {
        status,
        headers: out_headers,
        body: bytes,
    })
}

/// HTTP route handler trait.
#[async_trait(?Send)]
pub trait RouteHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse>;
}

/// Scheduled cron handler trait.
#[async_trait(?Send)]
pub trait ScheduleHandler {
    async fn handle(&self, event: ScheduledEvent, env: &dyn EnvProvider) -> FunctionsResult<()>;
}

/// Queue message handler trait.
#[async_trait(?Send)]
pub trait QueueHandler {
    async fn handle(&self, messages: Vec<Value>, env: &dyn EnvProvider) -> FunctionsResult<()>;
}

struct RegisteredRoute {
    prefix: String,
    auth: Option<Rc<dyn AuthAdapter>>,
    use_internal_auth_env: Option<String>,
    handler: Rc<dyn RouteHandler>,
}

/// Masamune Cloudflare Worker application router (`deploy()` equivalent).
#[derive(Default)]
pub struct WorkerApp {
    deploy_type: Option<WorkerDeployType>,
    default_auth: Option<Rc<dyn AuthAdapter>>,
    routes: Vec<RegisteredRoute>,
    schedules: Vec<Rc<dyn ScheduleHandler>>,
    queues: Vec<Rc<dyn QueueHandler>>,
}

impl WorkerApp {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_deploy_type(mut self, deploy_type: WorkerDeployType) -> Self {
        self.deploy_type = Some(deploy_type);
        self
    }

    pub fn with_default_auth(mut self, auth: Rc<dyn AuthAdapter>) -> Self {
        self.default_auth = Some(auth);
        self
    }

    pub fn route(
        mut self,
        prefix: impl Into<String>,
        handler: Rc<dyn RouteHandler>,
        auth: Option<Rc<dyn AuthAdapter>>,
    ) -> Self {
        self.routes.push(RegisteredRoute {
            prefix: normalize_route_prefix(&prefix.into()),
            auth,
            use_internal_auth_env: None,
            handler,
        });
        self
    }

    /// Register a `RegionSchedule` internal receiver route protected by `InternalAuthAdapter`.
    pub fn region_schedule_route(
        mut self,
        path: impl Into<String>,
        secret_env: Option<String>,
        handler: Rc<dyn ScheduleHandler>,
    ) -> Self {
        struct RegionScheduleRouteAdapter(Rc<dyn ScheduleHandler>);

        #[async_trait(?Send)]
        impl RouteHandler for RegionScheduleRouteAdapter {
            async fn handle(
                &self,
                req: WorkerRequest,
                env: &dyn EnvProvider,
            ) -> FunctionsResult<WorkerResponse> {
                if !req.method.eq_ignore_ascii_case("POST") {
                    return Err(FunctionsError::Http(HttpError::new(
                        405,
                        "Method Not Allowed",
                    )));
                }
                let event: ScheduledEvent = req.body_json().unwrap_or(ScheduledEvent {
                    cron: String::new(),
                    scheduled_time: None,
                });
                self.0.handle(event, env).await?;
                Ok(WorkerResponse::ok_json(&json!({ "success": true })))
            }
        }

        self.routes.push(RegisteredRoute {
            prefix: normalize_route_prefix(&path.into()),
            auth: None,
            use_internal_auth_env: Some(
                secret_env.unwrap_or_else(|| MASAMUNE_INTERNAL_SECRET_ENV.to_string()),
            ),
            handler: Rc::new(RegionScheduleRouteAdapter(handler)),
        });
        self
    }

    pub fn schedule(mut self, handler: Rc<dyn ScheduleHandler>) -> Self {
        self.schedules.push(handler);
        self
    }

    pub fn queue(mut self, handler: Rc<dyn QueueHandler>) -> Self {
        self.queues.push(handler);
        self
    }

    /// Handle an HTTP request, applying auth middleware and `x-masamune-worker`.
    pub async fn handle_request(
        &self,
        mut req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> WorkerResponse {
        let mut resp = self.dispatch_request(&mut req, env).await;
        if let Some(deploy_type) = self.deploy_type {
            resp.headers.insert(
                X_MASAMUNE_WORKER_HEADER.to_string(),
                deploy_type.as_str().to_string(),
            );
        }
        resp
    }

    async fn dispatch_request(
        &self,
        req: &mut WorkerRequest,
        env: &dyn EnvProvider,
    ) -> WorkerResponse {
        let normalized_path = normalize_route_prefix(&req.path);
        let Some(matched) = self
            .routes
            .iter()
            .filter(|r| route_matches(&r.prefix, &normalized_path))
            .max_by_key(|r| r.prefix.len())
        else {
            return WorkerResponse::json(404, &json!({ "error": "Not Found" }));
        };

        let auth_request = AuthRequest {
            method: req.method.clone(),
            pathname: normalized_path.clone(),
            headers: req.headers.clone(),
            body: req.body_text(),
            now_epoch_seconds: req.now_epoch_seconds,
        };

        let auth_result = if let Some(secret_env) = &matched.use_internal_auth_env {
            let secret = env.get_var(secret_env).unwrap_or_default();
            InternalAuthAdapter::new(secret)
                .authenticate(&auth_request)
                .await
        } else if let Some(auth) = matched.auth.as_ref().or(self.default_auth.as_ref()) {
            auth.authenticate(&auth_request).await
        } else {
            Ok(AuthContext::default())
        };

        match auth_result {
            Ok(ctx) => req.auth = ctx,
            Err(err) => return WorkerResponse::from_error(&FunctionsError::Auth(err)),
        }

        match matched.handler.handle(req.clone(), env).await {
            Ok(resp) => resp,
            Err(err) => WorkerResponse::from_error(&err),
        }
    }

    /// Dispatch a scheduled event to all registered `ScheduleHandler`s.
    pub async fn handle_scheduled(
        &self,
        event: ScheduledEvent,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<()> {
        for handler in &self.schedules {
            handler.handle(event.clone(), env).await?;
        }
        Ok(())
    }

    /// Dispatch a queue batch to all registered `QueueHandler`s.
    pub async fn handle_queue(
        &self,
        messages: Vec<Value>,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<()> {
        for handler in &self.queues {
            handler.handle(messages.clone(), env).await?;
        }
        Ok(())
    }

    /// Entrypoint bridge for Cloudflare Workers `#[event(fetch)]`.
    #[cfg(target_arch = "wasm32")]
    pub async fn handle_worker_request(
        &self,
        mut req: worker::Request,
        env: &worker::Env,
    ) -> worker::Result<worker::Response> {
        let url = req.url()?;
        let path = url.path().to_string();
        let query: BTreeMap<String, String> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut headers = BTreeMap::new();
        for (k, v) in req.headers().entries() {
            headers.insert(k, v);
        }
        let body = req.bytes().await.unwrap_or_default();
        let now_epoch_seconds = (js_sys::Date::now() / 1000.0) as i64;
        let worker_req = WorkerRequest {
            method: req.method().to_string(),
            path,
            query,
            headers,
            body,
            auth: AuthContext::default(),
            now_epoch_seconds,
        };
        let resp = self.handle_request(worker_req, env).await;
        let mut out = worker::Response::from_bytes(resp.body)?.with_status(resp.status);
        let out_headers = out.headers_mut();
        for (k, v) in resp.headers {
            let _ = out_headers.set(&k, &v);
        }
        Ok(out)
    }
}

fn normalize_route_prefix(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_string()
    } else {
        format!("/{}", trimmed.trim_end_matches('/'))
    }
}

fn route_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_auth::RuntimeAuthAdapter;

    struct PingHandler;

    #[async_trait(?Send)]
    impl RouteHandler for PingHandler {
        async fn handle(
            &self,
            req: WorkerRequest,
            _env: &dyn EnvProvider,
        ) -> FunctionsResult<WorkerResponse> {
            Ok(WorkerResponse::ok_json(&json!({
                "ok": true,
                "uid": req.auth.uid,
            })))
        }
    }

    #[tokio::test]
    async fn deploy_attaches_worker_header_and_enforces_auth() {
        let auth = Rc::new(RuntimeAuthAdapter::new());
        auth.register_token(
            "valid-tok",
            AuthContext {
                uid: Some("user-1".into()),
                ..Default::default()
            },
        );
        let app = WorkerApp::new()
            .with_deploy_type(WorkerDeployType::Edge)
            .with_default_auth(auth)
            .route("/ping", Rc::new(PingHandler), None);

        let env = RuntimeEnv::new();

        // Missing token -> 401 with x-masamune-worker: edge
        let unauth_resp = app
            .handle_request(
                WorkerRequest {
                    method: "GET".into(),
                    path: "/ping".into(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_000,
                },
                &env,
            )
            .await;
        assert_eq!(unauth_resp.status, 401);
        assert_eq!(unauth_resp.header(X_MASAMUNE_WORKER_HEADER), Some("edge"));

        // Valid token -> 200
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer valid-tok".into());
        let ok_resp = app
            .handle_request(
                WorkerRequest {
                    method: "GET".into(),
                    path: "/ping".into(),
                    query: BTreeMap::new(),
                    headers,
                    body: Vec::new(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_000,
                },
                &env,
            )
            .await;
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.header(X_MASAMUNE_WORKER_HEADER), Some("edge"));
        let body: Value = serde_json::from_slice(&ok_resp.body).unwrap();
        assert_eq!(body["uid"], json!("user-1"));
    }

    #[tokio::test]
    async fn region_schedule_route_verifies_internal_hmac() {
        struct Job;
        #[async_trait(?Send)]
        impl ScheduleHandler for Job {
            async fn handle(
                &self,
                _event: ScheduledEvent,
                _env: &dyn EnvProvider,
            ) -> FunctionsResult<()> {
                Ok(())
            }
        }

        let app = WorkerApp::new()
            .with_deploy_type(WorkerDeployType::Region)
            .region_schedule_route("/cron/cleanup", None, Rc::new(Job));
        let env = RuntimeEnv::new().with_var(MASAMUNE_INTERNAL_SECRET_ENV, "sec-123");
        let body = r#"{"cron":"0 * * * *","scheduledTime":1700000000}"#;
        let sig_headers =
            sign_internal_request("sec-123", "POST", "/cron/cleanup", body, 1_700_000_000).unwrap();

        let resp = app
            .handle_request(
                WorkerRequest {
                    method: "POST".into(),
                    path: "/cron/cleanup".into(),
                    query: BTreeMap::new(),
                    headers: sig_headers,
                    body: body.as_bytes().to_vec(),
                    auth: AuthContext::default(),
                    now_epoch_seconds: 1_700_000_010,
                },
                &env,
            )
            .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header(X_MASAMUNE_WORKER_HEADER), Some("region"));
    }
}
