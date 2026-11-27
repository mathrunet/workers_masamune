use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::de::DeserializeOwned;

use crate::http_error::{FunctionsError, FunctionsResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

impl HttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
        }
    }
}

/// Outbound HTTP request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: BTreeMap::new(),
            body: body.into(),
        }
    }

    pub fn put(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            method: HttpMethod::Put,
            url: url.into(),
            headers: BTreeMap::new(),
            body: body.into(),
        }
    }

    pub fn delete(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Delete,
            url: url.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn with_json<T: serde::Serialize>(mut self, value: &T) -> FunctionsResult<Self> {
        self.headers
            .insert("content-type".into(), "application/json".into());
        self.body = serde_json::to_vec(value)?;
        Ok(self)
    }
}

/// Outbound HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_json(body: &serde_json::Value) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        Self {
            status: 200,
            headers,
            body: serde_json::to_vec(body).unwrap_or_default(),
        }
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: DeserializeOwned>(&self) -> FunctionsResult<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Abstract outbound HTTP client.
#[async_trait(?Send)]
pub trait HttpClient {
    async fn send(&self, request: HttpRequest) -> FunctionsResult<HttpResponse>;
}

/// Programmable in-memory `HttpClient` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeHttpClient {
    responses: Arc<Mutex<VecDeque<HttpResponse>>>,
    recorded: Arc<Mutex<Vec<HttpRequest>>>,
}

impl RuntimeHttpClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_response(&self, response: HttpResponse) {
        if let Ok(mut guard) = self.responses.lock() {
            guard.push_back(response);
        }
    }

    pub fn recorded_requests(&self) -> Vec<HttpRequest> {
        self.recorded
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

#[async_trait(?Send)]
impl HttpClient for RuntimeHttpClient {
    async fn send(&self, request: HttpRequest) -> FunctionsResult<HttpResponse> {
        if let Ok(mut guard) = self.recorded.lock() {
            guard.push(request);
        }
        let mut guard = self
            .responses
            .lock()
            .map_err(|e| FunctionsError::Network(e.to_string()))?;
        guard
            .pop_front()
            .ok_or_else(|| FunctionsError::Network("no queued RuntimeHttpClient response".into()))
    }
}

/// Cloudflare Workers `fetch`-backed `HttpClient`.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerHttpClient;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl HttpClient for WorkerHttpClient {
    async fn send(&self, request: HttpRequest) -> FunctionsResult<HttpResponse> {
        use worker::{Fetch, Headers, Method, Request, RequestInit};

        let method = match request.method {
            HttpMethod::Get => Method::Get,
            HttpMethod::Post => Method::Post,
            HttpMethod::Put => Method::Put,
            HttpMethod::Patch => Method::Patch,
            HttpMethod::Delete => Method::Delete,
            HttpMethod::Head => Method::Head,
        };
        let headers = Headers::new();
        for (k, v) in &request.headers {
            headers
                .set(k, v)
                .map_err(|e| FunctionsError::Network(e.to_string()))?;
        }
        let mut init = RequestInit::new();
        init.with_method(method).with_headers(headers);
        if !request.body.is_empty()
            && !matches!(request.method, HttpMethod::Get | HttpMethod::Head)
        {
            let arr = js_sys::Uint8Array::from(request.body.as_slice());
            init.with_body(Some(arr.into()));
        }
        let worker_req = Request::new_with_init(&request.url, &init)
            .map_err(|e| FunctionsError::Network(e.to_string()))?;
        let mut resp = Fetch::Request(worker_req)
            .send()
            .await
            .map_err(|e| FunctionsError::Network(e.to_string()))?;

        let status = resp.status_code();
        let mut out_headers = BTreeMap::new();
        for (k, v) in resp.headers().entries() {
            out_headers.insert(k, v);
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| FunctionsError::Network(e.to_string()))?;
        Ok(HttpResponse {
            status,
            headers: out_headers,
            body,
        })
    }
}
