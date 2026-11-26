//! Android / Google OAuth2 authorization code token exchange handler.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpClient, HttpError, HttpRequest,
    RouteHandler, WorkerRequest, WorkerResponse, resolve_config,
};
use serde::Deserialize;
use serde_json::Value;

pub const GOOGLE_OAUTH2_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

#[derive(Debug, Clone, Default)]
pub struct AndroidTokenOptions {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub redirect_uri: Option<String>,
}

pub struct AndroidTokenHandler {
    options: AndroidTokenOptions,
    http: Rc<dyn HttpClient>,
}

impl AndroidTokenHandler {
    pub fn new(options: AndroidTokenOptions, http: Rc<dyn HttpClient>) -> Self {
        Self { options, http }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenExchangeBody {
    code: Option<String>,
    refresh_token: Option<String>,
    redirect_uri: Option<String>,
}

#[async_trait(?Send)]
impl RouteHandler for AndroidTokenHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let client_id = resolve_config(env, self.options.client_id.as_deref(), "GOOGLE_CLIENT_ID")
            .ok_or_else(|| FunctionsError::Http(HttpError::internal("GOOGLE_CLIENT_ID is required")))?;
        let client_secret = resolve_config(
            env,
            self.options.client_secret.as_deref(),
            "GOOGLE_CLIENT_SECRET",
        )
        .ok_or_else(|| {
            FunctionsError::Http(HttpError::internal("GOOGLE_CLIENT_SECRET is required"))
        })?;
        let body: TokenExchangeBody = req.body_json()?;
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("client_id", &client_id)
            .append_pair("client_secret", &client_secret);
        if let Some(code) = body.code.as_deref().filter(|s| !s.is_empty()) {
            ser.append_pair("grant_type", "authorization_code")
                .append_pair("code", code);
            if let Some(uri) = body
                .redirect_uri
                .as_deref()
                .or(self.options.redirect_uri.as_deref())
            {
                ser.append_pair("redirect_uri", uri);
            }
        } else if let Some(refresh) = body.refresh_token.as_deref().filter(|s| !s.is_empty()) {
            ser.append_pair("grant_type", "refresh_token")
                .append_pair("refresh_token", refresh);
        } else {
            return Err(FunctionsError::Http(HttpError::bad_request(
                "Either `code` or `refreshToken` is required.",
            )));
        }

        let http_req = HttpRequest::post(GOOGLE_OAUTH2_TOKEN_URL, ser.finish().into_bytes())
            .with_header("content-type", "application/x-www-form-urlencoded");
        let resp = self.http.send(http_req).await?;
        if !resp.is_success() {
            return Err(FunctionsError::Http(HttpError::new(
                resp.status,
                format!("Token exchange failed: {}", resp.text()),
            )));
        }
        let val: Value = resp.json()?;
        Ok(WorkerResponse::ok_json(&val))
    }
}
