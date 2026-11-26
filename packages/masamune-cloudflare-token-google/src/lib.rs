//! Google Service Account OAuth2 access token issuance handler.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpClient, HttpError, JwtSigner, RouteHandler,
    WorkerRequest, WorkerResponse, issue_google_access_token, parse_google_service_account,
    resolve_config,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Clone, Default)]
pub struct GoogleTokenOptions {
    pub service_account: Option<String>,
    pub default_scopes: Vec<String>,
}

pub struct GoogleTokenHandler {
    options: GoogleTokenOptions,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
}

impl GoogleTokenHandler {
    pub fn new(
        options: GoogleTokenOptions,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
    ) -> Self {
        Self {
            options,
            http,
            signer,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GoogleTokenRequestBody {
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    lifetime_seconds: Option<i64>,
}

#[async_trait(?Send)]
impl RouteHandler for GoogleTokenHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let sa_json = resolve_config(
            env,
            self.options.service_account.as_deref(),
            "GOOGLE_SERVICE_ACCOUNT",
        )
        .ok_or_else(|| FunctionsError::Http(HttpError::internal("GOOGLE_SERVICE_ACCOUNT is required")))?;
        let sa = parse_google_service_account(&sa_json)?;
        let body: GoogleTokenRequestBody = req.body_json().unwrap_or_default();
        let scopes = if body.scopes.is_empty() {
            self.options.default_scopes.clone()
        } else {
            body.scopes
        };
        if scopes.is_empty() {
            return Err(FunctionsError::Http(HttpError::bad_request(
                "At least one OAuth2 scope is required.",
            )));
        }
        let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let tok = issue_google_access_token(
            self.http.as_ref(),
            self.signer.as_ref(),
            &sa,
            &scope_refs,
            body.lifetime_seconds,
            req.now_epoch_seconds * 1000,
        )
        .await?;
        Ok(WorkerResponse::ok_json(&json!({
            "accessToken": tok.access_token,
            "expiresAt": tok.expires_at,
        })))
    }
}
