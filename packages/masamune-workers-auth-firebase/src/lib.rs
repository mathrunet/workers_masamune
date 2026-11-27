//! Firebase Authentication adapter (JWKS + RS256 ID Token verification) and
//! Firebase Identity Toolkit `DeleteUserHandler` for Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};

use async_trait::async_trait;
use masamune_workers_auth::{AuthAdapter, AuthContext, AuthError, AuthRequest, AuthResult};
use masamune_workers_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpClient, HttpError, HttpRequest, JwtSigner,
    RouteHandler, WorkerRequest, WorkerResponse, base64_url_decode, issue_google_access_token,
    parse_google_service_account, resolve_config,
};
use masamune_workers_model::DynamicMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Default Google JWK endpoint for Firebase Auth ID tokens.
pub const FIREBASE_JWKS_URL: &str =
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

/// Options for `FirebaseAuthAdapter`.
#[derive(Debug, Clone)]
pub struct FirebaseAuthOptions {
    pub project_id: String,
    pub authorization_header: String,
    pub clock_skew_seconds: i64,
    pub jwks_url: String,
}

impl FirebaseAuthOptions {
    pub fn new(project_id: impl Into<String>) -> Self {
        Self {
            project_id: project_id.into(),
            authorization_header: "Authorization".to_string(),
            clock_skew_seconds: 0,
            jwks_url: FIREBASE_JWKS_URL.to_string(),
        }
    }
}

/// RSA public key entry from Google's JWK set.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FirebaseJwk {
    pub kid: String,
    pub n: String,
    pub e: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub alg: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksResponse {
    keys: Vec<FirebaseJwk>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: BTreeMap<String, FirebaseJwk>,
    expires_at_seconds: i64,
}

fn jwks_cache() -> &'static Mutex<BTreeMap<String, CachedJwks>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, CachedJwks>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Cryptographic RS256 JWK signature verifier abstraction.
#[async_trait(?Send)]
pub trait Rs256JwkVerifier {
    async fn verify(
        &self,
        jwk: &FirebaseJwk,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<bool, String>;
}

/// Test/runtime verifier for host unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeRs256JwkVerifier {
    pub accept_all: bool,
}

#[async_trait(?Send)]
impl Rs256JwkVerifier for RuntimeRs256JwkVerifier {
    async fn verify(
        &self,
        _jwk: &FirebaseJwk,
        _signing_input: &[u8],
        _signature: &[u8],
    ) -> Result<bool, String> {
        Ok(self.accept_all)
    }
}

/// WebCrypto (`crypto.subtle`) RS256 verifier for `wasm32`.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WebCryptoRs256JwkVerifier;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl Rs256JwkVerifier for WebCryptoRs256JwkVerifier {
    async fn verify(
        &self,
        jwk: &FirebaseJwk,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        use masamune_workers_crypto::{Rs256JwkCryptoVerifier, WebCryptoRs256JwkCryptoVerifier};
        WebCryptoRs256JwkCryptoVerifier
            .verify_rs256_jwk(&jwk.n, &jwk.e, signing_input, signature)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Firebase ID Token authentication adapter.
pub struct FirebaseAuthAdapter {
    options: FirebaseAuthOptions,
    http: Rc<dyn HttpClient>,
    verifier: Rc<dyn Rs256JwkVerifier>,
}

impl FirebaseAuthAdapter {
    pub fn new(
        options: FirebaseAuthOptions,
        http: Rc<dyn HttpClient>,
        verifier: Rc<dyn Rs256JwkVerifier>,
    ) -> Self {
        Self {
            options,
            http,
            verifier,
        }
    }

    async fn resolve_jwk(&self, kid: &str, now_seconds: i64) -> AuthResult<FirebaseJwk> {
        if let Ok(guard) = jwks_cache().lock() {
            if let Some(cached) = guard.get(&self.options.jwks_url) {
                if cached.expires_at_seconds > now_seconds {
                    if let Some(key) = cached.keys.get(kid) {
                        return Ok(key.clone());
                    }
                }
            }
        }

        let resp = self
            .http
            .send(HttpRequest::get(&self.options.jwks_url))
            .await
            .map_err(|e| AuthError::Internal(format!("JWKS fetch failed: {e}")))?;
        if !resp.is_success() {
            return Err(AuthError::Internal(format!(
                "JWKS fetch returned status {}",
                resp.status
            )));
        }
        let max_age = parse_cache_control_max_age(resp.header("cache-control")).unwrap_or(3600);
        let parsed: JwksResponse = resp
            .json()
            .map_err(|e| AuthError::Internal(format!("Invalid JWKS payload: {e}")))?;
        let mut map = BTreeMap::new();
        for key in parsed.keys {
            map.insert(key.kid.clone(), key);
        }
        let found = map.get(kid).cloned();
        if let Ok(mut guard) = jwks_cache().lock() {
            guard.insert(
                self.options.jwks_url.clone(),
                CachedJwks {
                    keys: map,
                    expires_at_seconds: now_seconds + max_age,
                },
            );
        }
        found.ok_or_else(|| AuthError::Unauthorized(format!("Unknown JWT kid '{kid}'")))
    }
}

#[async_trait(?Send)]
impl AuthAdapter for FirebaseAuthAdapter {
    async fn authenticate(&self, request: &AuthRequest) -> AuthResult<AuthContext> {
        let token = request
            .bearer_token(&self.options.authorization_header)
            .ok_or_else(|| AuthError::Unauthorized("Missing bearer token".into()))?;

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(AuthError::Unauthorized("Malformed JWT".into()));
        }
        let header_bytes = base64_url_decode(parts[0])
            .map_err(|_| AuthError::Unauthorized("Invalid JWT header encoding".into()))?;
        let payload_bytes = base64_url_decode(parts[1])
            .map_err(|_| AuthError::Unauthorized("Invalid JWT payload encoding".into()))?;
        let signature_bytes = base64_url_decode(parts[2])
            .map_err(|_| AuthError::Unauthorized("Invalid JWT signature encoding".into()))?;

        let header: Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| AuthError::Unauthorized("Invalid JWT header JSON".into()))?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
            return Err(AuthError::Unauthorized("Unsupported JWT alg".into()));
        }
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::Unauthorized("Missing JWT kid".into()))?;

        let claims: DynamicMap = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AuthError::Unauthorized("Invalid JWT payload JSON".into()))?;

        let expected_iss = format!("https://securetoken.google.com/{}", self.options.project_id);
        if claims.get("iss").and_then(|v| v.as_str()) != Some(expected_iss.as_str()) {
            return Err(AuthError::Unauthorized("Invalid JWT issuer".into()));
        }
        if claims.get("aud").and_then(|v| v.as_str()) != Some(self.options.project_id.as_str()) {
            return Err(AuthError::Unauthorized("Invalid JWT audience".into()));
        }
        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::Unauthorized("Missing JWT sub".into()))?
            .to_string();

        let exp = claims
            .get("exp")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| AuthError::Unauthorized("Missing JWT exp".into()))?;
        let iat = claims
            .get("iat")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| AuthError::Unauthorized("Missing JWT iat".into()))?;
        let now = request.now_epoch_seconds;
        let skew = self.options.clock_skew_seconds;
        if now > exp + skew {
            return Err(AuthError::Unauthorized("Firebase ID token expired".into()));
        }
        if iat > now + skew {
            return Err(AuthError::Unauthorized("Firebase ID token issued in the future".into()));
        }

        let jwk = self.resolve_jwk(kid, now).await?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let verified = self
            .verifier
            .verify(&jwk, signing_input.as_bytes(), &signature_bytes)
            .await
            .map_err(|e| AuthError::Unauthorized(format!("JWT verify failed: {e}")))?;
        if !verified {
            return Err(AuthError::Unauthorized("Invalid JWT signature".into()));
        }

        Ok(AuthContext {
            uid: Some(sub),
            claims,
            is_internal: false,
        })
    }
}

fn parse_cache_control_max_age(header: Option<&str>) -> Option<i64> {
    let value = header?;
    for directive in value.split(',') {
        let trimmed = directive.trim();
        if let Some(rest) = trimmed.strip_prefix("max-age=") {
            if let Ok(secs) = rest.trim().parse::<i64>() {
                return Some(secs);
            }
        }
    }
    None
}

/// Options for `DeleteUserHandler`.
#[derive(Debug, Clone, Default)]
pub struct DeleteUserOptions {
    pub service_account: Option<String>,
    pub project_id: Option<String>,
    pub scopes: Option<Vec<String>>,
}

/// Route handler for `POST /delete_user` (Firebase Identity Toolkit `accounts:delete`).
pub struct DeleteUserHandler {
    options: DeleteUserOptions,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
}

impl DeleteUserHandler {
    pub fn new(
        options: DeleteUserOptions,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteUserBody {
    user_id: Option<String>,
}

#[async_trait(?Send)]
impl RouteHandler for DeleteUserHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let auth_uid = req
            .auth
            .uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| FunctionsError::Http(HttpError::unauthorized("Unauthenticated")))?;

        let body: DeleteUserBody = req.body_json().unwrap_or(DeleteUserBody { user_id: None });
        let user_id = body
            .user_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                FunctionsError::Http(HttpError::bad_request(
                    "No user ID specified in `userId`.",
                ))
            })?;
        if user_id != auth_uid {
            return Err(FunctionsError::Http(HttpError::forbidden(
                "The authenticated user cannot delete another user.",
            )));
        }

        let sa_json = resolve_config(
            env,
            self.options.service_account.as_deref(),
            "GOOGLE_SERVICE_ACCOUNT",
        )
        .ok_or_else(|| FunctionsError::Http(HttpError::internal("Service account is required")))?;
        let sa = parse_google_service_account(&sa_json)?;
        let project_id = self
            .options
            .project_id
            .clone()
            .or_else(|| sa.project_id.clone())
            .ok_or_else(|| {
                FunctionsError::Http(HttpError::internal("Firebase project ID is required"))
            })?;

        let scopes_owned = self.options.scopes.clone().unwrap_or_else(|| {
            vec!["https://www.googleapis.com/auth/identitytoolkit".to_string()]
        });
        let scope_refs: Vec<&str> = scopes_owned.iter().map(String::as_str).collect();
        let token = issue_google_access_token(
            self.http.as_ref(),
            self.signer.as_ref(),
            &sa,
            &scope_refs,
            None,
            req.now_epoch_seconds * 1000,
        )
        .await?;

        let delete_req = HttpRequest::post(
            "https://identitytoolkit.googleapis.com/v1/accounts:delete",
            Vec::new(),
        )
        .with_header("Authorization", format!("Bearer {}", token.access_token))
        .with_json(&json!({
            "localId": user_id,
            "targetProjectId": project_id,
        }))?;
        let resp = self.http.send(delete_req).await?;
        if !resp.is_success() {
            return Err(FunctionsError::Http(HttpError::new(
                resp.status,
                format!("Failed to delete Firebase Authentication user: {}", resp.text()),
            )));
        }
        Ok(WorkerResponse::ok_json(&json!({ "success": true })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_workers_functions::{
        HttpResponse, RuntimeEnv, RuntimeHttpClient, RuntimeJwtSigner, base64_url_encode,
    };

    #[tokio::test]
    async fn verifies_firebase_jwt_claims_and_rejects_expired() {
        let http = Rc::new(RuntimeHttpClient::new());
        http.push_response(HttpResponse::ok_json(&json!({
            "keys": [{ "kid": "k1", "kty": "RSA", "alg": "RS256", "n": "abc", "e": "AQAB" }]
        })));
        let verifier = Rc::new(RuntimeRs256JwkVerifier { accept_all: true });
        let adapter = FirebaseAuthAdapter::new(
            FirebaseAuthOptions {
                project_id: "demo-proj".into(),
                jwks_url: "https://test.local/jwks/verify".into(),
                ..FirebaseAuthOptions::new("demo-proj")
            },
            http,
            verifier,
        );

        let header = base64_url_encode(br#"{"alg":"RS256","kid":"k1"}"#);
        let payload = base64_url_encode(
            br#"{"iss":"https://securetoken.google.com/demo-proj","aud":"demo-proj","sub":"uid-42","iat":1700000000,"exp":1700003600}"#,
        );
        let sig = base64_url_encode(b"sig");
        let token = format!("{header}.{payload}.{sig}");

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), format!("Bearer {token}"));
        let req = AuthRequest {
            method: "GET".into(),
            pathname: "/api".into(),
            headers,
            body: String::new(),
            now_epoch_seconds: 1_700_000_100,
        };
        let ctx = adapter.authenticate(&req).await.unwrap();
        assert_eq!(ctx.uid.as_deref(), Some("uid-42"));

        // Expired token returns Unauthorized (401)
        let mut expired = req;
        expired.now_epoch_seconds = 1_700_009_000;
        assert!(adapter.authenticate(&expired).await.is_err());
    }

    #[tokio::test]
    async fn delete_user_handler_enforces_uid_and_calls_identity_toolkit() {
        let http = Rc::new(RuntimeHttpClient::new());
        http.push_response(HttpResponse::ok_json(&json!({
            "access_token": "goog-tok",
            "expires_in": 3600
        })));
        http.push_response(HttpResponse::ok_json(&json!({ "kind": "identitytoolkit#DeleteAccountResponse" })));
        let signer = Rc::new(RuntimeJwtSigner);
        let handler = DeleteUserHandler::new(DeleteUserOptions::default(), http.clone(), signer);

        let env = RuntimeEnv::new().with_var(
            "GOOGLE_SERVICE_ACCOUNT",
            r#"{"client_email":"sa@demo.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----","project_id":"demo-proj"}"#,
        );

        let req = WorkerRequest {
            method: "POST".into(),
            path: "/delete_user".into(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: br#"{"userId":"uid-42"}"#.to_vec(),
            auth: AuthContext {
                uid: Some("uid-42".into()),
                ..Default::default()
            },
            now_epoch_seconds: 1_700_000_000,
        };
        let resp = handler.handle(req, &env).await.unwrap();
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["success"], json!(true));
        assert_eq!(http.recorded_requests().len(), 2);
    }
}
