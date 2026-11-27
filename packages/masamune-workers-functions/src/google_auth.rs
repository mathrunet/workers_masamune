use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::http_client::{HttpClient, HttpRequest};
use crate::http_error::{FunctionsError, FunctionsResult};
use crate::web_crypto::{JwtSigner, base64_url_encode};

const ACCESS_TOKEN_CACHE_MARGIN_MS: i64 = 60_000;

/// Google service account credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleServiceAccount {
    pub client_email: String,
    pub private_key: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub private_key_id: Option<String>,
}

/// Google OAuth2 access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoogleAccessToken {
    pub access_token: String,
    pub expires_at: i64,
}

/// Parse a Google service account JSON string.
pub fn parse_google_service_account(json_str: &str) -> FunctionsResult<GoogleServiceAccount> {
    let sa: GoogleServiceAccount = serde_json::from_str(json_str)?;
    if sa.client_email.is_empty() {
        return Err(FunctionsError::Configuration(
            "Service account is missing [client_email].".into(),
        ));
    }
    if sa.private_key.is_empty() {
        return Err(FunctionsError::Configuration(
            "Service account is missing [private_key].".into(),
        ));
    }
    Ok(sa)
}

/// Sign a JWT payload with RS256.
pub async fn sign_jwt_rs256(
    signer: &dyn JwtSigner,
    payload: &serde_json::Value,
    private_key_pem: &str,
    key_id: Option<&str>,
) -> FunctionsResult<String> {
    let mut header = serde_json::Map::new();
    header.insert("alg".into(), json!("RS256"));
    header.insert("typ".into(), json!("JWT"));
    if let Some(kid) = key_id.filter(|s| !s.is_empty()) {
        header.insert("kid".into(), json!(kid));
    }
    let encoded_header = base64_url_encode(&serde_json::to_vec(&header)?);
    let encoded_payload = base64_url_encode(&serde_json::to_vec(payload)?);
    let signing_input = format!("{encoded_header}.{encoded_payload}");
    let sig = signer
        .sign_rs256(private_key_pem, signing_input.as_bytes())
        .await?;
    Ok(format!("{signing_input}.{}", base64_url_encode(&sig)))
}

fn token_cache() -> &'static Mutex<BTreeMap<String, GoogleAccessToken>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, GoogleAccessToken>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    expires_in: Option<i64>,
}

/// Issue a Google OAuth2 access token from a service account with module-level caching.
pub async fn issue_google_access_token(
    http: &dyn HttpClient,
    signer: &dyn JwtSigner,
    service_account: &GoogleServiceAccount,
    scopes: &[&str],
    lifetime_seconds: Option<i64>,
    now_epoch_ms: i64,
) -> FunctionsResult<GoogleAccessToken> {
    let scope_str = scopes.join(" ");
    let cache_key = format!("{}|{scope_str}", service_account.client_email);
    if let Ok(guard) = token_cache().lock() {
        if let Some(cached) = guard.get(&cache_key) {
            if cached.expires_at - ACCESS_TOKEN_CACHE_MARGIN_MS > now_epoch_ms {
                return Ok(cached.clone());
            }
        }
    }

    let lifetime = lifetime_seconds.unwrap_or(3600).min(3600);
    let issued_at = now_epoch_ms / 1000;
    let payload = json!({
        "iss": service_account.client_email,
        "scope": scope_str,
        "aud": "https://oauth2.googleapis.com/token",
        "iat": issued_at,
        "exp": issued_at + lifetime,
    });
    let jwt = sign_jwt_rs256(
        signer,
        &payload,
        &service_account.private_key,
        service_account.private_key_id.as_deref(),
    )
    .await?;

    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
        .append_pair("assertion", &jwt)
        .finish();

    let req = HttpRequest::post("https://oauth2.googleapis.com/token", form_body.into_bytes())
        .with_header("content-type", "application/x-www-form-urlencoded");
    let resp = http.send(req).await?;
    if !resp.is_success() {
        return Err(FunctionsError::Network(format!(
            "Failed to issue Google access token: {} {}",
            resp.status,
            resp.text()
        )));
    }
    let parsed: OAuthTokenResponse = resp.json()?;
    let access_token = parsed.access_token.ok_or_else(|| {
        FunctionsError::Network(
            "Failed to issue Google access token: access_token is missing.".into(),
        )
    })?;
    let expires_in = parsed.expires_in.unwrap_or(lifetime);
    let token = GoogleAccessToken {
        access_token,
        expires_at: now_epoch_ms + expires_in * 1000,
    };
    if let Ok(mut guard) = token_cache().lock() {
        guard.insert(cache_key, token.clone());
    }
    Ok(token)
}
