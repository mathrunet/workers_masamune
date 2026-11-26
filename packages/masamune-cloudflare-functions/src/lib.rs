//! Worker routing, `WorkerApp` (`deploy()`), `x-masamune-worker` header,
//! `HttpClient` + `RuntimeHttpClient`, WebCrypto helpers, Google Service Account OAuth2,
//! and `RegionSchedule` support for Masamune Cloudflare Workers.

pub mod deploy;
pub mod google_auth;
pub mod http_client;
pub mod http_error;
pub mod web_crypto;

pub use deploy::{
    EnvProvider, InternalTarget, QueueHandler, RouteHandler, RuntimeEnv, ScheduleHandler,
    ScheduledEvent, WorkerApp, WorkerDeployType, WorkerRequest, WorkerResponse,
    X_MASAMUNE_WORKER_HEADER, fetch_internal_http, resolve_config,
};
#[cfg(target_arch = "wasm32")]
pub use deploy::fetch_internal_binding;
pub use google_auth::{
    GoogleAccessToken, GoogleServiceAccount, issue_google_access_token,
    parse_google_service_account, sign_jwt_rs256,
};
pub use http_client::{HttpClient, HttpMethod, HttpRequest, HttpResponse, RuntimeHttpClient};
#[cfg(target_arch = "wasm32")]
pub use http_client::WorkerHttpClient;
pub use http_error::{FunctionsError, FunctionsResult, HttpError};
pub use web_crypto::{
    JwtSigner, RuntimeJwtSigner, base64_url_decode, base64_url_encode, normalize_private_key,
    pem_to_der,
};
#[cfg(target_arch = "wasm32")]
pub use web_crypto::{WebCryptoJwtSigner, wasm_crypto};
