//! `PurchaseVerifierAdapter`, `RuntimePurchaseVerifier`, App Store / Google Play
//! receipt verification, and shared database record updates (`DatabaseAdapter` DI).

use std::rc::Rc;

use async_trait::async_trait;
pub use masamune_workers_crypto::{
    APPLE_ROOT_G3_PEM, AppStoreJwsVerifier, EcdsaSpkiVerifier, RuntimeEcdsaSpkiVerifier,
};
#[cfg(target_arch = "wasm32")]
pub use masamune_workers_crypto::WebCryptoEcdsaSpkiVerifier;
use masamune_workers_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerRequest,
    WorkerResponse, base64_url_decode,
};
use masamune_workers_model::{
    DatabaseAdapter, DatabaseIncrement, DatabaseSaveOptions, DynamicMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PurchaseError {
    #[error("invalid purchase request: {0}")]
    Invalid(String),
    #[error("purchase verification failed: {0}")]
    Verification(String),
    #[error("database update failed: {0}")]
    Database(String),
}

pub type PurchaseResult<T> = Result<T, PurchaseError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PurchasePlatform {
    Ios,
    Android,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PurchaseKind {
    Consumable,
    NonConsumable,
    Subscription,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurchaseVerifyRequest {
    pub platform: PurchasePlatform,
    pub kind: PurchaseKind,
    pub product_id: String,
    pub transaction_id: String,
    #[serde(default)]
    pub purchase_token: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub amount: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurchaseVerifyResult {
    pub valid: bool,
    pub transaction_id: String,
    pub product_id: String,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub auto_renewing: Option<bool>,
}

/// Decode the payload segment of an App Store JWS (`header.payload.signature`) **without**
/// verifying its signature or `x5c` certificate chain.
///
/// Prefer [`verify_app_store_jws`] for production verification.
pub fn decode_jws_payload(jws: &str) -> PurchaseResult<Value> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(PurchaseError::Verification("Malformed JWS".into()));
    }
    let bytes = base64_url_decode(parts[1])
        .map_err(|e| PurchaseError::Verification(format!("Invalid JWS payload: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| PurchaseError::Verification(format!("Invalid JWS JSON: {e}")))
}

/// Verify an App Store Server API / StoreKit 2 JWS (`x5c` certificate chain + Apple OIDs +
/// `signedDate` + ES256 signature via WebCrypto on `wasm32`) and return its JSON payload.
pub async fn verify_app_store_jws(
    verifier: &AppStoreJwsVerifier,
    jws: &str,
    now_epoch_ms: i64,
) -> PurchaseResult<Value> {
    verifier
        .verify(jws, now_epoch_ms)
        .await
        .map(Value::Object)
        .map_err(|e| PurchaseError::Verification(e.to_string()))
}

/// Receipt verifier adapter trait (App Store / Google Play / Runtime mock).
#[async_trait(?Send)]
pub trait PurchaseVerifierAdapter {
    async fn verify(&self, request: &PurchaseVerifyRequest) -> PurchaseResult<PurchaseVerifyResult>;
}

/// In-memory `PurchaseVerifierAdapter` for unit tests.
#[derive(Debug, Clone)]
pub struct RuntimePurchaseVerifier {
    pub always_valid: bool,
}

impl Default for RuntimePurchaseVerifier {
    fn default() -> Self {
        Self { always_valid: true }
    }
}

#[async_trait(?Send)]
impl PurchaseVerifierAdapter for RuntimePurchaseVerifier {
    async fn verify(&self, request: &PurchaseVerifyRequest) -> PurchaseResult<PurchaseVerifyResult> {
        Ok(PurchaseVerifyResult {
            valid: self.always_valid,
            transaction_id: request.transaction_id.clone(),
            product_id: request.product_id.clone(),
            expires_at_ms: None,
            auto_renewing: Some(request.kind == PurchaseKind::Subscription),
        })
    }
}

/// Route handler for `POST /purchase` verifying receipts and updating the database via `DatabaseAdapter`.
pub struct PurchaseHandler {
    verifier: Rc<dyn PurchaseVerifierAdapter>,
    database: Rc<dyn DatabaseAdapter>,
}

impl PurchaseHandler {
    pub fn new(verifier: Rc<dyn PurchaseVerifierAdapter>, database: Rc<dyn DatabaseAdapter>) -> Self {
        Self { verifier, database }
    }
}

#[async_trait(?Send)]
impl RouteHandler for PurchaseHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let body: PurchaseVerifyRequest = req.body_json()?;
        let uid = body
            .user_id
            .clone()
            .or_else(|| req.auth.uid.clone())
            .ok_or_else(|| FunctionsError::Http(HttpError::unauthorized("Unauthenticated")))?;

        let verified = self
            .verifier
            .verify(&body)
            .await
            .map_err(|e| FunctionsError::Http(HttpError::bad_request(e.to_string())))?;
        if !verified.valid {
            return Err(FunctionsError::Http(HttpError::forbidden(
                "Purchase verification failed.",
            )));
        }

        let mut record = DynamicMap::new();
        record.insert("productId".into(), json!(verified.product_id));
        record.insert("transactionId".into(), json!(verified.transaction_id));
        record.insert("valid".into(), json!(true));
        if let Some(exp) = verified.expires_at_ms {
            record.insert("expiresAt".into(), json!(exp));
        }

        match body.kind {
            PurchaseKind::Consumable => {
                let mut wallet = DynamicMap::new();
                wallet.insert(
                    "value".into(),
                    DatabaseIncrement::new(body.amount.unwrap_or(1.0)).to_value(),
                );
                self.database
                    .save_document(
                        &format!("purchase/wallet/{uid}"),
                        wallet,
                        DatabaseSaveOptions { merge: true },
                    )
                    .await?;
            }
            PurchaseKind::NonConsumable => {
                self.database
                    .save_document(
                        &format!("purchase/unlock/{uid}/{}", body.product_id),
                        record,
                        DatabaseSaveOptions { merge: true },
                    )
                    .await?;
            }
            PurchaseKind::Subscription => {
                self.database
                    .save_document(
                        &format!("purchase/subscription/{uid}/{}", body.product_id),
                        record,
                        DatabaseSaveOptions { merge: true },
                    )
                    .await?;
            }
        }

        Ok(WorkerResponse::ok_json(&json!({
            "success": true,
            "verified": verified,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_workers_auth::AuthContext;
    use masamune_workers_functions::RuntimeEnv;
    use masamune_workers_model::RuntimeDatabaseAdapter;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn purchase_handler_verifies_and_increments_wallet() {
        let db = Rc::new(RuntimeDatabaseAdapter::new());
        let verifier = Rc::new(RuntimePurchaseVerifier::default());
        let handler = PurchaseHandler::new(verifier, db.clone());

        let resp = handler
            .handle(
                WorkerRequest {
                    method: "POST".into(),
                    path: "/purchase".into(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&json!({
                        "platform": "ios",
                        "kind": "consumable",
                        "productId": "coins_100",
                        "transactionId": "tx-1",
                        "amount": 100.0
                    }))
                    .unwrap(),
                    auth: AuthContext {
                        uid: Some("u1".into()),
                        ..Default::default()
                    },
                    now_epoch_seconds: 1_700_000_000,
                },
                &RuntimeEnv::new(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let doc = db.get_document("purchase/wallet/u1").await.unwrap().unwrap();
        assert_eq!(doc.data["value"], json!(100));
    }
}
