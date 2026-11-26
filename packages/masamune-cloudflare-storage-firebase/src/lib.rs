//! Google Cloud Storage / Firebase Storage JSON REST implementation of `StorageAdapter`.

use std::collections::BTreeMap;
use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    GoogleServiceAccount, HttpClient, HttpRequest, JwtSigner, issue_google_access_token,
};
use masamune_cloudflare_storage::{
    StorageAdapter, StorageError, StorageObject, StoragePutOptions, StorageResult,
    normalize_storage_path,
};

pub const GCS_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";

/// Firebase Storage (GCS JSON API v1) `StorageAdapter`.
pub struct FirebaseStorageAdapter {
    bucket: String,
    service_account: GoogleServiceAccount,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
    now_epoch_ms: Rc<dyn Fn() -> i64>,
}

impl FirebaseStorageAdapter {
    pub fn new(
        bucket: impl Into<String>,
        service_account: GoogleServiceAccount,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
        now_epoch_ms: Rc<dyn Fn() -> i64>,
    ) -> Self {
        Self {
            bucket: bucket.into(),
            service_account,
            http,
            signer,
            now_epoch_ms,
        }
    }

    async fn bearer(&self) -> StorageResult<String> {
        let tok = issue_google_access_token(
            self.http.as_ref(),
            self.signer.as_ref(),
            &self.service_account,
            &[GCS_SCOPE],
            None,
            (self.now_epoch_ms)(),
        )
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(tok.access_token)
    }
}

fn encode_object_name(path: &str) -> String {
    url::form_urlencoded::byte_serialize(path.as_bytes()).collect()
}

#[async_trait(?Send)]
impl StorageAdapter for FirebaseStorageAdapter {
    async fn get(&self, path: &str) -> StorageResult<Option<StorageObject>> {
        let key = normalize_storage_path(path)?;
        let token = self.bearer().await?;
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}?alt=media",
            encode_object_name(&self.bucket),
            encode_object_name(&key)
        );
        let req = HttpRequest::get(url).with_header("Authorization", format!("Bearer {token}"));
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !resp.is_success() {
            return Err(StorageError::Backend(format!(
                "GCS get failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        let content_type = resp.header("content-type").map(String::from);
        Ok(Some(StorageObject {
            path: key,
            bytes: resp.body,
            content_type,
            custom_metadata: BTreeMap::new(),
            uploaded_iso: None,
        }))
    }

    async fn put(
        &self,
        path: &str,
        bytes: Vec<u8>,
        options: StoragePutOptions,
    ) -> StorageResult<()> {
        let key = normalize_storage_path(path)?;
        let token = self.bearer().await?;
        let url = format!(
            "https://storage.googleapis.com/upload/storage/v1/b/{}/o?uploadType=media&name={}",
            encode_object_name(&self.bucket),
            encode_object_name(&key)
        );
        let ct = options
            .content_type
            .unwrap_or_else(|| "application/octet-stream".into());
        let req = HttpRequest::post(url, bytes)
            .with_header("Authorization", format!("Bearer {token}"))
            .with_header("Content-Type", ct);
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if !resp.is_success() {
            return Err(StorageError::Backend(format!(
                "GCS put failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        Ok(())
    }

    async fn delete(&self, path: &str) -> StorageResult<()> {
        let key = normalize_storage_path(path)?;
        let token = self.bearer().await?;
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}",
            encode_object_name(&self.bucket),
            encode_object_name(&key)
        );
        let req = HttpRequest::delete(url).with_header("Authorization", format!("Bearer {token}"));
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status == 404 || resp.is_success() {
            return Ok(());
        }
        Err(StorageError::Backend(format!(
            "GCS delete failed: {} {}",
            resp.status,
            resp.text()
        )))
    }
}
