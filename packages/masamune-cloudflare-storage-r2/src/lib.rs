//! Cloudflare R2 (`R2Bucket`) implementation of `StorageAdapter`.

pub const DEFAULT_R2_BUCKET_BINDING: &str = "R2_BUCKET";

#[cfg(target_arch = "wasm32")]
mod r2_impl {
    use std::collections::BTreeMap;

    use async_trait::async_trait;
    use masamune_cloudflare_storage::{
        StorageAdapter, StorageError, StorageObject, StoragePutOptions, StorageResult,
        normalize_storage_path,
    };
    use worker::{Bucket, HttpMetadata};

    /// Cloudflare R2-backed `StorageAdapter`.
    pub struct R2StorageAdapter {
        bucket: Bucket,
    }

    impl R2StorageAdapter {
        pub fn new(bucket: Bucket) -> Self {
            Self { bucket }
        }

        pub fn from_env(env: &worker::Env, binding: Option<&str>) -> StorageResult<Self> {
            let name = binding.unwrap_or(super::DEFAULT_R2_BUCKET_BINDING);
            let bucket = env
                .bucket(name)
                .map_err(|e| StorageError::Backend(format!("R2 bucket `{name}` missing: {e}")))?;
            Ok(Self { bucket })
        }
    }

    #[async_trait(?Send)]
    impl StorageAdapter for R2StorageAdapter {
        async fn get(&self, path: &str) -> StorageResult<Option<StorageObject>> {
            let key = normalize_storage_path(path)?;
            let Some(obj) = self
                .bucket
                .get(&key)
                .execute()
                .await
                .map_err(|e| StorageError::Backend(e.to_string()))?
            else {
                return Ok(None);
            };
            let content_type = obj.http_metadata().content_type;
            let custom_metadata: BTreeMap<String, String> = obj
                .custom_metadata()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let uploaded_iso = Some(obj.uploaded().to_string());
            let bytes = match obj.body() {
                Some(body) => body
                    .bytes()
                    .await
                    .map_err(|e| StorageError::Backend(e.to_string()))?,
                None => Vec::new(),
            };
            Ok(Some(StorageObject {
                path: key,
                bytes,
                content_type,
                custom_metadata,
                uploaded_iso,
            }))
        }

        async fn put(
            &self,
            path: &str,
            bytes: Vec<u8>,
            options: StoragePutOptions,
        ) -> StorageResult<()> {
            let key = normalize_storage_path(path)?;
            let mut builder = self.bucket.put(&key, bytes);
            if let Some(ct) = options.content_type {
                builder = builder.http_metadata(HttpMetadata {
                    content_type: Some(ct),
                    ..Default::default()
                });
            }
            if !options.custom_metadata.is_empty() {
                let meta: std::collections::HashMap<String, String> =
                    options.custom_metadata.into_iter().collect();
                builder = builder.custom_metadata(meta);
            }
            builder
                .execute()
                .await
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            Ok(())
        }

        async fn delete(&self, path: &str) -> StorageResult<()> {
            let key = normalize_storage_path(path)?;
            self.bucket
                .delete(&key)
                .await
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            Ok(())
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use r2_impl::R2StorageAdapter;
