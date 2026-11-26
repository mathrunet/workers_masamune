//! Cloudflare Workers KV document `DatabaseAdapter` and `KvVectorGeneration`
//! coordinator state for Masamune Cloudflare Workers.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use masamune_cloudflare_model::{
    DatabaseAdapter, DatabaseDocument, DatabaseIncrement, DatabaseQueryOptions,
    DatabaseQueryResult, DatabaseSaveOptions, DynamicMap, ModelError, ModelResult,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Generation tracker used by `KVVectorCoordinator` to avoid stale Vectorize upserts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvVectorGeneration {
    pub path: String,
    pub generation: u64,
    pub deleted: bool,
}

/// Abstract KV namespace backend (implemented by `RuntimeKvStore` on host and
/// `WorkerKvStore` on `wasm32`).
#[async_trait(?Send)]
pub trait KvNamespaceBackend {
    async fn get_text(&self, key: &str) -> ModelResult<Option<String>>;
    async fn put_text(&self, key: &str, value: &str) -> ModelResult<()>;
    async fn delete(&self, key: &str) -> ModelResult<()>;
    async fn list_keys(&self, prefix: &str) -> ModelResult<Vec<String>>;
}

/// In-memory KV backend for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeKvStore {
    entries: Arc<Mutex<BTreeMap<String, String>>>,
}

#[async_trait(?Send)]
impl KvNamespaceBackend for RuntimeKvStore {
    async fn get_text(&self, key: &str) -> ModelResult<Option<String>> {
        let guard = self
            .entries
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(guard.get(key).cloned())
    }

    async fn put_text(&self, key: &str, value: &str) -> ModelResult<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        guard.insert(key.to_string(), value.to_string());
        Ok(())
    }

    async fn delete(&self, key: &str) -> ModelResult<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        guard.remove(key);
        Ok(())
    }

    async fn list_keys(&self, prefix: &str) -> ModelResult<Vec<String>> {
        let guard = self
            .entries
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(guard
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

#[cfg(target_arch = "wasm32")]
pub struct WorkerKvStore {
    kv: worker::kv::KvStore,
}

#[cfg(target_arch = "wasm32")]
impl WorkerKvStore {
    pub fn new(kv: worker::kv::KvStore) -> Self {
        Self { kv }
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl KvNamespaceBackend for WorkerKvStore {
    async fn get_text(&self, key: &str) -> ModelResult<Option<String>> {
        self.kv
            .get(key)
            .text()
            .await
            .map_err(|e| ModelError::Database(e.to_string()))
    }

    async fn put_text(&self, key: &str, value: &str) -> ModelResult<()> {
        self.kv
            .put(key, value)
            .map_err(|e| ModelError::Database(e.to_string()))?
            .execute()
            .await
            .map_err(|e| ModelError::Database(e.to_string()))
    }

    async fn delete(&self, key: &str) -> ModelResult<()> {
        self.kv
            .delete(key)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))
    }

    async fn list_keys(&self, prefix: &str) -> ModelResult<Vec<String>> {
        let resp = self
            .kv
            .list()
            .prefix(prefix.to_string())
            .execute()
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(resp.keys.into_iter().map(|k| k.name).collect())
    }
}

/// KV-backed `DatabaseAdapter`.
pub struct KvDatabaseAdapter<B: KvNamespaceBackend> {
    backend: B,
    key_prefix: String,
}

impl<B: KvNamespaceBackend> KvDatabaseAdapter<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            key_prefix: "doc:".to_string(),
        }
    }

    fn key(&self, path: &str) -> String {
        format!("{}{}", self.key_prefix, path.trim_matches('/'))
    }
}

#[async_trait(?Send)]
impl<B: KvNamespaceBackend> DatabaseAdapter for KvDatabaseAdapter<B> {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>> {
        let Some(raw) = self.backend.get_text(&self.key(path)).await? else {
            return Ok(None);
        };
        let data: DynamicMap = serde_json::from_str(&raw)?;
        Ok(Some(DatabaseDocument {
            path: path.trim_matches('/').to_string(),
            data,
        }))
    }

    async fn save_document(
        &self,
        path: &str,
        data: DynamicMap,
        options: DatabaseSaveOptions,
    ) -> ModelResult<()> {
        let normalized = path.trim_matches('/');
        let mut target = if options.merge {
            self.get_document(normalized)
                .await?
                .map(|d| d.data)
                .unwrap_or_default()
        } else {
            DynamicMap::new()
        };
        for (k, v) in data {
            if let Some(inc) = DatabaseIncrement::from_value(&v) {
                let current = target.get(&k).and_then(|c| c.as_f64()).unwrap_or(0.0);
                target.insert(k, json!(current + inc.value));
            } else {
                target.insert(k, v);
            }
        }
        self.backend
            .put_text(&self.key(normalized), &serde_json::to_string(&target)?)
            .await
    }

    async fn delete_document(&self, path: &str) -> ModelResult<()> {
        self.backend.delete(&self.key(path)).await
    }

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult> {
        let prefix = format!("{}{}/", self.key_prefix, collection_path.trim_matches('/'));
        let keys = self.backend.list_keys(&prefix).await?;
        let mut docs = Vec::new();
        for key in keys {
            let rel = key.strip_prefix(&self.key_prefix).unwrap_or(&key);
            if let Some(cursor) = &options.cursor {
                if rel <= cursor.as_str() {
                    continue;
                }
            }
            if let Some(raw) = self.backend.get_text(&key).await? {
                let data: DynamicMap = serde_json::from_str(&raw)?;
                docs.push(DatabaseDocument {
                    path: rel.to_string(),
                    data,
                });
            }
        }
        let cursor = if let Some(limit) = options.limit {
            if docs.len() > limit {
                docs.truncate(limit);
                docs.last().map(|d| d.path.clone())
            } else {
                None
            }
        } else {
            None
        };
        Ok(DatabaseQueryResult { docs, cursor })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kv_database_adapter_crud() {
        let db = KvDatabaseAdapter::new(RuntimeKvStore::default());
        let mut data = DynamicMap::new();
        data.insert("title".into(), json!("hello"));
        db.save_document("post/p1", data, DatabaseSaveOptions::default())
            .await
            .unwrap();
        let doc = db.get_document("post/p1").await.unwrap().unwrap();
        assert_eq!(doc.data["title"], json!("hello"));
    }
}
