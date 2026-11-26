//! Cloudflare D1 `DatabaseAdapter`, Sessions API bookmark tracking, 100-statement
//! atomic batch chunking, and vector outbox record definitions.

use masamune_cloudflare_model::{DatabaseDocument, DynamicMap, ModelError, ModelResult};
use serde::{Deserialize, Serialize};

/// Maximum number of statements per atomic D1 batch.
pub const D1_MAX_BATCH_SIZE: usize = 100;

/// Session bookmark header exchanged between client and Worker for D1 Sessions API.
pub const D1_SESSION_BOOKMARK_HEADER: &str = "x-masamune-d1-bookmark";

/// Outbox entry queued by D1 triggers for asynchronous Vectorize synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct D1VectorOutboxEntry {
    pub id: i64,
    pub path: String,
    pub operation: String,
    pub payload_json: String,
}

/// Split a slice of items into D1-safe atomic batch chunks (max 100).
pub fn chunk_d1_batch<T>(items: &[T]) -> impl Iterator<Item = &[T]> {
    items.chunks(D1_MAX_BATCH_SIZE)
}

/// D1 SQL statement specification for portable batch execution.
#[derive(Debug, Clone, PartialEq)]
pub struct D1StatementSpec {
    pub sql: String,
    pub params: Vec<serde_json::Value>,
}

/// Build an upsert SQL statement for the Masamune D1 document table.
pub fn build_d1_upsert(table: &str, doc: &DatabaseDocument) -> ModelResult<D1StatementSpec> {
    if table.is_empty() || !table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(ModelError::Database(format!("Invalid D1 table name: {table}")));
    }
    Ok(D1StatementSpec {
        sql: format!(
            "INSERT INTO \"{table}\" (path, data) VALUES (?1, ?2) ON CONFLICT(path) DO UPDATE SET data = excluded.data"
        ),
        params: vec![
            serde_json::Value::String(doc.path.trim_matches('/').to_string()),
            serde_json::Value::String(serde_json::to_string(&doc.data)?),
        ],
    })
}

/// Build a delete SQL statement for the Masamune D1 document table.
pub fn build_d1_delete(table: &str, path: &str) -> ModelResult<D1StatementSpec> {
    if table.is_empty() || !table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(ModelError::Database(format!("Invalid D1 table name: {table}")));
    }
    Ok(D1StatementSpec {
        sql: format!("DELETE FROM \"{table}\" WHERE path = ?1"),
        params: vec![serde_json::Value::String(path.trim_matches('/').to_string())],
    })
}

/// Result of a D1 session query including the updated bookmark.
#[derive(Debug, Clone)]
pub struct D1SessionResult<T> {
    pub value: T,
    pub bookmark: Option<String>,
}

/// Cloudflare D1 binding wrapper using `D1Database::with_session_constraint` on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub struct WorkerD1SessionClient {
    db: worker::D1Database,
    table_name: String,
}

#[cfg(target_arch = "wasm32")]
impl WorkerD1SessionClient {
    pub fn new(db: worker::D1Database) -> Self {
        Self {
            db,
            table_name: "_masamune_documents".to_string(),
        }
    }

    pub fn with_table_name(mut self, table: impl Into<String>) -> Self {
        self.table_name = table.into();
        self
    }

    pub async fn get_document_with_session(
        &self,
        path: &str,
        bookmark: Option<&str>,
    ) -> ModelResult<D1SessionResult<Option<DatabaseDocument>>> {
        let session = match bookmark.filter(|s| !s.is_empty()) {
            Some(bm) => self
                .db
                .with_session(Some(bm))
                .map_err(|e| ModelError::Database(e.to_string()))?,
            None => self
                .db
                .with_session_constraint(worker::D1SessionConstraint::FirstUnconstrained)
                .map_err(|e| ModelError::Database(e.to_string()))?,
        };
        let normalized = path.trim_matches('/').to_string();
        let stmt = session
            .prepare(&format!(
                "SELECT data FROM \"{}\" WHERE path = ?1 LIMIT 1",
                self.table_name
            ))
            .bind(&[normalized.clone().into()])
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let row: Option<serde_json::Value> = stmt
            .first(Some("data"))
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let next_bookmark = session.get_bookmark().ok().flatten();
        let doc = match row.and_then(|v| v.as_str().map(String::from)) {
            Some(raw) => {
                let data: DynamicMap = serde_json::from_str(&raw)?;
                Some(DatabaseDocument {
                    path: normalized,
                    data,
                })
            }
            None => None,
        };
        Ok(D1SessionResult {
            value: doc,
            bookmark: next_bookmark,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn d1_batch_chunking_and_upsert_sql() {
        let items: Vec<usize> = (0..250).collect();
        let chunks: Vec<usize> = chunk_d1_batch(&items).map(|c| c.len()).collect();
        assert_eq!(chunks, vec![100, 100, 50]);

        let mut data = DynamicMap::new();
        data.insert("name".into(), json!("alice"));
        let stmt = build_d1_upsert(
            "_masamune_documents",
            &DatabaseDocument {
                path: "user/u1".into(),
                data,
            },
        )
        .unwrap();
        assert!(stmt.sql.contains("ON CONFLICT(path) DO UPDATE"));
    }
}
