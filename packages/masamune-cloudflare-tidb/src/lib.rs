//! TiDB Serverless HTTP SQL client, `SchemaManifest` validation, safe row
//! decoding (preserving `BIGINT`/`DECIMAL` precision as strings and decoding
//! native `VECTOR(N)` as `ModelVectorValue`), and `TidbDatabaseAdapter`.

use std::rc::Rc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use masamune_cloudflare_functions::{HttpClient, HttpRequest};
use masamune_cloudflare_model::{
    DatabaseAdapter, DatabaseDocument, DatabaseIncrement, DatabaseQueryOptions,
    DatabaseQueryResult, DatabaseSaveOptions, DynamicMap, ModelError, ModelResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

const MAX_SAFE_JS_INTEGER: i64 = 9_007_199_254_740_991; // 2^53 - 1

#[derive(Debug, Error)]
pub enum TidbError {
    #[error("tidb configuration error: {0}")]
    Config(String),
    #[error("tidb sql error: {0}")]
    Sql(String),
    #[error("tidb transient error: {0}")]
    Transient(String),
}

pub type TidbResult<T> = Result<T, TidbError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaColumn {
    pub name: String,
    pub sql_type: String,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default)]
    pub vector_metric: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaIndex {
    pub name: String,
    pub columns: Vec<String>,
    #[serde(default)]
    pub unique: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaTable {
    pub database: String,
    pub table: String,
    pub columns: Vec<SchemaColumn>,
    pub primary_key: Vec<String>,
    #[serde(default)]
    pub vector_fields: Vec<String>,
    #[serde(default)]
    pub indexes: Vec<SchemaIndex>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaManifest {
    pub version: String,
    pub tables: Vec<SchemaTable>,
    #[serde(default)]
    pub source_hash: Option<String>,
}

/// Validate and backtick-quote a TiDB SQL identifier.
pub fn quote_tidb_identifier(value: &str) -> TidbResult<String> {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return Err(TidbError::Sql("Invalid SQL identifier.".into()));
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return Err(TidbError::Sql("Invalid SQL identifier.".into()));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err(TidbError::Sql("Invalid SQL identifier.".into()));
    }
    Ok(format!("`{value}`"))
}

/// Decode a raw TiDB row according to `SchemaTable`, preserving `DECIMAL` and
/// out-of-range `BIGINT` values as strings, and decoding `VECTOR(N)` columns
/// into `ModelVectorValue` JSON objects.
pub fn decode_direct_row(row: &DynamicMap, schema: &SchemaTable) -> TidbResult<DynamicMap> {
    let mut out = DynamicMap::new();
    for col in &schema.columns {
        let Some(raw) = row.get(&col.name) else {
            continue;
        };
        if raw.is_null() {
            out.insert(col.name.clone(), Value::Null);
            continue;
        }
        let sql_upper = col.sql_type.to_ascii_uppercase();
        let decoded = if sql_upper == "BOOL" || sql_upper == "BOOLEAN" || sql_upper == "TINYINT(1)"
        {
            match raw {
                Value::Bool(b) => Value::Bool(*b),
                Value::Number(n) if n.as_i64() == Some(1) => Value::Bool(true),
                Value::Number(n) if n.as_i64() == Some(0) => Value::Bool(false),
                Value::String(s) if s == "1" => Value::Bool(true),
                Value::String(s) if s == "0" => Value::Bool(false),
                _ => return Err(TidbError::Sql("Invalid boolean value.".into())),
            }
        } else if sql_upper.starts_with("BIGINT")
            || sql_upper.starts_with("INT")
            || sql_upper.starts_with("SMALLINT")
            || sql_upper.starts_with("MEDIUMINT")
        {
            let as_str = match raw {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => raw.to_string(),
            };
            if let Ok(i) = as_str.parse::<i64>() {
                if (-MAX_SAFE_JS_INTEGER..=MAX_SAFE_JS_INTEGER).contains(&i) {
                    json!(i)
                } else {
                    Value::String(as_str)
                }
            } else {
                Value::String(as_str)
            }
        } else if sql_upper.starts_with("DECIMAL") || sql_upper.starts_with("NUMERIC") {
            match raw {
                Value::String(s) => Value::String(s.clone()),
                other => Value::String(other.to_string()),
            }
        } else if sql_upper.starts_with("VECTOR(") {
            let vec_val: Value = match raw {
                Value::String(s) => serde_json::from_str(s)
                    .map_err(|_| TidbError::Sql("Invalid stored vector.".into()))?,
                other => other.clone(),
            };
            let metric = col.vector_metric.as_deref().unwrap_or("cosine");
            json!({
                "@type": "ModelVectorValue",
                "@source": "server",
                "@vector": vec_val,
                "@measure": metric,
            })
        } else {
            raw.clone()
        };
        out.insert(col.name.clone(), decoded);
    }
    Ok(out)
}

/// TiDB Cloud Serverless HTTPS SQL client.
pub struct TidbDirectClient {
    host: String,
    username: String,
    password: String,
    manifest: SchemaManifest,
    http: Rc<dyn HttpClient>,
}

impl TidbDirectClient {
    pub fn new(
        host: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        manifest: SchemaManifest,
        http: Rc<dyn HttpClient>,
    ) -> TidbResult<Self> {
        let host = host.into();
        let username = username.into();
        let password = password.into();
        if manifest.version != "1" {
            return Err(TidbError::Config("Invalid schema manifest.".into()));
        }
        if host.is_empty() || username.is_empty() || password.is_empty() {
            return Err(TidbError::Config("Missing TiDB direct credentials.".into()));
        }
        Ok(Self {
            host,
            username,
            password,
            manifest,
            http,
        })
    }

    pub fn table(&self, database: &str, table: &str) -> TidbResult<&SchemaTable> {
        let mut iter = self
            .manifest
            .tables
            .iter()
            .filter(|t| t.database == database && t.table == table);
        let found = iter
            .next()
            .ok_or_else(|| TidbError::Sql("Table is not present in schema manifest.".into()))?;
        if iter.next().is_some() {
            return Err(TidbError::Sql("Ambiguous table in schema manifest.".into()));
        }
        quote_tidb_identifier(&found.database)?;
        quote_tidb_identifier(&found.table)?;
        Ok(found)
    }

    pub async fn execute(&self, database: &str, sql: &str) -> TidbResult<Vec<DynamicMap>> {
        if !self.manifest.tables.iter().any(|t| t.database == database) {
            return Err(TidbError::Sql("Database is not present in schema manifest.".into()));
        }
        let endpoint = format!("https://http-{}/v1beta/sql", self.host.trim_start_matches("https://"));
        let basic = STANDARD.encode(format!("{}:{}", self.username, self.password));
        let req = HttpRequest::post(endpoint, Vec::new())
            .with_header("Authorization", format!("Basic {basic}"))
            .with_header("TiDB-Database", database)
            .with_json(&json!({ "query": sql }))
            .map_err(|e| TidbError::Sql(e.to_string()))?;

        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| TidbError::Transient(e.to_string()))?;
        if resp.status == 429 || resp.status >= 500 {
            return Err(TidbError::Transient(format!("TiDB HTTP {}", resp.status)));
        }
        if !resp.is_success() {
            return Err(TidbError::Sql(format!("TiDB HTTP {}", resp.status)));
        }
        let body: Value = resp.json().map_err(|e| TidbError::Sql(e.to_string()))?;
        let types = body
            .get("types")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let col_names: Vec<String> = types
            .iter()
            .map(|c| c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string())
            .collect();
        let mut out = Vec::new();
        if let Some(rows) = body.get("rows").and_then(|v| v.as_array()) {
            for r in rows {
                let mut map = DynamicMap::new();
                if let Some(vals) = r.as_array() {
                    for (idx, v) in vals.iter().enumerate() {
                        if let Some(name) = col_names.get(idx) {
                            map.insert(name.clone(), v.clone());
                        }
                    }
                }
                out.push(map);
            }
        }
        Ok(out)
    }
}

/// `DatabaseAdapter` wrapper backed by `TidbDirectClient`.
pub struct TidbDatabaseAdapter {
    client: Rc<TidbDirectClient>,
    database: String,
    table_name: String,
}

impl TidbDatabaseAdapter {
    pub fn new(
        client: Rc<TidbDirectClient>,
        database: impl Into<String>,
        table_name: impl Into<String>,
    ) -> Self {
        Self {
            client,
            database: database.into(),
            table_name: table_name.into(),
        }
    }
}

#[async_trait(?Send)]
impl DatabaseAdapter for TidbDatabaseAdapter {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>> {
        let tbl = quote_tidb_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let escaped = path.trim_matches('/').replace('\'', "''");
        let sql = format!("SELECT path, data FROM {tbl} WHERE path = '{escaped}' LIMIT 1");
        let rows = self
            .client
            .execute(&self.database, &sql)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let raw = row.get("data").and_then(|v| v.as_str()).unwrap_or("{}");
        let data: DynamicMap = serde_json::from_str(raw)?;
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
        let tbl = quote_tidb_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let p_esc = normalized.replace('\'', "''");
        let d_esc = serde_json::to_string(&target)?.replace('\'', "''");
        let sql = format!(
            "INSERT INTO {tbl} (path, data) VALUES ('{p_esc}', '{d_esc}') ON DUPLICATE KEY UPDATE data = VALUES(data)"
        );
        self.client
            .execute(&self.database, &sql)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(())
    }

    async fn delete_document(&self, path: &str) -> ModelResult<()> {
        let tbl = quote_tidb_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let p_esc = path.trim_matches('/').replace('\'', "''");
        let sql = format!("DELETE FROM {tbl} WHERE path = '{p_esc}'");
        self.client
            .execute(&self.database, &sql)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(())
    }

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult> {
        let tbl = quote_tidb_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let prefix = collection_path.trim_matches('/').replace('\'', "''");
        let sql = format!("SELECT path, data FROM {tbl} WHERE path LIKE '{prefix}/%' ORDER BY path ASC");
        let rows = self
            .client
            .execute(&self.database, &sql)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let mut docs = Vec::new();
        for row in rows {
            if let Some(p) = row.get("path").and_then(|v| v.as_str()) {
                let raw = row.get("data").and_then(|v| v.as_str()).unwrap_or("{}");
                let data: DynamicMap = serde_json::from_str(raw)?;
                docs.push(DatabaseDocument {
                    path: p.to_string(),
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

    #[test]
    fn decode_direct_row_preserves_bigint_decimal_and_vector() {
        let schema = SchemaTable {
            database: "app".into(),
            table: "items".into(),
            columns: vec![
                SchemaColumn {
                    name: "big_id".into(),
                    sql_type: "BIGINT".into(),
                    nullable: false,
                    vector_metric: None,
                },
                SchemaColumn {
                    name: "price".into(),
                    sql_type: "DECIMAL(18,4)".into(),
                    nullable: false,
                    vector_metric: None,
                },
                SchemaColumn {
                    name: "embedding".into(),
                    sql_type: "VECTOR(3)".into(),
                    nullable: true,
                    vector_metric: Some("cosine".into()),
                },
            ],
            primary_key: vec!["big_id".into()],
            vector_fields: vec!["embedding".into()],
            indexes: vec![],
        };
        let mut raw = DynamicMap::new();
        raw.insert("big_id".into(), json!("9223372036854775807"));
        raw.insert("price".into(), json!("1234.5600"));
        raw.insert("embedding".into(), json!("[0.1, 0.2, 0.3]"));

        let decoded = decode_direct_row(&raw, &schema).unwrap();
        assert_eq!(decoded["big_id"], json!("9223372036854775807"));
        assert_eq!(decoded["price"], json!("1234.5600"));
        assert_eq!(decoded["embedding"]["@type"], json!("ModelVectorValue"));
        assert_eq!(decoded["embedding"]["@measure"], json!("cosine"));
    }
}
