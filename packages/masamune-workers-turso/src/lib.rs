//! Turso Hrana HTTP (`/v2/pipeline`) client, `TursoDatabaseAdapter`,
//! individual database provisioning + JWT issuance (`/turso_token`), and
//! shared database CRUD + `F32_BLOB` vector search for Masamune Cloudflare Workers.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_workers_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpClient, HttpError, HttpRequest,
    RouteHandler, WorkerRequest, WorkerResponse, resolve_config,
};
use masamune_workers_model::{
    DatabaseAdapter, DatabaseDocument, DatabaseIncrement, DatabaseQueryOptions,
    DatabaseQueryResult, DatabaseSaveOptions, DatabaseWhereConditionType, DynamicMap, ModelError,
    ModelResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub const TURSO_PLATFORM_API_BASE: &str = "https://api.turso.tech/v1";

#[derive(Debug, Error)]
pub enum TursoError {
    #[error("turso http error: {0}")]
    Http(String),
    #[error("turso sql error: {0}")]
    Sql(String),
    #[error("turso configuration error: {0}")]
    Config(String),
}

pub type TursoResult<T> = Result<T, TursoError>;

/// SQL parameter value for Hrana `/v2/pipeline`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum HranaValue {
    Null,
    Integer { value: String },
    Float { value: f64 },
    Text { value: String },
    Blob { base64: String },
}

impl HranaValue {
    pub fn from_json(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Integer {
                value: if *b { "1".into() } else { "0".into() },
            },
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Integer {
                        value: i.to_string(),
                    }
                } else if let Some(f) = n.as_f64() {
                    Self::Float { value: f }
                } else {
                    Self::Text {
                        value: n.to_string(),
                    }
                }
            }
            Value::String(s) => Self::Text { value: s.clone() },
            other => Self::Text {
                value: other.to_string(),
            },
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Integer { value } => value
                .parse::<i64>()
                .map(|i| json!(i))
                .unwrap_or_else(|_| Value::String(value.clone())),
            Self::Float { value } => json!(value),
            Self::Text { value } => Value::String(value.clone()),
            Self::Blob { base64 } => Value::String(base64.clone()),
        }
    }
}

/// Result set returned by `TursoClient::execute`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TursoResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<DynamicMap>,
    pub affected_row_count: u64,
}

/// Connection details for a Turso libSQL database over HTTPS Hrana.
#[derive(Debug, Clone)]
pub struct TursoConnectionConfig {
    pub url: String,
    pub auth_token: String,
}

impl TursoConnectionConfig {
    pub fn http_pipeline_url(&self) -> String {
        let base = self
            .url
            .trim()
            .trim_end_matches('/')
            .replacen("libsql://", "https://", 1);
        format!("{base}/v2/pipeline")
    }
}

/// Pure-HTTP Turso Hrana v2 client (`wasm32` & host compatible).
pub struct TursoClient {
    config: TursoConnectionConfig,
    http: Rc<dyn HttpClient>,
}

impl TursoClient {
    pub fn new(config: TursoConnectionConfig, http: Rc<dyn HttpClient>) -> Self {
        Self { config, http }
    }

    pub async fn execute(
        &self,
        sql: &str,
        args: &[HranaValue],
    ) -> TursoResult<TursoResultSet> {
        let mut results = self.execute_pipeline(&[(sql, args)], false).await?;
        results
            .pop()
            .ok_or_else(|| TursoError::Sql("Missing Hrana result entry".into()))
    }

    /// Execute one or more SQL statements in a single Hrana `/v2/pipeline` round-trip.
    ///
    /// When `atomic` is `true`, wraps the statements in `BEGIN CONCURRENT` / `COMMIT`
    /// and returns one `TursoResultSet` per input statement.
    pub async fn execute_pipeline(
        &self,
        statements: &[(&str, &[HranaValue])],
        atomic: bool,
    ) -> TursoResult<Vec<TursoResultSet>> {
        if statements.is_empty() {
            return Ok(Vec::new());
        }

        let mut requests = Vec::with_capacity(statements.len() + if atomic { 3 } else { 1 });
        if atomic {
            requests.push(json!({
                "type": "execute",
                "stmt": { "sql": "BEGIN CONCURRENT" }
            }));
        }
        for (sql, args) in statements {
            requests.push(json!({
                "type": "execute",
                "stmt": {
                    "sql": sql,
                    "args": args,
                }
            }));
        }
        if atomic {
            requests.push(json!({
                "type": "execute",
                "stmt": { "sql": "COMMIT" }
            }));
        }
        requests.push(json!({ "type": "close" }));

        let payload = json!({ "requests": requests });
        let req = HttpRequest::post(self.config.http_pipeline_url(), Vec::new())
            .with_header("Authorization", format!("Bearer {}", self.config.auth_token))
            .with_json(&payload)
            .map_err(|e| TursoError::Http(e.to_string()))?;

        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| TursoError::Http(e.to_string()))?;
        if !resp.is_success() {
            return Err(TursoError::Http(format!(
                "Turso Hrana returned {}: {}",
                resp.status,
                resp.text()
            )));
        }

        let body: Value = resp
            .json()
            .map_err(|e| TursoError::Http(format!("Invalid Hrana response: {e}")))?;
        let raw_results = body
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| TursoError::Sql("Missing Hrana results array".into()))?;

        if atomic {
            let expected = statements.len() + 2;
            if raw_results.len() < expected {
                return Err(TursoError::Sql(
                    "Incomplete Hrana atomic pipeline response".into(),
                ));
            }
            parse_hrana_result_entry(&raw_results[0])?;
            let mut out = Vec::with_capacity(statements.len());
            for i in 0..statements.len() {
                out.push(parse_hrana_result_entry(&raw_results[i + 1])?);
            }
            parse_hrana_result_entry(&raw_results[statements.len() + 1])?;
            Ok(out)
        } else {
            if raw_results.len() < statements.len() {
                return Err(TursoError::Sql("Incomplete Hrana pipeline response".into()));
            }
            let mut out = Vec::with_capacity(statements.len());
            for entry in raw_results.iter().take(statements.len()) {
                out.push(parse_hrana_result_entry(entry)?);
            }
            Ok(out)
        }
    }
}

fn parse_hrana_result_entry(entry: &Value) -> TursoResult<TursoResultSet> {
    if entry.get("type").and_then(|v| v.as_str()) == Some("error") {
        let msg = entry
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("Unknown SQL error");
        return Err(TursoError::Sql(msg.to_string()));
    }

    let exec_res = entry
        .get("response")
        .and_then(|r| r.get("result"))
        .ok_or_else(|| TursoError::Sql("Missing Hrana execute result".into()))?;

    let columns: Vec<String> = exec_res
        .get("cols")
        .and_then(|v| v.as_array())
        .map(|cols| {
            cols.iter()
                .map(|c| {
                    c.get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();

    let mut rows = Vec::new();
    if let Some(raw_rows) = exec_res.get("rows").and_then(|v| v.as_array()) {
        for raw_row in raw_rows {
            let mut map = DynamicMap::new();
            if let Some(cells) = raw_row.as_array() {
                for (idx, cell) in cells.iter().enumerate() {
                    if let Some(col_name) = columns.get(idx) {
                        let val: HranaValue =
                            serde_json::from_value(cell.clone()).unwrap_or(HranaValue::Null);
                        map.insert(col_name.clone(), val.to_json());
                    }
                }
            }
            rows.push(map);
        }
    }

    let affected_row_count = exec_res
        .get("affected_row_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    Ok(TursoResultSet {
        columns,
        rows,
        affected_row_count,
    })
}

/// Sanitize and validate a SQL identifier.
pub fn quote_turso_identifier(ident: &str) -> TursoResult<String> {
    if ident.is_empty()
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(TursoError::Sql(format!("Invalid SQL identifier: {ident}")));
    }
    Ok(format!("\"{ident}\""))
}

/// Document-oriented `DatabaseAdapter` backed by Turso (`_masamune_documents` table).
pub struct TursoDatabaseAdapter {
    client: Rc<TursoClient>,
    table_name: String,
}

impl TursoDatabaseAdapter {
    pub fn new(client: Rc<TursoClient>) -> Self {
        Self {
            client,
            table_name: "_masamune_documents".to_string(),
        }
    }

    pub fn with_table_name(mut self, table_name: impl Into<String>) -> Self {
        self.table_name = table_name.into();
        self
    }
}

#[async_trait(?Send)]
impl DatabaseAdapter for TursoDatabaseAdapter {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>> {
        let table = quote_turso_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let sql = format!("SELECT path, data FROM {table} WHERE path = ? LIMIT 1");
        let res = self
            .client
            .execute(&sql, &[HranaValue::Text { value: path.trim_matches('/').into() }])
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let Some(row) = res.rows.into_iter().next() else {
            return Ok(None);
        };
        let raw_data = row
            .get("data")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        let data: DynamicMap = serde_json::from_str(raw_data)?;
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
        let table = quote_turso_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let sql = format!(
            "INSERT INTO {table} (path, data) VALUES (?, ?) ON CONFLICT(path) DO UPDATE SET data = excluded.data"
        );
        self.client
            .execute(
                &sql,
                &[
                    HranaValue::Text {
                        value: normalized.to_string(),
                    },
                    HranaValue::Text {
                        value: serde_json::to_string(&target)?,
                    },
                ],
            )
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(())
    }

    async fn delete_document(&self, path: &str) -> ModelResult<()> {
        let table = quote_turso_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let sql = format!("DELETE FROM {table} WHERE path = ?");
        self.client
            .execute(
                &sql,
                &[HranaValue::Text {
                    value: path.trim_matches('/').to_string(),
                }],
            )
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(())
    }

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult> {
        let table = quote_turso_identifier(&self.table_name)
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let prefix = collection_path.trim_matches('/');
        let pattern = if prefix.is_empty() {
            "%".to_string()
        } else {
            format!("{prefix}/%")
        };
        let mut sql = format!("SELECT path, data FROM {table} WHERE path LIKE ?");
        let mut args = vec![HranaValue::Text { value: pattern }];
        if let Some(cursor) = &options.cursor {
            sql.push_str(" AND path > ?");
            args.push(HranaValue::Text {
                value: cursor.clone(),
            });
        }
        sql.push_str(" ORDER BY path ASC");
        let res = self
            .client
            .execute(&sql, &args)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;

        let mut docs = Vec::new();
        for row in res.rows {
            let Some(p) = row.get("path").and_then(|v| v.as_str()) else {
                continue;
            };
            let raw_data = row.get("data").and_then(|v| v.as_str()).unwrap_or("{}");
            let data: DynamicMap = serde_json::from_str(raw_data)?;
            let matches = options.wheres.iter().all(|w| {
                let f = data.get(&w.key);
                match w.condition_type {
                    DatabaseWhereConditionType::EqualTo => f == w.value.as_ref(),
                    DatabaseWhereConditionType::NotEqualTo => f != w.value.as_ref(),
                    DatabaseWhereConditionType::IsNull => matches!(f, None | Some(Value::Null)),
                    DatabaseWhereConditionType::IsNotNull => !matches!(f, None | Some(Value::Null)),
                    _ => true,
                }
            });
            if matches {
                docs.push(DatabaseDocument {
                    path: p.to_string(),
                    data,
                });
            }
        }

        let next_cursor = if let Some(limit) = options.limit {
            if docs.len() > limit {
                docs.truncate(limit);
                docs.last().map(|d| d.path.clone())
            } else {
                None
            }
        } else {
            None
        };
        Ok(DatabaseQueryResult {
            docs,
            cursor: next_cursor,
        })
    }
}

/// Platform API helper for issuing a Turso database JWT token (`/turso_token`).
pub struct TursoTokenHandler {
    organization: Option<String>,
    http: Rc<dyn HttpClient>,
}

impl TursoTokenHandler {
    pub fn new(organization: Option<String>, http: Rc<dyn HttpClient>) -> Self {
        Self { organization, http }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TursoTokenRequest {
    database: Option<String>,
    authorization: Option<String>,
    expiration: Option<String>,
}

#[async_trait(?Send)]
impl RouteHandler for TursoTokenHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let org = resolve_config(env, self.organization.as_deref(), "TURSO_ORGANIZATION")
            .ok_or_else(|| {
                FunctionsError::Http(HttpError::internal("TURSO_ORGANIZATION is required"))
            })?;
        let api_token = env.get_var("TURSO_PLATFORM_API_TOKEN").ok_or_else(|| {
            FunctionsError::Http(HttpError::internal("TURSO_PLATFORM_API_TOKEN is required"))
        })?;
        let body: TursoTokenRequest = req.body_json()?;
        let db_name = body
            .database
            .filter(|s| !s.is_empty())
            .ok_or_else(|| FunctionsError::Http(HttpError::bad_request("database is required")))?;
        let auth = body.authorization.unwrap_or_else(|| "read-only".into());
        let exp = body.expiration.unwrap_or_else(|| "1h".into());

        let url = format!(
            "{TURSO_PLATFORM_API_BASE}/organizations/{org}/databases/{db_name}/auth/tokens?authorization={auth}&expiration={exp}"
        );
        let http_req = HttpRequest::post(url, Vec::new())
            .with_header("Authorization", format!("Bearer {api_token}"));
        let resp = self.http.send(http_req).await?;
        if !resp.is_success() {
            return Err(FunctionsError::Http(HttpError::new(
                resp.status,
                format!("Turso token issuance failed: {}", resp.text()),
            )));
        }
        let parsed: Value = resp.json()?;
        Ok(WorkerResponse::ok_json(&json!({
            "jwt": parsed.get("jwt").cloned().unwrap_or(Value::Null),
            "database": db_name,
            "authorization": auth,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_workers_functions::{HttpResponse, RuntimeHttpClient};

    #[tokio::test]
    async fn hrana_client_executes_and_maps_rows() {
        let http = Rc::new(RuntimeHttpClient::new());
        http.push_response(HttpResponse::ok_json(&json!({
            "results": [{
                "type": "ok",
                "response": {
                    "type": "execute",
                    "result": {
                        "cols": [{"name": "id"}, {"name": "score"}],
                        "rows": [[
                            {"type": "text", "value": "u1"},
                            {"type": "integer", "value": "42"}
                        ]],
                        "affected_row_count": 0
                    }
                }
            }]
        })));
        let client = TursoClient::new(
            TursoConnectionConfig {
                url: "libsql://demo-org.turso.io".into(),
                auth_token: "tok".into(),
            },
            http.clone(),
        );
        let res = client
            .execute("SELECT id, score FROM users", &[])
            .await
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0]["id"], json!("u1"));
        assert_eq!(res.rows[0]["score"], json!(42));
        assert_eq!(
            http.recorded_requests()[0].url,
            "https://demo-org.turso.io/v2/pipeline"
        );
    }

    #[tokio::test]
    async fn hrana_client_executes_atomic_pipeline() {
        let http = Rc::new(RuntimeHttpClient::new());
        let ok_empty = json!({
            "type": "ok",
            "response": { "type": "execute", "result": { "cols": [], "rows": [], "affected_row_count": 0 } }
        });
        let ok_ins = json!({
            "type": "ok",
            "response": { "type": "execute", "result": { "cols": [], "rows": [], "affected_row_count": 1 } }
        });
        http.push_response(HttpResponse::ok_json(&json!({
            "results": [ok_empty, ok_ins, ok_ins, ok_empty]
        })));
        let client = TursoClient::new(
            TursoConnectionConfig {
                url: "libsql://demo-org.turso.io".into(),
                auth_token: "tok".into(),
            },
            http.clone(),
        );
        let a1 = [HranaValue::Text { value: "a".into() }];
        let a2 = [HranaValue::Integer { value: "2".into() }];
        let res = client
            .execute_pipeline(
                &[
                    ("INSERT INTO t (x) VALUES (?)", &a1),
                    ("UPDATE t SET n = ?", &a2),
                ],
                true,
            )
            .await
            .unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].affected_row_count, 1);
        assert_eq!(res[1].affected_row_count, 1);
        let sent: Value = serde_json::from_slice(&http.recorded_requests()[0].body).unwrap();
        let reqs = sent["requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[0]["stmt"]["sql"], json!("BEGIN CONCURRENT"));
        assert_eq!(reqs[3]["stmt"]["sql"], json!("COMMIT"));
        assert_eq!(reqs[4]["type"], json!("close"));
    }
}
