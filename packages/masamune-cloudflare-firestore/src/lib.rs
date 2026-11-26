//! Firestore REST API v1 client, `DynamicMap` <-> Firestore `Value` encoding,
//! and `FirestoreDatabaseAdapter` for Masamune Cloudflare Workers.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    GoogleServiceAccount, HttpClient, HttpRequest, JwtSigner, issue_google_access_token,
};
use masamune_cloudflare_model::{
    DatabaseAdapter, DatabaseDocument, DatabaseIncrement, DatabaseQueryOptions,
    DatabaseQueryResult, DatabaseSaveOptions, DatabaseWhereConditionType, DynamicMap, ModelError,
    ModelResult,
};
use serde_json::{Map, Value, json};

pub const FIRESTORE_DATASTORE_SCOPE: &str = "https://www.googleapis.com/auth/datastore";
pub const FIRESTORE_DEFAULT_DATABASE_ID: &str = "(default)";
pub const FIRESTORE_DEFAULT_BASE_URL: &str = "https://firestore.googleapis.com/v1";

/// Encode a JSON value into a Firestore REST API v1 `Value`.
pub fn encode_firestore_value(value: &Value) -> Value {
    match value {
        Value::Null => json!({ "nullValue": null }),
        Value::Bool(b) => json!({ "booleanValue": b }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({ "integerValue": i.to_string() })
            } else {
                json!({ "doubleValue": n.as_f64().unwrap_or(0.0) })
            }
        }
        Value::String(s) => json!({ "stringValue": s }),
        Value::Array(arr) => json!({
            "arrayValue": {
                "values": arr.iter().map(encode_firestore_value).collect::<Vec<_>>()
            }
        }),
        Value::Object(obj) => {
            let mut fields = Map::new();
            for (k, v) in obj {
                fields.insert(k.clone(), encode_firestore_value(v));
            }
            json!({ "mapValue": { "fields": fields } })
        }
    }
}

/// Decode a Firestore REST API v1 `Value` into a standard JSON value.
pub fn decode_firestore_value(value: &Value) -> Value {
    let Some(obj) = value.as_object() else {
        return Value::Null;
    };
    if obj.contains_key("nullValue") {
        return Value::Null;
    }
    if let Some(b) = obj.get("booleanValue").and_then(|v| v.as_bool()) {
        return Value::Bool(b);
    }
    if let Some(i) = obj.get("integerValue").and_then(|v| v.as_str()) {
        return i
            .parse::<i64>()
            .map(|n| json!(n))
            .unwrap_or_else(|_| Value::String(i.to_string()));
    }
    if let Some(d) = obj.get("doubleValue") {
        return d.clone();
    }
    if let Some(s) = obj.get("stringValue").and_then(|v| v.as_str()) {
        return Value::String(s.to_string());
    }
    if let Some(ts) = obj.get("timestampValue").and_then(|v| v.as_str()) {
        return Value::String(ts.to_string());
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .and_then(|v| v.get("values"))
        .and_then(|v| v.as_array())
    {
        return Value::Array(arr.iter().map(decode_firestore_value).collect());
    }
    if let Some(fields) = obj
        .get("mapValue")
        .and_then(|v| v.get("fields"))
        .and_then(|v| v.as_object())
    {
        let mut map = Map::new();
        for (k, v) in fields {
            map.insert(k.clone(), decode_firestore_value(v));
        }
        return Value::Object(map);
    }
    Value::Null
}

/// Decode Firestore document `fields` object into `DynamicMap`.
pub fn decode_firestore_fields(fields: Option<&Map<String, Value>>) -> DynamicMap {
    let mut out = DynamicMap::new();
    if let Some(map) = fields {
        for (k, v) in map {
            out.insert(k.clone(), decode_firestore_value(v));
        }
    }
    out
}

/// Firestore REST API v1 `DatabaseAdapter`.
pub struct FirestoreDatabaseAdapter {
    project_id: String,
    database_id: String,
    base_url: String,
    service_account: GoogleServiceAccount,
    http: Rc<dyn HttpClient>,
    signer: Rc<dyn JwtSigner>,
    now_epoch_ms: Rc<dyn Fn() -> i64>,
}

impl FirestoreDatabaseAdapter {
    pub fn new(
        project_id: impl Into<String>,
        service_account: GoogleServiceAccount,
        http: Rc<dyn HttpClient>,
        signer: Rc<dyn JwtSigner>,
        now_epoch_ms: Rc<dyn Fn() -> i64>,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            database_id: FIRESTORE_DEFAULT_DATABASE_ID.to_string(),
            base_url: FIRESTORE_DEFAULT_BASE_URL.to_string(),
            service_account,
            http,
            signer,
            now_epoch_ms,
        }
    }

    pub fn with_database_id(mut self, database_id: impl Into<String>) -> Self {
        self.database_id = database_id.into();
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    fn documents_root(&self) -> String {
        format!(
            "{}/projects/{}/databases/{}/documents",
            self.base_url, self.project_id, self.database_id
        )
    }

    async fn bearer(&self) -> ModelResult<String> {
        let tok = issue_google_access_token(
            self.http.as_ref(),
            self.signer.as_ref(),
            &self.service_account,
            &[FIRESTORE_DATASTORE_SCOPE],
            None,
            (self.now_epoch_ms)(),
        )
        .await
        .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(tok.access_token)
    }
}

#[async_trait(?Send)]
impl DatabaseAdapter for FirestoreDatabaseAdapter {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>> {
        let normalized = path.trim_matches('/');
        let token = self.bearer().await?;
        let url = format!("{}/{normalized}", self.documents_root());
        let req = HttpRequest::get(url).with_header("Authorization", format!("Bearer {token}"));
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !resp.is_success() {
            return Err(ModelError::Database(format!(
                "Firestore get failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        let body: Value = resp
            .json()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let data = decode_firestore_fields(body.get("fields").and_then(|v| v.as_object()));
        Ok(Some(DatabaseDocument {
            path: normalized.to_string(),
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
        let token = self.bearer().await?;
        let doc_name = format!(
            "projects/{}/databases/{}/documents/{normalized}",
            self.project_id, self.database_id
        );

        let mut fields = Map::new();
        let mut field_paths = Vec::new();
        let mut transforms = Vec::new();

        for (k, v) in data {
            if let Some(inc) = DatabaseIncrement::from_value(&v) {
                transforms.push(json!({
                    "fieldPath": k,
                    "increment": if inc.value.fract() == 0.0 {
                        json!({ "integerValue": (inc.value as i64).to_string() })
                    } else {
                        json!({ "doubleValue": inc.value })
                    }
                }));
            } else {
                field_paths.push(k.clone());
                fields.insert(k, encode_firestore_value(&v));
            }
        }

        let mut write = json!({
            "update": {
                "name": doc_name,
                "fields": fields,
            }
        });
        if options.merge {
            write["updateMask"] = json!({ "fieldPaths": field_paths });
        }
        if !transforms.is_empty() {
            write["updateTransforms"] = Value::Array(transforms);
        }

        let url = format!("{}:commit", self.documents_root());
        let req = HttpRequest::post(url, Vec::new())
            .with_header("Authorization", format!("Bearer {token}"))
            .with_json(&json!({ "writes": [write] }))
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        if !resp.is_success() {
            return Err(ModelError::Database(format!(
                "Firestore commit failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        Ok(())
    }

    async fn delete_document(&self, path: &str) -> ModelResult<()> {
        let normalized = path.trim_matches('/');
        let token = self.bearer().await?;
        let url = format!("{}/{normalized}", self.documents_root());
        let req = HttpRequest::delete(url).with_header("Authorization", format!("Bearer {token}"));
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        if resp.status == 404 || resp.is_success() {
            return Ok(());
        }
        Err(ModelError::Database(format!(
            "Firestore delete failed: {} {}",
            resp.status,
            resp.text()
        )))
    }

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult> {
        let normalized = collection_path.trim_matches('/');
        let (parent, collection_id) = match normalized.rsplit_once('/') {
            Some((p, c)) => (format!("{}/{p}", self.documents_root()), c),
            None => (self.documents_root(), normalized),
        };
        let mut structured = json!({
            "from": [{ "collectionId": collection_id }],
        });
        if !options.wheres.is_empty() {
            let filters: Vec<Value> = options
                .wheres
                .iter()
                .filter_map(|w| {
                    let op = match w.condition_type {
                        DatabaseWhereConditionType::EqualTo => "EQUAL",
                        DatabaseWhereConditionType::NotEqualTo => "NOT_EQUAL",
                        DatabaseWhereConditionType::LessThan => "LESS_THAN",
                        DatabaseWhereConditionType::LessThanOrEqualTo => "LESS_THAN_OR_EQUAL",
                        DatabaseWhereConditionType::GreaterThan => "GREATER_THAN",
                        DatabaseWhereConditionType::GreaterThanOrEqualTo => {
                            "GREATER_THAN_OR_EQUAL"
                        }
                        DatabaseWhereConditionType::WhereIn => "IN",
                        DatabaseWhereConditionType::WhereNotIn => "NOT_IN",
                        DatabaseWhereConditionType::ArrayContains => "ARRAY_CONTAINS",
                        DatabaseWhereConditionType::ArrayContainsAny => "ARRAY_CONTAINS_ANY",
                        DatabaseWhereConditionType::IsNull => {
                            return Some(json!({
                                "unaryFilter": { "op": "IS_NULL", "field": { "fieldPath": w.key } }
                            }));
                        }
                        DatabaseWhereConditionType::IsNotNull => {
                            return Some(json!({
                                "unaryFilter": { "op": "IS_NOT_NULL", "field": { "fieldPath": w.key } }
                            }));
                        }
                    };
                    Some(json!({
                        "fieldFilter": {
                            "field": { "fieldPath": w.key },
                            "op": op,
                            "value": encode_firestore_value(w.value.as_ref().unwrap_or(&Value::Null)),
                        }
                    }))
                })
                .collect();
            if filters.len() == 1 {
                structured["where"] = filters[0].clone();
            } else if !filters.is_empty() {
                structured["where"] = json!({
                    "compositeFilter": { "op": "AND", "filters": filters }
                });
            }
        }
        if let Some(limit) = options.limit {
            structured["limit"] = json!(limit);
        }

        let token = self.bearer().await?;
        let url = format!("{parent}:runQuery");
        let req = HttpRequest::post(url, Vec::new())
            .with_header("Authorization", format!("Bearer {token}"))
            .with_json(&json!({ "structuredQuery": structured }))
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| ModelError::Database(e.to_string()))?;
        if !resp.is_success() {
            return Err(ModelError::Database(format!(
                "Firestore runQuery failed: {} {}",
                resp.status,
                resp.text()
            )));
        }
        let rows: Vec<Value> = resp
            .json()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let prefix = format!(
            "projects/{}/databases/{}/documents/",
            self.project_id, self.database_id
        );
        let mut docs = Vec::new();
        for entry in rows {
            if let Some(doc) = entry.get("document") {
                let name = doc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let rel_path = name.strip_prefix(&prefix).unwrap_or(name).to_string();
                let data = decode_firestore_fields(doc.get("fields").and_then(|v| v.as_object()));
                docs.push(DatabaseDocument {
                    path: rel_path,
                    data,
                });
            }
        }
        Ok(DatabaseQueryResult { docs, cursor: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firestore_value_encode_decode_round_trip() {
        let original = json!({
            "name": "alice",
            "count": 7,
            "active": true,
            "tags": ["a", "b"]
        });
        let encoded = encode_firestore_value(&original);
        assert_eq!(encoded["mapValue"]["fields"]["count"]["integerValue"], json!("7"));
        let decoded = decode_firestore_value(&encoded);
        assert_eq!(decoded, original);
    }
}
