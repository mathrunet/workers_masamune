use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

use crate::error::{ModelError, ModelResult};
use crate::field_value::DynamicMap;

/// A document stored in a backing database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseDocument {
    pub path: String,
    pub data: DynamicMap,
}

/// Condition types for database queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DatabaseWhereConditionType {
    EqualTo,
    NotEqualTo,
    LessThan,
    LessThanOrEqualTo,
    GreaterThan,
    GreaterThanOrEqualTo,
    WhereIn,
    WhereNotIn,
    IsNull,
    IsNotNull,
    ArrayContains,
    ArrayContainsAny,
}

/// A condition for a database query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseWhereCondition {
    #[serde(rename = "type")]
    pub condition_type: DatabaseWhereConditionType,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// Sentinel value for incrementing a numeric field, equivalent to Firestore's
/// `FieldValue.increment`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DatabaseIncrement {
    #[serde(rename = "@type", default = "increment_type")]
    pub field_type: IncrementTag,
    #[serde(rename = "@value")]
    pub value: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IncrementTag {
    #[default]
    #[serde(rename = "DatabaseIncrement")]
    DatabaseIncrement,
}

fn increment_type() -> IncrementTag {
    IncrementTag::DatabaseIncrement
}

impl DatabaseIncrement {
    pub fn new(value: f64) -> Self {
        Self {
            field_type: IncrementTag::DatabaseIncrement,
            value,
        }
    }

    pub fn to_value(self) -> Value {
        serde_json::to_value(self).expect("DatabaseIncrement is always serializable")
    }

    pub fn from_value(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        if obj.get("@type")?.as_str()? != "DatabaseIncrement" {
            return None;
        }
        Some(Self::new(obj.get("@value")?.as_f64()?))
    }
}

/// Save options for `DatabaseAdapter::save_document`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DatabaseSaveOptions {
    pub merge: bool,
}

/// Query options for `DatabaseAdapter::query`.
#[derive(Debug, Clone, Default)]
pub struct DatabaseQueryOptions {
    pub wheres: Vec<DatabaseWhereCondition>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Result of a database query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseQueryResult {
    pub docs: Vec<DatabaseDocument>,
    pub cursor: Option<String>,
}

/// Document database abstraction used by Masamune Cloudflare Workers crates.
#[async_trait(?Send)]
pub trait DatabaseAdapter {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>>;

    async fn save_document(
        &self,
        path: &str,
        data: DynamicMap,
        options: DatabaseSaveOptions,
    ) -> ModelResult<()>;

    async fn delete_document(&self, path: &str) -> ModelResult<()>;

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult>;
}

/// In-memory `DatabaseAdapter` implementation for unit tests and local runtimes.
#[derive(Debug, Clone, Default)]
pub struct RuntimeDatabaseAdapter {
    store: Arc<Mutex<BTreeMap<String, DynamicMap>>>,
}

impl RuntimeDatabaseAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed(&self, path: impl Into<String>, data: DynamicMap) -> ModelResult<()> {
        let mut guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        guard.insert(normalize_path(&path.into()), data);
        Ok(())
    }

    pub fn snapshot(&self) -> ModelResult<BTreeMap<String, DynamicMap>> {
        let guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(guard.clone())
    }
}

#[async_trait(?Send)]
impl DatabaseAdapter for RuntimeDatabaseAdapter {
    async fn get_document(&self, path: &str) -> ModelResult<Option<DatabaseDocument>> {
        let normalized = normalize_path(path);
        let guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        Ok(guard.get(&normalized).cloned().map(|data| DatabaseDocument {
            path: normalized,
            data,
        }))
    }

    async fn save_document(
        &self,
        path: &str,
        data: DynamicMap,
        options: DatabaseSaveOptions,
    ) -> ModelResult<()> {
        let normalized = normalize_path(path);
        let mut guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        let mut target = if options.merge {
            guard.get(&normalized).cloned().unwrap_or_default()
        } else {
            DynamicMap::new()
        };
        for (key, value) in data {
            if let Some(inc) = DatabaseIncrement::from_value(&value) {
                let current = target
                    .get(&key)
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let next = current + inc.value;
                let num = if next.fract() == 0.0 && next >= i64::MIN as f64 && next <= i64::MAX as f64 {
                    Value::Number(Number::from(next as i64))
                } else {
                    Number::from_f64(next)
                        .map(Value::Number)
                        .unwrap_or(Value::Null)
                };
                target.insert(key, num);
            } else {
                target.insert(key, value);
            }
        }
        guard.insert(normalized, target);
        Ok(())
    }

    async fn delete_document(&self, path: &str) -> ModelResult<()> {
        let normalized = normalize_path(path);
        let mut guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;
        guard.remove(&normalized);
        Ok(())
    }

    async fn query(
        &self,
        collection_path: &str,
        options: DatabaseQueryOptions,
    ) -> ModelResult<DatabaseQueryResult> {
        let prefix = normalize_path(collection_path);
        let expected_depth = if prefix.is_empty() {
            1
        } else {
            prefix.split('/').count() + 1
        };
        let guard = self
            .store
            .lock()
            .map_err(|e| ModelError::Database(e.to_string()))?;

        let mut matched: Vec<DatabaseDocument> = guard
            .iter()
            .filter(|(path, _)| {
                let segments: Vec<&str> = path.split('/').collect();
                if segments.len() != expected_depth {
                    return false;
                }
                if prefix.is_empty() {
                    true
                } else {
                    path.starts_with(&format!("{prefix}/"))
                }
            })
            .filter(|(path, _)| match &options.cursor {
                Some(cursor) => path.as_str() > cursor.as_str(),
                None => true,
            })
            .filter(|(_, data)| {
                options
                    .wheres
                    .iter()
                    .all(|cond| evaluate_where_condition(data, cond))
            })
            .map(|(path, data)| DatabaseDocument {
                path: path.clone(),
                data: data.clone(),
            })
            .collect();

        let next_cursor = if let Some(limit) = options.limit {
            if matched.len() > limit {
                matched.truncate(limit);
                matched.last().map(|doc| doc.path.clone())
            } else {
                None
            }
        } else {
            None
        };

        Ok(DatabaseQueryResult {
            docs: matched,
            cursor: next_cursor,
        })
    }
}

fn normalize_path(path: &str) -> String {
    path.trim().trim_matches('/').to_string()
}

fn evaluate_where_condition(data: &DynamicMap, cond: &DatabaseWhereCondition) -> bool {
    let field = data.get(&cond.key);
    match cond.condition_type {
        DatabaseWhereConditionType::IsNull => matches!(field, None | Some(Value::Null)),
        DatabaseWhereConditionType::IsNotNull => !matches!(field, None | Some(Value::Null)),
        DatabaseWhereConditionType::EqualTo => field == cond.value.as_ref(),
        DatabaseWhereConditionType::NotEqualTo => field != cond.value.as_ref(),
        DatabaseWhereConditionType::LessThan => compare_json(field, cond.value.as_ref())
            .is_some_and(|ord| ord.is_lt()),
        DatabaseWhereConditionType::LessThanOrEqualTo => compare_json(field, cond.value.as_ref())
            .is_some_and(|ord| ord.is_le()),
        DatabaseWhereConditionType::GreaterThan => compare_json(field, cond.value.as_ref())
            .is_some_and(|ord| ord.is_gt()),
        DatabaseWhereConditionType::GreaterThanOrEqualTo => compare_json(field, cond.value.as_ref())
            .is_some_and(|ord| ord.is_ge()),
        DatabaseWhereConditionType::WhereIn => {
            let Some(arr) = cond.value.as_ref().and_then(|v| v.as_array()) else {
                return false;
            };
            field.is_some_and(|f| arr.contains(f))
        }
        DatabaseWhereConditionType::WhereNotIn => {
            let Some(arr) = cond.value.as_ref().and_then(|v| v.as_array()) else {
                return true;
            };
            field.is_none_or(|f| !arr.contains(f))
        }
        DatabaseWhereConditionType::ArrayContains => {
            let Some(arr) = field.and_then(|v| v.as_array()) else {
                return false;
            };
            cond.value.as_ref().is_some_and(|target| arr.contains(target))
        }
        DatabaseWhereConditionType::ArrayContainsAny => {
            let Some(arr) = field.and_then(|v| v.as_array()) else {
                return false;
            };
            let Some(targets) = cond.value.as_ref().and_then(|v| v.as_array()) else {
                return false;
            };
            targets.iter().any(|target| arr.contains(target))
        }
    }
}

fn compare_json(a: Option<&Value>, b: Option<&Value>) -> Option<std::cmp::Ordering> {
    match (a?, b?) {
        (Value::Number(x), Value::Number(y)) => x.as_f64()?.partial_cmp(&y.as_f64()?),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn runtime_database_adapter_crud_increment_and_query() {
        let db = RuntimeDatabaseAdapter::new();
        let mut doc1 = DynamicMap::new();
        doc1.insert("name".into(), json!("alice"));
        doc1.insert("score".into(), json!(10));
        doc1.insert("tags".into(), json!(["rust", "edge"]));
        db.save_document("user/u1", doc1, DatabaseSaveOptions::default())
            .await
            .unwrap();

        let mut patch = DynamicMap::new();
        patch.insert("score".into(), DatabaseIncrement::new(5.0).to_value());
        db.save_document("user/u1", patch, DatabaseSaveOptions { merge: true })
            .await
            .unwrap();

        let loaded = db.get_document("user/u1").await.unwrap().unwrap();
        assert_eq!(loaded.data["name"], json!("alice"));
        assert_eq!(loaded.data["score"], json!(15));

        let mut doc2 = DynamicMap::new();
        doc2.insert("name".into(), json!("bob"));
        doc2.insert("score".into(), json!(3));
        db.save_document("user/u2", doc2, DatabaseSaveOptions::default())
            .await
            .unwrap();

        let res = db
            .query(
                "user",
                DatabaseQueryOptions {
                    wheres: vec![DatabaseWhereCondition {
                        condition_type: DatabaseWhereConditionType::GreaterThanOrEqualTo,
                        key: "score".into(),
                        value: Some(json!(10)),
                    }],
                    limit: Some(10),
                    cursor: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(res.docs.len(), 1);
        assert_eq!(res.docs[0].path, "user/u1");
        assert!(res.cursor.is_none());
    }
}
