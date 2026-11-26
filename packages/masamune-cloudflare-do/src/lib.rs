//! SQLite Durable Object (`MasamuneRecordDurableObject` / `MasamuneTopicHubDurableObject`)
//! helpers: deterministic DO naming (`{env}:{uid}:{database}`), `Storage::transaction_sync`
//! wrappers, WebSocket Hibernation attachment (`bootId`, `ticket`, `subscriptions`), and
//! change notification envelopes.

use masamune_cloudflare_model::{DynamicMap, ModelError, ModelResult};
use serde::{Deserialize, Serialize};

/// Deterministic Durable Object name isolating environment, user UID, and logical DB.
pub fn build_record_do_name(env: &str, uid: &str, database: &str) -> ModelResult<String> {
    if env.is_empty() || uid.is_empty() || database.is_empty() {
        return Err(ModelError::InvalidPath(
            "DO name requires non-empty env, uid, and database.".into(),
        ));
    }
    Ok(format!("{env}:{uid}:{database}"))
}

/// WebSocket Hibernation attachment persisted across Durable Object sleep/wake cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HibernationSocketAttachment {
    pub ticket: String,
    pub uid: String,
    pub boot_id: String,
    #[serde(default)]
    pub subscriptions: Vec<String>,
}

/// Change notification event broadcast over WebSockets from a Durable Object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoChangeNotification {
    pub boot_id: String,
    pub seq: u64,
    pub path: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DynamicMap>,
}

/// Generate a fresh `bootId` on each Durable Object isolate boot (changes after hibernation wake).
pub fn new_boot_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Execute an atomic synchronous SQLite transaction on a Durable Object using
/// `mathrunet/workers-rs`'s `Storage::transaction_sync` binding.
#[cfg(target_arch = "wasm32")]
pub fn run_do_sqlite_transaction<F, T>(storage: &worker::Storage, f: F) -> worker::Result<T>
where
    F: FnOnce(&worker::SqlStorage) -> worker::Result<T>,
{
    let sql = storage.sql();
    storage.transaction_sync(|| f(&sql))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn do_name_and_hibernation_attachment_round_trip() {
        let name = build_record_do_name("prod", "u123", "main").unwrap();
        assert_eq!(name, "prod:u123:main");

        let att = HibernationSocketAttachment {
            ticket: "t-1".into(),
            uid: "u123".into(),
            boot_id: new_boot_id(),
            subscriptions: vec!["user/u123".into()],
        };
        let json = serde_json::to_string(&att).unwrap();
        let decoded: HibernationSocketAttachment = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, att);
    }
}
