use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_d1::WorkerD1SessionClient;
use masamune_cloudflare_do::{new_boot_id, run_do_sqlite_transaction};
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsResult, RouteHandler, WorkerApp, WorkerDeployType, WorkerRequest,
    WorkerResponse, fetch_internal_binding, wasm_crypto,
};
use masamune_cloudflare_kv::{KvDatabaseAdapter, WorkerKvStore};
use masamune_cloudflare_model::{DatabaseAdapter, DatabaseSaveOptions, DynamicMap, RulesEngine};
use masamune_cloudflare_storage::{StorageHandler, StorageHandlerOptions};
use masamune_cloudflare_storage_r2::R2StorageAdapter;
use serde_json::{Value, json};
use worker::*;

/// SQLite-backed Durable Object exercising `mathrunet/workers-rs`'s `Storage::transaction_sync`.
#[durable_object]
pub struct RustTestDurableObject {
    state: State,
    boot_id: String,
}

impl DurableObject for RustTestDurableObject {
    fn new(state: State, _env: Env) -> Self {
        Self {
            state,
            boot_id: new_boot_id(),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let storage = self.state.storage();
        let url = req.url()?;
        if url.path().ends_with("/tx-rollback") {
            let res: Result<()> = run_do_sqlite_transaction(&storage, |sql| {
                sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)", None)?;
                sql.exec("INSERT OR REPLACE INTO kv (k, v) VALUES ('rolled_back', 'bad')", None)?;
                Err(Error::RustError("intentional rollback".into()))
            });
            let rolled_back = res.is_err();
            let check = storage
                .sql()
                .exec("SELECT v FROM kv WHERE k = 'rolled_back'", None)?
                .to_array::<Value>()?;
            return Response::from_json(&json!({
                "ok": rolled_back && check.is_empty(),
                "rolledBack": rolled_back,
                "remainingRows": check.len(),
                "bootId": self.boot_id,
            }));
        }

        let body: Value = req.json().await.unwrap_or(json!({ "value": "hello" }));
        let val = body
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("hello")
            .to_string();
        let rows: Vec<Value> = run_do_sqlite_transaction(&storage, |sql| {
            sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)", None)?;
            sql.exec(
                "INSERT OR REPLACE INTO kv (k, v) VALUES ('test_key', ?1)",
                vec![SqlStorageValue::String(val.clone())],
            )?;
            sql.exec("SELECT k, v FROM kv WHERE k = 'test_key'", None)?
                .to_array::<Value>()
        })?;
        Response::from_json(&json!({
            "ok": true,
            "bootId": self.boot_id,
            "rows": rows,
        }))
    }
}

struct HealthHandler;

#[async_trait(?Send)]
impl RouteHandler for HealthHandler {
    async fn handle(
        &self,
        _req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        // Exercise WebCrypto AES-GCM round-trip inside workerd
        let key = [7u8; 32];
        let iv = [3u8; 12];
        let plaintext = b"masamune-rust-edge-ok";
        let ct = wasm_crypto::aes_gcm_encrypt(&key, &iv, plaintext).await?;
        let pt = wasm_crypto::aes_gcm_decrypt(&key, &iv, &ct).await?;
        Ok(WorkerResponse::ok_json(&json!({
            "ok": pt == plaintext,
            "worker": "masamune-rust-test-edge",
            "webCryptoAesGcm": pt == plaintext,
        })))
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path();

    // Direct bindings tests (KV, D1 Sessions API, DO transaction_sync, Region Service Binding)
    if path == "/test/kv" {
        let kv = env.kv("TEST_KV")?;
        let adapter = KvDatabaseAdapter::new(WorkerKvStore::new(kv));
        let mut data = DynamicMap::new();
        data.insert("hello".into(), json!("kv-rust"));
        adapter
            .save_document("test/k1", data, DatabaseSaveOptions::default())
            .await
            .map_err(|e| Error::RustError(e.to_string()))?;
        let loaded = adapter
            .get_document("test/k1")
            .await
            .map_err(|e| Error::RustError(e.to_string()))?;
        let mut resp = Response::from_json(&json!({ "ok": true, "doc": loaded }))?;
        let _ = resp.headers_mut().set("x-masamune-worker", "edge");
        return Ok(resp);
    }

    if path == "/test/d1" {
        let db = env.d1("TEST_D1")?;
        let _ = db
            .prepare("CREATE TABLE IF NOT EXISTS \"_masamune_documents\" (path TEXT PRIMARY KEY, data TEXT)")
            .run()
            .await?;
        let _ = db
            .prepare("INSERT OR REPLACE INTO \"_masamune_documents\" (path, data) VALUES (?1, ?2)")
            .bind(&["d1/item1".into(), r#"{"ok":true,"from":"rust-d1"}"#.into()])?
            .run()
            .await?;
        let client = WorkerD1SessionClient::new(db);
        let res = client
            .get_document_with_session("d1/item1", None)
            .await
            .map_err(|e| Error::RustError(e.to_string()))?;
        let mut resp = Response::from_json(&json!({
            "ok": res.value.is_some(),
            "doc": res.value,
            "bookmark": res.bookmark,
        }))?;
        let _ = resp.headers_mut().set("x-masamune-worker", "edge");
        return Ok(resp);
    }

    if path.starts_with("/test/do") {
        let ns = env.durable_object("TEST_DO")?;
        let id = ns.id_from_name("e2e-rust-do")?;
        let stub = id.get_stub()?;
        let http_resp = stub.fetch_with_request(req).await?;
        let mut resp: Response = http_resp.try_into()?;
        let _ = resp.headers_mut().set("x-masamune-worker", "edge");
        return Ok(resp);
    }

    if path == "/test/region-internal" {
        let now_secs = (js_sys::Date::now() / 1000.0) as i64;
        let out = fetch_internal_binding(
            &env,
            "REGION_WORKER",
            "MASAMUNE_INTERNAL_SECRET",
            "/internal/ping",
            r#"{"from":"edge"}"#,
            now_secs,
        )
        .await
        .map_err(|e| Error::RustError(e.to_string()))?;
        let val: Value = out.json().unwrap_or(json!({ "raw": out.text() }));
        let mut resp = Response::from_json(&json!({
            "ok": out.is_success(),
            "status": out.status,
            "region": val,
        }))?;
        let _ = resp.headers_mut().set("x-masamune-worker", "edge");
        return Ok(resp);
    }

    // Standard WorkerApp routes (health + R2 storage with rules.json)
    let mut app = WorkerApp::new()
        .with_deploy_type(WorkerDeployType::Edge)
        .route("/health", Rc::new(HealthHandler), None);

    if let Ok(r2) = R2StorageAdapter::from_env(&env, Some("TEST_R2")) {
        let rules = RulesEngine::new(&json!({
            "version": "1",
            "rules": {
                "storage": {
                    "**": { "read": "allow", "write": "allow" }
                }
            }
        }))
        .map_err(|e| Error::RustError(e.to_string()))?;
        let storage_handler = StorageHandler::new(Rc::new(r2), rules, StorageHandlerOptions::default());
        app = app.route("/storage", Rc::new(storage_handler), None);
    }

    app.handle_worker_request(req, &env).await
}
