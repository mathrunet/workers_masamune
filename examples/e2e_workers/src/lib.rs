use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_auth::NoneAuthAdapter;
use masamune_cloudflare_d1::wasm_d1::open_d1_session;
use masamune_cloudflare_do::{new_boot_id, run_do_transaction_sync};
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerApp,
    WorkerDeployType, WorkerRequest, WorkerResponse, wasm_crypto,
};
use masamune_cloudflare_kv::{KvDatabaseAdapter, WorkerKvStore};
use masamune_cloudflare_model::{
    DatabaseAdapter, DatabaseSaveOptions, DynamicMap, RulesEngine,
};
use masamune_cloudflare_storage::{StorageHandler, StorageHandlerOptions};
use masamune_cloudflare_storage_r2::R2StorageAdapter;
use serde_json::{Value, json};
use worker::*;

struct HealthHandler;

#[async_trait(?Send)]
impl RouteHandler for HealthHandler {
    async fn handle(
        &self,
        _req: WorkerRequest,
        env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let role = env.get_var("WORKER_ROLE").unwrap_or_else(|| "edge".into());
        Ok(WorkerResponse::ok_json(&json!({
            "ok": true,
            "role": role,
            "runtime": "rust-wasm",
        })))
    }
}

struct CryptoCheckHandler;

#[async_trait(?Send)]
impl RouteHandler for CryptoCheckHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let key = [7u8; 32];
        let iv = [3u8; 12];
        let plaintext = if req.body.is_empty() {
            b"masamune-rust-webcrypto-ok".to_vec()
        } else {
            req.body
        };
        let ct = wasm_crypto::aes_gcm_encrypt(&key, &iv, &plaintext).await?;
        let pt = wasm_crypto::aes_gcm_decrypt(&key, &iv, &ct).await?;
        Ok(WorkerResponse::ok_json(&json!({
            "ok": pt == plaintext,
            "ciphertextLen": ct.len(),
            "plaintext": String::from_utf8_lossy(&pt),
        })))
    }
}

struct KvCheckHandler {
    db: Rc<KvDatabaseAdapter>,
}

#[async_trait(?Send)]
impl RouteHandler for KvCheckHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let mut data = DynamicMap::new();
        data.insert("value".into(), json!(req.body_text()));
        self.db
            .save_document("e2e/kv-item", data, DatabaseSaveOptions::default())
            .await?;
        let loaded = self.db.get_document("e2e/kv-item").await?;
        Ok(WorkerResponse::ok_json(&json!({
            "ok": loaded.is_some(),
            "doc": loaded,
        })))
    }
}

#[durable_object]
pub struct E2eSqliteDo {
    state: State,
    boot_id: String,
}

impl DurableObject for E2eSqliteDo {
    fn new(state: State, _env: Env) -> Self {
        Self {
            state,
            boot_id: new_boot_id(),
        }
    }

    async fn fetch(&self, _req: Request) -> Result<Response> {
        let storage = self.state.storage();
        let sql = storage.sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
            None,
        )?;

        // 1. Committed transactionSync
        let committed: String = run_do_transaction_sync(&storage, || {
            sql.exec(
                "INSERT OR REPLACE INTO kv (k, v) VALUES ('committed', 'yes')",
                None,
            )?;
            Ok("committed-ok".to_string())
        })?;

        // 2. Rolled-back transactionSync (closure returns Err -> SQLite rolls back)
        let rollback_err = run_do_transaction_sync(&storage, || -> Result<()> {
            sql.exec(
                "INSERT OR REPLACE INTO kv (k, v) VALUES ('rolled_back', 'should_not_exist')",
                None,
            )?;
            Err(Error::RustError("intentional-rollback".into()))
        });

        let cursor = sql.exec("SELECT k, v FROM kv ORDER BY k", None)?;
        let rows: Vec<Value> = cursor.to_array()?;

        Response::from_json(&json!({
            "ok": true,
            "bootId": self.boot_id,
            "committed": committed,
            "rollbackErr": rollback_err.err().map(|e| e.to_string()),
            "rows": rows,
        }))
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path();

    // Direct D1 Sessions API check
    if path == "/d1" {
        let db = env.d1("TEST_D1")?;
        let bookmark = req.headers().get("x-d1-bookmark").ok().flatten();
        let session = open_d1_session(&db, bookmark.as_deref());
        let stmt = session.prepare("SELECT 1 AS ok");
        let res = stmt.all().await?;
        let next_bm = session.get_bookmark()?;
        let mut resp = Response::from_json(&json!({
            "ok": res.success(),
            "bookmark": next_bm,
        }))?;
        resp.headers_mut().set("x-masamune-worker", "edge")?;
        return Ok(resp);
    }

    // Direct SQLite Durable Object transactionSync check
    if path == "/do" {
        let ns = env.durable_object("TEST_DO")?;
        let stub = ns.id_from_name("e2e-singleton")?.get_stub()?;
        let mut resp = stub.fetch_with_str("https://do.internal/check").await?;
        resp.headers_mut().set("x-masamune-worker", "edge")?;
        return Ok(resp);
    }

    let deploy_type = match env.get_var("WORKER_ROLE").as_deref() {
        Some("region") => WorkerDeployType::Region,
        _ => WorkerDeployType::Edge,
    };

    let mut app = WorkerApp::new()
        .with_deploy_type(deploy_type)
        .with_default_auth(Rc::new(NoneAuthAdapter))
        .route("/health", Rc::new(HealthHandler), None)
        .route("/crypto-check", Rc::new(CryptoCheckHandler), None);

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
        app = app.route(
            "/storage",
            Rc::new(StorageHandler::new(
                Rc::new(r2),
                rules,
                StorageHandlerOptions::default(),
            )),
            None,
        );
    }

    if let Ok(kv) = env.kv("TEST_KV") {
        let kv_db = Rc::new(KvDatabaseAdapter::new(
            Rc::new(WorkerKvStore::new(kv)),
            "e2e:",
        ));
        app = app.route("/kv", Rc::new(KvCheckHandler { db: kv_db }), None);
    }

    app.handle_worker_request(req, &env).await
}
