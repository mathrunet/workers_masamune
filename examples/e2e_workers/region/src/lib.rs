use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_auth::{InternalAuthAdapter, MASAMUNE_INTERNAL_SECRET_ENV};
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsResult, RouteHandler, ScheduleHandler, ScheduledEvent, WorkerApp,
    WorkerDeployType, WorkerRequest, WorkerResponse,
};
use serde_json::json;
use worker::*;

struct InternalPingHandler;

#[async_trait(?Send)]
impl RouteHandler for InternalPingHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        Ok(WorkerResponse::ok_json(&json!({
            "ok": true,
            "worker": "masamune-rust-test-region",
            "isInternal": req.auth.is_internal,
            "echo": req.body_text(),
        })))
    }
}

struct DummySchedule;

#[async_trait(?Send)]
impl ScheduleHandler for DummySchedule {
    async fn handle(&self, _event: ScheduledEvent, _env: &dyn EnvProvider) -> FunctionsResult<()> {
        Ok(())
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let secret = env.get_var(MASAMUNE_INTERNAL_SECRET_ENV).unwrap_or_default();
    let app = WorkerApp::new()
        .with_deploy_type(WorkerDeployType::Region)
        .route(
            "/internal/ping",
            Rc::new(InternalPingHandler),
            Some(Rc::new(InternalAuthAdapter::new(secret))),
        )
        .region_schedule_route("/cron/ping", None, Rc::new(DummySchedule));

    app.handle_worker_request(req, &env).await
}
