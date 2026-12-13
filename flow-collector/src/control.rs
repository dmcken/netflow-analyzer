//! Control API (axum, on its own single-threaded tokio runtime).
//!
//! Every route except /health needs `Authorization: Bearer <token>`.
//!
//! | Method | Path                 | Body / result                                   |
//! |--------|----------------------|-------------------------------------------------|
//! | GET    | /health              | "ok"                                            |
//! | GET    | /v1/rules            | the active RuleSet                              |
//! | PUT    | /v1/rules            | RuleSet; validated, persisted, then activated   |
//! | GET    | /v1/webhook          | {configured, url} (never the secret)            |
//! | PUT    | /v1/webhook          | {url, secret}; or DELETE to remove              |
//! | GET    | /v1/forward-targets  | [ForwardTarget]                                 |
//! | PUT    | /v1/forward-targets  | [ForwardTarget]; started, persisted, activated  |
//! | GET    | /v1/stats?limit=N    | counters per rule, recent alerts/matches, queues|
//! | POST   | /v1/test-alert       | sends a synthetic alert through the webhook     |

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Query, Request, State as AxState};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use crossbeam_channel::Sender;
use serde::Deserialize;
use serde_json::json;

use crate::archive::now_ns;
use crate::detect::{self, Alert, Kind, Mode, RuleSet};
use crate::forward::Forwarder;
use crate::state::{ForwardTarget, Shared, Webhook};

#[derive(Clone)]
struct Ctx {
    shared: Arc<Shared>,
    token: Arc<String>,
    alert_tx: Sender<Alert>,
    forward_queue: usize,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({"error": msg.into()}))).into_response()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn auth(AxState(ctx): AxState<Ctx>, req: Request, next: Next) -> Response {
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if ctx.token.is_empty() || !ct_eq(given.as_bytes(), ctx.token.as_bytes()) {
        return err(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
    }
    next.run(req).await
}

async fn get_rules(AxState(ctx): AxState<Ctx>) -> Json<RuleSet> {
    Json(ctx.shared.rules.load().as_ref().clone())
}

async fn put_rules(AxState(ctx): AxState<Ctx>, body: Result<Json<RuleSet>, axum::extract::rejection::JsonRejection>) -> Response {
    let Json(set) = match body {
        Ok(b) => b,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.body_text()),
    };
    if let Err(e) = detect::validate(&set) {
        return err(StatusCode::BAD_REQUEST, e);
    }
    let mut st = ctx.shared.state.lock().unwrap();
    let mut next = st.clone();
    next.rules = set.clone();
    if let Err(e) = ctx.shared.persist(&next) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save state: {e}"));
    }
    *st = next;
    ctx.shared.rules.store(Arc::new(set.clone()));
    tracing::info!("rule set version {} installed ({} rules)", set.version, set.rules.len());
    Json(json!({"status": "ok", "version": set.version, "rules": set.rules.len()})).into_response()
}

async fn get_webhook(AxState(ctx): AxState<Ctx>) -> Json<serde_json::Value> {
    let w = ctx.shared.webhook.load();
    Json(json!({"configured": w.is_some(), "url": w.as_ref().as_ref().map(|w| w.url.clone())}))
}

async fn set_webhook(ctx: &Ctx, hook: Option<Webhook>) -> Response {
    if let Some(h) = &hook {
        if let Err(e) = h.validate() {
            return err(StatusCode::BAD_REQUEST, e);
        }
    }
    let mut st = ctx.shared.state.lock().unwrap();
    let mut next = st.clone();
    next.webhook = hook.clone();
    if let Err(e) = ctx.shared.persist(&next) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save state: {e}"));
    }
    *st = next;
    tracing::info!("webhook {}", hook.as_ref().map(|h| format!("set to {}", h.url)).unwrap_or("removed".into()));
    ctx.shared.webhook.store(Arc::new(hook));
    Json(json!({"status": "ok"})).into_response()
}

async fn put_webhook(AxState(ctx): AxState<Ctx>, body: Result<Json<Webhook>, axum::extract::rejection::JsonRejection>) -> Response {
    match body {
        Ok(Json(h)) => set_webhook(&ctx, Some(h)).await,
        Err(e) => err(StatusCode::BAD_REQUEST, e.body_text()),
    }
}

async fn delete_webhook(AxState(ctx): AxState<Ctx>) -> Response {
    set_webhook(&ctx, None).await
}

async fn get_targets(AxState(ctx): AxState<Ctx>) -> Json<Vec<ForwardTarget>> {
    Json(ctx.shared.forwarders.load().iter().map(|f| f.target.clone()).collect())
}

async fn put_targets(
    AxState(ctx): AxState<Ctx>,
    body: Result<Json<Vec<ForwardTarget>>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(targets) = match body {
        Ok(b) => b,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let mut started = Vec::new();
    for t in &targets {
        match Forwarder::start(t.clone(), ctx.forward_queue) {
            Ok(f) => started.push(f),
            Err(e) => return err(StatusCode::BAD_REQUEST, format!("{}: {e}", t.addr)),
        }
    }
    let mut st = ctx.shared.state.lock().unwrap();
    let mut next = st.clone();
    next.forward_targets = targets.clone();
    if let Err(e) = ctx.shared.persist(&next) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save state: {e}"));
    }
    *st = next;
    ctx.shared.forwarders.store(Arc::new(started));
    tracing::info!("forward targets: {:?}", targets.iter().map(|t| t.addr).collect::<Vec<_>>());
    Json(json!({"status": "ok", "targets": targets.len()})).into_response()
}

#[derive(Deserialize)]
struct StatsQuery {
    limit: Option<usize>,
}

async fn stats(AxState(ctx): AxState<Ctx>, Query(q): Query<StatsQuery>) -> Json<serde_json::Value> {
    let m = &ctx.shared.metrics;
    let ld = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let limit = q.limit.unwrap_or(50).min(crate::state::RECENT_ALERTS);
    let recent: Vec<Alert> = {
        let r = ctx.shared.recent.lock().unwrap();
        r.iter().rev().take(limit).cloned().collect()
    };
    let rules: Vec<serde_json::Value> = ctx
        .shared
        .rule_counters
        .lock()
        .unwrap()
        .iter()
        .map(|(id, c)| json!({"id": id, "counters": c}))
        .collect();
    let forwarders: Vec<serde_json::Value> = ctx
        .shared
        .forwarders
        .load()
        .iter()
        .map(|f| {
            json!({"addr": f.target.addr, "mode": f.target.mode, "sent": ld(&f.sent), "dropped": ld(&f.dropped), "errors": ld(&f.errors)})
        })
        .collect();
    let w = ctx.shared.webhook.load();
    Json(json!({
        "ruleset_version": ctx.shared.rules.load().version,
        "detector": {
            "records": ld(&m.detector_records),
            "dropped_chunks": ld(&m.detector_dropped_chunks),
            "lag_ms": m.detector_lag_ms.load(Ordering::Relaxed),
            "alerts": ld(&m.alerts_generated),
            "shadow_matches": ld(&m.shadow_matches),
        },
        "rules": rules,
        "webhook": {
            "configured": w.is_some(),
            "url": w.as_ref().as_ref().map(|w| w.url.clone()),
            "sent": ld(&m.alerts_sent),
            "failed": ld(&m.alerts_failed),
            "dropped": ld(&m.alerts_dropped),
            "pending": ld(&m.alerts_pending),
        },
        "forwarders": forwarders,
        "recent": recent,
    }))
}

async fn test_alert(AxState(ctx): AxState<Ctx>) -> Response {
    let now = now_ns();
    let alert = Alert {
        alert_id: format!("test:192.0.2.1:{}", now / 1_000_000_000),
        rule_id: "test".into(),
        ruleset_version: ctx.shared.rules.load().version,
        kind: Kind::VolumeOut,
        mode: Mode::Alert,
        severity: "low".into(),
        description: "Synthetic alert from POST /v1/test-alert".into(),
        key_ip: "192.0.2.1".into(),
        nat_ip: None,
        window_start_ns: now,
        window_end_ns: now,
        value: 0.0,
        threshold: 0.0,
        unit: "bps",
        first_received_ns: now,
        last_received_ns: now,
        records: 0,
        bytes: 0,
        packets: 0,
        samples: Vec::new(),
    };
    if ctx.shared.webhook.load().is_none() {
        return err(StatusCode::CONFLICT, "no webhook configured");
    }
    let id = alert.alert_id.clone();
    match ctx.alert_tx.try_send(alert) {
        Ok(()) => Json(json!({"status": "queued", "alert_id": id})).into_response(),
        Err(_) => err(StatusCode::SERVICE_UNAVAILABLE, "alert queue full"),
    }
}

pub fn serve(
    addr: SocketAddr,
    token: String,
    shared: Arc<Shared>,
    alert_tx: Sender<Alert>,
    forward_queue: usize,
) -> std::io::Result<()> {
    let ctx = Ctx { shared, token: Arc::new(token), alert_tx, forward_queue };
    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/rules", get(get_rules).put(put_rules))
        .route("/v1/webhook", get(get_webhook).put(put_webhook).delete(delete_webhook))
        .route("/v1/forward-targets", get(get_targets).put(put_targets))
        .route("/v1/stats", get(stats))
        .route("/v1/test-alert", post(test_alert))
        .layer(middleware::from_fn_with_state(ctx.clone(), auth))
        .with_state(ctx);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
    std::thread::Builder::new().name("control-api".into()).spawn(move || {
        rt.block_on(async move {
            if let Err(e) = axum::serve(listener, app).await {
                tracing::error!("control API stopped: {e}");
            }
        })
    })?;
    Ok(())
}
