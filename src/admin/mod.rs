mod auth;
mod catalog;
mod operations;
pub mod refresh;
pub mod static_assets;

use std::sync::{Arc, atomic::Ordering};

use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Serialize;
use serde_json::json;

use crate::cache::engine::inventory::Search;
use crate::config::{
    DataPlaneAuthMode,
    secrets::{AdminScope, AdminTokenEntry},
};
pub use crate::metrics;
use crate::server::ReplicaState;
use auth::Principal;
use refresh::RefreshManager;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheHealthStatus {
    Ok,
    Degraded,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessReport {
    pub proxy_ready: bool,
    pub draining: bool,
    pub cache_status: CacheHealthStatus,
    pub storage_epoch: u64,
    pub config_revision: u64,
}

pub(crate) struct AdminState {
    pub auth_header: String,
    pub data_plane_auth: DataPlaneAuthMode,
    pub apt_proxy_auth: bool,
    pub tokens: Vec<AdminTokenEntry>,
    pub refresh_manager: RefreshManager,
    pub replica: Arc<ReplicaState>,
    pub apt_forward_addr: Option<String>,
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

pub(crate) fn build_admin_router(state: AdminState) -> Router {
    let state = Arc::new(state);
    let operations = Router::new()
        .route("/refresh", post(operations::submit))
        .route("/refresh/{id}", get(operations::status))
        .route("/gc", post(operations::gc))
        .route_layer(middleware::from_fn(auth::require_token));
    let api = Router::new()
        .route("/overview", get(overview))
        .route("/cache", get(inventory))
        .route("/cache/{shard}/{generation}/versions", get(versions))
        .merge(operations)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ));
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .nest("/admin/api", api)
        .fallback(static_assets::serve_embedded_static)
        .with_state(state)
}

async fn inventory(State(state): State<Arc<AdminState>>, Query(query): Query<Search>) -> Response {
    match state.replica.cache().inventory(query).await {
        Ok(page) => Json(page).into_response(),
        Err(message) => error(StatusCode::BAD_REQUEST, &message.to_string()),
    }
}

async fn versions(
    State(state): State<Arc<AdminState>>,
    axum::extract::Path((shard, generation)): axum::extract::Path<(u32, u64)>,
) -> Response {
    match state
        .replica
        .cache()
        .index_versions(shard, generation)
        .await
    {
        Ok(Some(list)) => Json(list).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "index no longer available"),
        Err(reason) => error(StatusCode::SERVICE_UNAVAILABLE, &reason.to_string()),
    }
}

async fn overview(
    State(state): State<Arc<AdminState>>,
    principal: Option<Extension<Principal>>,
) -> impl IntoResponse {
    // Refresh records contain operator-supplied resource names and diagnostics.
    let (scope, jobs) = match principal {
        Some(Extension(Principal(index))) => (
            &state.tokens[index].scope,
            state.refresh_manager.recent_jobs(50).await,
        ),
        None => (&AdminScope::ReadOnly, Vec::new()),
    };
    let metrics = state.replica.metrics().snapshot();
    let auth_mode = match state.data_plane_auth {
        DataPlaneAuthMode::Open => "open",
        DataPlaneAuthMode::Mtls => "mtls",
    };
    Json(json!({
        "public_base_url": state.replica.public_base_url(),
        "storage_epoch": state.replica.cache().config().storage_epoch,
        "config_revision": state.replica.config_revision(),
        "data_plane_auth_mode": auth_mode,
        "apt_forward_addr": state.apt_forward_addr,
        "apt_proxy_auth": state.apt_proxy_auth,
        "draining": state.replica.draining.load(Ordering::Acquire),
        "cache": state.replica.cache().cluster_summary().await,
        "metrics": metrics,
        "surfaces": metrics.surfaces().collect::<Vec<_>>(),
        "routes": state.catalog(scope),
        "can_gc": scope.permits("gc:*"),
        "jobs": jobs,
    }))
}

async fn handle_readyz(State(state): State<Arc<AdminState>>) -> Response {
    let draining = state.replica.draining.load(Ordering::Acquire);
    let summary = state.replica.cache().cluster_summary().await;
    let report = ReadinessReport {
        proxy_ready: !draining,
        draining,
        cache_status: if summary.degraded {
            CacheHealthStatus::Degraded
        } else {
            CacheHealthStatus::Ok
        },
        storage_epoch: state.replica.cache().config().storage_epoch,
        config_revision: state.replica.config_revision(),
    };
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (status, Json(report)).into_response()
}

async fn handle_metrics(State(state): State<Arc<AdminState>>) -> Response {
    let body = state.replica.metrics().render_prometheus(
        state.replica.cache().cas_conflicts(),
        state.replica.cache().quota_rejections(),
    );
    (
        [(
            http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}
