use std::sync::Arc;
use std::time::Duration;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use super::{AdminState, Principal, error, refresh::RefreshRequest};
use crate::OmniCacheProxyError;

#[derive(Deserialize)]
pub(super) struct RefreshQuery {
    #[serde(default)]
    wait: bool,
    timeout_secs: Option<u64>,
}

pub(super) async fn submit(
    State(state): State<Arc<AdminState>>,
    Extension(Principal(index)): Extension<Principal>,
    headers: HeaderMap,
    Query(query): Query<RefreshQuery>,
    Json(req): Json<RefreshRequest>,
) -> Response {
    if !state.tokens[index]
        .scope
        .permits(&format!("{}:{}", req.ecosystem, req.route_id))
    {
        return error(StatusCode::FORBIDDEN, "missing route refresh permission");
    }
    match state.refresh_route(&req.ecosystem, &req.route_id) {
        None => return error(StatusCode::BAD_REQUEST, "unsupported refresh ecosystem"),
        Some(false) => return error(StatusCode::NOT_FOUND, "unknown route"),
        Some(true) => (),
    }
    if !(1..=256).contains(&req.resources.len())
        || req.resources.iter().any(|r| {
            r.trim().is_empty()
                || r.len() > 1024
                || r.contains(['?', '#'])
                || r.contains("://")
                || r.chars().any(char::is_control)
        })
    {
        return error(
            StatusCode::BAD_REQUEST,
            "expected 1–256 resource names or paths (up to 1024 bytes each), without URLs or queries",
        );
    }
    let key = match headers.get("idempotency-key") {
        None => None,
        Some(value) => match value.to_str().map(str::trim) {
            Ok(key) if (1..=256).contains(&key.len()) => Some((index, key.to_owned())),
            _ => return error(StatusCode::BAD_REQUEST, "invalid idempotency key"),
        },
    };
    let mut admission = match state
        .refresh_manager
        .admit(state.replica.cache().clock(), &req, key)
        .await
    {
        Err(e) if matches!(e.root(), OmniCacheProxyError::RefreshBusy) => {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many active refresh jobs",
            );
        }
        Err(e) if matches!(e.root(), OmniCacheProxyError::RefreshConflict) => {
            return error(
                StatusCode::CONFLICT,
                "idempotency key used with a different request",
            );
        }
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "refresh admission failed",
            );
        }
        Ok(job) => job,
    };
    let created = admission.worker.is_some();
    if let Some(worker) = admission.worker.take() {
        tokio::spawn(async move {
            let mut results = Vec::with_capacity(req.resources.len());
            for resource in req.resources {
                results.push(
                    state
                        .refresh_one(&req.ecosystem, &req.route_id, &resource)
                        .await,
                );
            }
            state
                .refresh_manager
                .finish(state.replica.cache().clock(), worker, results);
        });
    }
    let wait = query
        .wait
        .then(|| Duration::from_secs(query.timeout_secs.unwrap_or(30).min(120)));
    let status = if created && !query.wait {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    (status, Json(admission.observe(wait).await)).into_response()
}

pub(super) async fn status(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
) -> Response {
    match state.refresh_manager.get_job(&id).await {
        Some(record) => Json(record).into_response(),
        None => error(StatusCode::NOT_FOUND, "refresh job not found"),
    }
}

pub(super) async fn gc(
    State(state): State<Arc<AdminState>>,
    Extension(Principal(index)): Extension<Principal>,
) -> Response {
    if !state.tokens[index].scope.permits("gc:*") {
        return error(StatusCode::FORBIDDEN, "missing GC permission");
    }
    Json(state.replica.cache().gc_all_shards().await).into_response()
}
