use super::{AdminState, error};
use crate::config::secrets::AdminScope;
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(super) struct Principal(pub usize);

impl AdminScope {
    pub(super) fn permits(&self, target: &str) -> bool {
        matches!(self, Self::RefreshRoutes(allowed) if allowed.iter().any(|s|s=="*" || s==target))
    }
}

pub(super) async fn authenticate(
    State(state): State<Arc<AdminState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    if state.tokens.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "no admin tokens configured" })),
        )
            .into_response();
    }

    let raw_token = headers
        .get(state.config.listeners.admin.auth_header.as_str())
        .or_else(|| headers.get(http::header::AUTHORIZATION))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).trim());

    let Some(presented) = raw_token.filter(|t| !t.is_empty()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "missing admin credentials" })),
        )
            .into_response();
    };

    let Some(principal) = state
        .tokens
        .iter()
        .position(|entry| constant_time_eq(entry.secret.expose().as_bytes(), presented.as_bytes()))
    else {
        return error(StatusCode::UNAUTHORIZED, "invalid admin credentials");
    };
    request.extensions_mut().insert(Principal(principal));
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
