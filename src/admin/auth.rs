use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};

use super::{AdminState, error};
use crate::config::secrets::AdminScope;

#[derive(Clone, Copy)]
pub(super) struct Principal(pub usize);

impl AdminScope {
    pub(super) fn permits(&self, target: &str) -> bool {
        matches!(self, Self::RefreshRoutes(allowed) if allowed.iter().any(|s|s=="*" || s==target))
    }
}

pub(super) async fn require_token(request: Request, next: Next) -> Response {
    if request.extensions().get::<Principal>().is_none() {
        return error(StatusCode::UNAUTHORIZED, "missing admin credentials");
    }
    next.run(request).await
}

pub(super) async fn authenticate(
    State(state): State<Arc<AdminState>>,
    mut request: Request,
    next: Next,
) -> Response {
    // Only absence is anonymous. Never downgrade a rejected token to a guest.
    let headers = request.headers();
    if let Some(header) = headers
        .get(state.auth_header.as_str())
        .or_else(|| headers.get(http::header::AUTHORIZATION))
    {
        let Ok(value) = header.to_str() else {
            return error(StatusCode::UNAUTHORIZED, "invalid admin credentials");
        };
        let value = value.trim();
        let presented = value.strip_prefix("Bearer ").unwrap_or(value).trim();
        let Some(index) = state.tokens.iter().position(|entry| {
            !presented.is_empty()
                && constant_time_eq(entry.secret.expose().as_bytes(), presented.as_bytes())
        }) else {
            return error(StatusCode::UNAUTHORIZED, "invalid admin credentials");
        };
        request.extensions_mut().insert(Principal(index));
    }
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
