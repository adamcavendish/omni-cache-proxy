use axum::{
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};

#[cfg(debug_assertions)]
#[allow(unused_imports)]
use rust_embed as _;

#[cfg(not(debug_assertions))]
use axum::{body::Body, http::header};
#[cfg(not(debug_assertions))]
use rust_embed::RustEmbed;

#[cfg(not(debug_assertions))]
#[derive(RustEmbed)]
#[folder = "apps/admin/dist"]
struct AdminAssets;

#[cfg(not(debug_assertions))]
pub async fn serve_embedded_static(uri: Uri) -> Response {
    let Some((path, asset)) = resolve_static_asset(uri.path(), AdminAssets::get) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Response::builder()
        .header(header::CONTENT_TYPE, static_content_type(path))
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
        )
        .body(Body::from(asset.data.into_owned()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(debug_assertions)]
pub async fn serve_embedded_static(_uri: Uri) -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// Resolves an embedded admin asset path.
///
/// SPA fallback to `index.html` applies ONLY to extensionless UI navigation paths;
/// missing `/admin/api/*` endpoints and missing static files (paths with a file extension
/// or under `/assets/`) return `None` so callers receive a real `404 Not Found`.
#[cfg(any(not(debug_assertions), test))]
pub(crate) fn resolve_static_asset<Asset>(
    uri_path: &str,
    mut get: impl FnMut(&str) -> Option<Asset>,
) -> Option<(&str, Asset)> {
    let trimmed = uri_path.trim_start_matches('/').trim();
    if trimmed.contains("..") {
        return None;
    }
    if trimmed == "admin/api" || trimmed.starts_with("admin/api/") {
        return None;
    }

    let requested_path = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if let Some(asset) = get(requested_path) {
        return Some((requested_path, asset));
    }

    let last_segment = requested_path.rsplit('/').next().unwrap_or_default();
    let looks_like_static_file =
        requested_path.starts_with("assets/") || last_segment.contains('.');
    if looks_like_static_file {
        return None;
    }

    get("index.html").map(|asset| ("index.html", asset))
}

#[cfg(any(not(debug_assertions), test))]
pub(crate) fn static_content_type(path: &str) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensionless_spa_route_falls_back_to_index_html() {
        let (path, body) = resolve_static_asset("/ecosystems/crates-io", |p| {
            (p == "index.html").then_some("<html></html>")
        })
        .expect("SPA deep link should fall back to index.html");
        assert_eq!(path, "index.html");
        assert_eq!(body, "<html></html>");
        assert_eq!(static_content_type(path), "text/html");
    }

    #[test]
    fn missing_static_asset_and_admin_api_return_none_for_real_404() {
        assert!(
            resolve_static_asset("/assets/missing.js", |p| {
                (p == "index.html").then_some("<html></html>")
            })
            .is_none()
        );
        assert!(
            resolve_static_asset("/admin/api/unknown", |p| {
                (p == "index.html").then_some("<html></html>")
            })
            .is_none()
        );
    }

    #[cfg(not(debug_assertions))]
    #[tokio::test]
    async fn release_embedded_ui_serves_html_and_preserves_asset_and_api_404s() {
        use http_body_util::BodyExt;

        let root = serve_embedded_static(Uri::from_static("/")).await;
        assert_eq!(root.status(), StatusCode::OK);
        assert_eq!(
            root.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html")
        );
        assert_eq!(root.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(
            root.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        let root_body = root.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&root_body).unwrap();
        assert!(html.contains("Omni Cache Proxy Admin"));

        let deep = serve_embedded_static(Uri::from_static("/crates-io")).await;
        assert_eq!(deep.status(), StatusCode::OK);

        let notices = serve_embedded_static(Uri::from_static("/third-party-notices.txt")).await;
        assert_eq!(notices.status(), StatusCode::OK);
        assert_eq!(notices.headers()[header::CONTENT_TYPE], "text/plain");

        let missing_js = serve_embedded_static(Uri::from_static("/assets/does-not-exist.js")).await;
        assert_eq!(missing_js.status(), StatusCode::NOT_FOUND);

        let missing_api =
            serve_embedded_static(Uri::from_static("/admin/api/does-not-exist")).await;
        assert_eq!(missing_api.status(), StatusCode::NOT_FOUND);
    }
}
