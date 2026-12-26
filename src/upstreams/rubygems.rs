//! RubyGems & Bundler Compact Index repository protocol adapter (`/rubygems/<route>/...`).
//!
//! Supports both official `rubygems.org` / `index.rubygems.org` and TUNA/self-hosted RubyGems mirrors:
//! - Bundler Compact Index metadata (`/names`, `/versions`, `/info/<gem>`) with singleflight
//!   coalescing, conditional `304` revalidation, bounded parsing caps, and RFC 9110 `Range` support.
//! - Legacy RubyGems Marshal indices (`/specs.4.8.gz`, `/latest_specs.4.8.gz`,
//!   `/prerelease_specs.4.8.gz`) and immutable quick gemspecs (`/quick/Marshal.4.8/<spec>.gemspec.rz`).
//! - Immutable `.gem` archives (`/gems/<name>-<ver>[-<platform>].gem`) verified byte-for-byte
//!   against the SHA-256 `checksum:<64-hex>` recorded in `/info/<gem>` before publishing to S3/RustFS.
//! - Strict read-only enforcement (`POST`/`PUT`/`DELETE`/`PATCH` blocked `403`) and strict
//!   `private-pass-through` for `Authorization`/`Cookie`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::RubyGemsRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header,
    merge_revalidated_validator, send_get_following_redirects, sha256_hex, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_LEGACY_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_QUICK_GEMSPEC_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RubyGemsSurface {
    CompactNames,
    CompactVersions,
    CompactInfo { gem_name: String },
    LegacySpecs { filename: String },
    QuickGemspec { filename: String },
    GemArchive { filename: String },
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('.')
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('?')
        && !seg.contains('#')
        && seg.bytes().all(|b| b > 0x20 && b < 0x7f)
}

/// Classifies and validates a `/rubygems/<route>/<remainder>` relative path.
pub fn parse_rubygems_path(remainder: &str) -> Result<RubyGemsSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty RubyGems path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in RubyGems path".into());
    }

    match trimmed {
        "names" => return Ok(RubyGemsSurface::CompactNames),
        "versions" => return Ok(RubyGemsSurface::CompactVersions),
        "specs.4.8.gz" | "latest_specs.4.8.gz" | "prerelease_specs.4.8.gz" => {
            return Ok(RubyGemsSurface::LegacySpecs {
                filename: trimmed.to_owned(),
            });
        }
        _ => {}
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|s| !is_safe_segment(s)) {
        return Err(format!("invalid RubyGems path segment in `{trimmed}`"));
    }

    match segments.as_slice() {
        ["info", gem_name] => Ok(RubyGemsSurface::CompactInfo {
            gem_name: (*gem_name).to_owned(),
        }),
        ["gems", filename] if filename.ends_with(".gem") && filename.len() > 4 => {
            Ok(RubyGemsSurface::GemArchive {
                filename: (*filename).to_owned(),
            })
        }
        ["quick", "Marshal.4.8", filename]
            if filename.ends_with(".gemspec.rz") && filename.len() > 11 =>
        {
            Ok(RubyGemsSurface::QuickGemspec {
                filename: (*filename).to_owned(),
            })
        }
        _ => Err(format!("unsupported RubyGems surface `{trimmed}`")),
    }
}

/// Parses a Bundler Compact Index `/info/<gem>` document into a map of
/// `version[-platform]` -> lowercase 64-hex SHA-256 checksum.
pub fn parse_compact_index_info(
    raw: &[u8],
    max_bytes: usize,
) -> Result<HashMap<String, String>, String> {
    if raw.len() > max_bytes {
        return Err(format!(
            "RubyGems compact index /info exceeded {} byte cap",
            max_bytes
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| format!("RubyGems /info document is not valid UTF-8: {e}"))?;

    let mut out = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let Some((left, right)) = trimmed.split_once('|') else {
            continue;
        };
        let Some(ver_platform) = left.split_whitespace().next() else {
            continue;
        };
        if ver_platform.is_empty() {
            continue;
        }
        for attr in right.split(',') {
            let attr = attr.trim();
            if let Some(hex_val) = attr.strip_prefix("checksum:") {
                let cleaned = hex_val.trim();
                if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
                    out.insert(ver_platform.to_owned(), cleaned.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(out)
}

/// Generates candidate `(gem_name, version_and_platform)` splits for `<filename>.gem`.
///
/// Prioritizes splits where the version portion starts with an ASCII digit (e.g.
/// `aws-sdk-core-3.190.0.gem` -> `("aws-sdk-core", "3.190.0")`,
/// `nokogiri-1.16.0-x86_64-linux.gem` -> `("nokogiri", "1.16.0-x86_64-linux")`).
pub fn gem_filename_candidates(filename: &str) -> Vec<(String, String)> {
    let Some(stem) = filename.strip_suffix(".gem") else {
        return Vec::new();
    };
    let mut digit_first = Vec::new();
    let mut fallback = Vec::new();
    for (idx, ch) in stem.char_indices() {
        if ch == '-' && idx > 0 && idx + 1 < stem.len() {
            let name = &stem[..idx];
            let ver = &stem[idx + 1..];
            let pair = (name.to_owned(), ver.to_owned());
            if ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                digit_first.push(pair);
            } else {
                fallback.push(pair);
            }
        }
    }
    // Check longest gem name with digit-starting version first (handles `aws-sdk-core-3.190.0`
    // and `foo-1.0.0-x86_64-linux` without extra upstream lookups).
    digit_first.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    digit_first.extend(fallback);
    digit_first
}

type IndexFlightRx = watch::Receiver<Option<Result<IndexFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct IndexFetchOutcome {
    status: StatusCode,
    content_type: String,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct RubyGemsAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, RubyGemsRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_index: Mutex<HashMap<String, IndexFlightRx>>,
}

impl RubyGemsAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, RubyGemsRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public RubyGems client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private RubyGems client: {e}"))?;

        Ok(Arc::new(Self {
            public_base_url,
            config_revision,
            routes,
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
            in_flight_index: Mutex::new(HashMap::new()),
        }))
    }

    pub fn public_base_url(&self) -> &str {
        &self.public_base_url
    }

    pub fn route_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.routes.keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn route_config(&self, route_id: &str) -> Option<&RubyGemsRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn source_base_url(&self, route_id: &str) -> String {
        format!(
            "{}/rubygems/{route_id}/",
            self.public_base_url.trim_end_matches('/')
        )
    }

    fn client_for(&self, route: &RubyGemsRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn compact_base<'a>(&self, route: &'a RubyGemsRouteConfig) -> &'a str {
        route
            .compact_index_base_url
            .as_deref()
            .unwrap_or(route.upstream_base_url.as_str())
    }

    fn policy_for(
        &self,
        base_url: &str,
        route: &RubyGemsRouteConfig,
    ) -> Result<TargetPolicy, String> {
        build_target_policy(
            base_url,
            &route.allowed_redirect_hosts,
            route.allow_private_upstream,
        )
    }

    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some(route) = self.routes.get(route_id) else {
            return text_error(
                StatusCode::NOT_FOUND,
                &format!("unknown RubyGems route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "RubyGems write/push operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        // Strict early credential isolation: private RubyGems requests bypass cache completely.
        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
        {
            self.metrics
                .rubygems_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_rubygems_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            RubyGemsSurface::CompactNames => {
                self.metrics
                    .rubygems_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_index_surface(
                    route_id,
                    route,
                    self.compact_base(route),
                    "names",
                    "names",
                    "text/plain; charset=utf-8",
                    route.max_info_bytes as usize,
                    client_headers,
                )
                .await
            }
            RubyGemsSurface::CompactVersions => {
                self.metrics
                    .rubygems_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_index_surface(
                    route_id,
                    route,
                    self.compact_base(route),
                    "versions",
                    "versions",
                    "text/plain; charset=utf-8",
                    MAX_LEGACY_INDEX_BYTES,
                    client_headers,
                )
                .await
            }
            RubyGemsSurface::CompactInfo { gem_name } => {
                self.metrics
                    .rubygems_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("info/{gem_name}");
                self.handle_index_surface(
                    route_id,
                    route,
                    self.compact_base(route),
                    "info",
                    &rel,
                    "text/plain; charset=utf-8",
                    route.max_info_bytes as usize,
                    client_headers,
                )
                .await
            }
            RubyGemsSurface::LegacySpecs { filename } => {
                self.metrics
                    .rubygems_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_index_surface(
                    route_id,
                    route,
                    &route.upstream_base_url,
                    "legacy_specs",
                    &filename,
                    "application/x-gzip",
                    MAX_LEGACY_INDEX_BYTES,
                    client_headers,
                )
                .await
            }
            RubyGemsSurface::QuickGemspec { filename } => {
                self.metrics
                    .rubygems_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("quick/Marshal.4.8/{filename}");
                self.handle_quick_gemspec(route_id, route, &rel, client_headers)
                    .await
            }
            RubyGemsSurface::GemArchive { filename } => {
                self.metrics
                    .rubygems_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_gem_archive(route_id, route, &filename, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for a gem's Compact Index `/info/<gem>` or top-level index file
    /// (`versions`, `names`, `specs.4.8.gz`, `latest_specs.4.8.gz`, `prerelease_specs.4.8.gz`).
    pub async fn force_refresh_resource(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown RubyGems route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('\\')
            || trimmed.contains('?')
        {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid RubyGems resource name".into()),
            };
        }

        let (base_url, surface_name, rel_path, default_ct, max_bytes) = match trimmed {
            "names" => (
                self.compact_base(route),
                "names",
                "names".to_owned(),
                "text/plain; charset=utf-8",
                route.max_info_bytes as usize,
            ),
            "versions" => (
                self.compact_base(route),
                "versions",
                "versions".to_owned(),
                "text/plain; charset=utf-8",
                MAX_LEGACY_INDEX_BYTES,
            ),
            "specs.4.8.gz" | "latest_specs.4.8.gz" | "prerelease_specs.4.8.gz" => (
                route.upstream_base_url.as_str(),
                "legacy_specs",
                trimmed.to_owned(),
                "application/x-gzip",
                MAX_LEGACY_INDEX_BYTES,
            ),
            other => {
                let gem = other.strip_prefix("info/").unwrap_or(other);
                if !is_safe_segment(gem) {
                    return ResourceRefreshResult {
                        resource: resource_raw.to_owned(),
                        outcome: ResourceRefreshOutcome::Failed,
                        detail: Some("invalid RubyGems gem name".into()),
                    };
                }
                (
                    self.compact_base(route),
                    "info",
                    format!("info/{gem}"),
                    "text/plain; charset=utf-8",
                    route.max_info_bytes as usize,
                )
            }
        };

        match self
            .fetch_or_revalidate_index(
                route_id,
                route,
                base_url,
                surface_name,
                &rel_path,
                default_ct,
                max_bytes,
                true,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let outcome = if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                };
                ResourceRefreshResult {
                    resource: rel_path,
                    outcome,
                    detail: Some(format!("index={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: rel_path,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: rel_path,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &RubyGemsRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid RubyGems path");
        }
        let base = if trimmed == "names" || trimmed == "versions" || trimmed.starts_with("info/") {
            self.compact_base(route)
        } else {
            route.upstream_base_url.as_str()
        };
        let policy = match self.policy_for(base, route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!("{}/{}", base.trim_end_matches('/'), trimmed);

        let mut forward_hdrs = HeaderMap::new();
        for name in [
            http::header::AUTHORIZATION,
            http::header::COOKIE,
            http::header::ACCEPT,
            http::header::IF_NONE_MATCH,
            http::header::IF_MODIFIED_SINCE,
            http::header::RANGE,
            http::header::USER_AGENT,
        ] {
            if let Some(v) = client_headers.get(&name) {
                forward_hdrs.insert(name, v.clone());
            }
        }

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &forward_hdrs,
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "RubyGems",
        )
        .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let ct = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private RubyGems body failed: {e}"),
                );
            }
        };
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&ct) {
            headers.insert(http::header::CONTENT_TYPE, v);
        }
        headers.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static("private-pass-through"),
        );
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_index_surface(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        base_url: &str,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = rubygems_cache_key(route_id, surface_name, rel_path);
        let now = self.clock.now_secs();
        let force_revalidate = client_headers
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("no-cache"));

        if !force_revalidate
            && let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && can_reuse_without_revalidation(
                &entry,
                route.revalidate_after_secs,
                client_headers,
                now,
            )
        {
            let etag = entry.validator.etag.as_deref();
            let last_mod = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, "direct-hit");
            }
            if let Some((range_resp, served)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                default_ct,
                etag,
                last_mod,
                "direct-hit",
            )
            .await
            {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(served, Ordering::Relaxed);
                return range_resp;
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(default_ct)
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        match self
            .fetch_or_revalidate_index(
                route_id,
                route,
                base_url,
                surface_name,
                rel_path,
                default_ct,
                max_bytes,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                // Re-check cached Range if caller requested incremental byte slice (Bundler Compact Index).
                if client_headers.contains_key(http::header::RANGE)
                    && let LookupResult::Hit(entry) = self.cache.lookup(&key).await
                    && let Some((range_resp, served)) = try_serve_cached_range(
                        &self.cache,
                        &key,
                        &entry,
                        client_headers,
                        &out.content_type,
                        out.etag.as_deref(),
                        out.last_modified.as_deref(),
                        out.cache_status,
                    )
                    .await
                {
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(served, Ordering::Relaxed);
                    return range_resp;
                }
                build_simple_response(
                    &out.content_type,
                    out.body,
                    out.etag.as_deref(),
                    out.last_modified.as_deref(),
                    out.cache_status,
                )
            }
            Ok(out) => text_error(
                out.status,
                &format!("RubyGems upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_index(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        base_url: &str,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let flight_key = format!("{route_id}:{surface_name}:{rel_path}:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_index.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("RubyGems index singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("RubyGems singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_index_inner(
                route_id,
                route,
                base_url,
                surface_name,
                rel_path,
                default_ct,
                max_bytes,
                force_revalidate,
            )
            .await;

        if is_leader {
            let mut guard = self.in_flight_index.lock().await;
            guard.remove(&flight_key);
            let _ = tx.send(Some(result.clone()));
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_index_inner(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        base_url: &str,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let key = rubygems_cache_key(route_id, surface_name, rel_path);
        let prev_entry = match self.cache.lookup(&key).await {
            LookupResult::Hit(e) => Some(e),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        if !force_revalidate
            && let Some(ref e) = prev_entry
            && can_reuse_without_revalidation(
                e,
                route.revalidate_after_secs,
                &HeaderMap::new(),
                self.clock.now_secs(),
            )
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, e).await
        {
            let ct = find_header(&opened.meta.headers, "content-type")
                .unwrap_or(default_ct)
                .to_owned();
            return Ok(IndexFetchOutcome {
                status: StatusCode::OK,
                content_type: ct,
                body: opened.body,
                etag: e.validator.etag.clone(),
                last_modified: e.validator.last_modified.clone(),
                cache_status: "direct-hit",
            });
        }

        let policy = self.policy_for(base_url, route)?;
        let upstream_url = format!("{}/{}", base_url.trim_end_matches('/'), rel_path);

        let mut req_headers = HeaderMap::new();
        if let Some(ref prev) = prev_entry {
            if let Some(ref etag) = prev.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                req_headers.insert(http::header::IF_NONE_MATCH, v);
            }
            if let Some(ref lm) = prev.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                req_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        let resp = send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "RubyGems",
        )
        .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(prev) = prev_entry
        {
            let merged_validator = merge_revalidated_validator(&prev.validator, &resp_headers);
            let _ = self
                .cache
                .revise_revalidated(&key, &prev, merged_validator.clone())
                .await;
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &prev).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(default_ct)
                    .to_owned();
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(IndexFetchOutcome {
                    status: StatusCode::OK,
                    content_type: ct,
                    body: opened.body,
                    etag: merged_validator.etag,
                    last_modified: merged_validator.last_modified,
                    cache_status: "revalidated-hit",
                });
            }
        }

        if !status.is_success() {
            return Ok(IndexFetchOutcome {
                status,
                content_type: "text/plain; charset=utf-8".into(),
                body: Bytes::new(),
                etag: None,
                last_modified: None,
                cache_status: "upstream-error",
            });
        }

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed to read RubyGems index body: {e}"))?;
        if raw.len() > max_bytes {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "RubyGems index `{rel_path}` exceeded max cap ({} > {})",
                raw.len(),
                max_bytes
            ));
        }

        // Validate /info/<gem> syntax before publishing to cache.
        if surface_name == "info" {
            parse_compact_index_info(&raw, max_bytes).inspect_err(|_| {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
            })?;
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_ct)
            .to_owned();
        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        let cacheable = !cc.forbids_shared_storage() && !has_vary_star(&resp_headers);

        let cache_status = if cacheable {
            let meta = ObjectEnvelopeMeta {
                status_code: StatusCode::OK.as_u16(),
                headers: vec![("content-type".into(), ct.clone())],
                content_length: raw.len() as u64,
                sha256_hex: sha256_hex(&raw),
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &raw,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await
            {
                "origin-fill"
            } else {
                "pass-through"
            }
        } else {
            "pass-through"
        };

        Ok(IndexFetchOutcome {
            status: StatusCode::OK,
            content_type: ct,
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status,
        })
    }

    async fn handle_quick_gemspec(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = rubygems_cache_key(route_id, "gemspec", rel_path);
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let etag = entry.validator.etag.as_deref();
            let last_mod = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, "direct-hit");
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/octet-stream")
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        let policy = match self.policy_for(&route.upstream_base_url, route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_path
        );
        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "RubyGems",
        )
        .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if !status.is_success() {
            return text_error(
                status,
                &format!("RubyGems quick gemspec returned HTTP {}", status.as_u16()),
            );
        }

        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed to read RubyGems quick gemspec: {e}"),
                );
            }
        };
        if raw.len() > MAX_QUICK_GEMSPEC_BYTES {
            return text_error(
                StatusCode::BAD_GATEWAY,
                "RubyGems quick gemspec exceeded size cap",
            );
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: StatusCode::OK.as_u16(),
                headers: vec![("content-type".into(), ct.clone())],
                content_length: raw.len() as u64,
                sha256_hex: sha256_hex(&raw),
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &raw,
                    validator.clone(),
                    route.artifact_retention_ttl_secs as i64,
                )
                .await
            {
                "origin-fill"
            } else {
                "pass-through"
            }
        } else {
            "pass-through"
        };

        build_simple_response(
            &ct,
            raw,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            cache_status,
        )
    }

    async fn resolve_gem_sha256(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        filename: &str,
    ) -> Result<Option<String>, String> {
        let candidates = gem_filename_candidates(filename);
        let mut last_err = None;
        for (gem_name, ver_platform) in candidates {
            let rel = format!("info/{gem_name}");
            match self
                .fetch_or_revalidate_index(
                    route_id,
                    route,
                    self.compact_base(route),
                    "info",
                    &rel,
                    "text/plain; charset=utf-8",
                    route.max_info_bytes as usize,
                    false,
                )
                .await
            {
                Ok(out) if out.status.is_success() => {
                    let checksums =
                        parse_compact_index_info(&out.body, route.max_info_bytes as usize)?;
                    if let Some(sha) = checksums.get(&ver_platform) {
                        return Ok(Some(sha.clone()));
                    }
                }
                Ok(out) if out.status == StatusCode::NOT_FOUND => continue,
                Ok(out) => {
                    last_err = Some(format!(
                        "RubyGems /info/{gem_name} returned HTTP {}",
                        out.status.as_u16()
                    ));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
        Ok(None)
    }

    async fn handle_gem_archive(
        &self,
        route_id: &str,
        route: &RubyGemsRouteConfig,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel_path = format!("gems/{filename}");
        let key = rubygems_cache_key(route_id, "gem", &rel_path);
        let default_ct = "application/octet-stream";

        // Fast path: immutable `.gem` hit in shared RustFS cache.
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let etag = entry.validator.etag.as_deref();
            let last_mod = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, "direct-hit");
            }
            if let Some((range_resp, served)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                default_ct,
                etag,
                last_mod,
                "direct-hit",
            )
            .await
            {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(served, Ordering::Relaxed);
                return range_resp;
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(default_ct)
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        // Resolve authoritative SHA-256 from Compact Index `/info/<gem>`.
        let expected_sha256 = match self.resolve_gem_sha256(route_id, route, filename).await {
            Ok(Some(sha)) => Some(sha),
            Ok(None) if route.require_checksum => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("RubyGems /info missing SHA-256 checksum for `{filename}`"),
                );
            }
            Ok(None) => None,
            Err(msg) if route.require_checksum => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(StatusCode::BAD_GATEWAY, &msg);
            }
            Err(_) => None,
        };

        let policy = match self.policy_for(&route.upstream_base_url, route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_path
        );
        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "RubyGems",
        )
        .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if !status.is_success() {
            return text_error(
                status,
                &format!("RubyGems gem download returned HTTP {}", status.as_u16()),
            );
        }

        let content_len_hint = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let mut spool_writer = match self.spool.begin(content_len_hint) {
            Ok(w) => w,
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("oversize RubyGems download failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if let Some(ref expected) = expected_sha256
                    && sha256_hex(&body) != *expected
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "oversize RubyGems archive failed SHA-256 verification",
                    );
                }
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                return build_simple_response(
                    default_ct,
                    body,
                    None,
                    None,
                    "oversize-pass-through",
                );
            }
            Err(e) => {
                return text_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("spool init failed: {e}"),
                );
            }
        };

        let mut body_stream = resp.into_body();
        let mut raw_bytes = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("RubyGems archive stream failed: {e}"),
                    );
                }
            };
            if let Some(chunk) = frame.data_ref() {
                if let Err(
                    SpoolError::ObjectTooLarge { .. }
                    | SpoolError::ConcurrentBudgetExhausted { .. },
                ) = spool_writer.write_chunk(chunk)
                {
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "RubyGems archive exceeded single-object limit mid-stream",
                    );
                }
                raw_bytes.extend_from_slice(chunk);
            }
        }

        let staged = match spool_writer.finish() {
            Ok(s) => s,
            Err(e) => {
                return text_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("spool finalize failed: {e}"),
                );
            }
        };
        let actual_len = staged.size();
        let actual_sha256 = staged.sha256_hex().to_owned();
        drop(staged);

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(actual_len, Ordering::Relaxed);

        if let Some(ref expected) = expected_sha256
            && actual_sha256 != *expected
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "RubyGems archive `{filename}` SHA-256 mismatch (expected {expected}, got {actual_sha256})"
                ),
            );
        }

        let body = Bytes::from(raw_bytes);
        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_ct)
            .to_owned();
        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: StatusCode::OK.as_u16(),
                headers: vec![("content-type".into(), ct.clone())],
                content_length: body.len() as u64,
                sha256_hex: actual_sha256,
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &body,
                    validator.clone(),
                    route.artifact_retention_ttl_secs as i64,
                )
                .await
            {
                "origin-fill"
            } else {
                "pass-through"
            }
        } else {
            "pass-through"
        };

        build_simple_response(
            &ct,
            body,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            cache_status,
        )
    }
}

fn rubygems_cache_key(route_id: &str, surface: &str, rel_path: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::RubyGems.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: rel_path.to_owned(),
        representation: "raw".to_owned(),
    }
}

fn build_simple_response(
    content_type: &str,
    body: Bytes,
    etag: Option<&str>,
    last_modified: Option<&str>,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, v);
    }
    headers.insert(
        http::header::ACCEPT_RANGES,
        HeaderValue::from_static("bytes"),
    );
    if let Some(tag) = etag
        && let Ok(v) = HeaderValue::from_str(tag)
    {
        headers.insert(http::header::ETAG, v);
    }
    if let Some(lm) = last_modified
        && let Ok(v) = HeaderValue::from_str(lm)
    {
        headers.insert(http::header::LAST_MODIFIED, v);
    }
    headers.insert(
        HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rubygems_surfaces_and_rejects_traversal() {
        assert_eq!(
            parse_rubygems_path("names"),
            Ok(RubyGemsSurface::CompactNames)
        );
        assert_eq!(
            parse_rubygems_path("versions"),
            Ok(RubyGemsSurface::CompactVersions)
        );
        assert_eq!(
            parse_rubygems_path("info/rack"),
            Ok(RubyGemsSurface::CompactInfo {
                gem_name: "rack".into()
            })
        );
        assert_eq!(
            parse_rubygems_path("specs.4.8.gz"),
            Ok(RubyGemsSurface::LegacySpecs {
                filename: "specs.4.8.gz".into()
            })
        );
        assert_eq!(
            parse_rubygems_path("quick/Marshal.4.8/rack-1.0.0.gemspec.rz"),
            Ok(RubyGemsSurface::QuickGemspec {
                filename: "rack-1.0.0.gemspec.rz".into()
            })
        );
        assert_eq!(
            parse_rubygems_path("gems/rack-1.0.0.gem"),
            Ok(RubyGemsSurface::GemArchive {
                filename: "rack-1.0.0.gem".into()
            })
        );
        assert!(parse_rubygems_path("../etc/passwd").is_err());
        assert!(parse_rubygems_path("gems/not-a-gem.txt").is_err());
        assert!(parse_rubygems_path("info/a/b").is_err());
        assert!(parse_rubygems_path("api/v1/gems").is_err());
    }

    #[test]
    fn parses_compact_index_info_and_enforces_cap() {
        let sample = b"---\n\
1.0.0 |checksum:b1147fd2991884dfbac9b101b0c88a0f0fc71abbd1bd24fb29cde3fdfc8ebd77,created_at:2009-07-25T18:02:12Z\n\
1.16.0-x86_64-linux mini_portile2:~> 2.8.2|checksum:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,ruby:>= 3.0\n";
        let map = parse_compact_index_info(sample, 4096).unwrap();
        assert_eq!(
            map.get("1.0.0").map(String::as_str),
            Some("b1147fd2991884dfbac9b101b0c88a0f0fc71abbd1bd24fb29cde3fdfc8ebd77")
        );
        assert_eq!(
            map.get("1.16.0-x86_64-linux").map(String::as_str),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(parse_compact_index_info(sample, 16).is_err());
    }

    #[test]
    fn generates_prioritized_gem_filename_candidates() {
        let c1 = gem_filename_candidates("aws-sdk-core-3.190.0.gem");
        assert_eq!(
            c1.first(),
            Some(&("aws-sdk-core".to_owned(), "3.190.0".to_owned()))
        );
        let c2 = gem_filename_candidates("nokogiri-1.16.0-x86_64-linux.gem");
        assert!(c2.contains(&("nokogiri".to_owned(), "1.16.0-x86_64-linux".to_owned())));
    }
}
