//! Dart / Flutter Hosted Pub Repository Specification v2 protocol adapter (`/pub/<route>/...`).
//!
//! Compatible with official `https://pub.dev`, TUNA `https://mirrors.tuna.tsinghua.edu.cn/dart-pub`,
//! and private Hosted Pub servers (`PUB_HOSTED_URL`):
//! - `/api/packages/<package>`: caches raw upstream v2 JSON with singleflight coalescing and
//!   conditional `304` revalidation, rewriting `latest.archive_url` and every
//!   `versions[].archive_url` to `<public_base_url>/pub/<route>/packages/<package>/versions/<version>.tar.gz`
//!   while preserving `archive_sha256`.
//! - `/api/packages/<package>/advisories`: cached security advisories JSON.
//! - `/packages/<package>/versions/<version>.tar.gz` and `/api/archives/<package>-<version>.tar.gz`:
//!   resolves the authoritative upstream `archive_url` and `archive_sha256` from cached
//!   `/api/packages/<package>` metadata, streams via `SpoolManager`, verifies byte-for-byte SHA-256
//!   before publishing to RustFS/S3, and serves RFC 9110 `Range` requests on cached archives.
//! - Strict read-only enforcement (`POST`/`PUT`/`DELETE`/`PATCH` blocked `403`, blocking `dart pub publish`)
//!   and strict `private-pass-through` for `Authorization`/`Cookie`.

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
use crate::config::PubRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, RedirectMode, build_not_modified, build_target_policy, find_header,
    maybe_gunzip, merge_revalidated_validator, send_get_following_redirects,
    send_read_following_redirects, sha256_hex, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 5;
const PUB_V2_ACCEPT: &str = "application/vnd.pub.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PubSurface {
    PackageMetadata { package: String },
    PackageAdvisories { package: String },
    PackageArchive { package: String, version: String },
}

fn is_valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn decode_version_segment(raw: &str) -> Result<String, String> {
    let decoded = raw.replace("%2B", "+").replace("%2b", "+");
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.starts_with('.')
        || decoded.contains('/')
        || decoded.contains('\\')
        || decoded.contains('?')
        || decoded.contains('#')
        || decoded.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(format!("invalid Pub version `{raw}`"));
    }
    Ok(decoded)
}

fn encode_version_for_url(version: &str) -> String {
    version.replace('+', "%2B")
}

/// Classifies and validates a `/pub/<route>/<remainder>` relative path.
pub fn parse_pub_path(remainder: &str) -> Result<PubSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Dart Pub path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in Dart Pub path".into());
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    match segments.as_slice() {
        ["api", "packages", pkg] if is_valid_package_name(pkg) => Ok(PubSurface::PackageMetadata {
            package: (*pkg).to_owned(),
        }),
        ["api", "packages", pkg, "advisories"] if is_valid_package_name(pkg) => {
            Ok(PubSurface::PackageAdvisories {
                package: (*pkg).to_owned(),
            })
        }
        ["packages", pkg, "versions", ver_tar]
            if is_valid_package_name(pkg) && ver_tar.ends_with(".tar.gz") =>
        {
            let ver_raw = ver_tar.strip_suffix(".tar.gz").unwrap();
            let version = decode_version_segment(ver_raw)?;
            Ok(PubSurface::PackageArchive {
                package: (*pkg).to_owned(),
                version,
            })
        }
        ["api", "archives", file] if file.ends_with(".tar.gz") => {
            let stem = file.strip_suffix(".tar.gz").unwrap();
            let (pkg, ver_raw) = stem
                .split_once('-')
                .ok_or_else(|| format!("invalid Pub archive filename `{file}`"))?;
            if !is_valid_package_name(pkg) {
                return Err(format!("invalid Pub package name `{pkg}`"));
            }
            let version = decode_version_segment(ver_raw)?;
            Ok(PubSurface::PackageArchive {
                package: pkg.to_owned(),
                version,
            })
        }
        _ => Err(format!("unsupported Dart Pub surface `{trimmed}`")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubVersionArchiveInfo {
    pub upstream_archive_url: String,
    pub archive_sha256: Option<String>,
}

/// Extracts a map of `version -> PubVersionArchiveInfo` from a Hosted Pub v2 JSON document.
pub fn parse_pub_versions_index(
    raw: &[u8],
    max_bytes: usize,
) -> Result<HashMap<String, PubVersionArchiveInfo>, String> {
    if raw.len() > max_bytes {
        return Err(format!("Dart Pub metadata exceeded {} byte cap", max_bytes));
    }
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid Dart Pub metadata JSON: {e}"))?;
    let mut out = HashMap::new();

    let mut insert_entry = |entry: &serde_json::Value| {
        let Some(ver) = entry.get("version").and_then(|v| v.as_str()) else {
            return;
        };
        let Some(url) = entry.get("archive_url").and_then(|v| v.as_str()) else {
            return;
        };
        let sha256 = entry
            .get("archive_sha256")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase);
        out.insert(
            ver.to_owned(),
            PubVersionArchiveInfo {
                upstream_archive_url: url.to_owned(),
                archive_sha256: sha256,
            },
        );
    };

    if let Some(versions) = val.get("versions").and_then(|v| v.as_array()) {
        for entry in versions {
            insert_entry(entry);
        }
    }
    if let Some(latest) = val.get("latest") {
        insert_entry(latest);
    }
    Ok(out)
}

/// Rewrites `latest.archive_url` and every `versions[].archive_url` in a Hosted Pub v2 JSON
/// document to point to this proxy's canonical `/pub/<route>/packages/<pkg>/versions/<ver>.tar.gz`.
pub fn rewrite_pub_metadata_json(
    raw: &[u8],
    public_base_url: &str,
    route_id: &str,
    package: &str,
    max_bytes: usize,
) -> Result<Bytes, String> {
    if raw.len() > max_bytes {
        return Err(format!("Dart Pub metadata exceeded {} byte cap", max_bytes));
    }
    let mut val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid Dart Pub metadata JSON: {e}"))?;
    let base = public_base_url.trim_end_matches('/');

    let rewrite_obj = |obj: &mut serde_json::Map<String, serde_json::Value>| {
        if let Some(ver) = obj
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        {
            let ver_enc = encode_version_for_url(&ver);
            let rewritten =
                format!("{base}/pub/{route_id}/packages/{package}/versions/{ver_enc}.tar.gz");
            obj.insert(
                "archive_url".to_owned(),
                serde_json::Value::String(rewritten),
            );
        }
    };

    if let Some(latest) = val.get_mut("latest").and_then(|v| v.as_object_mut()) {
        rewrite_obj(latest);
    }
    if let Some(versions) = val.get_mut("versions").and_then(|v| v.as_array_mut()) {
        for entry in versions {
            if let Some(obj) = entry.as_object_mut() {
                rewrite_obj(obj);
            }
        }
    }

    let bytes = serde_json::to_vec(&val)
        .map_err(|e| format!("failed to serialize rewritten Dart Pub JSON: {e}"))?;
    Ok(Bytes::from(bytes))
}

type MetaFlightRx = watch::Receiver<Option<Result<MetaFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct MetaFetchOutcome {
    status: StatusCode,
    content_type: String,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct PubAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, PubRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
}

impl PubAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, PubRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public Pub client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private Pub client: {e}"))?;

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
            in_flight_meta: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&PubRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn hosted_url(&self, route_id: &str) -> String {
        format!(
            "{}/pub/{route_id}",
            self.public_base_url.trim_end_matches('/')
        )
    }

    fn client_for(&self, route: &PubRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn policy_for(&self, route: &PubRouteConfig) -> Result<TargetPolicy, String> {
        build_target_policy(
            &route.upstream_base_url,
            &route.allowed_archive_hosts,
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
                &format!("unknown Dart Pub route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "Dart Pub publish/write operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
        {
            self.metrics
                .pub_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_pub_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            PubSurface::PackageMetadata { package } => {
                self.metrics
                    .pub_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package_metadata(route_id, route, &package, client_headers)
                    .await
            }
            PubSurface::PackageAdvisories { package } => {
                self.metrics
                    .pub_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("api/packages/{package}/advisories");
                self.handle_advisories(route_id, route, &rel, client_headers)
                    .await
            }
            PubSurface::PackageArchive { package, version } => {
                self.metrics
                    .pub_archive_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package_archive(route_id, route, &package, &version, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for a Dart Pub package name (e.g. `path`, `http`).
    pub async fn force_refresh_package(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown Dart Pub route `{route_id}`")),
            };
        };

        let pkg = resource_raw
            .trim()
            .trim_matches('/')
            .strip_prefix("api/packages/")
            .unwrap_or(resource_raw.trim().trim_matches('/'));
        if !is_valid_package_name(pkg) {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid Dart Pub package name".into()),
            };
        }

        let rel = format!("api/packages/{pkg}");
        match self
            .fetch_or_revalidate_meta(route_id, route, "metadata", &rel, true)
            .await
        {
            Ok(out) if out.status.is_success() => {
                let outcome = if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                };
                ResourceRefreshResult {
                    resource: pkg.to_owned(),
                    outcome,
                    detail: Some(format!("metadata={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: pkg.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: pkg.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &PubRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid Dart Pub path");
        }
        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            trimmed
        );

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
            "Pub",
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
            .unwrap_or("application/vnd.pub.v2+json")
            .to_owned();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private Dart Pub body failed: {e}"),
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

    async fn handle_package_metadata(
        &self,
        route_id: &str,
        route: &PubRouteConfig,
        package: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel = format!("api/packages/{package}");
        let key = pub_cache_key(route_id, "metadata", &rel);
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
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                match rewrite_pub_metadata_json(
                    &opened.body,
                    &self.public_base_url,
                    route_id,
                    package,
                    route.max_metadata_bytes as usize,
                ) {
                    Ok(rewritten) => {
                        self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .cache_served_bytes
                            .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                        return build_simple_response(
                            PUB_V2_ACCEPT,
                            rewritten,
                            etag,
                            last_mod,
                            "direct-hit",
                        );
                    }
                    Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e),
                }
            }
        }

        match self
            .fetch_or_revalidate_meta(route_id, route, "metadata", &rel, force_revalidate)
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                match rewrite_pub_metadata_json(
                    &out.body,
                    &self.public_base_url,
                    route_id,
                    package,
                    route.max_metadata_bytes as usize,
                ) {
                    Ok(rewritten) => build_simple_response(
                        PUB_V2_ACCEPT,
                        rewritten,
                        out.etag.as_deref(),
                        out.last_modified.as_deref(),
                        out.cache_status,
                    ),
                    Err(e) => text_error(StatusCode::BAD_GATEWAY, &e),
                }
            }
            Ok(out) => text_error(
                out.status,
                &format!("Dart Pub upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn handle_advisories(
        &self,
        route_id: &str,
        route: &PubRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = pub_cache_key(route_id, "advisories", rel_path);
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
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(PUB_V2_ACCEPT)
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        match self
            .fetch_or_revalidate_meta(route_id, route, "advisories", rel_path, force_revalidate)
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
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
                &format!("Dart Pub advisories returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_revalidate_meta(
        &self,
        route_id: &str,
        route: &PubRouteConfig,
        surface_name: &str,
        rel_path: &str,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let flight_key = format!("{route_id}:{surface_name}:{rel_path}:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_meta.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("Dart Pub metadata singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("Dart Pub singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_meta_inner(
                route_id,
                route,
                surface_name,
                rel_path,
                force_revalidate,
            )
            .await;

        if is_leader {
            let mut guard = self.in_flight_meta.lock().await;
            guard.remove(&flight_key);
            let _ = tx.send(Some(result.clone()));
        }
        result
    }

    async fn fetch_or_revalidate_meta_inner(
        &self,
        route_id: &str,
        route: &PubRouteConfig,
        surface_name: &str,
        rel_path: &str,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let key = pub_cache_key(route_id, surface_name, rel_path);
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
                .unwrap_or(PUB_V2_ACCEPT)
                .to_owned();
            return Ok(MetaFetchOutcome {
                status: StatusCode::OK,
                content_type: ct,
                body: opened.body,
                etag: e.validator.etag.clone(),
                last_modified: e.validator.last_modified.clone(),
                cache_status: "direct-hit",
            });
        }

        let policy = self.policy_for(route)?;
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_path
        );

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(PUB_V2_ACCEPT),
        );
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

        let resp = send_read_following_redirects(
            self.client_for(route),
            &Method::GET,
            &upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            RedirectMode::Negotiated,
            "Pub",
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
                    .unwrap_or(PUB_V2_ACCEPT)
                    .to_owned();
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(MetaFetchOutcome {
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
            return Ok(MetaFetchOutcome {
                status,
                content_type: "text/plain; charset=utf-8".into(),
                body: Bytes::new(),
                etag: None,
                last_modified: None,
                cache_status: "upstream-error",
            });
        }

        let raw_wire = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading Dart Pub metadata body: {e}"))?;
        let raw = maybe_gunzip(&resp_headers, &raw_wire)?;
        if raw.len() > route.max_metadata_bytes as usize {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "Dart Pub metadata `{rel_path}` exceeded cap ({} > {})",
                raw.len(),
                route.max_metadata_bytes
            ));
        }

        // Validate JSON syntax before publishing.
        if serde_json::from_slice::<serde_json::Value>(&raw).is_err() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!("Dart Pub `{rel_path}` returned invalid JSON"));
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
            .unwrap_or(PUB_V2_ACCEPT)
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

        Ok(MetaFetchOutcome {
            status: StatusCode::OK,
            content_type: ct,
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status,
        })
    }

    async fn handle_package_archive(
        &self,
        route_id: &str,
        route: &PubRouteConfig,
        package: &str,
        version: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let resource_id = format!("packages/{package}/versions/{version}.tar.gz");
        let key = pub_cache_key(route_id, "archive", &resource_id);
        let default_ct = "application/gzip";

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

        // Resolve original upstream archive_url and archive_sha256 from /api/packages/<package>.
        let meta_rel = format!("api/packages/{package}");
        let meta_out = match self
            .fetch_or_revalidate_meta(route_id, route, "metadata", &meta_rel, false)
            .await
        {
            Ok(out) if out.status.is_success() => out,
            Ok(out) => {
                return text_error(
                    out.status,
                    &format!(
                        "Dart Pub package metadata for `{package}` returned HTTP {}",
                        out.status.as_u16()
                    ),
                );
            }
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let versions =
            match parse_pub_versions_index(&meta_out.body, route.max_metadata_bytes as usize) {
                Ok(m) => m,
                Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e),
            };

        let Some(ver_info) = versions.get(version) else {
            return text_error(
                StatusCode::NOT_FOUND,
                &format!("Dart Pub version `{package}@{version}` not found in package metadata"),
            );
        };

        if route.require_sha256 && ver_info.archive_sha256.is_none() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("Dart Pub metadata missing archive_sha256 for `{package}@{version}`"),
            );
        }

        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &ver_info.upstream_archive_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "Pub",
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
                &format!(
                    "Dart Pub archive upstream returned HTTP {}",
                    status.as_u16()
                ),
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
                            &format!("oversize Dart Pub archive stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if let Some(ref expected) = ver_info.archive_sha256
                    && sha256_hex(&body) != *expected
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "oversize Dart Pub archive failed archive_sha256 verification",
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
                        &format!("Dart Pub archive stream failed: {e}"),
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
                        "Dart Pub archive exceeded single-object limit mid-stream",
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

        if let Some(ref expected) = ver_info.archive_sha256
            && actual_sha256 != *expected
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "Dart Pub archive `{package}@{version}` SHA-256 mismatch (expected {expected}, got {actual_sha256})"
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

fn pub_cache_key(route_id: &str, surface: &str, resource_id: &str) -> CacheKey {
    CacheKey {
        contract_version: if surface == "archive" { 1 } else { 2 },
        ecosystem: Ecosystem::Pub.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: resource_id.to_owned(),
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
    fn parses_pub_surfaces_and_rejects_traversal() {
        assert_eq!(
            parse_pub_path("api/packages/path"),
            Ok(PubSurface::PackageMetadata {
                package: "path".into()
            })
        );
        assert_eq!(
            parse_pub_path("api/packages/path/advisories"),
            Ok(PubSurface::PackageAdvisories {
                package: "path".into()
            })
        );
        assert_eq!(
            parse_pub_path("packages/path/versions/1.9.1%2B2.tar.gz"),
            Ok(PubSurface::PackageArchive {
                package: "path".into(),
                version: "1.9.1+2".into()
            })
        );
        assert_eq!(
            parse_pub_path("api/archives/path-1.9.1.tar.gz"),
            Ok(PubSurface::PackageArchive {
                package: "path".into(),
                version: "1.9.1".into()
            })
        );
        assert!(parse_pub_path("api/packages/../etc").is_err());
        assert!(parse_pub_path("api/packages/BadCase").is_err());
        assert!(parse_pub_path("packages/path/versions/..tar.gz").is_err());
    }

    #[test]
    fn rewrites_pub_archive_urls_and_preserves_sha256() {
        let sample = br#"{
          "name": "path",
          "latest": {
            "version": "1.9.1+1",
            "archive_url": "https://pub.dev/api/archives/path-1.9.1%2B1.tar.gz",
            "archive_sha256": "75cca69d1490965be98c73ceaea117e8a04dd21217b37b292c9ddbec0d955bc5"
          },
          "versions": [
            {
              "version": "1.9.1+1",
              "archive_url": "https://pub.dev/api/archives/path-1.9.1%2B1.tar.gz",
              "archive_sha256": "75cca69d1490965be98c73ceaea117e8a04dd21217b37b292c9ddbec0d955bc5"
            }
          ]
        }"#;

        let idx = parse_pub_versions_index(sample, 4096).unwrap();
        assert_eq!(
            idx.get("1.9.1+1").unwrap().archive_sha256.as_deref(),
            Some("75cca69d1490965be98c73ceaea117e8a04dd21217b37b292c9ddbec0d955bc5")
        );

        let rewritten =
            rewrite_pub_metadata_json(sample, "https://cache.internal", "pubdev", "path", 4096)
                .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            json["latest"]["archive_url"],
            "https://cache.internal/pub/pubdev/packages/path/versions/1.9.1%2B1.tar.gz"
        );
        assert_eq!(
            json["versions"][0]["archive_url"],
            "https://cache.internal/pub/pubdev/packages/path/versions/1.9.1%2B1.tar.gz"
        );
        assert_eq!(
            json["latest"]["archive_sha256"],
            "75cca69d1490965be98c73ceaea117e8a04dd21217b37b292c9ddbec0d955bc5"
        );
    }
}
