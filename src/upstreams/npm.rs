use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::NpmRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    build_not_modified, build_target_policy, maybe_gunzip, send_get_following_redirects, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::sha1_util::sha1_digest;

const MAX_REDIRECT_HOPS: usize = 3;
const CORGI_ACCEPT: &str = "application/vnd.npm.install-v1+json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackumentVariant {
    Corgi,
    Full,
}

impl PackumentVariant {
    pub fn from_accept_headers(headers: &HeaderMap) -> Self {
        for val in headers.get_all(http::header::ACCEPT) {
            if let Ok(raw) = val.to_str()
                && raw.contains(CORGI_ACCEPT)
            {
                return Self::Corgi;
            }
        }
        Self::Full
    }

    fn representation(self) -> &'static str {
        match self {
            Self::Corgi => "corgi-json",
            Self::Full => "full-json",
        }
    }

    fn upstream_accept(self) -> &'static str {
        match self {
            Self::Corgi => CORGI_ACCEPT,
            Self::Full => "application/json",
        }
    }

    fn response_content_type(self) -> &'static str {
        match self {
            Self::Corgi => "application/vnd.npm.install-v1+json",
            Self::Full => "application/json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpmSurface {
    Packument { package: String },
    Tarball { package: String, filename: String },
}

/// Parses a path remainder under `/npm/<route_id>/` into a typed npm Registry surface.
///
/// Handles both encoded (`@scope%2fpkg`) and unencoded (`@scope/pkg`) scoped package names,
/// as well as rewritten tarball paths (`tarballs/<pkg>/-/<file>.tgz`) and direct tarball paths
/// (`<pkg>/-/<file>.tgz`).
pub fn parse_npm_path(remainder: &str) -> Result<NpmSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty npm registry path".into());
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control or backslash character in npm path".into());
    }

    if let Some(tb_rest) = trimmed.strip_prefix("tarballs/") {
        return parse_tarball_subpath(tb_rest);
    }

    if trimmed.contains("/-/") {
        return parse_tarball_subpath(trimmed);
    }

    let package = normalize_npm_package_name(trimmed)?;
    Ok(NpmSurface::Packument { package })
}

fn parse_tarball_subpath(subpath: &str) -> Result<NpmSurface, String> {
    let Some((raw_pkg, filename)) = subpath.split_once("/-/") else {
        return Err("invalid npm tarball path (expected <pkg>/-/<file>)".into());
    };
    let package = normalize_npm_package_name(raw_pkg)?;
    validate_tarball_filename(filename)?;
    Ok(NpmSurface::Tarball {
        package,
        filename: filename.to_owned(),
    })
}

/// Normalizes an npm package name (`pkg`, `@scope/pkg`, `@scope%2fpkg`, `@scope%2Fpkg`).
pub fn normalize_npm_package_name(raw: &str) -> Result<String, String> {
    let decoded = raw.replace("%2f", "/").replace("%2F", "/");
    if decoded.is_empty()
        || decoded.contains("..")
        || decoded.contains('?')
        || decoded.contains('#')
    {
        return Err(format!("invalid npm package name `{raw}`"));
    }
    if let Some(rest) = decoded.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return Err(format!("invalid scoped npm package name `{raw}`"));
        };
        if !is_valid_npm_segment(scope) || !is_valid_npm_segment(name) || name.contains('/') {
            return Err(format!("invalid scoped npm package name `{raw}`"));
        }
        Ok(format!("@{scope}/{name}"))
    } else {
        if decoded.contains('/') || !is_valid_npm_segment(&decoded) {
            return Err(format!("invalid npm package name `{raw}`"));
        }
        Ok(decoded)
    }
}

fn is_valid_npm_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('.')
        && !seg.starts_with('_')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn validate_tarball_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains("..")
        || filename.contains('?')
        || filename.contains('#')
        || !filename.ends_with(".tgz")
    {
        return Err(format!("invalid npm tarball filename `{filename}`"));
    }
    Ok(())
}

/// Encodes a canonical npm package name for upstream registry requests (`@scope/pkg` -> `@scope%2Fpkg`).
fn encode_package_for_upstream(package: &str) -> String {
    if package.starts_with('@') {
        package.replace('/', "%2F")
    } else {
        package.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedTarballSpec {
    upstream_url: String,
    integrity_sha512: Option<Vec<u8>>,
    shasum_sha1_hex: Option<String>,
    digest_tag: String,
}

type PackumentFlightRx = watch::Receiver<Option<Result<PackumentFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct PackumentFetchOutcome {
    status: StatusCode,
    raw_body: Bytes,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct NpmAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, NpmRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_packuments: Mutex<HashMap<String, PackumentFlightRx>>,
}

impl NpmAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, NpmRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(60))
                .map_err(|e| e.to_string())?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(60))
                .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            public_base_url: public_base_url.trim_end_matches('/').to_owned(),
            config_revision,
            routes,
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
            in_flight_packuments: Mutex::new(HashMap::new()),
        }))
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn route_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.routes.keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn route_config(&self, route_id: &str) -> Option<&NpmRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn registry_url(&self, route_id: &str) -> String {
        format!("{}/npm/{route_id}/", self.public_base_url)
    }

    fn client_for(&self, route: &NpmRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/npm/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Publish, dist-tag writes, user/token writes are explicitly forbidden.
        if matches!(
            *method,
            Method::PUT | Method::POST | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "write and publish operations are forbidden on npm proxy routes",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on npm proxy routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown npm registry route");
        };

        let surface = match parse_npm_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        // Private/authenticated requests bypass shared cache completely.
        let is_private_req = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private_req {
            let mut resp = self
                .private_pass_through(route_id, route, &surface, client_headers)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            NpmSurface::Packument { package } => {
                self.metrics
                    .npm_packument_requests
                    .fetch_add(1, Ordering::Relaxed);
                let variant = PackumentVariant::from_accept_headers(client_headers);
                self.handle_packument(route_id, route, &package, variant, client_headers, false)
                    .await
            }
            NpmSurface::Tarball { package, filename } => {
                self.metrics
                    .npm_tarball_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_tarball(route_id, route, &package, &filename, client_headers)
                    .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of both `corgi` and `full` packuments for `package`.
    pub async fn force_refresh_package(
        &self,
        route_id: &str,
        raw_package: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_package.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown npm route `{route_id}`")),
            };
        };
        let package = match normalize_npm_package_name(raw_package.trim()) {
            Ok(p) => p,
            Err(msg) => {
                return ResourceRefreshResult {
                    resource: raw_package.to_owned(),
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(msg),
                };
            }
        };

        let empty = HeaderMap::new();
        let corgi = self
            .handle_packument(
                route_id,
                route,
                &package,
                PackumentVariant::Corgi,
                &empty,
                true,
            )
            .await;
        let full = self
            .handle_packument(
                route_id,
                route,
                &package,
                PackumentVariant::Full,
                &empty,
                true,
            )
            .await;

        if corgi.status == StatusCode::OK && full.status == StatusCode::OK {
            let cs = corgi
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let fs = full
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let outcome = if cs == "revalidated-hit" && fs == "revalidated-hit" {
                ResourceRefreshOutcome::Unchanged
            } else {
                ResourceRefreshOutcome::Updated
            };
            ResourceRefreshResult {
                resource: package,
                outcome,
                detail: Some(format!("corgi={cs}, full={fs}")),
            }
        } else {
            ResourceRefreshResult {
                resource: package,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!(
                    "upstream returned corgi={} full={}",
                    corgi.status, full.status
                )),
            }
        }
    }

    async fn handle_packument(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        variant: PackumentVariant,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = packument_cache_key(route_id, package, variant);
        let now = self.clock.now_secs();
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        if !force_origin
            && let Some(ref entry) = cached
            && can_reuse_without_revalidation(
                entry,
                route.revalidate_after_secs,
                client_headers,
                now,
            )
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
            && let Ok((rewritten, downstream_etag)) =
                self.rewrite_packument(route_id, package, &opened.body)
        {
            self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
            return build_packument_response(
                variant,
                rewritten,
                &downstream_etag,
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{}:{package}", variant.representation());
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_packuments.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                (false, existing.clone(), None)
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(flight_key.clone(), rx.clone());
                (true, rx, Some(tx))
            }
        };

        if !is_leader {
            let _ = rx.changed().await;
            let borrowed = rx.borrow().clone();
            return match borrowed {
                Some(Ok(outcome)) => {
                    if outcome.status != StatusCode::OK {
                        return ProxyHttpResponse {
                            status: outcome.status,
                            headers: HeaderMap::new(),
                            body: outcome.raw_body,
                        };
                    }
                    match self.rewrite_packument(route_id, package, &outcome.raw_body) {
                        Ok((rewritten, downstream_etag)) => {
                            self.metrics
                                .cache_served_bytes
                                .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                            build_packument_response(
                                variant,
                                rewritten,
                                &downstream_etag,
                                outcome.last_modified.as_deref(),
                                client_headers,
                                outcome.cache_status,
                            )
                        }
                        Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
                    }
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(StatusCode::BAD_GATEWAY, "packument singleflight aborted"),
            };
        }

        let result = self
            .fetch_packument_from_origin(route, &key, cached.as_ref(), package, variant)
            .await;

        {
            let mut guard = self.in_flight_packuments.lock().await;
            guard.remove(&flight_key);
        }
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some(result.clone()));
        }

        match result {
            Ok(outcome) => {
                if outcome.status != StatusCode::OK {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    headers.insert(
                        HeaderName::from_static("x-ocp-cache"),
                        HeaderValue::from_static("pass-through"),
                    );
                    return ProxyHttpResponse {
                        status: outcome.status,
                        headers,
                        body: outcome.raw_body,
                    };
                }
                match self.rewrite_packument(route_id, package, &outcome.raw_body) {
                    Ok((rewritten, downstream_etag)) => build_packument_response(
                        variant,
                        rewritten,
                        &downstream_etag,
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    ),
                    Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
                }
            }
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_packument_from_origin(
        &self,
        route: &NpmRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        package: &str,
        variant: PackumentVariant,
    ) -> Result<PackumentFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_registry_url.trim_end_matches('/'),
            encode_package_for_upstream(package)
        );
        let policy = build_registry_policy(route)?;

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(variant.upstream_accept()),
        );
        if let Some(entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                req_headers.insert(http::header::IF_NONE_MATCH, v);
            }
            if let Some(ref lm) = entry.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                req_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        let resp = self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(entry) = cached
        {
            let mut validator = entry.validator.clone();
            let updated = extract_validator_summary(&resp_headers);
            if updated.etag.is_some() {
                validator.etag = updated.etag;
            }
            if updated.last_modified.is_some() {
                validator.last_modified = updated.last_modified;
            }
            validator.upstream_max_age_secs = updated.upstream_max_age_secs;
            validator.upstream_age_secs = updated.upstream_age_secs;
            let _ = self.cache.revise_revalidated(key, entry, validator).await;

            if let OpenResult::Hit(opened) = self.cache.open_full(key, entry).await {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(PackumentFetchOutcome {
                    status: StatusCode::OK,
                    raw_body: opened.body,
                    last_modified: entry.validator.last_modified.clone(),
                    cache_status: "revalidated-hit",
                });
            }
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading npm packument: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        let decoded = maybe_gunzip(&resp_headers, &raw_bytes)?;
        if status != StatusCode::OK {
            return Ok(PackumentFetchOutcome {
                status,
                raw_body: decoded,
                last_modified: None,
                cache_status: "pass-through",
            });
        }

        // Validate that the packument is a valid JSON object before caching.
        let parsed: serde_json::Value = serde_json::from_slice(&decoded)
            .map_err(|e| format!("upstream npm packument is not valid JSON: {e}"))?;
        if !parsed.is_object() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("upstream npm packument must be a JSON object".into());
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let sha = hex::encode(Sha256::digest(&decoded));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![(
                    "content-type".into(),
                    variant.response_content_type().into(),
                )],
                sha256_hex: sha,
                content_length: decoded.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(
                    key,
                    &meta,
                    &decoded,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }

        Ok(PackumentFetchOutcome {
            status: StatusCode::OK,
            raw_body: decoded,
            last_modified: validator.last_modified,
            cache_status: "origin-fill",
        })
    }

    async fn resolve_trusted_tarball(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        filename: &str,
    ) -> Result<TrustedTarballSpec, String> {
        // 1. Try cached Corgi or Full packuments first.
        for variant in [PackumentVariant::Corgi, PackumentVariant::Full] {
            let key = packument_cache_key(route_id, package, variant);
            if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
                && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
                && let Some(spec) = extract_tarball_spec(&opened.body, filename)
            {
                return Ok(spec);
            }
        }

        // 2. Fetch fresh Corgi packument from origin to anchor tarball URL & integrity digest.
        let key = packument_cache_key(route_id, package, PackumentVariant::Corgi);
        let outcome = self
            .fetch_packument_from_origin(route, &key, None, package, PackumentVariant::Corgi)
            .await?;
        if outcome.status != StatusCode::OK {
            return Err(format!(
                "upstream packument lookup for `{package}` returned HTTP {}",
                outcome.status
            ));
        }
        extract_tarball_spec(&outcome.raw_body, filename).ok_or_else(|| {
            format!("tarball `{filename}` not found in trusted packument for `{package}`")
        })
    }

    async fn handle_tarball(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let spec = match self
            .resolve_trusted_tarball(route_id, route, package, filename)
            .await
        {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "npm".into(),
            route_id: route_id.into(),
            surface: "tarball".into(),
            share_scope: "public".into(),
            resource_id: format!("{package}/-/{filename}#{}", spec.digest_tag),
            representation: "tgz".into(),
        };

        let now = self.clock.now_secs();
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && now < entry.expires_at
        {
            let etag = entry.validator.etag.as_deref();
            let last_modified = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, "direct-hit");
            }
            if let Some((range_resp, served)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                "application/octet-stream",
                etag,
                last_modified,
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
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_tarball_response(etag, last_modified, opened.body, "direct-hit");
            }
        }

        let policy = match build_tarball_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let empty = HeaderMap::new();
        let resp = match self
            .send_following_redirects(route, &spec.upstream_url, &policy, &empty)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if status != StatusCode::OK {
            let body = resp.bytes().await.unwrap_or_default();
            self.metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .origin_body_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let declared_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let mut spool_writer = match self.spool.begin(declared_len) {
            Ok(w) => w,
            Err(SpoolError::ObjectTooLarge { .. })
            | Err(SpoolError::ConcurrentBudgetExhausted { .. }) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("failed reading oversize npm tarball: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_tarball_response(None, None, body, "oversize-pass-through");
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
                        &format!("upstream npm tarball stream failed: {e}"),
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
                        "upstream npm tarball exceeded single-object limit mid-stream",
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
        let sha256_hex = staged.sha256_hex().to_owned();
        drop(staged);

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(actual_len, Ordering::Relaxed);

        if let Some(expected_len) = declared_len
            && actual_len != expected_len
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "upstream npm tarball truncated (Content-Length mismatch)",
            );
        }

        if let Err(msg) = verify_tarball_integrity(&raw_bytes, &spec) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_GATEWAY, &msg);
        }

        let body = Bytes::from(raw_bytes);
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"sha256-{}\"", &sha256_hex[..16])));
        validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                sha256_hex,
                content_length: body.len() as u64,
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

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && let Some((range_resp, _)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                "application/octet-stream",
                etag.as_deref(),
                validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            return range_resp;
        }

        build_tarball_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn private_pass_through(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        surface: &NpmSurface,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let base = route.upstream_registry_url.trim_end_matches('/');
        let (upstream_url, is_packument) = match surface {
            NpmSurface::Packument { package } => (
                format!("{base}/{}", encode_package_for_upstream(package)),
                true,
            ),
            NpmSurface::Tarball { package, filename } => {
                (format!("{base}/{package}/-/{filename}"), false)
            }
        };

        let policy = match build_tarball_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let mut req_headers = HeaderMap::new();
        if let Some(auth) = client_headers.get(http::header::AUTHORIZATION) {
            req_headers.insert(http::header::AUTHORIZATION, auth.clone());
        }
        if let Some(cookie) = client_headers.get(http::header::COOKIE) {
            req_headers.insert(http::header::COOKIE, cookie.clone());
        }
        if let Some(accept) = client_headers.get(http::header::ACCEPT) {
            req_headers.insert(http::header::ACCEPT, accept.clone());
        }

        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let raw_body = resp.bytes().await.unwrap_or_default();
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_body.len() as u64, Ordering::Relaxed);

        let body = if is_packument && status == StatusCode::OK {
            let decoded = maybe_gunzip(&resp_headers, &raw_body).unwrap_or(raw_body);
            if let NpmSurface::Packument { package } = surface
                && let Ok((rewritten, _)) = self.rewrite_packument(route_id, package, &decoded)
            {
                rewritten
            } else {
                decoded
            }
        } else {
            raw_body
        };

        let mut headers = HeaderMap::new();
        if let Some(ct) = resp_headers.get(http::header::CONTENT_TYPE) {
            headers.insert(http::header::CONTENT_TYPE, ct.clone());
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

    fn rewrite_packument(
        &self,
        route_id: &str,
        package: &str,
        raw_json: &[u8],
    ) -> Result<(Bytes, String), String> {
        let mut val: serde_json::Value = serde_json::from_slice(raw_json)
            .map_err(|e| format!("invalid npm packument JSON: {e}"))?;
        if let Some(versions) = val.get_mut("versions").and_then(|v| v.as_object_mut()) {
            for (_ver, ver_obj) in versions.iter_mut() {
                if let Some(dist) = ver_obj.get_mut("dist").and_then(|d| d.as_object_mut())
                    && let Some(orig_url) = dist.get("tarball").and_then(|t| t.as_str())
                    && let Some(filename) = extract_tarball_filename_from_url(orig_url)
                {
                    let rewritten_url = format!(
                        "{}/npm/{route_id}/tarballs/{package}/-/{filename}",
                        self.public_base_url
                    );
                    dist.insert("tarball".into(), serde_json::Value::String(rewritten_url));
                }
            }
        }
        let rewritten = Bytes::from(serde_json::to_vec(&val).expect("valid JSON"));
        let sha_hex = hex::encode(Sha256::digest(&rewritten));
        let downstream_etag = format!("\"ocp-npm-r{}-{}\"", self.config_revision, &sha_hex[..16]);
        Ok((rewritten, downstream_etag))
    }

    async fn send_following_redirects(
        &self,
        route: &NpmRouteConfig,
        initial_url: &str,
        policy: &TargetPolicy,
        extra_headers: &HeaderMap,
    ) -> Result<aioduct::Response, String> {
        send_get_following_redirects(
            self.client_for(route),
            initial_url,
            policy,
            extra_headers,
            MAX_REDIRECT_HOPS,
            None,
            "npm",
        )
        .await
    }
}

fn packument_cache_key(route_id: &str, package: &str, variant: PackumentVariant) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "npm".into(),
        route_id: route_id.into(),
        surface: "packument_raw".into(),
        share_scope: "public".into(),
        resource_id: package.into(),
        representation: variant.representation().into(),
    }
}

fn extract_tarball_filename_from_url(raw_url: &str) -> Option<&str> {
    let without_query = raw_url.split('?').next().unwrap_or(raw_url);
    let (_, file) = without_query.rsplit_once("/-/")?;
    if file.is_empty() || file.contains('/') || !file.ends_with(".tgz") {
        return None;
    }
    Some(file)
}

fn extract_tarball_spec(raw_packument: &[u8], filename: &str) -> Option<TrustedTarballSpec> {
    let val: serde_json::Value = serde_json::from_slice(raw_packument).ok()?;
    let versions = val.get("versions")?.as_object()?;
    for ver_obj in versions.values() {
        let Some(dist) = ver_obj.get("dist").and_then(|d| d.as_object()) else {
            continue;
        };
        let Some(tarball_url) = dist.get("tarball").and_then(|t| t.as_str()) else {
            continue;
        };
        if extract_tarball_filename_from_url(tarball_url) != Some(filename) {
            continue;
        }
        let integrity_sha512 = dist
            .get("integrity")
            .and_then(|i| i.as_str())
            .and_then(parse_sri_sha512);
        let shasum_sha1_hex = dist
            .get("shasum")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|s| s.to_ascii_lowercase());

        let digest_tag = if let Some(ref s512) = integrity_sha512 {
            format!("sha512-{}", &hex::encode(s512)[..16])
        } else if let Some(ref s1) = shasum_sha1_hex {
            format!("sha1-{}", &s1[..16])
        } else {
            // Refuse untrusted tarballs without any digest in packument.
            return None;
        };

        return Some(TrustedTarballSpec {
            upstream_url: tarball_url.to_owned(),
            integrity_sha512,
            shasum_sha1_hex,
            digest_tag,
        });
    }
    None
}

fn parse_sri_sha512(integrity: &str) -> Option<Vec<u8>> {
    for token in integrity.split_whitespace() {
        if let Some(b64) = token.strip_prefix("sha512-")
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
            && bytes.len() == 64
        {
            return Some(bytes);
        }
    }
    None
}

fn verify_tarball_integrity(body: &[u8], spec: &TrustedTarballSpec) -> Result<(), String> {
    if let Some(ref expected_sha512) = spec.integrity_sha512 {
        let actual = Sha512::digest(body);
        if actual.as_slice() != expected_sha512.as_slice() {
            return Err("npm tarball failed SRI sha512 integrity check".into());
        }
        return Ok(());
    }
    if let Some(ref expected_sha1) = spec.shasum_sha1_hex {
        let actual = hex::encode(sha1_digest(body));
        if &actual != expected_sha1 {
            return Err("npm tarball failed dist.shasum SHA-1 integrity check".into());
        }
        return Ok(());
    }
    Err("npm tarball has no verifiable integrity digest".into())
}

fn build_registry_policy(route: &NpmRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_registry_url,
        &[],
        route.allow_private_upstream,
    )
}

fn build_tarball_policy(route: &NpmRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_registry_url,
        &route.allowed_tarball_hosts,
        route.allow_private_upstream,
    )
}

fn build_packument_response(
    variant: PackumentVariant,
    body: Bytes,
    etag: &str,
    last_modified: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    if client_if_none_match_matches(client_headers, Some(etag)) {
        return build_not_modified(Some(etag), cache_status);
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(variant.response_content_type()),
    );
    headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(v) = HeaderValue::from_str(etag) {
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

fn build_tarball_response(
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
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
    fn parses_unscoped_scoped_and_tarball_npm_paths() {
        assert_eq!(
            parse_npm_path("is-odd"),
            Ok(NpmSurface::Packument {
                package: "is-odd".into(),
            })
        );
        assert_eq!(
            parse_npm_path("@types%2fnode"),
            Ok(NpmSurface::Packument {
                package: "@types/node".into(),
            })
        );
        assert_eq!(
            parse_npm_path("@types/node"),
            Ok(NpmSurface::Packument {
                package: "@types/node".into(),
            })
        );
        assert_eq!(
            parse_npm_path("tarballs/@types/node/-/node-20.0.0.tgz"),
            Ok(NpmSurface::Tarball {
                package: "@types/node".into(),
                filename: "node-20.0.0.tgz".into(),
            })
        );
        assert_eq!(
            parse_npm_path("is-odd/-/is-odd-3.0.1.tgz"),
            Ok(NpmSurface::Tarball {
                package: "is-odd".into(),
                filename: "is-odd-3.0.1.tgz".into(),
            })
        );
        assert!(parse_npm_path("../etc/passwd").is_err());
        assert!(parse_npm_path("is-odd/-/evil.zip").is_err());
    }

    #[test]
    fn negotiates_corgi_vs_full_accept_variants() {
        let mut hdrs = HeaderMap::new();
        assert_eq!(
            PackumentVariant::from_accept_headers(&hdrs),
            PackumentVariant::Full
        );
        hdrs.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(
                "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
            ),
        );
        assert_eq!(
            PackumentVariant::from_accept_headers(&hdrs),
            PackumentVariant::Corgi
        );
    }

    #[test]
    fn verifies_sri_sha512_and_shasum_sha1_integrity() {
        let payload = b"fake-tarball-payload";
        let sha512_b64 = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(payload));
        let sha1_hex = hex::encode(sha1_digest(payload));

        let packument = serde_json::json!({
            "name": "tiny",
            "versions": {
                "1.0.0": {
                    "dist": {
                        "tarball": "https://registry.npmjs.org/tiny/-/tiny-1.0.0.tgz",
                        "integrity": format!("sha512-{sha512_b64}"),
                        "shasum": sha1_hex
                    }
                }
            }
        });
        let raw = serde_json::to_vec(&packument).unwrap();
        let spec = extract_tarball_spec(&raw, "tiny-1.0.0.tgz").expect("spec extracted");
        assert!(verify_tarball_integrity(payload, &spec).is_ok());
        assert!(verify_tarball_integrity(b"tampered", &spec).is_err());
    }
}
