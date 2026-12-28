use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::GoProxyRouteConfig;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header, gunzip_bytes,
    maybe_gunzip, send_get_following_redirects, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoProxySurface {
    /// Mutable module version list: `<module>/@v/list`
    VersionList { module: String },
    /// Mutable latest version info: `<module>/@latest`
    Latest { module: String },
    /// Immutable version metadata JSON: `<module>/@v/<version>.info`
    VersionInfo { module: String, version: String },
    /// Immutable `go.mod` file: `<module>/@v/<version>.mod`
    VersionMod { module: String, version: String },
    /// Immutable module source archive: `<module>/@v/<version>.zip`
    VersionZip { module: String, version: String },
    /// Optional pass-through to Go checksum database: `sumdb/<host>/<path>`
    SumDb { host: String, path: String },
}

/// Parses a path remainder under `/go/<route_id>/` into a typed Go Module Proxy surface.
pub fn parse_go_proxy_path(remainder: &str) -> Result<GoProxySurface, String> {
    let trimmed = remainder.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err("empty Go module proxy path".into());
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control or backslash character in Go proxy path".into());
    }

    if let Some(sumdb_rest) = trimmed.strip_prefix("sumdb/") {
        let (host, path) = sumdb_rest
            .split_once('/')
            .ok_or_else(|| "invalid sumdb path: missing host/path".to_owned())?;
        if host.is_empty()
            || path.is_empty()
            || host.contains("..")
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err("invalid sumdb host or path segment".into());
        }
        return Ok(GoProxySurface::SumDb {
            host: host.to_ascii_lowercase(),
            path: path.to_owned(),
        });
    }

    if let Some(module) = trimmed.strip_suffix("/@latest") {
        validate_module_path(module)?;
        return Ok(GoProxySurface::Latest {
            module: module.to_owned(),
        });
    }

    let Some((module, v_rest)) = trimmed.split_once("/@v/") else {
        return Err("unsupported Go module proxy path (expected /@v/... or /@latest)".into());
    };
    validate_module_path(module)?;

    if v_rest == "list" {
        return Ok(GoProxySurface::VersionList {
            module: module.to_owned(),
        });
    }

    if v_rest.contains('/') || v_rest.is_empty() {
        return Err("invalid version filename in /@v/".into());
    }

    if let Some(ver) = v_rest.strip_suffix(".info") {
        validate_version(ver)?;
        return Ok(GoProxySurface::VersionInfo {
            module: module.to_owned(),
            version: ver.to_owned(),
        });
    }
    if let Some(ver) = v_rest.strip_suffix(".mod") {
        validate_version(ver)?;
        return Ok(GoProxySurface::VersionMod {
            module: module.to_owned(),
            version: ver.to_owned(),
        });
    }
    if let Some(ver) = v_rest.strip_suffix(".zip") {
        validate_version(ver)?;
        return Ok(GoProxySurface::VersionZip {
            module: module.to_owned(),
            version: ver.to_owned(),
        });
    }

    Err("unsupported /@v/ artifact extension (expected list, .info, .mod, or .zip)".into())
}

fn validate_module_path(module: &str) -> Result<(), String> {
    if module.is_empty() || module.starts_with('/') || module.ends_with('/') {
        return Err("empty or malformed Go module path".into());
    }
    for seg in module.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('?') || seg.contains('#') {
            return Err(format!("invalid Go module path segment `{seg}`"));
        }
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<(), String> {
    if version.is_empty()
        || version == "."
        || version == ".."
        || version.contains('/')
        || version.contains('?')
        || version.contains('#')
    {
        return Err(format!("invalid Go module version `{version}`"));
    }
    Ok(())
}

type MetadataFlightRx = watch::Receiver<Option<Result<MetadataFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct MetadataFetchOutcome {
    status: StatusCode,
    content_type: String,
    etag: Option<String>,
    last_modified: Option<String>,
    body: Bytes,
    cache_status: &'static str,
}

pub struct GoProxyAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, GoProxyRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_metadata: Mutex<HashMap<String, MetadataFlightRx>>,
}

impl GoProxyAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, GoProxyRouteConfig>,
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
            in_flight_metadata: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&GoProxyRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn goproxy_url(&self, route_id: &str) -> String {
        format!("{}/go/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &GoProxyRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/go/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on Go module proxy routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Go module proxy route");
        };

        let surface = match parse_go_proxy_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        // Private/authenticated requests bypass shared cache completely (zero read, zero write).
        let is_private_req = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private_req {
            let mut resp = self
                .private_pass_through(route, remainder, client_headers)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            GoProxySurface::VersionList { module } => {
                self.metrics
                    .go_proxy_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_mutable_metadata(
                    route_id,
                    route,
                    "list",
                    &module,
                    &format!("{module}/@v/list"),
                    "text/plain; charset=utf-8",
                    client_headers,
                    false,
                )
                .await
            }
            GoProxySurface::Latest { module } => {
                self.metrics
                    .go_proxy_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_mutable_metadata(
                    route_id,
                    route,
                    "latest",
                    &module,
                    &format!("{module}/@latest"),
                    "application/json",
                    client_headers,
                    false,
                )
                .await
            }
            GoProxySurface::VersionInfo { module, version } => {
                self.metrics
                    .go_proxy_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_immutable_artifact(
                    route_id,
                    route,
                    "info",
                    &format!("{module}/@v/{version}.info"),
                    "application/json",
                    ArtifactValidation::InfoJson,
                    client_headers,
                )
                .await
            }
            GoProxySurface::VersionMod { module, version } => {
                self.metrics
                    .go_proxy_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_immutable_artifact(
                    route_id,
                    route,
                    "mod",
                    &format!("{module}/@v/{version}.mod"),
                    "text/plain; charset=utf-8",
                    ArtifactValidation::ModText,
                    client_headers,
                )
                .await
            }
            GoProxySurface::VersionZip { module, version } => {
                self.metrics
                    .go_proxy_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_immutable_artifact(
                    route_id,
                    route,
                    "zip",
                    &format!("{module}/@v/{version}.zip"),
                    "application/zip",
                    ArtifactValidation::ZipMagic,
                    client_headers,
                )
                .await
            }
            GoProxySurface::SumDb { host, path } => {
                self.handle_sumdb_passthrough(route, &host, &path, client_headers)
                    .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of both `/@v/list` and `/@latest` for a Go module.
    pub async fn force_refresh_module(
        &self,
        route_id: &str,
        module_path: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: module_path.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown go_proxy route `{route_id}`")),
            };
        };
        let normalized = module_path.trim().trim_matches('/');
        if let Err(msg) = validate_module_path(normalized) {
            return ResourceRefreshResult {
                resource: module_path.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(msg),
            };
        }

        let empty = HeaderMap::new();
        let list_resp = self
            .handle_mutable_metadata(
                route_id,
                route,
                "list",
                normalized,
                &format!("{normalized}/@v/list"),
                "text/plain; charset=utf-8",
                &empty,
                true,
            )
            .await;

        let latest_resp = self
            .handle_mutable_metadata(
                route_id,
                route,
                "latest",
                normalized,
                &format!("{normalized}/@latest"),
                "application/json",
                &empty,
                true,
            )
            .await;

        if list_resp.status == StatusCode::OK {
            let list_state = list_resp
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let latest_state = latest_resp
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unavailable");
            let outcome = if list_state == "revalidated-hit"
                && (latest_state == "revalidated-hit" || latest_resp.status != StatusCode::OK)
            {
                ResourceRefreshOutcome::Unchanged
            } else {
                ResourceRefreshOutcome::Updated
            };
            ResourceRefreshResult {
                resource: normalized.to_owned(),
                outcome,
                detail: Some(format!("list={list_state}, latest={latest_state}")),
            }
        } else {
            ResourceRefreshResult {
                resource: normalized.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream list returned HTTP {}", list_resp.status)),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_mutable_metadata(
        &self,
        route_id: &str,
        route: &GoProxyRouteConfig,
        surface: &str,
        module: &str,
        upstream_rel_path: &str,
        default_content_type: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "go_proxy".into(),
            route_id: route_id.into(),
            surface: surface.into(),
            share_scope: "public".into(),
            resource_id: module.into(),
            representation: "raw".into(),
        };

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
        {
            self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
            let ct = find_header(&opened.meta.headers, "content-type")
                .unwrap_or(default_content_type)
                .to_owned();
            return build_metadata_response(
                StatusCode::OK,
                &ct,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                opened.body,
                client_headers,
                "direct-hit",
            );
        }

        // Singleflight coalescing for concurrent refreshes on the same (route, surface, module).
        let flight_key = format!("{route_id}:{surface}:{module}");
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_metadata.lock().await;
            if let Some(existing_rx) = guard.get(&flight_key) {
                (false, existing_rx.clone(), None)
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
                    if outcome.status == StatusCode::OK {
                        self.metrics
                            .cache_served_bytes
                            .fetch_add(outcome.body.len() as u64, Ordering::Relaxed);
                    }
                    build_metadata_response(
                        outcome.status,
                        &outcome.content_type,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        outcome.body,
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(
                    StatusCode::BAD_GATEWAY,
                    "singleflight leader terminated unexpectedly",
                ),
            };
        }

        let result = self
            .fetch_mutable_metadata_from_origin(
                route,
                &key,
                cached.as_ref(),
                upstream_rel_path,
                surface == "latest",
                default_content_type,
            )
            .await;

        {
            let mut guard = self.in_flight_metadata.lock().await;
            guard.remove(&flight_key);
        }
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some(result.clone()));
        }

        match result {
            Ok(outcome) => build_metadata_response(
                outcome.status,
                &outcome.content_type,
                outcome.etag.as_deref(),
                outcome.last_modified.as_deref(),
                outcome.body,
                client_headers,
                outcome.cache_status,
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_mutable_metadata_from_origin(
        &self,
        route: &GoProxyRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        upstream_rel_path: &str,
        validate_json_info: bool,
        default_content_type: &str,
    ) -> Result<MetadataFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            upstream_rel_path.trim_start_matches('/')
        );
        let policy = build_route_policy(route)?;

        let mut cond_headers = HeaderMap::new();
        if let Some(entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                cond_headers.insert(http::header::IF_NONE_MATCH, v);
            }
            if let Some(ref lm) = entry.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                cond_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        let resp = self
            .send_following_redirects(route, &upstream_url, &policy, &cond_headers)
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
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(default_content_type)
                    .to_owned();
                return Ok(MetadataFetchOutcome {
                    status: StatusCode::OK,
                    content_type: ct,
                    etag: entry.validator.etag.clone(),
                    last_modified: entry.validator.last_modified.clone(),
                    body: opened.body,
                    cache_status: "revalidated-hit",
                });
            }
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading Go proxy metadata response: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        let body = maybe_gunzip(&resp_headers, &raw_bytes)?;
        let content_type = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_content_type)
            .to_owned();

        // Negative responses (404/410/etc.) are forwarded directly without entering shared cache.
        if status != StatusCode::OK {
            return Ok(MetadataFetchOutcome {
                status,
                content_type,
                etag: None,
                last_modified: None,
                body,
                cache_status: "pass-through",
            });
        }

        if validate_json_info && !is_valid_go_info_json(&body) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("upstream /@latest payload is not a valid Go .info JSON object".into());
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let sha = hex::encode(Sha256::digest(&body));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), content_type.clone())],
                sha256_hex: sha,
                content_length: body.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(
                    key,
                    &meta,
                    &body,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }

        Ok(MetadataFetchOutcome {
            status: StatusCode::OK,
            content_type,
            etag: validator.etag,
            last_modified: validator.last_modified,
            body,
            cache_status: "origin-fill",
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_immutable_artifact(
        &self,
        route_id: &str,
        route: &GoProxyRouteConfig,
        surface: &str,
        upstream_rel_path: &str,
        default_content_type: &str,
        validation: ArtifactValidation,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "go_proxy".into(),
            route_id: route_id.into(),
            surface: surface.into(),
            share_scope: "public".into(),
            resource_id: upstream_rel_path.into(),
            representation: "raw".into(),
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

            if validation == ArtifactValidation::ZipMagic
                && let Some((range_resp, served)) = try_serve_cached_range(
                    &self.cache,
                    &key,
                    &entry,
                    client_headers,
                    default_content_type,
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
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or(default_content_type)
                    .to_owned();
                return build_artifact_response(
                    &ct,
                    etag,
                    last_modified,
                    opened.body,
                    validation == ArtifactValidation::ZipMagic,
                    "direct-hit",
                );
            }
        }

        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            upstream_rel_path.trim_start_matches('/')
        );
        let policy = match build_route_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let empty_hdrs = HeaderMap::new();
        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &empty_hdrs)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let content_type = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_content_type)
            .to_owned();

        if status != StatusCode::OK {
            let body = resp.bytes().await.unwrap_or_default();
            self.metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .origin_body_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&content_type) {
                headers.insert(http::header::CONTENT_TYPE, v);
            }
            headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("pass-through"),
            );
            return ProxyHttpResponse {
                status,
                headers,
                body,
            };
        }

        let declared_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let is_gzip_encoded = resp_headers
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));

        let mut spool_writer = match self.spool.begin(declared_len) {
            Ok(w) => w,
            Err(SpoolError::ObjectTooLarge { .. })
            | Err(SpoolError::ConcurrentBudgetExhausted { .. }) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("failed reading Go artifact during spool bypass: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_artifact_response(
                    &content_type,
                    None,
                    None,
                    body,
                    false,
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
        let mut raw_collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream Go artifact stream failed: {e}"),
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
                        "upstream Go artifact exceeded configured single-object limit mid-stream",
                    );
                }
                raw_collected.extend_from_slice(chunk);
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
                "upstream Go artifact truncated (Content-Length mismatch)",
            );
        }

        let final_bytes = if is_gzip_encoded {
            match gunzip_bytes(&raw_collected) {
                Ok(b) => b,
                Err(msg) => {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(StatusCode::BAD_GATEWAY, &msg);
                }
            }
        } else {
            Bytes::from(raw_collected)
        };

        if let Err(msg) = validate_artifact_payload(validation, &final_bytes) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_GATEWAY, &msg);
        }

        let sha_hex = hex::encode(Sha256::digest(&final_bytes));
        let validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"sha256-{}\"", &sha_hex[..16])));
        let mut stored_validator = validator;
        stored_validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let mut cache_status = "origin-fill";
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), content_type.clone())],
                sha256_hex: sha_hex,
                content_length: final_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &final_bytes,
                    stored_validator.clone(),
                    route.artifact_retention_ttl_secs as i64,
                )
                .await
            {
                cache_status = "origin-fill";
            }
        } else {
            cache_status = "pass-through";
        }

        // If the client requested a single byte range on a .zip and we just filled it, satisfy it cleanly.
        if validation == ArtifactValidation::ZipMagic
            && let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && let Some((range_resp, _)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                &content_type,
                etag.as_deref(),
                stored_validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            return range_resp;
        }

        build_artifact_response(
            &content_type,
            etag.as_deref(),
            stored_validator.last_modified.as_deref(),
            final_bytes,
            validation == ArtifactValidation::ZipMagic,
            cache_status,
        )
    }

    async fn handle_sumdb_passthrough(
        &self,
        route: &GoProxyRouteConfig,
        host: &str,
        path: &str,
        _client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if !route.allow_sumdb_passthrough {
            return text_error(
                StatusCode::NOT_FOUND,
                "sumdb pass-through is disabled on this route",
            );
        }
        if !route
            .allowed_sumdb_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return text_error(
                StatusCode::FORBIDDEN,
                "sumdb host is not in route allowlist",
            );
        }

        // Go sends `/sumdb/<host>/supported` to probe whether the proxy supports forwarding this sumdb.
        if path == "supported" {
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("sumdb-pass-through"),
            );
            return ProxyHttpResponse {
                status: StatusCode::OK,
                headers,
                body: Bytes::new(),
            };
        }

        let upstream_url = format!("https://{host}/{}", path.trim_start_matches('/'));
        let policy = TargetPolicy::default_http_https(
            route.allowed_sumdb_hosts.clone(),
            route.allow_private_upstream,
        );
        let target = match ApprovedTarget::approve(&upstream_url, &policy).await {
            Ok(t) => t,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("sumdb target rejected: {e}"),
                );
            }
        };

        let req = match self.client_for(route).get(target.url.as_str()) {
            Ok(r) => r.force_addr(target.peer_addr).header(
                http::header::USER_AGENT,
                HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
            ),
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("sumdb request build failed: {e}"),
                );
            }
        };
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("sumdb upstream fetch failed: {e}"),
                );
            }
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut headers = HeaderMap::new();
        if let Some(ct) = resp_headers.get(http::header::CONTENT_TYPE) {
            headers.insert(http::header::CONTENT_TYPE, ct.clone());
        }
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static("sumdb-pass-through"),
        );
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    async fn private_pass_through(
        &self,
        route: &GoProxyRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            remainder.trim_start_matches('/')
        );
        let policy = match build_route_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let target = match ApprovedTarget::approve(&upstream_url, &policy).await {
            Ok(t) => t,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private pass-through target rejected: {e}"),
                );
            }
        };
        let mut req = match self.client_for(route).get(target.url.as_str()) {
            Ok(r) => r.force_addr(target.peer_addr).header(
                http::header::USER_AGENT,
                HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
            ),
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private pass-through request build failed: {e}"),
                );
            }
        };
        if let Some(auth) = client_headers.get(http::header::AUTHORIZATION) {
            req = req.header(http::header::AUTHORIZATION, auth.clone());
        }
        if let Some(cookie) = client_headers.get(http::header::COOKIE) {
            req = req.header(http::header::COOKIE, cookie.clone());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private pass-through upstream fetch failed: {e}"),
                );
            }
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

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

    async fn send_following_redirects(
        &self,
        route: &GoProxyRouteConfig,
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
            Some(DEFAULT_PROXY_USER_AGENT),
            "Go proxy",
        )
        .await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactValidation {
    InfoJson,
    ModText,
    ZipMagic,
}

fn validate_artifact_payload(kind: ArtifactValidation, body: &[u8]) -> Result<(), String> {
    match kind {
        ArtifactValidation::InfoJson => {
            if is_valid_go_info_json(body) {
                Ok(())
            } else {
                Err("invalid Go .info JSON payload (missing Version field)".into())
            }
        }
        ArtifactValidation::ModText => {
            if std::str::from_utf8(body).is_ok() {
                Ok(())
            } else {
                Err("invalid Go .mod payload (not valid UTF-8)".into())
            }
        }
        ArtifactValidation::ZipMagic => {
            if body.len() >= 4 && (&body[..4] == b"PK\x03\x04" || &body[..4] == b"PK\x05\x06") {
                Ok(())
            } else {
                Err("invalid Go .zip payload (missing ZIP magic header)".into())
            }
        }
    }
}

fn is_valid_go_info_json(body: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    val.as_object()
        .and_then(|obj| obj.get("Version"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
}

fn build_route_policy(route: &GoProxyRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn build_metadata_response(
    status: StatusCode,
    content_type: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    if status == StatusCode::OK && client_if_none_match_matches(client_headers, etag) {
        return build_not_modified(etag, cache_status);
    }
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, v);
    }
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
        status,
        headers,
        body,
    }
}

fn build_artifact_response(
    content_type: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    accept_ranges: bool,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, v);
    }
    if accept_ranges {
        headers.insert(
            http::header::ACCEPT_RANGES,
            HeaderValue::from_static("bytes"),
        );
    }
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
    fn parses_all_goproxy_surfaces_and_rejects_traversal() {
        assert_eq!(
            parse_go_proxy_path("golang.org/x/text/@v/list"),
            Ok(GoProxySurface::VersionList {
                module: "golang.org/x/text".into(),
            })
        );
        assert_eq!(
            parse_go_proxy_path("github.com/!azure/azure-sdk/@latest"),
            Ok(GoProxySurface::Latest {
                module: "github.com/!azure/azure-sdk".into(),
            })
        );
        assert_eq!(
            parse_go_proxy_path("golang.org/x/text/@v/v0.21.0.info"),
            Ok(GoProxySurface::VersionInfo {
                module: "golang.org/x/text".into(),
                version: "v0.21.0".into(),
            })
        );
        assert_eq!(
            parse_go_proxy_path("golang.org/x/text/@v/v0.21.0.mod"),
            Ok(GoProxySurface::VersionMod {
                module: "golang.org/x/text".into(),
                version: "v0.21.0".into(),
            })
        );
        assert_eq!(
            parse_go_proxy_path("golang.org/x/text/@v/v0.21.0.zip"),
            Ok(GoProxySurface::VersionZip {
                module: "golang.org/x/text".into(),
                version: "v0.21.0".into(),
            })
        );
        assert_eq!(
            parse_go_proxy_path("sumdb/sum.golang.org/supported"),
            Ok(GoProxySurface::SumDb {
                host: "sum.golang.org".into(),
                path: "supported".into(),
            })
        );

        assert!(parse_go_proxy_path("golang.org/../secret/@v/list").is_err());
        assert!(parse_go_proxy_path("golang.org/x/text/@v/v1.0.0.tar.gz").is_err());
        assert!(parse_go_proxy_path("sumdb/sum.golang.org/../../etc/passwd").is_err());
    }

    #[test]
    fn validates_info_json_and_zip_magic() {
        assert!(
            validate_artifact_payload(
                ArtifactValidation::InfoJson,
                br#"{"Version":"v1.2.3","Time":"2026-01-01T00:00:00Z"}"#
            )
            .is_ok()
        );
        assert!(
            validate_artifact_payload(ArtifactValidation::InfoJson, br#"{"Time":"now"}"#).is_err()
        );
        assert!(validate_artifact_payload(ArtifactValidation::ZipMagic, b"PK\x03\x04rest").is_ok());
        assert!(validate_artifact_payload(ArtifactValidation::ZipMagic, b"not-a-zip").is_err());
    }
}
