use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::BodyExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, watch};
use url::Url;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::CratesIoRouteConfig;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 3;

#[derive(Debug, Clone)]
pub struct ProxyHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl ProxyHttpResponse {
    pub fn into_http_response(self) -> Response<Bytes> {
        let mut builder = Response::builder().status(self.status);
        if let Some(hdrs) = builder.headers_mut() {
            *hdrs = self.headers;
        }
        builder.body(self.body).expect("valid HTTP response")
    }

    fn text_error(status: StatusCode, msg: &str) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        Self {
            status,
            headers,
            body: Bytes::from(msg.to_owned()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IndexVersionLine {
    vers: String,
    cksum: String,
}

type IndexFlightRx = watch::Receiver<Option<Result<IndexFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct IndexFetchOutcome {
    status: StatusCode,
    etag: Option<String>,
    body: Bytes,
    from_cache: bool,
}

pub struct CratesIoAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, CratesIoRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    /// In-process singleflight coalescing for concurrent sparse index refreshes.
    in_flight_indexes: Mutex<HashMap<String, IndexFlightRx>>,
}

impl CratesIoAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, CratesIoRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(30))
                .map_err(|e| e.to_string())?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(30))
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
            in_flight_indexes: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&CratesIoRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn sparse_registry_url(&self, route_id: &str) -> String {
        format!("sparse+{}/cargo/{route_id}/index/", self.public_base_url)
    }

    fn client_for(&self, route: &CratesIoRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/cargo/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return ProxyHttpResponse::text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on crates.io proxy routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return ProxyHttpResponse::text_error(StatusCode::NOT_FOUND, "unknown crates.io route");
        };

        let is_head = *method == Method::HEAD;

        let mut resp = if remainder == "index/config.json" {
            self.metrics
                .cargo_index_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_config_json(route_id, route, client_headers)
                .await
        } else if let Some(sparse_path) = remainder.strip_prefix("index/") {
            self.metrics
                .cargo_index_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_sparse_index(route_id, route, sparse_path, client_headers)
                .await
        } else if let Some(crate_rest) = remainder.strip_prefix("crates/") {
            self.metrics
                .cargo_crate_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_crate_download(route_id, route, crate_rest, client_headers)
                .await
        } else {
            ProxyHttpResponse::text_error(StatusCode::NOT_FOUND, "unknown crates.io path")
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    async fn handle_config_json(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Store ONLY the decoded raw upstream `config.json` in shared storage; always rewrite
        // `dl` per-response using THIS replica's `public_base_url` so no instance-specific URL
        // ever leaks into shared cache across replicas or base-URL changes.
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "crates_io".into(),
            route_id: route_id.into(),
            surface: "sparse_config_raw".into(),
            share_scope: "public".into(),
            resource_id: "config.json".into(),
            representation: "utf8-json".into(),
        };

        let now = self.clock.now_secs();
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        if let Some(ref entry) = cached
            && can_reuse_without_revalidation(
                entry,
                route.revalidate_after_secs,
                client_headers,
                now,
            )
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
            && let Ok((rewritten, downstream_etag)) =
                self.rewrite_config_json(route_id, &opened.body)
        {
            self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
            return build_json_response(rewritten, downstream_etag, client_headers, "direct-hit");
        }

        let upstream_url = format!(
            "{}/config.json",
            route.upstream_index_url.trim_end_matches('/')
        );
        let policy = match policy_for_url(&upstream_url, route.allow_private_upstream) {
            Ok(p) => p,
            Err(msg) => return ProxyHttpResponse::text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let target = match ApprovedTarget::approve(&upstream_url, &policy).await {
            Ok(t) => t,
            Err(e) => {
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream config target rejected: {e}"),
                );
            }
        };

        let mut req = match self.client_for(route).get(target.url.as_str()) {
            Ok(r) => r.force_addr(target.peer_addr),
            Err(e) => {
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("request build failed: {e}"),
                );
            }
        };
        if let Some(ref entry) = cached
            && let Some(ref etag) = entry.validator.etag
            && let Ok(val) = HeaderValue::from_str(etag)
        {
            req = req.header(http::header::IF_NONE_MATCH, val);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream config fetch failed: {e}"),
                );
            }
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
        {
            let mut validator = entry.validator.clone();
            let updated_val = extract_validator_summary(&resp_headers);
            if updated_val.etag.is_some() {
                validator.etag = updated_val.etag;
            }
            validator.upstream_max_age_secs = updated_val.upstream_max_age_secs;
            validator.upstream_age_secs = updated_val.upstream_age_secs;
            let _ = self.cache.revise_revalidated(&key, entry, validator).await;

            if let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
                && let Ok((rewritten, downstream_etag)) =
                    self.rewrite_config_json(route_id, &opened.body)
            {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                return build_json_response(
                    rewritten,
                    downstream_etag,
                    client_headers,
                    "revalidated-hit",
                );
            }
        }

        if status != StatusCode::OK {
            return ProxyHttpResponse::text_error(status, "upstream config.json error");
        }

        let raw_bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed reading upstream config.json: {e}"),
                );
            }
        };
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        let decoded = match maybe_gunzip(&resp_headers, &raw_bytes) {
            Ok(d) => d,
            Err(e) => {
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed decoding upstream config.json: {e}"),
                );
            }
        };

        let (rewritten, downstream_etag) = match self.rewrite_config_json(route_id, &decoded) {
            Ok(pair) => pair,
            Err(msg) => return ProxyHttpResponse::text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let raw_sha = hex::encode(Sha256::digest(&decoded));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                sha256_hex: raw_sha,
                content_length: decoded.len() as u64,
                config_revision: self.config_revision,
            };
            let validator = extract_validator_summary(&resp_headers);
            let _ = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &decoded,
                    validator,
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }

        build_json_response(rewritten, downstream_etag, client_headers, "origin-fill")
    }

    fn rewrite_config_json(
        &self,
        route_id: &str,
        raw_json: &[u8],
    ) -> Result<(Bytes, String), String> {
        let mut json_val: serde_json::Value = serde_json::from_slice(raw_json)
            .map_err(|e| format!("invalid upstream config.json: {e}"))?;
        let Some(obj) = json_val.as_object_mut() else {
            return Err("upstream config.json must be a JSON object".into());
        };
        let dl_template = format!(
            "{}/cargo/{route_id}/crates/{{crate}}/{{version}}/download",
            self.public_base_url
        );
        obj.insert("dl".into(), serde_json::Value::String(dl_template));
        obj.remove("api");

        let rewritten = Bytes::from(serde_json::to_vec(&json_val).expect("JSON serialize"));
        let sha_hex = hex::encode(Sha256::digest(&rewritten));
        let downstream_etag = downstream_config_etag(self.config_revision, &sha_hex);
        Ok((rewritten, downstream_etag))
    }

    async fn handle_sparse_index(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        raw_sparse_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some(sparse_path) = normalize_sparse_index_path(raw_sparse_path) else {
            return ProxyHttpResponse::text_error(
                StatusCode::BAD_REQUEST,
                "invalid sparse index path",
            );
        };

        let key = sparse_index_cache_key(route_id, &sparse_path);
        let now = self.clock.now_secs();
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        // Fast hot-window path: direct hit with ZERO origin calls and ZERO shard CAS writes!
        if let Some(ref entry) = cached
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
            return build_index_response(
                StatusCode::OK,
                opened.body,
                entry.validator.etag.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        // Coalesce concurrent expired/cold index fetches for the same (route, sparse_path).
        match self
            .fetch_or_coalesce_index(route_id, route, &sparse_path, false)
            .await
        {
            Ok(outcome) => build_index_response(
                outcome.status,
                outcome.body,
                outcome.etag.as_deref(),
                client_headers,
                if outcome.from_cache {
                    "revalidated-hit"
                } else {
                    "origin-fill"
                },
            ),
            Err(msg) => ProxyHttpResponse::text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_coalesce_index(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        sparse_path: &str,
        force_bypass_window: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let flight_key = format!("{route_id}/{sparse_path}");
        let existing_rx = if !force_bypass_window {
            let mut guard = self.in_flight_indexes.lock().await;
            if let Some(rx) = guard.get(&flight_key) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(flight_key.clone(), rx);
                drop(guard);

                let res = self
                    .revalidate_sparse_index_from_origin(route_id, route, sparse_path)
                    .await;
                let _ = tx.send(Some(res.clone()));
                self.in_flight_indexes.lock().await.remove(&flight_key);
                return res;
            }
        } else {
            None
        };

        if let Some(mut rx) = existing_rx {
            loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }

        self.revalidate_sparse_index_from_origin(route_id, route, sparse_path)
            .await
    }

    async fn revalidate_sparse_index_from_origin(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        sparse_path: &str,
    ) -> Result<IndexFetchOutcome, String> {
        let key = sparse_index_cache_key(route_id, sparse_path);
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let upstream_url = format!(
            "{}/{}",
            route.upstream_index_url.trim_end_matches('/'),
            sparse_path
        );
        let policy = policy_for_url(&upstream_url, route.allow_private_upstream)?;
        let target = ApprovedTarget::approve(&upstream_url, &policy)
            .await
            .map_err(|e| format!("index target rejected: {e}"))?;

        let mut req = self
            .client_for(route)
            .get(target.url.as_str())
            .map_err(|e| e.to_string())?
            .force_addr(target.peer_addr);
        if let Some(ref entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                req = req.header(http::header::IF_NONE_MATCH, val);
            } else if let Some(ref lm) = entry.validator.last_modified
                && let Ok(val) = HeaderValue::from_str(lm)
            {
                req = req.header(http::header::IF_MODIFIED_SINCE, val);
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("upstream index request failed: {e}"))?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
        {
            let mut validator = entry.validator.clone();
            let fresh = extract_validator_summary(&resp_headers);
            if fresh.etag.is_some() {
                validator.etag = fresh.etag;
            }
            if fresh.last_modified.is_some() {
                validator.last_modified = fresh.last_modified;
            }
            validator.upstream_max_age_secs = fresh.upstream_max_age_secs;
            validator.upstream_age_secs = fresh.upstream_age_secs;
            let _ = self
                .cache
                .revise_revalidated(&key, entry, validator.clone())
                .await;

            if let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(IndexFetchOutcome {
                    status: StatusCode::OK,
                    etag: validator.etag,
                    body: opened.body,
                    from_cache: true,
                });
            }
        }

        // Negative statuses (404/410/451) are never cached and retire stale generations.
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        ) {
            if let Some(ref entry) = cached {
                let _ = self.cache.retire_generation(&key, entry.generation).await;
            }
            let body = resp.bytes().await.unwrap_or_default();
            return Ok(IndexFetchOutcome {
                status,
                etag: None,
                body,
                from_cache: false,
            });
        }

        if status != StatusCode::OK {
            return Err(format!("upstream sparse index returned HTTP {status}"));
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading sparse index body: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        let decoded = maybe_gunzip(&resp_headers, &raw_bytes)?;
        // Validate UTF-8 JSON-lines integrity before publishing.
        let text = std::str::from_utf8(&decoded)
            .map_err(|_| "upstream sparse index is not valid UTF-8".to_owned())?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let _: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid JSON line in sparse index: {e}"))?;
        }

        let body_bytes = Bytes::from(decoded);
        let sha_hex = hex::encode(Sha256::digest(&body_bytes));
        let validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"{}\"", &sha_hex[..16])));

        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
                sha256_hex: sha_hex,
                content_length: body_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &body_bytes,
                    validator,
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }

        Ok(IndexFetchOutcome {
            status: StatusCode::OK,
            etag,
            body: body_bytes,
            from_cache: false,
        })
    }

    /// Manual refresh entry point for CI/admin: bypasses local `revalidate_after` window,
    /// revalidates from origin, and reports `Updated` ONLY after the new generation is published
    /// to the shared ledger.
    pub async fn force_refresh_crate(
        &self,
        route_id: &str,
        crate_name: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: crate_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown crates.io route `{route_id}`")),
            };
        };
        let Some(sparse_path) = crate_name_to_sparse_path(crate_name) else {
            return ResourceRefreshResult {
                resource: crate_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid crate name".into()),
            };
        };

        let key = sparse_index_cache_key(route_id, &sparse_path);
        let prev_generation = match self.cache.lookup(&key).await {
            LookupResult::Hit(e) => Some(e.generation),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        match self
            .revalidate_sparse_index_from_origin(route_id, route, &sparse_path)
            .await
        {
            Ok(outcome) if outcome.status == StatusCode::OK => {
                if outcome.from_cache {
                    ResourceRefreshResult {
                        resource: crate_name.to_owned(),
                        outcome: ResourceRefreshOutcome::Unchanged,
                        detail: None,
                    }
                } else {
                    // Confirm new authoritative generation is actually visible in shared ledger!
                    match self.cache.lookup(&key).await {
                        LookupResult::Hit(now_entry)
                            if prev_generation != Some(now_entry.generation) =>
                        {
                            ResourceRefreshResult {
                                resource: crate_name.to_owned(),
                                outcome: ResourceRefreshOutcome::Updated,
                                detail: Some(format!("generation {}", now_entry.generation)),
                            }
                        }
                        LookupResult::Hit(_) => ResourceRefreshResult {
                            resource: crate_name.to_owned(),
                            outcome: ResourceRefreshOutcome::Unchanged,
                            detail: None,
                        },
                        _ => ResourceRefreshResult {
                            resource: crate_name.to_owned(),
                            outcome: ResourceRefreshOutcome::Failed,
                            detail: Some(
                                "refreshed index was not published to authoritative shared cache"
                                    .into(),
                            ),
                        },
                    }
                }
            }
            Ok(outcome) => ResourceRefreshResult {
                resource: crate_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", outcome.status)),
            },
            Err(err) => ResourceRefreshResult {
                resource: crate_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_crate_download(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        crate_rest: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Expect `{crate}/{version}/download`
        let parts: Vec<&str> = crate_rest.split('/').collect();
        if parts.len() != 3 || parts[2] != "download" {
            return ProxyHttpResponse::text_error(
                StatusCode::NOT_FOUND,
                "invalid crate download path",
            );
        }
        let crate_name = parts[0];
        let version = parts[1];
        let Some(sparse_path) = crate_name_to_sparse_path(crate_name) else {
            return ProxyHttpResponse::text_error(StatusCode::BAD_REQUEST, "invalid crate name");
        };

        // Resolve trusted SHA-256 checksum from upstream/cached sparse index (never trust client!).
        let expected_cksum = match self
            .lookup_trusted_cksum(route_id, route, &sparse_path, version)
            .await
        {
            Ok(Some(cksum)) => Some(cksum),
            Ok(None) => None,
            Err(_) => None,
        };

        // If we have a trusted checksum, check the immutable archive cache first!
        let archive_key = expected_cksum.as_ref().map(|cksum| CacheKey {
            contract_version: 1,
            ecosystem: "crates_io".into(),
            route_id: route_id.into(),
            surface: "crate_archive".into(),
            share_scope: "public".into(),
            resource_id: format!(
                "{}/{}/sha256:{}",
                crate_name.to_ascii_lowercase(),
                version,
                cksum
            ),
            representation: "raw".into(),
        });

        if let Some(ref key) = archive_key
            && let LookupResult::Hit(entry) = self.cache.lookup(key).await
        {
            if let Some((resp, served)) = try_serve_cached_range(
                &self.cache,
                key,
                &entry,
                client_headers,
                "application/gzip",
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                "direct-hit",
            )
            .await
            {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(served, Ordering::Relaxed);
                return resp;
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(key, &entry).await {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                let mut headers = HeaderMap::new();
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/gzip"),
                );
                headers.insert(
                    http::header::ACCEPT_RANGES,
                    HeaderValue::from_static("bytes"),
                );
                headers.insert(
                    http::header::HeaderName::from_static("x-ocp-cache"),
                    HeaderValue::from_static("direct-hit"),
                );
                return ProxyHttpResponse {
                    status: StatusCode::OK,
                    headers,
                    body: opened.body,
                };
            }
        }

        // Download from upstream with explicit per-hop redirect & SSRF checks.
        let initial_url = format!(
            "{}/{crate_name}/{version}/download",
            route.upstream_download_url.trim_end_matches('/')
        );
        let upstream_resp = match self
            .fetch_download_with_redirects(&initial_url, route)
            .await
        {
            Ok(r) => r,
            Err(msg) => return ProxyHttpResponse::text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        if upstream_resp.status() != StatusCode::OK {
            let status = upstream_resp.status();
            let body = upstream_resp.bytes().await.unwrap_or_default();
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let content_len = upstream_resp.content_length();
        let resp_headers = upstream_resp.headers().clone();

        // Stream response through configurable `cache-dir` spool for SHA-256 verification before
        // publishing or releasing completion to the client.
        let mut spool_writer = match self.spool.begin(content_len) {
            Ok(w) => Some(w),
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => None,
            Err(_) => None,
        };

        let mut body_stream = upstream_resp.into_body();
        let mut hasher = Sha256::new();
        let mut collected = Vec::new();
        let mut total_bytes = 0u64;

        while let Some(frame_res) = body_stream.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return ProxyHttpResponse::text_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream crate stream interrupted: {e}"),
                    );
                }
            };
            if let Ok(data) = frame.into_data() {
                total_bytes += data.len() as u64;
                hasher.update(&data);
                if let Some(ref mut w) = spool_writer
                    && w.write_chunk(&data).is_err()
                {
                    spool_writer = None;
                }
                collected.extend_from_slice(&data);
            }
        }

        self.metrics
            .origin_body_bytes
            .fetch_add(total_bytes, Ordering::Relaxed);

        if let Some(expected_len) = content_len
            && total_bytes != expected_len
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return ProxyHttpResponse::text_error(
                StatusCode::BAD_GATEWAY,
                "upstream crate archive truncated (Content-Length mismatch)",
            );
        }

        let actual_sha = hex::encode(hasher.finalize());

        // Enforce trusted SHA-256 verification before delivering 200 or publishing to RustFS!
        if let Some(ref expected) = expected_cksum {
            if !actual_sha.eq_ignore_ascii_case(expected) {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return ProxyHttpResponse::text_error(
                    StatusCode::BAD_GATEWAY,
                    "crate archive SHA-256 checksum mismatch against sparse index",
                );
            }
        } else {
            // Without trusted checksum, pass through without writing to shared cache.
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/gzip"),
            );
            headers.insert(
                http::header::HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("pass-through-no-cksum"),
            );
            return ProxyHttpResponse {
                status: StatusCode::OK,
                headers,
                body: Bytes::from(collected),
            };
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);

        let body_bytes = Bytes::from(collected);
        let mut cache_label = "origin-pass-through";

        // Publish to RustFS only if spool completed cleanly within single-object & concurrency caps
        // and response headers allow shared storage.
        let cc = CacheControl::parse_headers(&resp_headers);
        if let (Some(key), Some(writer)) = (archive_key, spool_writer)
            && !cc.forbids_shared_storage()
            && let Ok(staged) = writer.finish()
        {
            debug_assert_eq!(staged.sha256_hex(), actual_sha);
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/gzip".into())],
                sha256_hex: actual_sha,
                content_length: staged.size(),
                config_revision: self.config_revision,
            };
            let validator = extract_validator_summary(&resp_headers);
            if matches!(
                self.cache
                    .fill_bytes(
                        &key,
                        &meta,
                        &body_bytes,
                        validator,
                        route.artifact_retention_ttl_secs as i64,
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill";
            }
            // `staged` drops here -> spool file immediately deleted from `cache-dir`!
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/gzip"),
        );
        headers.insert(
            http::header::HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(cache_label),
        );
        ProxyHttpResponse {
            status: StatusCode::OK,
            headers,
            body: body_bytes,
        }
    }

    async fn fetch_download_with_redirects(
        &self,
        initial_url: &str,
        route: &CratesIoRouteConfig,
    ) -> Result<aioduct::Response, String> {
        let mut current_url = initial_url.to_owned();
        let mut allowed_hosts = Vec::new();
        if let Ok(u) = Url::parse(&route.upstream_download_url)
            && let Some(h) = u.host_str()
        {
            allowed_hosts.push(h.to_ascii_lowercase());
        }
        if let Ok(u) = Url::parse(&route.upstream_index_url)
            && let Some(h) = u.host_str()
        {
            allowed_hosts.push(h.to_ascii_lowercase());
        }

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let mut policy = TargetPolicy::default_http_https(
                allowed_hosts.clone(),
                route.allow_private_upstream,
            );
            if let Ok(u) = Url::parse(&current_url)
                && let Some(port) = u.port()
            {
                policy.allowed_ports.push(port);
            }
            let target = ApprovedTarget::approve(&current_url, &policy)
                .await
                .map_err(|e| format!("download target rejected: {e}"))?;

            let resp = self
                .client_for(route)
                .get(target.url.as_str())
                .map_err(|e| e.to_string())?
                .force_addr(target.peer_addr)
                .send()
                .await
                .map_err(|e| format!("upstream crate download failed: {e}"))?;

            if resp.status().is_redirection()
                && let Some(loc) = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                let next = target
                    .url
                    .join(loc)
                    .map_err(|e| format!("invalid redirect location: {e}"))?;
                current_url = next.into();
                continue;
            }
            return Ok(resp);
        }

        Err("exceeded maximum redirect hops".into())
    }

    async fn lookup_trusted_cksum(
        &self,
        route_id: &str,
        route: &CratesIoRouteConfig,
        sparse_path: &str,
        version: &str,
    ) -> Result<Option<String>, String> {
        let key = sparse_index_cache_key(route_id, sparse_path);
        // Prefer cached index if readable; otherwise fetch from upstream sparse index.
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
            && let Some(cksum) = parse_cksum_from_index(&opened.body, version)
        {
            return Ok(Some(cksum));
        }

        let outcome = self
            .fetch_or_coalesce_index(route_id, route, sparse_path, false)
            .await?;
        if outcome.status != StatusCode::OK {
            return Ok(None);
        }
        Ok(parse_cksum_from_index(&outcome.body, version))
    }
}

pub fn crate_name_to_sparse_path(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return None;
    }
    let path = match lower.len() {
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => format!("3/{}/{lower}", &lower[..1]),
        _ => format!("{}/{}/{lower}", &lower[..2], &lower[2..4]),
    };
    Some(path)
}

fn normalize_sparse_index_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains("..") || raw.contains('\\') || raw.starts_with('/') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let crate_name = *segments.last()?;
    let canonical = crate_name_to_sparse_path(crate_name)?;
    (lower == canonical).then_some(canonical)
}

fn sparse_index_cache_key(route_id: &str, sparse_path: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "crates_io".into(),
        route_id: route_id.into(),
        surface: "sparse_index".into(),
        share_scope: "public".into(),
        resource_id: sparse_path.into(),
        representation: "utf8-jsonl".into(),
    }
}

fn parse_cksum_from_index(body: &[u8], version: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for line in text.lines() {
        if let Ok(parsed) = serde_json::from_str::<IndexVersionLine>(line)
            && parsed.vers == version
            && parsed.cksum.len() == 64
            && parsed.cksum.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(parsed.cksum.to_ascii_lowercase());
        }
    }
    None
}

fn policy_for_url(raw_url: &str, allow_private: bool) -> Result<TargetPolicy, String> {
    let parsed = Url::parse(raw_url).map_err(|e| e.to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "missing upstream host".to_owned())?
        .to_ascii_lowercase();
    let mut policy = TargetPolicy::default_http_https(vec![host], allow_private);
    if let Some(port) = parsed.port() {
        policy.allowed_ports.push(port);
    }
    Ok(policy)
}

fn maybe_gunzip(headers: &HeaderMap, raw: &[u8]) -> Result<Vec<u8>, String> {
    let is_gzip = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.eq_ignore_ascii_case("gzip"));
    if !is_gzip {
        return Ok(raw.to_vec());
    }
    let mut decoder = GzDecoder::new(raw);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    Ok(out)
}

fn downstream_config_etag(config_revision: u64, sha256_hex: &str) -> String {
    format!("\"ocp-cfg-r{config_revision}-{}\"", &sha256_hex[..16])
}

fn build_json_response(
    body: Bytes,
    etag: String,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(val) = HeaderValue::from_str(&etag) {
        headers.insert(http::header::ETAG, val);
    }
    headers.insert(
        http::header::HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    if client_if_none_match_matches(client_headers, Some(&etag)) {
        return ProxyHttpResponse {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: Bytes::new(),
        };
    }
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body,
    }
}

fn build_index_response(
    status: StatusCode,
    body: Bytes,
    etag: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Some(tag) = etag
        && let Ok(val) = HeaderValue::from_str(tag)
    {
        headers.insert(http::header::ETAG, val);
    }
    headers.insert(
        http::header::HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    if status == StatusCode::OK && client_if_none_match_matches(client_headers, etag) {
        return ProxyHttpResponse {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: Bytes::new(),
        };
    }
    ProxyHttpResponse {
        status,
        headers,
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_paths_follow_cargo_bucket_rules() {
        assert_eq!(crate_name_to_sparse_path("a").as_deref(), Some("1/a"));
        assert_eq!(crate_name_to_sparse_path("ab").as_deref(), Some("2/ab"));
        assert_eq!(crate_name_to_sparse_path("log").as_deref(), Some("3/l/log"));
        assert_eq!(
            crate_name_to_sparse_path("Serde_JSON").as_deref(),
            Some("se/rd/serde_json")
        );
        assert_eq!(
            normalize_sparse_index_path("SE/RD/Serde_JSON").as_deref(),
            Some("se/rd/serde_json")
        );
        assert!(normalize_sparse_index_path("se/rd/other").is_none());
        assert!(normalize_sparse_index_path("../etc/passwd").is_none());
    }

    #[test]
    fn parses_cksum_from_sparse_jsonl() {
        let cksum = "a".repeat(64);
        let jsonl = format!(
            "{{\"name\":\"demo\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        );
        assert_eq!(
            parse_cksum_from_index(jsonl.as_bytes(), "0.1.0").as_deref(),
            Some(cksum.as_str())
        );
        assert!(parse_cksum_from_index(jsonl.as_bytes(), "0.2.0").is_none());
    }
}
