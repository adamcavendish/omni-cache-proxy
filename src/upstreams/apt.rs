use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock, watch};
use url::Url;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::AptRouteConfig;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::apt_verify::{
    AptKeyring, PackageDigest, PackagesCompression, VerifiedRelease, parse_packages_bounded,
    verify_inrelease,
};
use crate::upstreams::common::DEFAULT_PROXY_USER_AGENT;
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 3;
/// Safety margin deducted from signed `Valid-Until` when deciding direct `InRelease` reuse.
const VALID_UNTIL_SAFETY_MARGIN_SECS: i64 = 60;

#[derive(Debug, Clone)]
struct VerifiedGenerationState {
    release: VerifiedRelease,
    /// Map of `Filename` (repo-relative, e.g. `pool/main/.../foo.deb`) -> verified `(SHA-256, Size)`.
    packages: HashMap<String, PackageDigest>,
    /// Hard expiry of this trusted mapping (`valid_until` if present, else `inrelease_expires_at`).
    valid_until_hard: i64,
}

#[derive(Debug, Clone)]
struct InReleaseFetchOutcome {
    status: StatusCode,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    from_cache: bool,
}

type InReleaseFlightRx = watch::Receiver<Option<Result<InReleaseFetchOutcome, String>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum AptSurface {
    InRelease {
        suite: String,
    },
    DetachedSignature,
    ByHashSha256 {
        suite: String,
        digest: String,
    },
    PackagesIndex {
        suite: String,
        rel_under_suite: String,
        compression: PackagesCompression,
    },
    MutableMetadata,
    PackageArtifact,
}

pub struct AptAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, AptRouteConfig>,
    keyrings: HashMap<String, Arc<AptKeyring>>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    /// Per-`(route_id, suite)` verified InRelease & parsed `Packages` digest map.
    verified_generations: RwLock<HashMap<(String, String), VerifiedGenerationState>>,
    in_flight_inrelease: Mutex<HashMap<String, InReleaseFlightRx>>,
}

impl AptAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, AptRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let mut keyrings = HashMap::new();
        for (route_id, cfg) in &routes {
            if cfg.keyring_path.exists() {
                let ring = AptKeyring::from_file(&cfg.keyring_path)
                    .map_err(|e| format!("APT route `{route_id}` keyring error: {e}"))?;
                keyrings.insert(route_id.clone(), Arc::new(ring));
            }
        }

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
            keyrings,
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
            verified_generations: RwLock::new(HashMap::new()),
            in_flight_inrelease: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&AptRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_loaded_keyring(&self, route_id: &str) -> bool {
        self.keyrings.contains_key(route_id)
    }

    pub fn rewrite_base_url(&self, route_id: &str) -> String {
        format!("{}/apt/{route_id}/", self.public_base_url)
    }

    /// Returns all hostnames permitted by configured APT routes (used by APT CONNECT tunnel policy).
    pub fn allowed_forward_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for cfg in self.routes.values() {
            if let Ok(url) = Url::parse(&cfg.upstream_base_url)
                && let Some(h) = url.host_str()
            {
                let lower = h.to_ascii_lowercase();
                if !hosts.contains(&lower) {
                    hosts.push(lower);
                }
            }
        }
        hosts
    }

    pub fn any_private_upstream_allowed(&self) -> bool {
        self.routes.values().any(|r| r.allow_private_upstream)
    }

    /// Matches an HTTP forward-proxy absolute URI (e.g. `http://deb.debian.org/debian/dists/...`)
    /// to a configured APT route and returns `(route_id, repo_relative_path)`.
    pub fn match_forward_absolute_uri(&self, raw_uri: &str) -> Option<(String, String)> {
        let req_url = Url::parse(raw_uri).ok()?;
        if req_url.scheme() != "http" {
            return None;
        }
        let req_host = req_url.host_str()?.to_ascii_lowercase();
        let req_port = req_url.port_or_known_default();
        let req_path = req_url.path();
        let mut best = None;
        let mut best_rank = None;

        for (route_id, cfg) in &self.routes {
            let Ok(base) = Url::parse(&cfg.upstream_base_url) else {
                continue;
            };
            let Some(base_host) = base.host_str() else {
                continue;
            };
            if !base_host.eq_ignore_ascii_case(&req_host) {
                continue;
            }
            // Match port when explicit port is used (e.g. local test servers); allow http:80 matching https:443
            // for canonical public Debian/Ubuntu mirrors accessed via HTTP forward proxy.
            let base_port = base.port_or_known_default();
            let port_compatible =
                req_port == base_port || (req_port == Some(80) && base_port == Some(443));
            if !port_compatible {
                continue;
            }
            // Match a complete repository path, e.g. /debian/ and /debian-security/.
            let base_prefix = base.path().trim_end_matches('/');
            if let Some(rest) = req_path.strip_prefix(base_prefix)
                && rest.starts_with('/')
            {
                let rel = rest.trim_start_matches('/');
                if !rel.is_empty() && !rel.contains("..") {
                    // A nested repository owns its own dists/ and pool/ trees.
                    // Prefer an exact port over the HTTP-to-HTTPS fallback on ties.
                    let rank = (base_prefix.len(), req_port == base_port);
                    if best_rank.is_none_or(|previous| rank > previous) {
                        best_rank = Some(rank);
                        best = Some((route_id, rel));
                    } else if best_rank == Some(rank) {
                        // Ambiguous when constructed without config validation.
                        best = None;
                    }
                }
            }
        }
        best.map(|(id, rel)| (id.clone(), rel.to_owned()))
    }

    fn client_for(&self, route: &AptRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main entry point shared by both rewrite URL (`/apt/<route>/<path>`) and HTTP forward proxy.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        repo_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        self.handle_with_query(route_id, method, repo_path, None, client_headers)
            .await
    }

    pub(crate) async fn handle_with_query(
        &self,
        route_id: &str,
        method: &Method,
        repo_path: &str,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on APT proxy routes",
            );
        }
        if repo_path.is_empty() || repo_path.contains("..") || repo_path.starts_with('/') {
            return text_error(StatusCode::BAD_REQUEST, "invalid APT repository path");
        }
        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown APT route");
        };

        let is_head = *method == Method::HEAD;
        // No APT cache key or trusted digest mapping describes query variants.
        if let Some(query) = query {
            let mut response = self
                .pass_through(route, &format!("{repo_path}?{query}"), client_headers)
                .await;
            if is_head {
                response.body = Bytes::new();
            }
            return response;
        }
        let surface = classify_apt_surface(repo_path);

        let mut resp = match surface {
            AptSurface::InRelease { suite } => {
                self.metrics
                    .apt_inrelease_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_inrelease(route_id, route, &suite, repo_path, client_headers)
                    .await
            }
            AptSurface::DetachedSignature => {
                // Separate Release / Release.gpg are strictly pass-through (never mixed from cache).
                self.pass_through(route, repo_path, client_headers).await
            }
            AptSurface::ByHashSha256 { suite, digest } => {
                self.metrics
                    .apt_by_hash_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_by_hash(route_id, route, &suite, &digest, repo_path)
                    .await
            }
            AptSurface::PackagesIndex {
                suite,
                rel_under_suite,
                compression,
            } => {
                self.handle_mutable_packages_index(
                    route_id,
                    route,
                    &suite,
                    &rel_under_suite,
                    compression,
                    repo_path,
                    client_headers,
                )
                .await
            }
            AptSurface::MutableMetadata => {
                self.pass_through(route, repo_path, client_headers).await
            }
            AptSurface::PackageArtifact => {
                self.metrics
                    .apt_deb_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_deb_package(route_id, route, repo_path, client_headers)
                    .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    async fn handle_inrelease(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        repo_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = inrelease_cache_key(route_id, suite);
        let now = self.clock.now_secs();
        let effective_window = if route.is_security_source {
            0
        } else {
            route.revalidate_after_secs
        };

        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        if let Some(ref entry) = cached
            && can_reuse_without_revalidation(entry, effective_window, client_headers, now)
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
        {
            // Signature & Valid-Until guard: even inside local window, re-check OpenPGP & Valid-Until!
            if self
                .verify_and_record_inrelease(route_id, suite, &opened.body, now, entry.expires_at)
                .await
            {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_apt_response(
                    StatusCode::OK,
                    opened.body,
                    entry.validator.etag.as_deref(),
                    entry.validator.last_modified.as_deref(),
                    "text/plain; charset=utf-8",
                    client_headers,
                    "direct-hit",
                );
            }
        }

        match self
            .fetch_or_coalesce_inrelease(route_id, route, suite, repo_path, false)
            .await
        {
            Ok(out) => build_apt_response(
                out.status,
                out.body,
                out.etag.as_deref(),
                out.last_modified.as_deref(),
                "text/plain; charset=utf-8",
                client_headers,
                if out.from_cache {
                    "revalidated-hit"
                } else {
                    "origin-fill"
                },
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_coalesce_inrelease(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        repo_path: &str,
        force_bypass_window: bool,
    ) -> Result<InReleaseFetchOutcome, String> {
        let flight_key = format!("{route_id}/{suite}");
        let existing_rx = if !force_bypass_window {
            let mut guard = self.in_flight_inrelease.lock().await;
            if let Some(rx) = guard.get(&flight_key) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(flight_key.clone(), rx);
                drop(guard);

                let res = self
                    .revalidate_inrelease_from_origin(route_id, route, suite, repo_path)
                    .await;
                let _ = tx.send(Some(res.clone()));
                self.in_flight_inrelease.lock().await.remove(&flight_key);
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

        self.revalidate_inrelease_from_origin(route_id, route, suite, repo_path)
            .await
    }

    async fn revalidate_inrelease_from_origin(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        repo_path: &str,
    ) -> Result<InReleaseFetchOutcome, String> {
        let key = inrelease_cache_key(route_id, suite);
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            repo_path
        );
        let mut cond_headers = HeaderMap::new();
        if let Some(ref entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                cond_headers.insert(http::header::IF_NONE_MATCH, v);
            } else if let Some(ref lm) = entry.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                cond_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        let resp = self
            .fetch_with_redirects(&upstream_url, route, &cond_headers)
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let now = self.clock.now_secs();

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
        {
            // HTTP 304 NEVER extends OpenPGP Valid-Until!
            if self
                .verify_and_record_inrelease(route_id, suite, &opened.body, now, entry.expires_at)
                .await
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
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(InReleaseFetchOutcome {
                    status: StatusCode::OK,
                    body: opened.body,
                    etag: validator.etag,
                    last_modified: validator.last_modified,
                    from_cache: true,
                });
            }
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading upstream InRelease: {e}"))?;
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(InReleaseFetchOutcome {
                status,
                body: raw_bytes,
                etag: None,
                last_modified: None,
                from_cache: false,
            });
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);

        let retention_ttl = route.metadata_retention_ttl_secs as i64;
        let expires_at = now.saturating_add(retention_ttl);
        let verified = self
            .verify_and_record_inrelease(route_id, suite, &raw_bytes, now, expires_at)
            .await;

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);

        // Publish ONLY when OpenPGP signature & Valid-Until verified cleanly!
        // Invalid/expired InRelease is returned verbatim so native `apt` also fails cleanly,
        // without poisoning shared storage or updating the trusted package digest map.
        if verified && !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let sha_hex = hex::encode(Sha256::digest(&raw_bytes));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
                sha256_hex: sha_hex,
                content_length: raw_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(&key, &meta, &raw_bytes, validator.clone(), retention_ttl)
                .await;
        }

        Ok(InReleaseFetchOutcome {
            status: StatusCode::OK,
            body: raw_bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
            from_cache: false,
        })
    }

    async fn verify_and_record_inrelease(
        &self,
        route_id: &str,
        suite: &str,
        raw_bytes: &[u8],
        now_secs: i64,
        cache_expires_at: i64,
    ) -> bool {
        let Some(keyring) = self.keyrings.get(route_id) else {
            return false;
        };
        let verified = match verify_inrelease(keyring, raw_bytes, now_secs) {
            Ok(v) => v,
            Err(_) => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };

        // Respect Valid-Until with safety margin when deciding if direct reuse is permitted.
        if let Some(vu) = verified.valid_until_secs
            && now_secs >= vu.saturating_sub(VALID_UNTIL_SAFETY_MARGIN_SECS)
        {
            return false;
        }

        let valid_until_hard = verified
            .valid_until_secs
            .map(|vu| {
                vu.saturating_sub(VALID_UNTIL_SAFETY_MARGIN_SECS)
                    .min(cache_expires_at)
            })
            .unwrap_or(cache_expires_at);

        let mut map = self.verified_generations.write().await;
        let gen_key = (route_id.to_owned(), suite.to_owned());
        let same_release = map
            .get(&gen_key)
            .is_some_and(|existing| existing.release == verified);
        if !same_release {
            map.insert(
                gen_key,
                VerifiedGenerationState {
                    release: verified,
                    packages: HashMap::new(),
                    valid_until_hard,
                },
            );
        }
        true
    }

    async fn handle_by_hash(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        expected_sha256: &str,
        repo_path: &str,
    ) -> ProxyHttpResponse {
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "apt".into(),
            route_id: route_id.into(),
            surface: "by_hash".into(),
            share_scope: "public".into(),
            resource_id: format!("sha256:{expected_sha256}"),
            representation: "raw".into(),
        };

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
        {
            self.maybe_index_packages_by_digest(
                route_id,
                route,
                suite,
                expected_sha256,
                &opened.body,
            )
            .await;
            self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
            return build_binary_response(opened.body, "direct-hit", None);
        }

        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            repo_path
        );
        let resp = match self
            .fetch_with_redirects(&upstream_url, route, &HeaderMap::new())
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        if resp.status() != StatusCode::OK {
            let status = resp.status();
            let body = resp.bytes().await.unwrap_or_default();
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let (body_bytes, actual_sha, resp_headers, staged_ok) =
            match self.stream_and_verify_to_spool(resp).await {
                Ok(v) => v,
                Err(err_resp) => return err_resp,
            };

        if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "APT by-hash SHA-256 mismatch against requested digest",
            );
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);

        // If this digest corresponds to a Packages* file in the verified InRelease, parse it!
        self.maybe_index_packages_by_digest(route_id, route, suite, &actual_sha, &body_bytes)
            .await;

        let mut cache_label = "origin-pass-through";
        let cc = CacheControl::parse_headers(&resp_headers);
        if staged_ok && !cc.forbids_shared_storage() {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                sha256_hex: actual_sha,
                content_length: body_bytes.len() as u64,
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
                        route.metadata_retention_ttl_secs as i64,
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill";
            }
        }

        build_binary_response(body_bytes, cache_label, None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_mutable_packages_index(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        rel_under_suite: &str,
        compression: PackagesCompression,
        repo_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Mutable non-by-hash Packages paths are never served from cache (always forwarded),
        // but when their actual SHA-256 matches the verified InRelease entry, we still safely
        // populate the generation-scoped package digest map!
        let resp = self.pass_through(route, repo_path, client_headers).await;
        if resp.status == StatusCode::OK {
            let actual_sha = hex::encode(Sha256::digest(&resp.body));
            let expected_matches = {
                let map = self.verified_generations.read().await;
                map.get(&(route_id.to_owned(), suite.to_owned()))
                    .and_then(|st| st.release.sha256_files.get(rel_under_suite))
                    .is_some_and(|e| e.sha256_hex == actual_sha && e.size == resp.body.len() as u64)
            };
            if expected_matches {
                self.parse_and_store_packages(route_id, route, suite, compression, &resp.body)
                    .await;
            }
        }
        resp
    }

    async fn maybe_index_packages_by_digest(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        sha256_hex: &str,
        raw_bytes: &[u8],
    ) {
        let matched_compression = {
            let map = self.verified_generations.read().await;
            let Some(st) = map.get(&(route_id.to_owned(), suite.to_owned())) else {
                return;
            };
            st.release
                .sha256_files
                .iter()
                .find(|(rel_path, entry)| {
                    entry.sha256_hex == sha256_hex
                        && entry.size == raw_bytes.len() as u64
                        && PackagesCompression::from_path(rel_path).is_some()
                })
                .and_then(|(rel_path, _)| PackagesCompression::from_path(rel_path))
        };
        if let Some(comp) = matched_compression {
            self.parse_and_store_packages(route_id, route, suite, comp, raw_bytes)
                .await;
        }
    }

    async fn parse_and_store_packages(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        suite: &str,
        compression: PackagesCompression,
        raw_bytes: &[u8],
    ) {
        match parse_packages_bounded(
            raw_bytes,
            compression,
            route.max_packages_decompressed_bytes,
            route.max_packages_entries,
        ) {
            Ok(parsed) => {
                let mut map = self.verified_generations.write().await;
                if let Some(st) = map.get_mut(&(route_id.to_owned(), suite.to_owned())) {
                    st.packages.extend(parsed);
                }
            }
            Err(_) => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn lookup_trusted_deb_digest(
        &self,
        route_id: &str,
        repo_path: &str,
    ) -> Option<PackageDigest> {
        let now = self.clock.now_secs();
        let map = self.verified_generations.read().await;
        for ((r_id, _suite), st) in map.iter() {
            if r_id == route_id
                && now < st.valid_until_hard
                && let Some(digest) = st.packages.get(repo_path)
            {
                return Some(digest.clone());
            }
        }
        None
    }

    async fn handle_deb_package(
        &self,
        route_id: &str,
        route: &AptRouteConfig,
        repo_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Native `apt-get` percent-encodes `+` (`%2b`), `~` (`%7e`), `:` (`%3a`) in `.deb` URLs,
        // while `Packages` stores literal unencoded `Filename:` paths.
        let canonical_filename =
            canonicalize_apt_filename(repo_path).unwrap_or_else(|| repo_path.to_owned());

        // Path 1: Trusted InRelease + Packages digest mapping -> zero-origin cache reuse!
        if let Some(trusted) = self
            .lookup_trusted_deb_digest(route_id, &canonical_filename)
            .await
        {
            let key = CacheKey {
                contract_version: 1,
                ecosystem: "apt".into(),
                route_id: route_id.into(),
                surface: "deb_verified".into(),
                share_scope: "public".into(),
                resource_id: format!("{canonical_filename}/sha256:{}", trusted.sha256_hex),
                representation: "raw".into(),
            };

            if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
                if let Some((resp, served)) = try_serve_cached_range(
                    &self.cache,
                    &key,
                    &entry,
                    client_headers,
                    "application/vnd.debian.binary-package",
                    entry.validator.etag.as_deref(),
                    entry.validator.last_modified.as_deref(),
                    "direct-hit-verified",
                )
                .await
                {
                    self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(served, Ordering::Relaxed);
                    return resp;
                }
                if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                    self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                    return build_binary_response(opened.body, "direct-hit-verified", None);
                }
            }

            let upstream_url = format!(
                "{}/{}",
                route.upstream_base_url.trim_end_matches('/'),
                repo_path
            );
            let resp = match self
                .fetch_with_redirects(&upstream_url, route, &HeaderMap::new())
                .await
            {
                Ok(r) => r,
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            };
            if resp.status() != StatusCode::OK {
                let status = resp.status();
                let body = resp.bytes().await.unwrap_or_default();
                return ProxyHttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body,
                };
            }

            let (body_bytes, actual_sha, resp_headers, staged_ok) =
                match self.stream_and_verify_to_spool(resp).await {
                    Ok(v) => v,
                    Err(err_resp) => return err_resp,
                };

            if actual_sha != trusted.sha256_hex || body_bytes.len() as u64 != trusted.size {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    "APT .deb SHA-256 or Size mismatch against verified Packages index",
                );
            }

            self.metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
            let mut cache_label = "origin-pass-through";
            let cc = CacheControl::parse_headers(&resp_headers);
            if staged_ok && !cc.forbids_shared_storage() {
                let meta = ObjectEnvelopeMeta {
                    status_code: 200,
                    headers: vec![(
                        "content-type".into(),
                        "application/vnd.debian.binary-package".into(),
                    )],
                    sha256_hex: actual_sha,
                    content_length: body_bytes.len() as u64,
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
                    cache_label = "origin-fill-verified";
                }
            }
            return build_binary_response(body_bytes, cache_label, None);
        }

        // Path 2: Unmapped `.deb` fallback -> require strong ETag AND always revalidate (304)!
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "apt".into(),
            route_id: route_id.into(),
            surface: "deb_etag".into(),
            share_scope: "public".into(),
            resource_id: repo_path.to_owned(),
            representation: "raw".into(),
        };

        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(e) => Some(e),
            _ => None,
        };

        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            repo_path
        );
        let mut cond_headers = HeaderMap::new();
        if let Some(ref entry) = cached
            && let Some(ref etag) = entry.validator.etag
            && !etag.starts_with("W/")
            && let Ok(v) = HeaderValue::from_str(etag)
        {
            cond_headers.insert(http::header::IF_NONE_MATCH, v);
        }

        let resp = match self
            .fetch_with_redirects(&upstream_url, route, &cond_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        if resp.status() == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
        {
            self.metrics
                .revalidated_hits
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
            return build_binary_response(
                opened.body,
                "revalidated-hit-etag",
                entry.validator.etag.as_deref(),
            );
        }

        if resp.status() != StatusCode::OK {
            let status = resp.status();
            let body = resp.bytes().await.unwrap_or_default();
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let (body_bytes, actual_sha, resp_headers, staged_ok) =
            match self.stream_and_verify_to_spool(resp).await {
                Ok(v) => v,
                Err(err_resp) => return err_resp,
            };

        let validator = extract_validator_summary(&resp_headers);
        let has_strong_etag = validator
            .etag
            .as_deref()
            .is_some_and(|e| !e.is_empty() && !e.starts_with("W/"));
        let cc = CacheControl::parse_headers(&resp_headers);
        let mut cache_label = "pass-through";

        if has_strong_etag && staged_ok && !cc.forbids_shared_storage() {
            self.metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![(
                    "content-type".into(),
                    "application/vnd.debian.binary-package".into(),
                )],
                sha256_hex: actual_sha,
                content_length: body_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            if matches!(
                self.cache
                    .fill_bytes(
                        &key,
                        &meta,
                        &body_bytes,
                        validator.clone(),
                        route.artifact_retention_ttl_secs as i64,
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill-etag";
            }
        } else {
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        }

        let _ = client_headers;
        build_binary_response(body_bytes, cache_label, validator.etag.as_deref())
    }

    async fn pass_through(
        &self,
        route: &AptRouteConfig,
        repo_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            repo_path
        );
        let mut fwd_headers = HeaderMap::new();
        for hdr in [
            http::header::IF_MODIFIED_SINCE,
            http::header::IF_NONE_MATCH,
            http::header::RANGE,
            http::header::IF_RANGE,
        ] {
            if let Some(v) = client_headers.get(&hdr) {
                fwd_headers.insert(hdr, v.clone());
            }
        }

        let resp = match self
            .fetch_with_redirects(&upstream_url, route, &fwd_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e.to_string()),
        };
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut out_headers = HeaderMap::new();
        for hdr in [
            http::header::CONTENT_TYPE,
            http::header::ETAG,
            http::header::LAST_MODIFIED,
            http::header::CONTENT_RANGE,
        ] {
            if let Some(v) = resp_headers.get(&hdr) {
                out_headers.insert(hdr, v.clone());
            }
        }
        out_headers.insert(
            http::header::HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static("pass-through"),
        );
        ProxyHttpResponse {
            status,
            headers: out_headers,
            body,
        }
    }

    async fn stream_and_verify_to_spool(
        &self,
        resp: aioduct::Response,
    ) -> Result<(Bytes, String, HeaderMap, bool), ProxyHttpResponse> {
        let content_len = resp.content_length();
        let resp_headers = resp.headers().clone();
        let mut spool_writer = match self.spool.begin(content_len) {
            Ok(w) => Some(w),
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => None,
            Err(_) => None,
        };

        let mut stream = resp.into_body();
        let mut hasher = Sha256::new();
        let mut collected = Vec::new();
        let mut total_bytes = 0u64;

        while let Some(frame_res) = stream.frame().await {
            let frame = frame_res.map_err(|e| {
                text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("APT upstream stream interrupted: {e}"),
                )
            })?;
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
            return Err(text_error(
                StatusCode::BAD_GATEWAY,
                "APT upstream payload truncated",
            ));
        }

        let actual_sha = hex::encode(hasher.finalize());
        let staged_ok = spool_writer.and_then(|w| w.finish().ok()).is_some();
        Ok((Bytes::from(collected), actual_sha, resp_headers, staged_ok))
    }

    async fn fetch_with_redirects(
        &self,
        initial_url: &str,
        route: &AptRouteConfig,
        extra_headers: &HeaderMap,
    ) -> Result<aioduct::Response, String> {
        let mut current_url = initial_url.to_owned();
        let mut allowed_hosts = Vec::new();
        if let Ok(u) = Url::parse(&route.upstream_base_url)
            && let Some(h) = u.host_str()
        {
            allowed_hosts.push(h.to_ascii_lowercase());
        }

        for hop in 0..=MAX_REDIRECT_HOPS {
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
                .map_err(|e| format!("APT target rejected: {e}"))?;

            let mut req = self
                .client_for(route)
                .get(target.url.as_str())
                .map_err(|e| e.to_string())?
                .force_addr(target.peer_addr)
                .header(
                    http::header::USER_AGENT,
                    HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
                );
            for (name, val) in extra_headers {
                req = req.header(name.clone(), val.clone());
            }

            let resp = req
                .send()
                .await
                .map_err(|e| format!("APT upstream fetch failed: {e}"))?;
            tracing::debug!(
                surface = "apt",
                hop,
                status = resp.status().as_u16(),
                "origin response"
            );

            if resp.status().is_redirection()
                && let Some(loc) = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                let next = target
                    .url
                    .join(loc)
                    .map_err(|e| format!("invalid APT redirect: {e}"))?;
                current_url = next.into();
                continue;
            }
            return Ok(resp);
        }
        Err("exceeded maximum APT redirect hops".into())
    }

    /// Manual refresh for CI/admin: bypasses local `revalidate_after`, refreshes `dists/<suite>/InRelease`,
    /// verifies OpenPGP signature, and reports `Updated` only after publishing to shared cache.
    pub async fn force_refresh_suite(&self, route_id: &str, suite: &str) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: suite.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown APT route `{route_id}`")),
            };
        };
        if suite.is_empty() || suite.contains("..") || suite.starts_with('/') {
            return ResourceRefreshResult {
                resource: suite.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid APT suite".into()),
            };
        }

        let key = inrelease_cache_key(route_id, suite);
        let prev_gen = match self.cache.lookup(&key).await {
            LookupResult::Hit(e) => Some(e.generation),
            _ => None,
        };
        let repo_path = format!("dists/{suite}/InRelease");

        match self
            .revalidate_inrelease_from_origin(route_id, route, suite, &repo_path)
            .await
        {
            Ok(out) if out.status == StatusCode::OK => {
                if out.from_cache {
                    ResourceRefreshResult {
                        resource: suite.to_owned(),
                        outcome: ResourceRefreshOutcome::Unchanged,
                        detail: None,
                    }
                } else {
                    match self.cache.lookup(&key).await {
                        LookupResult::Hit(now_entry) if prev_gen != Some(now_entry.generation) => {
                            ResourceRefreshResult {
                                resource: suite.to_owned(),
                                outcome: ResourceRefreshOutcome::Updated,
                                detail: Some(format!("generation {}", now_entry.generation)),
                            }
                        }
                        LookupResult::Hit(_) => ResourceRefreshResult {
                            resource: suite.to_owned(),
                            outcome: ResourceRefreshOutcome::Unchanged,
                            detail: None,
                        },
                        _ => ResourceRefreshResult {
                            resource: suite.to_owned(),
                            outcome: ResourceRefreshOutcome::Failed,
                            detail: Some(
                                "InRelease failed OpenPGP/Valid-Until verification or publish"
                                    .into(),
                            ),
                        },
                    }
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: suite.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status)),
            },
            Err(e) => ResourceRefreshResult {
                resource: suite.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(e),
            },
        }
    }
}

fn inrelease_cache_key(route_id: &str, suite: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "apt".into(),
        route_id: route_id.into(),
        surface: "inrelease".into(),
        share_scope: "public".into(),
        resource_id: suite.into(),
        representation: "clearsigned".into(),
    }
}

fn classify_apt_surface(repo_path: &str) -> AptSurface {
    if let Some(after_dists) = repo_path.strip_prefix("dists/") {
        if let Some(suite) = after_dists.strip_suffix("/InRelease")
            && !suite.is_empty()
        {
            return AptSurface::InRelease {
                suite: suite.to_owned(),
            };
        }
        if after_dists.ends_with("/Release") || after_dists.ends_with("/Release.gpg") {
            return AptSurface::DetachedSignature;
        }
        if let Some((before_by_hash, digest)) = after_dists.rsplit_once("/by-hash/SHA256/")
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let suite = before_by_hash
                .split('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            if !suite.is_empty() {
                return AptSurface::ByHashSha256 {
                    suite,
                    digest: digest.to_ascii_lowercase(),
                };
            }
        }
        if let Some((suite, rel_under_suite)) = after_dists.split_once('/')
            && !suite.is_empty()
            && let Some(compression) = PackagesCompression::from_path(rel_under_suite)
        {
            return AptSurface::PackagesIndex {
                suite: suite.to_owned(),
                rel_under_suite: rel_under_suite.to_owned(),
                compression,
            };
        }
        return AptSurface::MutableMetadata;
    }

    if repo_path.ends_with(".deb") || repo_path.ends_with(".udeb") || repo_path.ends_with(".ddeb") {
        return AptSurface::PackageArtifact;
    }

    AptSurface::MutableMetadata
}

fn text_error(status: StatusCode, msg: &str) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    ProxyHttpResponse {
        status,
        headers,
        body: Bytes::from(msg.to_owned()),
    }
}

fn build_apt_response(
    status: StatusCode,
    body: Bytes,
    etag: Option<&str>,
    last_modified: Option<&str>,
    content_type: &'static str,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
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

fn build_binary_response(
    body: Bytes,
    cache_status: &'static str,
    etag: Option<&str>,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(tag) = etag
        && let Ok(v) = HeaderValue::from_str(tag)
    {
        headers.insert(http::header::ETAG, v);
    }
    headers.insert(
        http::header::HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body,
    }
}

fn canonicalize_apt_filename(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let decoded = ((hi << 4) | lo) as u8;
            if decoded == 0 || decoded == b'/' || decoded == b'\\' {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_apt_surfaces_accurately() {
        assert_eq!(
            classify_apt_surface("dists/bookworm/InRelease"),
            AptSurface::InRelease {
                suite: "bookworm".into()
            }
        );
        assert_eq!(
            classify_apt_surface("dists/bookworm-security/InRelease"),
            AptSurface::InRelease {
                suite: "bookworm-security".into()
            }
        );
        assert_eq!(
            classify_apt_surface("dists/bookworm/Release.gpg"),
            AptSurface::DetachedSignature
        );
        let sha = "a".repeat(64);
        assert_eq!(
            classify_apt_surface(&format!(
                "dists/noble/main/binary-amd64/by-hash/SHA256/{sha}"
            )),
            AptSurface::ByHashSha256 {
                suite: "noble".into(),
                digest: sha,
            }
        );
        assert_eq!(
            classify_apt_surface("dists/noble/main/binary-amd64/Packages.xz"),
            AptSurface::PackagesIndex {
                suite: "noble".into(),
                rel_under_suite: "main/binary-amd64/Packages.xz".into(),
                compression: PackagesCompression::Xz,
            }
        );
        assert_eq!(
            classify_apt_surface("pool/main/h/hello/hello_2.10-3_amd64.deb"),
            AptSurface::PackageArtifact
        );
    }

    #[test]
    fn canonicalizes_percent_encoded_apt_deb_filenames() {
        assert_eq!(
            canonicalize_apt_filename("pool/main/h/hostname/hostname_3.23%2bnmu2ubuntu2_arm64.deb")
                .as_deref(),
            Some("pool/main/h/hostname/hostname_3.23+nmu2ubuntu2_arm64.deb")
        );
        assert_eq!(
            canonicalize_apt_filename("pool/main/f/foo/foo_1%3a2.0%7ealpha_arm64.deb").as_deref(),
            Some("pool/main/f/foo/foo_1:2.0~alpha_arm64.deb")
        );
        assert!(canonicalize_apt_filename("pool/main/h/%2e%2e/secret.deb").is_none());
        assert!(canonicalize_apt_filename("pool/main/h/foo%2fbar.deb").is_none());
    }
}
