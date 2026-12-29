use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, watch};

use super::git_mirror::{Mirror, shareable};
use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::SpoolManager;
use crate::config::GitRouteConfig;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, RedirectMode, build_target_policy, find_header, maybe_gunzip,
    send_get_following_redirects, send_read_following_redirects, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star,
};

const MAX_REDIRECT_HOPS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitSurface {
    InfoRefs { repo_path: String },
    UploadPack { repo_path: String },
    ReceivePack { repo_path: String },
}

/// Parses a path remainder under `/git/<route_id>/` into a typed Smart HTTP Git surface.
pub fn parse_git_path(remainder: &str) -> Result<GitSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Git repository path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in Git repository path".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid Git path segment `{seg}`"));
        }
    }

    if let Some(repo) = trimmed.strip_suffix("/info/refs") {
        if repo.is_empty() {
            return Err("missing repository path before /info/refs".into());
        }
        return Ok(GitSurface::InfoRefs {
            repo_path: repo.to_owned(),
        });
    }
    if let Some(repo) = trimmed.strip_suffix("/git-upload-pack") {
        if repo.is_empty() {
            return Err("missing repository path before /git-upload-pack".into());
        }
        return Ok(GitSurface::UploadPack {
            repo_path: repo.to_owned(),
        });
    }
    if let Some(repo) = trimmed.strip_suffix("/git-receive-pack") {
        if repo.is_empty() {
            return Err("missing repository path before /git-receive-pack".into());
        }
        return Ok(GitSurface::ReceivePack {
            repo_path: repo.to_owned(),
        });
    }

    Err(format!(
        "unsupported Git Smart HTTP path `{trimmed}` (expected /info/refs or /git-upload-pack)"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitProtocolVersion {
    V1,
    V2,
}

impl GitProtocolVersion {
    fn from_headers(headers: &HeaderMap) -> Self {
        if headers
            .get("git-protocol")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("version=2"))
        {
            Self::V2
        } else {
            Self::V1
        }
    }

    fn representation(self) -> &'static str {
        match self {
            Self::V1 => "proto-v1",
            Self::V2 => "proto-v2",
        }
    }
}

/// Validates that an `info/refs?service=git-upload-pack` payload starts with a valid Git pkt-line.
pub fn is_valid_upload_pack_refs(body: &[u8]) -> bool {
    if body.len() < 8 {
        return false;
    }
    if !body[..4].iter().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(96)]);
    head.contains("git-upload-pack") || head.contains("version 2")
}

type RefsFlightRx = watch::Receiver<Option<Result<RefsFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct RefsFetchOutcome {
    status: StatusCode,
    content_type: String,
    etag: Option<String>,
    last_modified: Option<String>,
    body: Bytes,
    cache_status: &'static str,
}

pub struct GitAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, GitRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_refs: Mutex<HashMap<String, RefsFlightRx>>,
}

impl GitAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, GitRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| e.to_string())?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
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
            in_flight_refs: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&GitRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn git_prefix_url(&self, route_id: &str) -> String {
        format!("{}/git/{route_id}/", self.public_base_url)
    }

    fn client_for(&self, route: &GitRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/git/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        query: Option<&str>,
        client_headers: &HeaderMap,
        req_body: Bytes,
    ) -> ProxyHttpResponse {
        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Git Smart HTTP route");
        };

        let surface = match parse_git_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        // Block git push / receive-pack unconditionally.
        if matches!(surface, GitSurface::ReceivePack { .. }) {
            return text_error(
                StatusCode::FORBIDDEN,
                "git-receive-pack (push) is forbidden on read-only Git proxy routes",
            );
        }
        if let Some(q) = query
            && q.contains("git-receive-pack")
        {
            return text_error(
                StatusCode::FORBIDDEN,
                "git-receive-pack service is forbidden on read-only Git proxy routes",
            );
        }

        let is_private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::PROXY_AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);

        match surface {
            GitSurface::InfoRefs { repo_path } => {
                if *method != Method::GET && *method != Method::HEAD {
                    return text_error(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "only GET and HEAD are permitted on /info/refs",
                    );
                }
                let service_ok = query
                    .is_some_and(|q| q.split('&').any(|pair| pair == "service=git-upload-pack"));
                if !service_ok {
                    return text_error(
                        StatusCode::FORBIDDEN,
                        "only service=git-upload-pack is supported on Git Smart HTTP routes",
                    );
                }
                self.metrics
                    .git_info_refs_requests
                    .fetch_add(1, Ordering::Relaxed);
                let mut resp = if is_private {
                    self.private_pass_through_get(
                        route,
                        &format!("{repo_path}/info/refs?service=git-upload-pack"),
                        client_headers,
                    )
                    .await
                } else {
                    let proto = GitProtocolVersion::from_headers(client_headers);
                    self.handle_public_info_refs(
                        route_id,
                        route,
                        &repo_path,
                        proto,
                        client_headers,
                        false,
                    )
                    .await
                };
                if *method == Method::HEAD {
                    resp.body = Bytes::new();
                }
                resp
            }
            GitSurface::UploadPack { repo_path } => {
                if *method != Method::POST {
                    return text_error(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "only POST is permitted on /git-upload-pack",
                    );
                }
                self.metrics
                    .git_upload_pack_requests
                    .fetch_add(1, Ordering::Relaxed);
                let policy = match build_git_policy(route) {
                    Ok(p) => p,
                    Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
                };
                let mirror = Mirror {
                    cache: &self.cache,
                    spool: &self.spool,
                    metrics: &self.metrics,
                    client: self.client_for(route),
                    policy: &policy,
                    ecosystem: "git",
                    route_id,
                    repo: &repo_path,
                    base: &route.upstream_base_url,
                    revision: self.config_revision,
                    ttl: route.metadata_retention_ttl_secs,
                };
                let mut response = mirror
                    .upload(client_headers, req_body, query, |headers, body| async {
                        self.handle_upload_pack_post(route, &repo_path, headers, body, is_private)
                            .await
                    })
                    .await;
                response.headers.insert(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static(if is_private {
                        "private, no-store"
                    } else {
                        "no-store"
                    }),
                );
                response
            }
            GitSurface::ReceivePack { .. } => unreachable!(),
        }
    }

    /// Forces fresh origin revalidation of both `proto-v1` and `proto-v2` `info/refs` for `repo`.
    pub async fn force_refresh_repo(
        &self,
        route_id: &str,
        raw_repo: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_repo.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown git route `{route_id}`")),
            };
        };
        let repo = raw_repo
            .trim()
            .trim_matches('/')
            .strip_suffix("/info/refs")
            .unwrap_or_else(|| raw_repo.trim().trim_matches('/'));
        if repo.is_empty() || repo.contains("..") || repo.contains('\\') {
            return ResourceRefreshResult {
                resource: raw_repo.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid Git repository path".into()),
            };
        }

        let empty = HeaderMap::new();
        let v2 = self
            .handle_public_info_refs(route_id, route, repo, GitProtocolVersion::V2, &empty, true)
            .await;
        let v1 = self
            .handle_public_info_refs(route_id, route, repo, GitProtocolVersion::V1, &empty, true)
            .await;

        if v2.status == StatusCode::OK && v1.status == StatusCode::OK {
            let s2 = v2
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let s1 = v1
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let outcome = if s2 == "revalidated-hit" && s1 == "revalidated-hit" {
                ResourceRefreshOutcome::Unchanged
            } else {
                ResourceRefreshOutcome::Updated
            };
            ResourceRefreshResult {
                resource: repo.to_owned(),
                outcome,
                detail: Some(format!("v2={s2}, v1={s1}")),
            }
        } else {
            ResourceRefreshResult {
                resource: repo.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!(
                    "upstream returned v2={} v1={}",
                    v2.status, v1.status
                )),
            }
        }
    }

    async fn handle_public_info_refs(
        &self,
        route_id: &str,
        route: &GitRouteConfig,
        repo_path: &str,
        proto: GitProtocolVersion,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = CacheKey {
            contract_version: 2,
            ecosystem: "git".into(),
            route_id: route_id.into(),
            surface: "info_refs".into(),
            share_scope: "public".into(),
            resource_id: repo_path.into(),
            representation: format!(
                "{}:{}:{}",
                proto.representation(),
                self.config_revision,
                route.upstream_base_url.trim_end_matches('/')
            ),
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
                .unwrap_or("application/x-git-upload-pack-advertisement")
                .to_owned();
            return build_refs_response(
                &ct,
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{}:{repo_path}", proto.representation());
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_refs.lock().await;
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
                            body: outcome.body,
                        };
                    }
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(outcome.body.len() as u64, Ordering::Relaxed);
                    build_refs_response(
                        &outcome.content_type,
                        outcome.body,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(
                    StatusCode::BAD_GATEWAY,
                    "Git info/refs singleflight aborted",
                ),
            };
        }

        let result = self
            .fetch_info_refs_from_origin(route, &key, cached.as_ref(), repo_path, proto)
            .await;

        {
            let mut guard = self.in_flight_refs.lock().await;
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
                        HeaderName::from_static("x-ocp-cache"),
                        HeaderValue::from_static("pass-through"),
                    );
                    return ProxyHttpResponse {
                        status: outcome.status,
                        headers,
                        body: outcome.body,
                    };
                }
                build_refs_response(
                    &outcome.content_type,
                    outcome.body,
                    outcome.etag.as_deref(),
                    outcome.last_modified.as_deref(),
                    client_headers,
                    outcome.cache_status,
                )
            }
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_info_refs_from_origin(
        &self,
        route: &GitRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        repo_path: &str,
        proto: GitProtocolVersion,
    ) -> Result<RefsFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{repo_path}/info/refs?service=git-upload-pack",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = build_git_policy(route)?;

        let mut req_headers = HeaderMap::new();
        if proto == GitProtocolVersion::V2 {
            req_headers.insert(
                HeaderName::from_static("git-protocol"),
                HeaderValue::from_static("version=2"),
            );
        }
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

        let resp = send_read_following_redirects(
            self.client_for(route),
            &Method::GET,
            &upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            RedirectMode::Negotiated,
            "Git",
        )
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
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/x-git-upload-pack-advertisement")
                    .to_owned();
                return Ok(RefsFetchOutcome {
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
            .map_err(|e| format!("failed reading Git info/refs: {e}"))?;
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
            .unwrap_or("application/x-git-upload-pack-advertisement")
            .to_owned();

        if status != StatusCode::OK {
            return Ok(RefsFetchOutcome {
                status,
                content_type,
                etag: None,
                last_modified: None,
                body,
                cache_status: "pass-through",
            });
        }

        if !is_valid_upload_pack_refs(&body) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("upstream Git info/refs payload is not a valid Smart HTTP pkt-line".into());
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        // Git servers often emit `Cache-Control: no-cache` on info/refs; allow caching unless
        // `no-store` or `private` or `Vary: *` is set (freshness is controlled by revalidate_after_secs).
        if !cc.forbids_shared_storage()
            && !has_vary_star(&resp_headers)
            && !resp_headers.contains_key(http::header::SET_COOKIE)
        {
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

        Ok(RefsFetchOutcome {
            status: StatusCode::OK,
            content_type,
            etag: validator.etag,
            last_modified: validator.last_modified,
            body,
            cache_status: "origin-fill",
        })
    }

    async fn handle_upload_pack_post(
        &self,
        route: &GitRouteConfig,
        repo_path: &str,
        client_headers: HeaderMap,
        req_body: Bytes,
        is_private: bool,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{repo_path}/git-upload-pack",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_git_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let target = match ApprovedTarget::approve(&upstream_url, &policy).await {
            Ok(t) => t,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("Git upload-pack target rejected: {e}"),
                );
            }
        };

        let mut req = match self.client_for(route).post(target.url.as_str()) {
            Ok(r) => r.force_addr(target.peer_addr),
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("Git upload-pack request build failed: {e}"),
                );
            }
        };

        let ua = client_headers
            .get(http::header::USER_AGENT)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT));
        req = req.header(http::header::USER_AGENT, ua);

        for hdr_name in [
            http::header::CONTENT_TYPE,
            http::header::ACCEPT,
            http::header::CONTENT_ENCODING,
            HeaderName::from_static("git-protocol"),
        ] {
            if let Some(val) = client_headers.get(&hdr_name) {
                req = req.header(hdr_name, val.clone());
            }
        }
        if is_private {
            if let Some(auth) = client_headers.get(http::header::AUTHORIZATION) {
                req = req.header(http::header::AUTHORIZATION, auth.clone());
            }
            if let Some(cookie) = client_headers.get(http::header::COOKIE) {
                req = req.header(http::header::COOKIE, cookie.clone());
            }
        }

        let resp = match req.body(req_body).send().await {
            Ok(r) => r,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("Git upload-pack upstream error: {e}"),
                );
            }
        };

        tracing::debug!(
            surface = "git_upload_pack",
            status = resp.status().as_u16(),
            "origin response"
        );
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut headers = HeaderMap::new();
        for hdr_name in [http::header::CONTENT_TYPE, http::header::CONTENT_ENCODING] {
            if let Some(val) = resp_headers.get(&hdr_name) {
                headers.insert(hdr_name, val.clone());
            }
        }
        if !shareable(&resp_headers) {
            headers.insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
        }
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(if is_private {
                "private-pass-through"
            } else {
                "pass-through"
            }),
        );
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    async fn private_pass_through_get(
        &self,
        route: &GitRouteConfig,
        rel_with_query: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_with_query.trim_start_matches('/')
        );
        let policy = match build_git_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let mut req_headers = HeaderMap::new();
        for hdr_name in [
            http::header::AUTHORIZATION,
            http::header::COOKIE,
            http::header::USER_AGENT,
            HeaderName::from_static("git-protocol"),
        ] {
            if let Some(val) = client_headers.get(&hdr_name) {
                req_headers.insert(hdr_name, val.clone());
            }
        }
        let resp = match self
            .send_get_following_redirects(route, &upstream_url, &policy, &req_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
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

    async fn send_get_following_redirects(
        &self,
        route: &GitRouteConfig,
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
            "Git",
        )
        .await
    }
}

fn build_git_policy(route: &GitRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn build_refs_response(
    content_type: &str,
    body: Bytes,
    etag: Option<&str>,
    last_modified: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    if client_if_none_match_matches(client_headers, etag) {
        let mut headers = HeaderMap::new();
        if let Some(tag) = etag
            && let Ok(v) = HeaderValue::from_str(tag)
        {
            headers.insert(http::header::ETAG, v);
        }
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(cache_status),
        );
        return ProxyHttpResponse {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: Bytes::new(),
        };
    }

    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, v);
    }
    headers.insert(http::header::VARY, HeaderValue::from_static("Git-Protocol"));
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
    fn parses_git_smart_http_paths_and_rejects_traversal() {
        assert_eq!(
            parse_git_path("ohmyzsh.git/info/refs"),
            Ok(GitSurface::InfoRefs {
                repo_path: "ohmyzsh.git".into(),
            })
        );
        assert_eq!(
            parse_git_path("org/sub/repo.git/git-upload-pack"),
            Ok(GitSurface::UploadPack {
                repo_path: "org/sub/repo.git".into(),
            })
        );
        assert_eq!(
            parse_git_path("ohmyzsh.git/git-receive-pack"),
            Ok(GitSurface::ReceivePack {
                repo_path: "ohmyzsh.git".into(),
            })
        );
        assert!(parse_git_path("../secret.git/info/refs").is_err());
        assert!(parse_git_path("ohmyzsh.git/HEAD").is_err());
    }

    #[test]
    fn validates_smart_http_pkt_line_headers() {
        assert!(is_valid_upload_pack_refs(
            b"001e# service=git-upload-pack\n0000"
        ));
        assert!(is_valid_upload_pack_refs(
            b"000eversion 2\n0015agent=git/2.39.5\n0000"
        ));
        assert!(!is_valid_upload_pack_refs(b"<html>not git</html>"));
    }
}
