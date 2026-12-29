use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use super::git_mirror::Mirror;
use crate::admin::metrics::ProxyMetrics;
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::GitHubRouteConfig;
use crate::config::secrets::SigningKeyRing;
use crate::ingress::GitHubSurface;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::github_token::{SealedLfsAction, seal_lfs_action, verify_lfs_action};
use crate::upstreams::http_cache::{
    CacheControl, client_if_none_match_matches, extract_validator_summary, has_vary_star,
    try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 6;
const MAX_LFS_ACTION_TTL_SECS: i64 = 1800;

pub struct GitHubAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, GitHubRouteConfig>,
    signing_keys: Arc<SigningKeyRing>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
}

impl GitHubAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, GitHubRouteConfig>,
        signing_keys: Arc<SigningKeyRing>,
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
            signing_keys,
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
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

    pub fn route_config(&self, route_id: &str) -> Option<&GitHubRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn public_base_url(&self) -> &str {
        &self.public_base_url
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle(
        &self,
        route_id: &str,
        surface: GitHubSurface,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
        req_body: Bytes,
    ) -> ProxyHttpResponse {
        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown GitHub route");
        };

        match surface {
            GitHubSurface::Git { remainder } => {
                self.handle_git_surface(
                    route_id,
                    route,
                    &remainder,
                    method,
                    query,
                    client_headers,
                    req_body,
                )
                .await
            }
            GitHubSurface::LfsObject { token } => {
                self.handle_lfs_object(route_id, route, &token, method, client_headers)
                    .await
            }
            GitHubSurface::Api { remainder } => {
                self.handle_api(route_id, route, &remainder, method, query, client_headers)
                    .await
            }
            GitHubSurface::Raw { remainder } => {
                self.handle_raw(route_id, route, &remainder, method, query, client_headers)
                    .await
            }
            GitHubSurface::Web { remainder } => {
                self.handle_web(route_id, route, &remainder, method, query, client_headers)
                    .await
            }
            GitHubSurface::ArchivePrefix { path } => {
                if !route.allow_archive_prefix || query.is_some() {
                    return text_error(StatusCode::NOT_FOUND, "unknown proxy route");
                }
                if !route
                    .allowed_shortcut_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("github.com"))
                {
                    return text_error(StatusCode::FORBIDDEN, "GitHub archive host is not allowed");
                }
                self.handle_web(route_id, route, &path, method, None, client_headers)
                    .await
            }
            GitHubSurface::UrlShortcut { host, path } => {
                self.handle_url_shortcut(
                    route_id,
                    route,
                    &host,
                    &path,
                    method,
                    query,
                    client_headers,
                    req_body,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_url_shortcut(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        host: &str,
        path: &str,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
        req_body: Bytes,
    ) -> ProxyHttpResponse {
        if !route.allow_url_shortcut {
            return text_error(
                StatusCode::FORBIDDEN,
                "GitHub /url/ shortcut is disabled on this route",
            );
        }
        let host_lower = host.to_ascii_lowercase();
        let allowed = route
            .allowed_shortcut_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host_lower));
        if !allowed {
            return text_error(
                StatusCode::FORBIDDEN,
                "GitHub /url/ shortcut host is not in allowed_shortcut_hosts",
            );
        }

        if host_lower == "api.github.com" {
            return self
                .handle_api(route_id, route, path, method, query, client_headers)
                .await;
        }
        if host_lower == "raw.githubusercontent.com" {
            return self
                .handle_raw(route_id, route, path, method, query, client_headers)
                .await;
        }
        if host_lower == "github.com" {
            if is_git_protocol_path(path, query) {
                return self
                    .handle_git_surface(
                        route_id,
                        route,
                        path,
                        method,
                        query,
                        client_headers,
                        req_body,
                    )
                    .await;
            }
            return self
                .handle_web(route_id, route, path, method, query, client_headers)
                .await;
        }

        // Other explicitly allowlisted shortcut host (e.g. codeload.github.com / objects.githubusercontent.com)
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD supported");
        }
        let target_url = append_query(&format!("https://{host_lower}/{path}"), query);
        self.handle_web_url(route_id, route, &target_url, method, client_headers)
            .await
    }

    // -------------------------------------------------------------------------
    // Surface A & B: Smart HTTP Git (`git clone` / `fetch`) & LFS Batch
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn handle_git_surface(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        remainder: &str,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
        req_body: Bytes,
    ) -> ProxyHttpResponse {
        // Never implicitly enable Git push (`git-receive-pack`).
        if remainder
            .trim_end_matches('/')
            .ends_with("/git-receive-pack")
            || query.is_some_and(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .any(|(k, v)| k == "service" && v == "git-receive-pack")
            })
        {
            return text_error(
                StatusCode::FORBIDDEN,
                "git-receive-pack (push) is disabled on download proxy",
            );
        }

        // Git LFS Batch API: `.../<owner>/<repo>.git/info/lfs/objects/batch`
        if *method == Method::POST && remainder.ends_with("/info/lfs/objects/batch") {
            self.metrics
                .github_lfs_requests
                .fetch_add(1, Ordering::Relaxed);
            return self
                .handle_lfs_batch(route_id, route, remainder, query, client_headers, req_body)
                .await;
        }

        // Keep discovery live. Only upload-pack can consult the object mirror.
        if *method != Method::GET
            && *method != Method::HEAD
            && !(*method == Method::POST && remainder.ends_with("/git-upload-pack"))
        {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "unsupported Git method");
        }
        self.metrics
            .github_git_requests
            .fetch_add(1, Ordering::Relaxed);
        if has_client_credentials(client_headers) {
            self.metrics
                .github_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
        }

        let upstream_url = append_query(
            &format!(
                "{}/{}",
                route.upstream_web_base_url.trim_end_matches('/'),
                remainder.trim_start_matches('/')
            ),
            query,
        );
        if *method == Method::POST
            && let Some(repo) = remainder.strip_suffix("/git-upload-pack")
        {
            let policy = self.build_target_policy(route, &upstream_url);
            let mirror = Mirror {
                cache: &self.cache,
                spool: &self.spool,
                metrics: &self.metrics,
                policy: &policy,
                client: if route.allow_private_upstream {
                    &self.private_client
                } else {
                    &self.public_client
                },
                ecosystem: "github",
                route_id,
                base: &route.upstream_web_base_url,
                repo,
                revision: self.config_revision,
                ttl: route.artifact_retention_ttl_secs,
            };
            let url = &upstream_url;
            return mirror
                .upload(
                    client_headers,
                    req_body,
                    query,
                    |headers, body| async move {
                        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                        self.forward_raw_request(route, method, url, &headers, body, true)
                            .await
                    },
                )
                .await;
        }
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.forward_raw_request(route, method, &upstream_url, client_headers, req_body, true)
            .await
    }

    async fn handle_lfs_batch(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        remainder: &str,
        query: Option<&str>,
        client_headers: &HeaderMap,
        req_body: Bytes,
    ) -> ProxyHttpResponse {
        let is_anonymous = !has_client_credentials(client_headers);
        if !is_anonymous {
            self.metrics
                .github_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
        }
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);

        let repo_scope = extract_repo_scope_from_lfs_path(remainder)
            .unwrap_or_else(|| "unknown/unknown".to_owned());

        let upstream_url = append_query(
            &format!(
                "{}/{}",
                route.upstream_web_base_url.trim_end_matches('/'),
                remainder.trim_start_matches('/')
            ),
            query,
        );

        let upstream_resp = self
            .forward_raw_request(
                route,
                &Method::POST,
                &upstream_url,
                client_headers,
                req_body,
                true,
            )
            .await;

        if upstream_resp.status != StatusCode::OK {
            return upstream_resp;
        }

        let Ok(mut json_val) = serde_json::from_slice::<Value>(&upstream_resp.body) else {
            return upstream_resp;
        };

        let now = self.clock.now_secs();
        let web_host = Url::parse(&route.upstream_web_base_url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()));

        if let Some(objects) = json_val.get_mut("objects").and_then(|v| v.as_array_mut()) {
            for obj in objects {
                // Preserve per-object error entries verbatim (even inside HTTP 200!).
                if obj.get("error").is_some() {
                    continue;
                }
                let Some(oid) = obj.get("oid").and_then(|v| v.as_str()).map(str::to_owned) else {
                    continue;
                };
                let Some(size) = obj.get("size").and_then(|v| v.as_u64()) else {
                    continue;
                };
                if oid.len() != 64 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }

                let Some(download_action) = obj
                    .get_mut("actions")
                    .and_then(|a| a.get_mut("download"))
                    .and_then(|d| d.as_object_mut())
                else {
                    continue;
                };
                let Some(download_href) = download_action
                    .get("href")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                else {
                    continue;
                };

                // Ensure the download target host is allowed before sealing an action!
                let Ok(parsed_dl) = Url::parse(&download_href) else {
                    continue;
                };
                let Some(dl_host) = parsed_dl.host_str() else {
                    continue;
                };
                let host_allowed = web_host
                    .as_deref()
                    .is_some_and(|w| w.eq_ignore_ascii_case(dl_host))
                    || route
                        .allowed_redirect_hosts
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(dl_host));
                if !host_allowed {
                    continue;
                }

                let mut download_headers = BTreeMap::new();
                if let Some(hdr_obj) = download_action.get("header").and_then(|v| v.as_object()) {
                    for (k, v) in hdr_obj {
                        if let Some(val_str) = v.as_str() {
                            download_headers.insert(k.clone(), val_str.to_owned());
                        }
                    }
                }

                let expires_in = download_action
                    .get("expires_in")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(MAX_LFS_ACTION_TTL_SECS)
                    .clamp(30, MAX_LFS_ACTION_TTL_SECS);
                let exp = now.saturating_add(expires_in);

                let sealed_payload = SealedLfsAction {
                    route_id: route_id.to_owned(),
                    repo_scope: repo_scope.clone(),
                    oid: oid.to_ascii_lowercase(),
                    size,
                    download_href,
                    download_headers,
                    is_anonymous,
                    exp,
                };

                if let Ok(token) = seal_lfs_action(&self.signing_keys, &sealed_payload) {
                    let callback_url =
                        format!("{}/github/{route_id}/lfs-obj/{token}", self.public_base_url);
                    download_action.insert("href".into(), Value::String(callback_url));
                    // Remove raw upstream action headers from client-visible JSON;
                    // they live encrypted inside the sealed token for cross-replica replay.
                    download_action.remove("header");
                }
            }
        }

        let rewritten =
            serde_json::to_vec(&json_val).unwrap_or_else(|_| upstream_resp.body.to_vec());
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.git-lfs+json"),
        );
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(if is_anonymous {
                "lfs-batch-sealed"
            } else {
                "private-pass-through"
            }),
        );
        ProxyHttpResponse {
            status: StatusCode::OK,
            headers,
            body: Bytes::from(rewritten),
        }
    }

    async fn handle_lfs_object(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        token: &str,
        method: &Method,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD supported");
        }
        self.metrics
            .github_lfs_requests
            .fetch_add(1, Ordering::Relaxed);

        let now = self.clock.now_secs();
        let action = match verify_lfs_action(&self.signing_keys, token, route_id, now) {
            Ok(a) => a,
            Err(e) => {
                return text_error(
                    StatusCode::FORBIDDEN,
                    &format!("invalid or expired LFS sealed action: {e}"),
                );
            }
        };

        // Private LFS objects NEVER touch shared cache (read or write)!
        if !action.is_anonymous {
            self.metrics
                .github_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut action_headers = HeaderMap::new();
            for (k, v) in &action.download_headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    action_headers.insert(name, val);
                }
            }
            let mut resp = self
                .fetch_following_allowed_redirects_raw(
                    route,
                    method,
                    &action.download_href,
                    &action_headers,
                )
                .await;
            resp.headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("private-pass-through"),
            );
            return resp;
        }

        // Anonymous public LFS object: authorized by this fresh batch action ->
        // safe to reuse verified `(repo_scope, oid, size)` bytes from SharedCache!
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "github".into(),
            route_id: route_id.into(),
            surface: "lfs_obj".into(),
            share_scope: "public".into(),
            resource_id: format!(
                "{}/sha256:{}/size:{}",
                action.repo_scope, action.oid, action.size
            ),
            representation: "raw".into(),
        };

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            if *method == Method::GET
                && let Some((resp, served)) = try_serve_cached_range(
                    &self.cache,
                    &key,
                    &entry,
                    client_headers,
                    "application/octet-stream",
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
                let mut resp = build_binary_response(opened.body, "direct-hit-verified", None);
                resp.headers.insert(
                    http::header::ACCEPT_RANGES,
                    HeaderValue::from_static("bytes"),
                );
                if *method == Method::HEAD {
                    resp.body = Bytes::new();
                }
                return resp;
            }
        }

        let mut action_headers = HeaderMap::new();
        for (k, v) in &action.download_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                action_headers.insert(name, val);
            }
        }
        let resp = match self
            .fetch_following_allowed_redirects(
                route,
                &Method::GET,
                &action.download_href,
                &action_headers,
                false,
            )
            .await
        {
            Ok((r, _final_url)) => r,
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

        if actual_sha != action.oid || body_bytes.len() as u64 != action.size {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Git LFS object SHA-256 oid or size mismatch",
            );
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        let mut cache_label = "origin-pass-through";
        let cc = CacheControl::parse_headers(&resp_headers);
        if staged_ok && !cc.forbids_shared_storage() && !has_set_cookie(&resp_headers) {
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
                        route.artifact_retention_ttl_secs as i64,
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill-verified";
            }
        }

        let mut out = build_binary_response(body_bytes, cache_label, None);
        if *method == Method::HEAD {
            out.body = Bytes::new();
        }
        out
    }

    // -------------------------------------------------------------------------
    // Surface C: GitHub REST API (`/github/<route>/api/...`)
    // -------------------------------------------------------------------------

    async fn handle_api(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        remainder: &str,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "GitHub REST proxy supports GET and HEAD only",
            );
        }
        self.metrics
            .github_api_requests
            .fetch_add(1, Ordering::Relaxed);

        let upstream_url = append_query(
            &format!(
                "{}/{}",
                route.upstream_api_base_url.trim_end_matches('/'),
                remainder.trim_start_matches('/')
            ),
            query,
        );

        // Early credential gate: authenticated REST requests NEVER touch shared cache!
        if has_client_credentials(client_headers) {
            self.metrics
                .github_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .forward_raw_request(
                    route,
                    method,
                    &upstream_url,
                    client_headers,
                    Bytes::new(),
                    true,
                )
                .await;
            rewrite_api_link_header(
                &mut resp.headers,
                &route.upstream_api_base_url,
                &format!("{}/github/{route_id}/api", self.public_base_url),
            );
            resp.headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("private-pass-through"),
            );
            return resp;
        }

        let accept = client_headers
            .get(http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/vnd.github+json")
            .trim()
            .to_ascii_lowercase();
        let api_version = client_headers
            .get("x-github-api-version")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("default")
            .trim()
            .to_ascii_lowercase();
        let canonical_q = canonicalize_query(query);
        let resource_id = if canonical_q.is_empty() {
            remainder.trim_start_matches('/').to_owned()
        } else {
            format!("{}?{canonical_q}", remainder.trim_start_matches('/'))
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "github".into(),
            route_id: route_id.into(),
            surface: "rest_api".into(),
            share_scope: "public".into(),
            resource_id,
            representation: format!("accept={accept};ver={api_version}"),
        };

        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("omni-cache-proxy/0.1"),
        );
        if let Some(a) = client_headers.get(http::header::ACCEPT) {
            req_headers.insert(http::header::ACCEPT, a.clone());
        }
        if let Some(v) = client_headers.get("x-github-api-version") {
            req_headers.insert(HeaderName::from_static("x-github-api-version"), v.clone());
        }
        if let Some(ref entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                req_headers.insert(http::header::IF_NONE_MATCH, v);
            } else if let Some(ref lm) = entry.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                req_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        // Always perform live conditional revalidation for GitHub REST API (rate limits & visibility!)
        let resp = match self
            .send_single_hop(
                route,
                &Method::GET,
                &upstream_url,
                &req_headers,
                Bytes::new(),
            )
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        tracing::debug!(
            surface = "github_api",
            status = resp.status().as_u16(),
            "origin response"
        );
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
        {
            let mut validator = entry.validator.clone();
            let fresh = extract_validator_summary(&resp_headers);
            if fresh.etag.is_some() {
                validator.etag = fresh.etag;
            }
            if fresh.last_modified.is_some() {
                validator.last_modified = fresh.last_modified;
            }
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

            let mut out_headers = copy_api_passthrough_headers(&resp_headers, &opened.meta.headers);
            rewrite_api_link_header(
                &mut out_headers,
                &route.upstream_api_base_url,
                &format!("{}/github/{route_id}/api", self.public_base_url),
            );
            out_headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("revalidated-hit"),
            );

            if client_if_none_match_matches(client_headers, validator.etag.as_deref()) {
                return ProxyHttpResponse {
                    status: StatusCode::NOT_MODIFIED,
                    headers: out_headers,
                    body: Bytes::new(),
                };
            }
            return ProxyHttpResponse {
                status: StatusCode::OK,
                headers: out_headers,
                body: if *method == Method::HEAD {
                    Bytes::new()
                } else {
                    opened.body
                },
            };
        }

        let body_bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("read error: {e}")),
        };
        self.metrics
            .origin_body_bytes
            .fetch_add(body_bytes.len() as u64, Ordering::Relaxed);

        let mut out_headers = copy_api_passthrough_headers(&resp_headers, &[]);
        rewrite_api_link_header(
            &mut out_headers,
            &route.upstream_api_base_url,
            &format!("{}/github/{route_id}/api", self.public_base_url),
        );

        // Non-200 (401/403/404/429 etc.): return verbatim, never cache, never serve stale!
        if status != StatusCode::OK {
            out_headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("origin-error"),
            );
            return ProxyHttpResponse {
                status,
                headers: out_headers,
                body: if *method == Method::HEAD {
                    Bytes::new()
                } else {
                    body_bytes
                },
            };
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);

        let cc = CacheControl::parse_headers(&resp_headers);
        let validator = extract_validator_summary(&resp_headers);
        let has_validator = validator.etag.is_some() || validator.last_modified.is_some();
        let mut cache_label = "origin-pass-through";

        if has_validator
            && !cc.forbids_shared_storage()
            && !has_vary_star(&resp_headers)
            && !has_set_cookie(&resp_headers)
        {
            let content_type = resp_headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json; charset=utf-8")
                .to_owned();
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), content_type)],
                sha256_hex: hex::encode(Sha256::digest(&body_bytes)),
                content_length: body_bytes.len() as u64,
                config_revision: self.config_revision,
            };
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

        out_headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(cache_label),
        );
        ProxyHttpResponse {
            status: StatusCode::OK,
            headers: out_headers,
            body: if *method == Method::HEAD {
                Bytes::new()
            } else {
                body_bytes
            },
        }
    }

    // -------------------------------------------------------------------------
    // Surface D: Raw Files (`/github/<route>/raw/<owner>/<repo>/<ref>/<path>`)
    // -------------------------------------------------------------------------

    async fn handle_raw(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        remainder: &str,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD supported");
        }
        self.metrics
            .github_raw_requests
            .fetch_add(1, Ordering::Relaxed);

        let upstream_url = append_query(
            &format!(
                "{}/{}",
                route.upstream_raw_base_url.trim_end_matches('/'),
                remainder.trim_start_matches('/')
            ),
            query,
        );

        // Early credential gate: authenticated requests NEVER touch shared cache!
        if has_client_credentials(client_headers) {
            self.metrics
                .github_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .fetch_following_allowed_redirects_raw(route, method, &upstream_url, client_headers)
                .await;
            resp.headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("private-pass-through"),
            );
            return resp;
        }

        let canonical_q = canonicalize_query(query);
        let resource_id = if canonical_q.is_empty() {
            remainder.trim_start_matches('/').to_owned()
        } else {
            format!("{}?{canonical_q}", remainder.trim_start_matches('/'))
        };
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "github".into(),
            route_id: route_id.into(),
            surface: "raw_file".into(),
            share_scope: "public".into(),
            resource_id,
            representation: "raw".into(),
        };

        self.handle_revalidated_public_download(
            route,
            &key,
            &upstream_url,
            method,
            client_headers,
            route.metadata_retention_ttl_secs as i64,
        )
        .await
    }

    // -------------------------------------------------------------------------
    // Surface E: Releases & Source Archives (`/github/<route>/web/<owner>/<repo>/...`)
    // -------------------------------------------------------------------------

    async fn handle_web(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        remainder: &str,
        method: &Method,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD supported");
        }
        let upstream_url = append_query(
            &format!(
                "{}/{}",
                route.upstream_web_base_url.trim_end_matches('/'),
                remainder.trim_start_matches('/')
            ),
            query,
        );
        self.handle_web_url(route_id, route, &upstream_url, method, client_headers)
            .await
    }

    async fn handle_web_url(
        &self,
        route_id: &str,
        route: &GitHubRouteConfig,
        upstream_url: &str,
        method: &Method,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        self.metrics
            .github_web_requests
            .fetch_add(1, Ordering::Relaxed);

        // A HEAD must follow the same redirects without downloading or publishing a body.
        let private = has_client_credentials(client_headers);
        if private || *method == Method::HEAD {
            let marker = if private {
                self.metrics
                    .github_private_pass_through
                    .fetch_add(1, Ordering::Relaxed);
                "private-pass-through"
            } else {
                "pass-through"
            };
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .fetch_following_allowed_redirects_raw(route, method, upstream_url, client_headers)
                .await;
            resp.headers
                .insert("x-ocp-cache", HeaderValue::from_static(marker));
            return resp;
        }

        // Resolve redirects hop-by-hop anonymously so we ALWAYS verify live public
        // accessibility and resolve aliases (`releases/latest/download/...`, `archive/main.zip`)
        // to the concrete target before checking/revalidating cached bytes!
        let mut current_url = upstream_url.to_owned();
        let mut canonical_logical_path = Url::parse(upstream_url)
            .ok()
            .map(|u| u.path().to_owned())
            .unwrap_or_else(|| upstream_url.to_owned());

        let base_web_host = Url::parse(&route.upstream_web_base_url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()));

        let mut final_resp = None;
        for hop in 0..=MAX_REDIRECT_HOPS {
            let cur_parsed = match Url::parse(&current_url) {
                Ok(u) => u,
                Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("invalid URL: {e}")),
            };
            let cur_host = cur_parsed
                .host_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let is_web_host = base_web_host.as_deref() == Some(cur_host.as_str());

            // Build candidate key from canonical path (ignoring temporary signed query params!).
            let candidate_key = CacheKey {
                contract_version: 1,
                ecosystem: "github".into(),
                route_id: route_id.into(),
                surface: "web_asset".into(),
                share_scope: "public".into(),
                resource_id: format!("{canonical_logical_path}|final:{}", cur_parsed.path()),
                representation: "raw".into(),
            };

            let cached = match self.cache.lookup(&candidate_key).await {
                LookupResult::Hit(entry) => Some(entry),
                LookupResult::Miss | LookupResult::Unavailable(_) => None,
            };

            let mut hop_headers = HeaderMap::new();
            hop_headers.insert(
                http::header::USER_AGENT,
                HeaderValue::from_static("omni-cache-proxy/0.1"),
            );
            if let Some(ref entry) = cached {
                if let Some(ref etag) = entry.validator.etag
                    && let Ok(v) = HeaderValue::from_str(etag)
                {
                    hop_headers.insert(http::header::IF_NONE_MATCH, v);
                } else if let Some(ref lm) = entry.validator.last_modified
                    && let Ok(v) = HeaderValue::from_str(lm)
                {
                    hop_headers.insert(http::header::IF_MODIFIED_SINCE, v);
                }
            }

            let resp = match self
                .send_single_hop(
                    route,
                    &Method::GET,
                    &current_url,
                    &hop_headers,
                    Bytes::new(),
                )
                .await
            {
                Ok(r) => r,
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            };

            tracing::debug!(
                surface = "github_web",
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
                let next = match cur_parsed.join(loc) {
                    Ok(u) => u,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("invalid GitHub redirect: {e}"),
                        );
                    }
                };
                // If still on github.com (e.g. `/releases/latest/download/foo` -> `/releases/download/v1.2/foo`),
                // update canonical_logical_path to the concrete tag path!
                if is_web_host
                    && base_web_host.as_deref()
                        == next.host_str().map(|s| s.to_ascii_lowercase()).as_deref()
                {
                    canonical_logical_path = next.path().to_owned();
                }
                current_url = next.into();
                continue;
            }

            final_resp = Some((resp, candidate_key, cached));
            break;
        }

        let Some((resp, key, cached)) = final_resp else {
            return text_error(StatusCode::BAD_GATEWAY, "exceeded maximum GitHub redirects");
        };

        self.finish_revalidated_download(
            route,
            &key,
            cached,
            resp,
            method,
            client_headers,
            route.artifact_retention_ttl_secs as i64,
        )
        .await
    }

    async fn handle_revalidated_public_download(
        &self,
        route: &GitHubRouteConfig,
        key: &CacheKey,
        upstream_url: &str,
        method: &Method,
        client_headers: &HeaderMap,
        retention_ttl_secs: i64,
    ) -> ProxyHttpResponse {
        let cached = match self.cache.lookup(key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("omni-cache-proxy/0.1"),
        );
        if let Some(ref entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(v) = HeaderValue::from_str(etag)
            {
                req_headers.insert(http::header::IF_NONE_MATCH, v);
            } else if let Some(ref lm) = entry.validator.last_modified
                && let Ok(v) = HeaderValue::from_str(lm)
            {
                req_headers.insert(http::header::IF_MODIFIED_SINCE, v);
            }
        }

        let resp = match self
            .fetch_following_allowed_redirects(
                route,
                &Method::GET,
                upstream_url,
                &req_headers,
                false,
            )
            .await
        {
            Ok((r, _)) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        self.finish_revalidated_download(
            route,
            key,
            cached,
            resp,
            method,
            client_headers,
            retention_ttl_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_revalidated_download(
        &self,
        _route: &GitHubRouteConfig,
        key: &CacheKey,
        cached: Option<crate::cache::ledger::PublishedEntry>,
        resp: aioduct::Response,
        method: &Method,
        client_headers: &HeaderMap,
        retention_ttl_secs: i64,
    ) -> ProxyHttpResponse {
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
            let _ = self
                .cache
                .revise_revalidated(key, entry, validator.clone())
                .await;

            // RFC 9110 §13.2.2: Evaluate client preconditions (If-None-Match) BEFORE Range!
            if client_if_none_match_matches(client_headers, validator.etag.as_deref()) {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                return build_revalidated_response(
                    Bytes::new(),
                    validator.etag.as_deref(),
                    validator.last_modified.as_deref(),
                    "application/octet-stream",
                    client_headers,
                    "revalidated-hit",
                );
            }

            if *method == Method::GET
                && let Some((resp, served)) = try_serve_cached_range(
                    &self.cache,
                    key,
                    entry,
                    client_headers,
                    "application/octet-stream",
                    validator.etag.as_deref(),
                    validator.last_modified.as_deref(),
                    "revalidated-hit",
                )
                .await
            {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(served, Ordering::Relaxed);
                return resp;
            }

            if let OpenResult::Hit(opened) = self.cache.open_full(key, entry).await {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);

                let content_type = opened
                    .meta
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("application/octet-stream");
                let mut out = build_revalidated_response(
                    opened.body,
                    validator.etag.as_deref(),
                    validator.last_modified.as_deref(),
                    content_type,
                    client_headers,
                    "revalidated-hit",
                );
                out.headers.insert(
                    http::header::ACCEPT_RANGES,
                    HeaderValue::from_static("bytes"),
                );
                if *method == Method::HEAD {
                    out.body = Bytes::new();
                }
                return out;
            }
        }

        if status != StatusCode::OK {
            let body = resp.bytes().await.unwrap_or_default();
            self.metrics
                .origin_body_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            if let Some(ct) = resp_headers.get(http::header::CONTENT_TYPE) {
                headers.insert(http::header::CONTENT_TYPE, ct.clone());
            }
            headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("origin-error"),
            );
            return ProxyHttpResponse {
                status,
                headers,
                body: if *method == Method::HEAD {
                    Bytes::new()
                } else {
                    body
                },
            };
        }

        let (body_bytes, actual_sha, resp_headers, staged_ok) =
            match self.stream_and_verify_to_spool(resp).await {
                Ok(v) => v,
                Err(err_resp) => return err_resp,
            };

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);

        let cc = CacheControl::parse_headers(&resp_headers);
        let validator = extract_validator_summary(&resp_headers);
        let has_validator = validator.etag.is_some() || validator.last_modified.is_some();
        let content_type = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();

        let mut cache_label = "origin-pass-through";
        if staged_ok
            && has_validator
            && !cc.forbids_shared_storage()
            && !has_vary_star(&resp_headers)
            && !has_set_cookie(&resp_headers)
        {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), content_type.clone())],
                sha256_hex: actual_sha,
                content_length: body_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            if matches!(
                self.cache
                    .fill_bytes(
                        key,
                        &meta,
                        &body_bytes,
                        validator.clone(),
                        retention_ttl_secs
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill";
            }
        }

        let mut out = build_revalidated_response(
            body_bytes,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            &content_type,
            client_headers,
            cache_label,
        );
        if *method == Method::HEAD {
            out.body = Bytes::new();
        }
        out
    }

    // -------------------------------------------------------------------------
    // Shared Outbound HTTP & Spool Helpers (SSRF + Host Allowlist Enforced!)
    // -------------------------------------------------------------------------

    fn build_target_policy(&self, route: &GitHubRouteConfig, url: &str) -> TargetPolicy {
        let mut allowed_hosts = route.allowed_redirect_hosts.clone();
        for base in [
            &route.upstream_web_base_url,
            &route.upstream_api_base_url,
            &route.upstream_raw_base_url,
        ] {
            if let Ok(u) = Url::parse(base)
                && let Some(h) = u.host_str()
                && !allowed_hosts.iter().any(|x| x.eq_ignore_ascii_case(h))
            {
                allowed_hosts.push(h.to_ascii_lowercase());
            }
        }
        let mut policy =
            TargetPolicy::default_http_https(allowed_hosts, route.allow_private_upstream);
        if route.allow_private_upstream
            && let Ok(u) = Url::parse(url)
            && let Some(port) = u.port()
            && !policy.allowed_ports.contains(&port)
        {
            policy.allowed_ports.push(port);
        }
        policy
    }

    async fn send_single_hop(
        &self,
        route: &GitHubRouteConfig,
        method: &Method,
        url: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<aioduct::Response, String> {
        let policy = self.build_target_policy(route, url);
        let target = ApprovedTarget::approve(url, &policy)
            .await
            .map_err(|e| format!("GitHub upstream target denied: {e}"))?;
        let client = if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        };

        let mut rb = match *method {
            Method::GET => client.get(target.url.as_str()),
            Method::HEAD => client.head(target.url.as_str()),
            Method::POST => client.post(target.url.as_str()),
            _ => return Err(format!("unsupported HTTP method {method}")),
        }
        .map_err(|e| format!("failed to build upstream request: {e}"))?
        .force_addr(target.peer_addr);

        for (name, val) in headers {
            if is_hop_by_hop_or_host(name) {
                continue;
            }
            rb = rb.header(name.clone(), val.clone());
        }
        if !body.is_empty() {
            rb = rb.body(body);
        }
        rb.send()
            .await
            .map_err(|e| format!("GitHub upstream request failed: {e}"))
    }

    async fn fetch_following_allowed_redirects(
        &self,
        route: &GitHubRouteConfig,
        method: &Method,
        start_url: &str,
        headers: &HeaderMap,
        allow_auth_on_first_origin: bool,
    ) -> Result<(aioduct::Response, String), String> {
        let mut current_url = start_url.to_owned();
        let mut hop_headers = headers.clone();
        hop_headers.remove(http::header::PROXY_AUTHORIZATION);
        hop_headers
            .entry(http::header::USER_AGENT)
            .or_insert(HeaderValue::from_static("omni-cache-proxy/0.1"));
        if !allow_auth_on_first_origin {
            hop_headers.remove(http::header::AUTHORIZATION);
            hop_headers.remove(http::header::COOKIE);
        }

        for _ in 0..=MAX_REDIRECT_HOPS {
            let cur_parsed =
                Url::parse(&current_url).map_err(|e| format!("invalid redirect URL: {e}"))?;
            let resp = self
                .send_single_hop(route, method, &current_url, &hop_headers, Bytes::new())
                .await?;
            if resp.status().is_redirection()
                && let Some(loc) = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                let next = cur_parsed
                    .join(loc)
                    .map_err(|e| format!("invalid redirect Location: {e}"))?;
                // Strip credentials permanently once any hop changes scheme, host or port.
                if cur_parsed.origin() != next.origin() {
                    hop_headers.remove(http::header::AUTHORIZATION);
                    hop_headers.remove(http::header::COOKIE);
                }
                current_url = next.into();
                continue;
            }
            return Ok((resp, current_url));
        }
        Err("exceeded maximum GitHub redirect hops".into())
    }

    async fn fetch_following_allowed_redirects_raw(
        &self,
        route: &GitHubRouteConfig,
        method: &Method,
        start_url: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let resp = match self
            .fetch_following_allowed_redirects(route, method, start_url, client_headers, true)
            .await
        {
            Ok((r, _)) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("read error: {e}")),
        };
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut headers = HeaderMap::new();
        for (name, val) in &resp_headers {
            if !is_hop_by_hop_or_host(name)
                && (*method == Method::HEAD || *name != http::header::CONTENT_LENGTH)
            {
                headers.insert(name.clone(), val.clone());
            }
        }
        ProxyHttpResponse {
            status,
            headers,
            body: if *method == Method::HEAD {
                Bytes::new()
            } else {
                body
            },
        }
    }

    async fn forward_raw_request(
        &self,
        route: &GitHubRouteConfig,
        method: &Method,
        upstream_url: &str,
        client_headers: &HeaderMap,
        req_body: Bytes,
        forward_auth: bool,
    ) -> ProxyHttpResponse {
        let mut hdrs = HeaderMap::new();
        for (name, val) in client_headers {
            if is_hop_by_hop_or_host(name) || *name == http::header::PROXY_AUTHORIZATION {
                continue;
            }
            if !forward_auth
                && (*name == http::header::AUTHORIZATION || *name == http::header::COOKIE)
            {
                continue;
            }
            hdrs.insert(name.clone(), val.clone());
        }
        if !hdrs.contains_key(http::header::USER_AGENT) {
            hdrs.insert(
                http::header::USER_AGENT,
                HeaderValue::from_static("omni-cache-proxy/0.1"),
            );
        }

        let resp = match self
            .send_single_hop(route, method, upstream_url, &hdrs, req_body)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("read error: {e}")),
        };
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut out_headers = HeaderMap::new();
        for (name, val) in &resp_headers {
            if !is_hop_by_hop_or_host(name) && *name != http::header::CONTENT_LENGTH {
                if name == http::header::LINK
                    || name == http::header::CACHE_CONTROL
                    || name == http::header::VARY
                {
                    out_headers.append(name.clone(), val.clone());
                } else {
                    out_headers.insert(name.clone(), val.clone());
                }
            }
        }
        ProxyHttpResponse {
            status,
            headers: out_headers,
            body: if *method == Method::HEAD {
                Bytes::new()
            } else {
                body
            },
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

        let mut body_stream = resp.into_body();
        let mut hasher = Sha256::new();
        let mut buf = Vec::new();
        let mut total_bytes = 0u64;

        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| {
                text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream GitHub body stream interrupted: {e}"),
                )
            })?;
            if let Ok(chunk) = frame.into_data() {
                total_bytes += chunk.len() as u64;
                buf.extend_from_slice(&chunk);
                hasher.update(&chunk);
                if let Some(ref mut writer) = spool_writer
                    && writer.write_chunk(&chunk).is_err()
                {
                    spool_writer = None;
                }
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
                "upstream GitHub payload truncated",
            ));
        }

        let sha_hex = hex::encode(hasher.finalize());
        let staged_ok = spool_writer.and_then(|w| w.finish().ok()).is_some();
        Ok((Bytes::from(buf), sha_hex, resp_headers, staged_ok))
    }
}

fn has_client_credentials(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::AUTHORIZATION)
        || headers.contains_key(http::header::COOKIE)
        || headers.contains_key(http::header::PROXY_AUTHORIZATION)
}

fn has_set_cookie(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::SET_COOKIE)
}

fn is_hop_by_hop_or_host(name: &HeaderName) -> bool {
    matches!(
        name.as_str().to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_git_protocol_path(path: &str, query: Option<&str>) -> bool {
    path.ends_with("/info/refs")
        || path.ends_with("/git-upload-pack")
        || path.ends_with("/git-receive-pack")
        || path.ends_with("/info/lfs/objects/batch")
        || query.is_some_and(|q| q.contains("service=git-"))
}

fn extract_repo_scope_from_lfs_path(remainder: &str) -> Option<String> {
    let trimmed = remainder.trim_start_matches('/');
    let prefix = trimmed.strip_suffix("/info/lfs/objects/batch")?;
    let clean = prefix.strip_suffix(".git").unwrap_or(prefix);
    let mut segs = clean.split('/');
    let owner = segs.next()?;
    let repo = segs.next()?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

fn append_query(base: &str, query: Option<&str>) -> String {
    match query.filter(|q| !q.is_empty()) {
        Some(q) => format!("{base}?{q}"),
        None => base.to_owned(),
    }
}

fn canonicalize_query(query: Option<&str>) -> String {
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<&str> = q.split('&').filter(|s| !s.is_empty()).collect();
    pairs.sort_unstable();
    pairs.join("&")
}

fn rewrite_api_link_header(headers: &mut HeaderMap, upstream_api_base: &str, proxy_api_base: &str) {
    let Ok(base) = Url::parse(upstream_api_base) else {
        return;
    };
    let prefix = base.path().trim_end_matches('/');
    let proxy = proxy_api_base.trim_end_matches('/');
    // Skip quoted parameters, including escaped quotes and commas. A target is
    // the URI between angle brackets, never an arbitrary substring of a Link.
    static PARTS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#""(?:\\.|[^"\\])*"|<([^>]*)>"#).unwrap());
    for (name, value) in headers.iter_mut() {
        if name != http::header::LINK {
            continue;
        }
        let Ok(raw) = value.to_str() else { continue };
        let rewritten = PARTS.replace_all(raw, |caps: &regex::Captures<'_>| {
            let original = || caps[0].to_owned();
            let Some(target) = caps.get(1) else {
                return original();
            };
            let Ok(url) = Url::parse(target.as_str()) else {
                return original();
            };
            if url.origin() != base.origin() {
                return original();
            }
            let Some(rest) = url.path().strip_prefix(prefix) else {
                return original();
            };
            if !rest.is_empty() && !rest.starts_with('/') {
                return original();
            }
            format!("<{proxy}{rest}{}>", &url[url::Position::AfterPath..])
        });
        if let Ok(new) = HeaderValue::from_str(&rewritten) {
            *value = new;
        }
    }
}

fn copy_api_passthrough_headers(
    upstream_headers: &HeaderMap,
    cached_meta_headers: &[(String, String)],
) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in cached_meta_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(name, val);
        }
    }
    for (name, val) in upstream_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if name == http::header::LINK {
            out.append(name.clone(), val.clone());
        } else if lower == "content-type"
            || lower == "etag"
            || lower == "last-modified"
            || lower == "cache-control"
            || lower == "x-github-api-version"
            || lower.starts_with("x-ratelimit-")
            || lower == "retry-after"
        {
            out.insert(name.clone(), val.clone());
        }
    }
    out
}

fn build_revalidated_response(
    body: Bytes,
    etag: Option<&str>,
    last_modified: Option<&str>,
    content_type: &str,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, ct);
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
    if client_if_none_match_matches(client_headers, etag) {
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
        HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_repo_scope_and_detects_git_protocol_paths() {
        assert_eq!(
            extract_repo_scope_from_lfs_path("Org/Repo.git/info/lfs/objects/batch").as_deref(),
            Some("org/repo")
        );
        assert!(is_git_protocol_path(
            "org/repo.git/info/refs",
            Some("service=git-upload-pack")
        ));
        assert!(is_git_protocol_path("org/repo.git/git-upload-pack", None));
        assert!(!is_git_protocol_path(
            "org/repo/releases/download/v1.0/app.tar.gz",
            None
        ));
    }

    #[test]
    fn pagination_only_rewrites_matching_link_targets() {
        let mut headers = HeaderMap::new();
        let value = concat!(
            r#"<https://m/api/v30/items>; rel="last", "#,
            r#"<https://m/api/v3/items?url=https://m/api/v3/x>; title="<https://m/api/v3/>""#
        );
        headers.append(http::header::LINK, HeaderValue::from_static(value));
        headers.append(
            http::header::LINK,
            HeaderValue::from_static("<https://m/api/v3?q=1>; rel=next"),
        );
        let mut out = copy_api_passthrough_headers(&headers, &[]);
        rewrite_api_link_header(&mut out, "https://m/api/v3/", "https://proxy/api");
        let links: Vec<_> = out
            .get_all(http::header::LINK)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            links,
            [
                r#"<https://m/api/v30/items>; rel="last", <https://proxy/api/items?url=https://m/api/v3/x>; title="<https://m/api/v3/>""#,
                "<https://proxy/api?q=1>; rel=next"
            ]
        );
    }

    #[test]
    fn canonicalizes_query_and_rewrites_pagination_link_header() {
        assert_eq!(
            canonicalize_query(Some("per_page=30&page=2")),
            "page=2&per_page=30"
        );
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::LINK,
            HeaderValue::from_static(
                "<https://api.github.com/repos/org/repo/releases?page=2>; rel=\"next\"",
            ),
        );
        rewrite_api_link_header(
            &mut hdrs,
            "https://api.github.com",
            "https://cache.example.com/github/default/api",
        );
        assert_eq!(
            hdrs.get(http::header::LINK).unwrap().to_str().unwrap(),
            "<https://cache.example.com/github/default/api/repos/org/repo/releases?page=2>; rel=\"next\""
        );
    }
}
