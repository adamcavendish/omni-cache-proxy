use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use regex::Regex;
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
use crate::config::PypiRouteConfig;
use crate::config::secrets::SigningKeyRing;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, find_header, send_index_get, sidecar_url,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::pypi_token::{SealedPypiFileRef, seal_pypi_file_ref, verify_pypi_file_ref};

// Internal envelope metadata. Preserve the relative-link base across replicas,
// but never persist a redirect's query or use it to select another host.
const INDEX_PATH: &str = "x-ocp-simple-index-path";
const MAX_REDIRECT_HOPS: usize = 3;
const PEP691_JSON_MEDIA_TYPE: &str = "application/vnd.pypi.simple.v1+json";
const PEP691_HTML_MEDIA_TYPE: &str = "application/vnd.pypi.simple.v1+html";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleFormat {
    Html,
    Json,
}

impl SimpleFormat {
    pub fn negotiate(headers: &HeaderMap) -> Self {
        let mut wants_json = false;
        let mut wants_html = false;
        for val in headers.get_all(http::header::ACCEPT) {
            if let Ok(raw) = val.to_str() {
                let lower = raw.to_ascii_lowercase();
                if lower.contains(PEP691_JSON_MEDIA_TYPE) {
                    wants_json = true;
                }
                if lower.contains("text/html") || lower.contains(PEP691_HTML_MEDIA_TYPE) {
                    wants_html = true;
                }
            }
        }
        if wants_json && !wants_html {
            Self::Json
        } else if wants_json {
            // Check relative order when both appear (e.g. pip sends JSON first:
            // `application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.1`)
            for val in headers.get_all(http::header::ACCEPT) {
                if let Ok(raw) = val.to_str() {
                    let lower = raw.to_ascii_lowercase();
                    let json_pos = lower.find(PEP691_JSON_MEDIA_TYPE).unwrap_or(usize::MAX);
                    let html_pos = lower
                        .find(PEP691_HTML_MEDIA_TYPE)
                        .or_else(|| lower.find("text/html"))
                        .unwrap_or(usize::MAX);
                    if json_pos < html_pos {
                        return Self::Json;
                    }
                }
            }
            Self::Html
        } else {
            Self::Html
        }
    }

    pub const fn repr_key(self) -> &'static str {
        match self {
            Self::Html => "simple-html",
            Self::Json => "pep691-json",
        }
    }

    pub const fn accept_header(self) -> &'static str {
        match self {
            Self::Html => "application/vnd.pypi.simple.v1+html, text/html;q=0.9",
            Self::Json => PEP691_JSON_MEDIA_TYPE,
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Json => PEP691_JSON_MEDIA_TYPE,
        }
    }
}

type IndexFlightRx = watch::Receiver<Option<Result<RawIndexOutcome, String>>>;

#[derive(Debug, Clone)]
struct RawIndexOutcome {
    index_path: Option<String>,
    status: StatusCode,
    raw_body: Bytes,
    from_cache: bool,
}

pub struct PypiAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, PypiRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    signing_keys: Arc<SigningKeyRing>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_indexes: Mutex<HashMap<String, IndexFlightRx>>,
}

impl PypiAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, PypiRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
        signing_keys: Arc<SigningKeyRing>,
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
            signing_keys,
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

    pub fn route_config(&self, route_id: &str) -> Option<&PypiRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn simple_index_url(&self, route_id: &str) -> String {
        format!("{}/pypi/{route_id}/simple/", self.public_base_url)
    }

    fn client_for(&self, route: &PypiRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn sealed_token_ttl_secs(&self, route: &PypiRouteConfig) -> i64 {
        route.revalidate_after_secs.saturating_mul(4).max(2 * 3600) as i64
    }

    /// Main HTTP handler for `/pypi/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on PyPI proxy routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown PyPI route");
        };

        let is_head = *method == Method::HEAD;

        let mut resp = if remainder == "simple" {
            redirect_permanent(&format!("{}/pypi/{route_id}/simple/", self.public_base_url))
        } else if remainder == "simple/" {
            self.metrics
                .pypi_index_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_root_simple_index(route_id, route, client_headers)
                .await
        } else if let Some(project_rest) = remainder.strip_prefix("simple/") {
            let trimmed = project_rest.trim_end_matches('/');
            if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains("..") {
                text_error(StatusCode::BAD_REQUEST, "invalid PyPI project path")
            } else {
                let normalized = normalize_pep503_name(trimmed);
                if !project_rest.ends_with('/') || trimmed != normalized {
                    redirect_permanent(&format!(
                        "{}/pypi/{route_id}/simple/{normalized}/",
                        self.public_base_url
                    ))
                } else {
                    self.metrics
                        .pypi_index_requests
                        .fetch_add(1, Ordering::Relaxed);
                    self.handle_project_simple_index(route_id, route, &normalized, client_headers)
                        .await
                }
            }
        } else if let Some(file_rest) = remainder.strip_prefix("files/") {
            self.handle_sealed_file(route_id, route, file_rest, client_headers)
                .await
        } else {
            text_error(StatusCode::NOT_FOUND, "unknown PyPI path")
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    async fn handle_root_simple_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let format = SimpleFormat::negotiate(client_headers);
        let upstream_url = format!("{}/", route.upstream_simple_url.trim_end_matches('/'));
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(format.accept_header()),
        );
        let resp = match send_index_get(
            self.client_for(route),
            &upstream_url,
            route.allow_private_upstream,
            &headers,
            MAX_REDIRECT_HOPS,
            "pypi_root",
        )
        .await
        {
            Ok(resp) => resp,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let max_single = self.cache.config().max_single_object_bytes;

        // Large `/simple/` root indexes (> max_single_object_bytes) pass through without caching.
        if resp.content_length().is_some_and(|len| len > max_single) {
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let raw = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e.to_string()),
            };
            self.metrics
                .origin_body_bytes
                .fetch_add(raw.len() as u64, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(format.content_type()),
            );
            headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
            headers.insert(
                http::header::HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("pass-through-oversize"),
            );
            return ProxyHttpResponse {
                status,
                headers,
                body: raw,
            };
        }

        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e.to_string()),
        };
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        let decoded = maybe_gunzip(&resp_headers, &raw).unwrap_or_else(|_| raw.to_vec());
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(format.content_type()),
        );
        headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
        headers.insert(
            http::header::HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static("pass-through-root"),
        );
        let _ = route_id;
        ProxyHttpResponse {
            status,
            headers,
            body: Bytes::from(decoded),
        }
    }

    async fn handle_project_simple_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let format = SimpleFormat::negotiate(client_headers);
        let key = project_index_cache_key(route_id, project, format);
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
        {
            match self.rewrite_project_index(
                route_id,
                route,
                find_header(&opened.meta.headers, INDEX_PATH),
                project,
                format,
                &opened.body,
            ) {
                Ok((rewritten, etag)) => {
                    self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                    return build_simple_response(
                        StatusCode::OK,
                        format,
                        rewritten,
                        Some(&etag),
                        client_headers,
                        "direct-hit",
                    );
                }
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            }
        }

        match self
            .fetch_or_coalesce_project_index(route_id, route, project, format, false)
            .await
        {
            Ok(outcome) if outcome.status == StatusCode::OK => {
                match self.rewrite_project_index(
                    route_id,
                    route,
                    outcome.index_path.as_deref(),
                    project,
                    format,
                    &outcome.raw_body,
                ) {
                    Ok((rewritten, etag)) => build_simple_response(
                        StatusCode::OK,
                        format,
                        rewritten,
                        Some(&etag),
                        client_headers,
                        if outcome.from_cache {
                            "revalidated-hit"
                        } else {
                            "origin-fill"
                        },
                    ),
                    Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
                }
            }
            Ok(outcome) => build_simple_response(
                outcome.status,
                format,
                outcome.raw_body,
                None,
                client_headers,
                "origin-error",
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_coalesce_project_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        format: SimpleFormat,
        force_bypass_window: bool,
    ) -> Result<RawIndexOutcome, String> {
        let flight_key = format!("{route_id}/{project}/{}", format.repr_key());
        let existing_rx = if !force_bypass_window {
            let mut guard = self.in_flight_indexes.lock().await;
            if let Some(rx) = guard.get(&flight_key) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(flight_key.clone(), rx);
                drop(guard);

                let res = self
                    .revalidate_project_index_from_origin(route_id, route, project, format)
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

        self.revalidate_project_index_from_origin(route_id, route, project, format)
            .await
    }

    async fn revalidate_project_index_from_origin(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        format: SimpleFormat,
    ) -> Result<RawIndexOutcome, String> {
        let key = project_index_cache_key(route_id, project, format);
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let upstream_url = format!(
            "{}/{project}/",
            route.upstream_simple_url.trim_end_matches('/')
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(format.accept_header()),
        );
        if let Some(ref entry) = cached {
            if let Some(ref etag) = entry.validator.etag
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                headers.insert(http::header::IF_NONE_MATCH, val);
            } else if let Some(ref lm) = entry.validator.last_modified
                && let Ok(val) = HeaderValue::from_str(lm)
            {
                headers.insert(http::header::IF_MODIFIED_SINCE, val);
            }
        }

        let resp = send_index_get(
            self.client_for(route),
            &upstream_url,
            route.allow_private_upstream,
            &headers,
            MAX_REDIRECT_HOPS,
            "pypi_index",
        )
        .await?;
        let index_path = resp.url().path().to_owned();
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
            let _ = self.cache.revise_revalidated(&key, entry, validator).await;

            if let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(RawIndexOutcome {
                    status: StatusCode::OK,
                    index_path: find_header(&opened.meta.headers, INDEX_PATH).map(str::to_owned),
                    raw_body: opened.body,
                    from_cache: true,
                });
            }
        }

        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if let Some(ref entry) = cached {
                let _ = self.cache.retire_generation(&key, entry.generation).await;
            }
            let body = resp.bytes().await.unwrap_or_default();
            return Ok(RawIndexOutcome {
                status,
                index_path: None,
                raw_body: body,
                from_cache: false,
            });
        }

        if status != StatusCode::OK {
            return Err(format!("PyPI upstream returned HTTP {status}"));
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading PyPI project index: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        let decoded = maybe_gunzip(&resp_headers, &raw_bytes)?;
        let body_bytes = Bytes::from(decoded);

        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let sha_hex = hex::encode(Sha256::digest(&body_bytes));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![
                    ("content-type".into(), format.content_type().into()),
                    (INDEX_PATH.into(), index_path.clone()),
                ],
                sha256_hex: sha_hex,
                content_length: body_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            let validator = extract_validator_summary(&resp_headers);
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

        Ok(RawIndexOutcome {
            status: StatusCode::OK,
            index_path: Some(index_path),
            raw_body: body_bytes,
            from_cache: false,
        })
    }

    fn rewrite_project_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        index_path: Option<&str>,
        project: &str,
        format: SimpleFormat,
        raw_body: &[u8],
    ) -> Result<(Bytes, String), String> {
        let mut base_url = Url::parse(&format!(
            "{}/{project}/",
            route.upstream_simple_url.trim_end_matches('/')
        ))
        .map_err(|e| e.to_string())?;
        if let Some(path) = index_path {
            base_url.set_path(path);
        }
        let exp = self
            .clock
            .now_secs()
            .saturating_add(self.sealed_token_ttl_secs(route));

        let rewritten = match format {
            SimpleFormat::Json => {
                self.rewrite_pep691_json(route_id, route, &base_url, raw_body, exp)?
            }
            SimpleFormat::Html => {
                self.rewrite_simple_html(route_id, route, &base_url, raw_body, exp)?
            }
        };

        let sha_hex = hex::encode(Sha256::digest(&rewritten));
        let etag = format!(
            "\"ocp-pypi-r{}-{}-{}\"",
            self.config_revision,
            format.repr_key(),
            &sha_hex[..16]
        );
        Ok((rewritten, etag))
    }

    fn rewrite_pep691_json(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        base_url: &Url,
        raw_body: &[u8],
        exp: i64,
    ) -> Result<Bytes, String> {
        let mut doc: serde_json::Value = serde_json::from_slice(raw_body)
            .map_err(|e| format!("invalid PEP 691 JSON from upstream: {e}"))?;

        if let Some(files) = doc.get_mut("files").and_then(|v| v.as_array_mut()) {
            for item in files {
                let Some(obj) = item.as_object_mut() else {
                    continue;
                };
                let Some(filename) = obj
                    .get("filename")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                else {
                    continue;
                };
                let Some(raw_url) = obj.get("url").and_then(|v| v.as_str()).map(str::to_owned)
                else {
                    continue;
                };

                let Ok(mut resolved) = base_url.join(&raw_url) else {
                    continue;
                };
                let fragment_sha = resolved.fragment().and_then(parse_sha256_from_fragment);
                resolved.set_fragment(None);

                if !is_allowed_pypi_file_host(&resolved, route) {
                    continue;
                }

                let file_sha256 = obj
                    .get("hashes")
                    .and_then(|h| h.get("sha256"))
                    .and_then(|v| v.as_str())
                    .filter(|s| is_valid_sha256_hex(s))
                    .map(|s| s.to_ascii_lowercase())
                    .or(fragment_sha);

                // PEP 714 `core-metadata` takes priority over PEP 658 `dist-info-metadata`.
                let metadata_sha256 = extract_json_metadata_sha256(obj, "core-metadata")
                    .or_else(|| extract_json_metadata_sha256(obj, "dist-info-metadata"));

                let sealed = seal_pypi_file_ref(
                    &self.signing_keys,
                    &SealedPypiFileRef {
                        route_id: route_id.to_owned(),
                        upstream_url: resolved.to_string(),
                        filename: filename.clone(),
                        file_sha256,
                        metadata_sha256,
                        exp,
                    },
                )
                .map_err(|e| e.to_string())?;

                let proxy_url = format!(
                    "{}/pypi/{route_id}/files/{sealed}/{filename}",
                    self.public_base_url
                );
                obj.insert("url".into(), serde_json::Value::String(proxy_url));
            }
        }

        Ok(Bytes::from(
            serde_json::to_vec(&doc).expect("PEP 691 JSON serialize"),
        ))
    }

    fn rewrite_simple_html(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        base_url: &Url,
        raw_body: &[u8],
        exp: i64,
    ) -> Result<Bytes, String> {
        let html = std::str::from_utf8(raw_body)
            .map_err(|_| "PyPI Simple HTML is not valid UTF-8".to_owned())?;

        // Match `<a ...>...</a>` tags case-insensitively without altering other attributes
        // (`data-requires-python`, `data-yanked`, `data-core-metadata`, `data-dist-info-metadata`).
        static ANCHOR_RE: OnceLock<Regex> = OnceLock::new();
        static HREF_RE: OnceLock<Regex> = OnceLock::new();
        static META_CORE_RE: OnceLock<Regex> = OnceLock::new();
        static META_DIST_RE: OnceLock<Regex> = OnceLock::new();

        let anchor_re =
            ANCHOR_RE.get_or_init(|| Regex::new(r#"(?is)<a\b([^>]*)>([^<]*)</a>"#).unwrap());
        let href_re = HREF_RE
            .get_or_init(|| Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());
        let meta_core_re = META_CORE_RE.get_or_init(|| {
            Regex::new(r#"(?is)\bdata-core-metadata\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap()
        });
        let meta_dist_re = META_DIST_RE.get_or_init(|| {
            Regex::new(r#"(?is)\bdata-dist-info-metadata\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap()
        });

        let mut out = String::with_capacity(html.len() + 1024);
        let mut last_end = 0;

        for caps in anchor_re.captures_iter(html) {
            let full = caps.get(0).unwrap();
            let attrs = caps.get(1).unwrap().as_str();
            let text = caps.get(2).unwrap().as_str();
            out.push_str(&html[last_end..full.start()]);
            last_end = full.end();

            let Some(href_caps) = href_re.captures(attrs) else {
                out.push_str(full.as_str());
                continue;
            };
            let raw_href = href_caps
                .get(1)
                .or_else(|| href_caps.get(2))
                .map(|m| m.as_str())
                .unwrap_or_default();

            let Ok(mut resolved) = base_url.join(raw_href) else {
                out.push_str(full.as_str());
                continue;
            };
            let fragment_raw = resolved.fragment().map(str::to_owned);
            let file_sha256 = fragment_raw.as_deref().and_then(parse_sha256_from_fragment);
            resolved.set_fragment(None);

            if !is_allowed_pypi_file_host(&resolved, route) {
                out.push_str(full.as_str());
                continue;
            }

            let filename = text
                .trim()
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .or_else(|| resolved.path_segments().and_then(|mut s| s.next_back()))
                .unwrap_or("artifact")
                .to_owned();

            let metadata_sha256 = meta_core_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)))
                .and_then(|m| parse_sha256_from_fragment(m.as_str()))
                .or_else(|| {
                    meta_dist_re
                        .captures(attrs)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)))
                        .and_then(|m| parse_sha256_from_fragment(m.as_str()))
                });

            let Ok(sealed) = seal_pypi_file_ref(
                &self.signing_keys,
                &SealedPypiFileRef {
                    route_id: route_id.to_owned(),
                    upstream_url: resolved.to_string(),
                    filename: filename.clone(),
                    file_sha256,
                    metadata_sha256,
                    exp,
                },
            ) else {
                out.push_str(full.as_str());
                continue;
            };

            let mut proxy_href = format!(
                "{}/pypi/{route_id}/files/{sealed}/{filename}",
                self.public_base_url
            );
            if let Some(frag) = fragment_raw {
                proxy_href.push('#');
                proxy_href.push_str(&frag);
            }

            let href_match = href_caps.get(0).unwrap();
            let mut new_attrs = String::with_capacity(attrs.len() + proxy_href.len());
            new_attrs.push_str(&attrs[..href_match.start()]);
            new_attrs.push_str(&format!("href=\"{proxy_href}\""));
            new_attrs.push_str(&attrs[href_match.end()..]);

            out.push_str("<a");
            out.push_str(&new_attrs);
            out.push('>');
            out.push_str(text);
            out.push_str("</a>");
        }

        out.push_str(&html[last_end..]);
        Ok(Bytes::from(out))
    }

    async fn handle_sealed_file(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        file_rest: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some((token_str, requested_filename)) = file_rest.split_once('/') else {
            return text_error(StatusCode::BAD_REQUEST, "invalid PyPI sealed file URL");
        };
        if requested_filename.is_empty() || requested_filename.contains('/') {
            return text_error(StatusCode::BAD_REQUEST, "invalid PyPI filename");
        }

        let now = self.clock.now_secs();
        let file_ref = match verify_pypi_file_ref(&self.signing_keys, token_str, route_id, now) {
            Ok(r) => r,
            Err(e) => {
                return text_error(
                    StatusCode::FORBIDDEN,
                    &format!("invalid or expired PyPI file reference: {e}"),
                );
            }
        };

        let is_metadata = requested_filename == format!("{}.metadata", file_ref.filename);
        if !is_metadata && requested_filename != file_ref.filename {
            return text_error(
                StatusCode::FORBIDDEN,
                "filename does not match sealed PyPI file reference",
            );
        }

        if is_metadata {
            self.metrics
                .pypi_metadata_requests
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics
                .pypi_file_requests
                .fetch_add(1, Ordering::Relaxed);
        }

        let upstream_url = if is_metadata {
            match sidecar_url(&file_ref.upstream_url, ".metadata") {
                Ok(url) => url,
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            }
        } else {
            file_ref.upstream_url.clone()
        };
        let expected_sha = if is_metadata {
            file_ref.metadata_sha256.clone()
        } else {
            file_ref.file_sha256.clone()
        };
        let surface = if is_metadata {
            "core_metadata"
        } else {
            "distribution"
        };
        let content_type = if is_metadata {
            "text/plain; charset=utf-8"
        } else {
            "application/octet-stream"
        };

        let cache_key = expected_sha.as_ref().map(|sha| CacheKey {
            contract_version: 1,
            ecosystem: "pypi".into(),
            route_id: route_id.into(),
            surface: surface.into(),
            share_scope: "public".into(),
            resource_id: format!("{requested_filename}/sha256:{sha}"),
            representation: "raw".into(),
        });

        if let Some(ref key) = cache_key
            && let LookupResult::Hit(entry) = self.cache.lookup(key).await
        {
            if let Some((resp, served)) = try_serve_cached_range(
                &self.cache,
                key,
                &entry,
                client_headers,
                content_type,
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
                    HeaderValue::from_static(content_type),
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

        let upstream_resp = match self.fetch_file_with_redirects(&upstream_url, route).await {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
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

        let mut spool_writer = match self.spool.begin(content_len) {
            Ok(w) => Some(w),
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => None,
            Err(_) => None,
        };

        let mut stream = upstream_resp.into_body();
        let mut hasher = Sha256::new();
        let mut collected = Vec::new();
        let mut total_bytes = 0u64;

        while let Some(frame_res) = stream.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("PyPI upstream stream interrupted: {e}"),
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
            return text_error(StatusCode::BAD_GATEWAY, "PyPI artifact truncated");
        }

        let actual_sha = hex::encode(hasher.finalize());
        if let Some(ref expected) = expected_sha {
            if !actual_sha.eq_ignore_ascii_case(expected) {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    "PyPI artifact SHA-256 mismatch against trusted index hash",
                );
            }
        } else {
            // No trusted hash bound -> pass through without entering shared cache.
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(content_type),
            );
            headers.insert(
                http::header::HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static("pass-through-unverified"),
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

        let cc = CacheControl::parse_headers(&resp_headers);
        if let (Some(key), Some(writer)) = (cache_key, spool_writer)
            && !cc.forbids_shared_storage()
            && let Ok(staged) = writer.finish()
        {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), content_type.into())],
                sha256_hex: actual_sha,
                content_length: staged.size(),
                config_revision: self.config_revision,
            };
            let validator = extract_validator_summary(&resp_headers);
            let ttl = if is_metadata {
                route.metadata_retention_ttl_secs as i64
            } else {
                route.artifact_retention_ttl_secs as i64
            };
            if matches!(
                self.cache
                    .fill_bytes(&key, &meta, &body_bytes, validator, ttl)
                    .await,
                FillOutcome::Published(_)
            ) {
                cache_label = "origin-fill";
            }
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(content_type),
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

    async fn fetch_file_with_redirects(
        &self,
        initial_url: &str,
        route: &PypiRouteConfig,
    ) -> Result<aioduct::Response, String> {
        let mut current_url = initial_url.to_owned();
        let mut allowed_hosts = route.allowed_file_hosts.clone();
        if let Ok(u) = Url::parse(&route.upstream_simple_url)
            && let Some(h) = u.host_str()
        {
            allowed_hosts.push(h.to_ascii_lowercase());
        }

        // File mirrors may use a different port on each approved host.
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
                .map_err(|e| format!("PyPI file hop rejected: {e}"))?;

            let resp = self
                .client_for(route)
                .get(target.url.as_str())
                .map_err(|e| e.to_string())?
                .force_addr(target.peer_addr)
                .header(
                    http::header::USER_AGENT,
                    HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
                )
                .send()
                .await
                .map_err(|e| format!("PyPI upstream file fetch failed: {e}"))?;

            tracing::debug!(
                surface = "pypi_file",
                hop,
                status = resp.status().as_u16(),
                "origin response"
            );
            if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308)
                && let Some(loc) = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                let next = target
                    .url
                    .join(loc)
                    .map_err(|e| format!("invalid PyPI redirect location: {e}"))?;
                current_url = next.into();
                continue;
            }
            return Ok(resp);
        }
        Err("exceeded maximum PyPI redirect hops".into())
    }

    /// Manual refresh for CI/admin: refreshes both HTML and PEP 691 JSON project representations.
    pub async fn force_refresh_project(
        &self,
        route_id: &str,
        project_name: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: project_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown PyPI route `{route_id}`")),
            };
        };
        let normalized = normalize_pep503_name(project_name);
        if normalized.is_empty() {
            return ResourceRefreshResult {
                resource: project_name.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid project name".into()),
            };
        }

        let mut any_updated = false;
        for fmt in [SimpleFormat::Json, SimpleFormat::Html] {
            let key = project_index_cache_key(route_id, &normalized, fmt);
            let prev_gen = match self.cache.lookup(&key).await {
                LookupResult::Hit(e) => Some(e.generation),
                _ => None,
            };
            match self
                .revalidate_project_index_from_origin(route_id, route, &normalized, fmt)
                .await
            {
                Ok(out) if out.status == StatusCode::OK => {
                    if !out.from_cache
                        && let LookupResult::Hit(now_entry) = self.cache.lookup(&key).await
                        && prev_gen != Some(now_entry.generation)
                    {
                        any_updated = true;
                    }
                }
                Ok(out) => {
                    return ResourceRefreshResult {
                        resource: normalized,
                        outcome: ResourceRefreshOutcome::Failed,
                        detail: Some(format!("upstream returned HTTP {}", out.status)),
                    };
                }
                Err(e) => {
                    return ResourceRefreshResult {
                        resource: normalized,
                        outcome: ResourceRefreshOutcome::Failed,
                        detail: Some(e),
                    };
                }
            }
        }

        ResourceRefreshResult {
            resource: normalized,
            outcome: if any_updated {
                ResourceRefreshOutcome::Updated
            } else {
                ResourceRefreshOutcome::Unchanged
            },
            detail: None,
        }
    }
}

/// PEP 503 project name normalization: lowercase and collapse runs of `[-_.]` to `-`.
pub fn normalize_pep503_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn project_index_cache_key(route_id: &str, project: &str, format: SimpleFormat) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "pypi".into(),
        route_id: route_id.into(),
        surface: "simple_project".into(),
        share_scope: "public".into(),
        resource_id: project.into(),
        representation: format.repr_key().into(),
    }
}

fn is_allowed_pypi_file_host(url: &Url, route: &PypiRouteConfig) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if route
        .allowed_file_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
    {
        return true;
    }
    if let Ok(simple) = Url::parse(&route.upstream_simple_url)
        && simple
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(host))
    {
        return true;
    }
    false
}

fn parse_sha256_from_fragment(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("SHA256="))?;
    is_valid_sha256_hex(hex_part).then(|| hex_part.to_ascii_lowercase())
}

fn extract_json_metadata_sha256(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Option<String> {
    obj.get(field)
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("sha256"))
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_sha256_hex(s))
        .map(|s| s.to_ascii_lowercase())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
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

fn redirect_permanent(location: &str) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(location) {
        headers.insert(http::header::LOCATION, val);
    }
    ProxyHttpResponse {
        status: StatusCode::MOVED_PERMANENTLY,
        headers,
        body: Bytes::new(),
    }
}

fn build_simple_response(
    status: StatusCode,
    format: SimpleFormat,
    body: Bytes,
    etag: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(format.content_type()),
    );
    headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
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
    fn normalizes_pep503_project_names() {
        assert_eq!(
            normalize_pep503_name("Typing_Extensions"),
            "typing-extensions"
        );
        assert_eq!(
            normalize_pep503_name("zope..interface___2"),
            "zope-interface-2"
        );
        assert_eq!(normalize_pep503_name("Flask"), "flask");
    }

    #[test]
    fn negotiates_pep691_json_and_html_separately() {
        let mut h_json = HeaderMap::new();
        h_json.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(
                "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.1",
            ),
        );
        assert_eq!(SimpleFormat::negotiate(&h_json), SimpleFormat::Json);

        let mut h_html = HeaderMap::new();
        h_html.insert(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(SimpleFormat::negotiate(&h_html), SimpleFormat::Html);
    }
}
