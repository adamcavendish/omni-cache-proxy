use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aioduct::TokioClient;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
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
use crate::cache::spool::SpoolManager;
use crate::config::PypiRouteConfig;
use crate::config::secrets::SigningKeyRing;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, cached_archive_head, find_header, forwarded_archive_head,
    send_index_get, sidecar_url,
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
// The preferred format the origin declined when selecting this representation.
const INDEX_FALLBACK: &str = "x-ocp-simple-fallback-for";
const MAX_REDIRECT_HOPS: usize = 3;

mod download;
mod format;
use download::{Claim, Downloads};
use format::Accept;
pub use format::SimpleFormat;

type IndexResult = Result<ProxyHttpResponse, String>;
type IndexFlightKey = (String, String, Accept);
type IndexFlightRx = watch::Receiver<Option<IndexResult>>;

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
    in_flight_indexes: Mutex<HashMap<IndexFlightKey, IndexFlightRx>>,
    downloads: Downloads,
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
            downloads: Downloads::default(),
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

    /// Buffered API for direct callers. The HTTP server uses the streaming path for `/pypi/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let response = self
            .handle_http(route_id, method, remainder, client_headers)
            .await;
        let (parts, body) = response.into_parts();
        match body.collect().await {
            Ok(body) => ProxyHttpResponse {
                status: parts.status,
                headers: parts.headers,
                body: body.to_bytes(),
            },
            Err(_) => text_error(StatusCode::BAD_GATEWAY, "PyPI download failed"),
        }
    }

    pub(crate) async fn handle_http(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> Response {
        if *method != Method::GET && *method != Method::HEAD {
            return buffered(text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on PyPI proxy routes",
            ));
        }

        let Some(route) = self.routes.get(route_id) else {
            return buffered(text_error(StatusCode::NOT_FOUND, "unknown PyPI route"));
        };

        let is_head = *method == Method::HEAD;

        let mut resp = if remainder == "simple" {
            redirect_permanent(&format!("{}/pypi/{route_id}/simple/", self.public_base_url))
        } else if remainder == "simple/" {
            self.metrics
                .pypi_index_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_root_simple_index(route, client_headers).await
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
            return self
                .handle_sealed_file(route_id, route, method, file_rest, client_headers)
                .await;
        } else {
            text_error(StatusCode::NOT_FOUND, "unknown PyPI path")
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp.into_axum_response(method)
    }

    async fn handle_root_simple_index(
        &self,
        route: &PypiRouteConfig,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some(accept) = Accept::parse(client_headers) else {
            return not_acceptable();
        };
        let upstream_url = format!("{}/", route.upstream_simple_url.trim_end_matches('/'));
        let mut headers = HeaderMap::new();
        headers.insert(http::header::ACCEPT, accept.upstream());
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
        let upstream = resp.headers().clone();
        let media = upstream.get(http::header::CONTENT_TYPE);
        let origin_type = media.and_then(|v| v.to_str().ok());
        let content_type = match origin_type.and_then(SimpleFormat::from_content_type) {
            Some(format) if status.is_success() => match accept.content_type(format, origin_type) {
                Some(ty) => HeaderValue::from_static(ty),
                None => return not_acceptable(),
            },
            // The root is passed through without rewriting. Never invent a
            // Simple media type for an upstream error or an unrelated body.
            _ => media
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream")),
        };
        let oversized = resp
            .content_length()
            .is_some_and(|len| len > self.cache.config().max_single_object_bytes);
        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e.to_string()),
        };
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        let mut headers = HeaderMap::new();
        let body = if oversized {
            if let Some(encoding) = upstream.get(http::header::CONTENT_ENCODING) {
                headers.insert(http::header::CONTENT_ENCODING, encoding.clone());
            }
            raw
        } else {
            match maybe_gunzip(&upstream, raw) {
                Ok(decoded) => decoded,
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            }
        };
        headers.insert(http::header::CONTENT_TYPE, content_type);
        headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
        headers.insert(
            "x-ocp-cache",
            HeaderValue::from_static(if oversized {
                "pass-through-oversize"
            } else {
                "pass-through-root"
            }),
        );
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    async fn handle_project_simple_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some(accept) = Accept::parse(client_headers) else {
            return not_acceptable();
        };
        let result = match self
            .cached_project_index(route_id, route, project, &accept, client_headers)
            .await
        {
            Some(hit) => hit,
            None => {
                self.fetch_or_coalesce_project_index(route_id, route, project, &accept)
                    .await
            }
        };
        // Coalesced requests can have different downstream validators.
        let mut response = match result {
            Ok(response) => response,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let etag = response
            .headers
            .get(http::header::ETAG)
            .and_then(|value| value.to_str().ok());
        if response.status == StatusCode::OK && client_if_none_match_matches(client_headers, etag) {
            response.status = StatusCode::NOT_MODIFIED;
            response.body = Bytes::new();
        }
        response
    }

    async fn cached_project_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        accept: &Accept,
        client_headers: &HeaderMap,
    ) -> Option<IndexResult> {
        let preferred = accept.preferred();
        for format in std::iter::once(preferred).chain(accept.fallback()) {
            let key = project_index_cache_key(route_id, project, format);
            let LookupResult::Hit(entry) = self.cache.lookup(&key).await else {
                continue;
            };
            if !can_reuse_without_revalidation(
                &entry,
                route.revalidate_after_secs,
                client_headers,
                self.clock.now_secs(),
            ) {
                continue;
            }
            let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await else {
                return None;
            };
            // A previously requested HTML-only page is not evidence that a
            // JSON-capable index would choose HTML for a mixed request.
            if format != preferred
                && find_header(&opened.meta.headers, INDEX_FALLBACK) != Some(preferred.repr_key())
            {
                return None;
            }
            let result = self.rewrite_project_index(
                route_id,
                route,
                find_header(&opened.meta.headers, INDEX_PATH),
                project,
                format,
                &opened.body,
            );
            let content_type =
                accept.content_type(format, find_header(&opened.meta.headers, "content-type"))?;
            return Some(result.map(|(body, etag)| {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                build_simple_response(content_type, body, &etag, "direct-hit")
            }));
        }
        None
    }

    async fn fetch_or_coalesce_project_index(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        accept: &Accept,
    ) -> IndexResult {
        // A JSON-only request cannot share an HTML fallback with pip.
        let flight_key = (route_id.to_owned(), project.to_owned(), accept.clone());
        let mut guard = self.in_flight_indexes.lock().await;
        if let Some(rx) = guard.get(&flight_key).filter(|rx| rx.has_changed().is_ok()) {
            let mut rx = rx.clone();
            drop(guard);
            if let Ok(value) = rx.wait_for(Option::is_some).await {
                return value.clone().expect("waited for an index result");
            }
        } else {
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            drop(guard);
            let res = self
                .revalidate_project_index_from_origin(route_id, route, project, accept)
                .await;
            let _ = tx.send(Some(res.clone()));
            self.in_flight_indexes.lock().await.remove(&flight_key);
            return res;
        }
        self.revalidate_project_index_from_origin(route_id, route, project, accept)
            .await
    }

    async fn revalidate_project_index_from_origin(
        &self,
        route_id: &str,
        route: &PypiRouteConfig,
        project: &str,
        accept: &Accept,
    ) -> IndexResult {
        let preferred = accept.preferred();
        let key = project_index_cache_key(route_id, project, preferred);
        let cached = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => Some(entry),
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };
        let upstream_url = format!(
            "{}/{project}/",
            route.upstream_simple_url.trim_end_matches('/')
        );
        let mut headers = HeaderMap::new();
        headers.insert(http::header::ACCEPT, accept.upstream());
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
        let media = resp_headers.get(http::header::CONTENT_TYPE);
        let origin_type = media.and_then(|v| v.to_str().ok());
        let actual = origin_type.and_then(SimpleFormat::from_content_type);

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
            && (headers.contains_key(http::header::IF_NONE_MATCH)
                || headers.contains_key(http::header::IF_MODIFIED_SINCE))
            && (media.is_none() || actual == Some(preferred))
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await
        {
            let (body, etag) = self.rewrite_project_index(
                route_id,
                route,
                find_header(&opened.meta.headers, INDEX_PATH),
                project,
                preferred,
                &opened.body,
            )?;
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
            self.metrics
                .revalidated_hits
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            return Ok(build_simple_response(
                accept
                    .content_type(preferred, find_header(&opened.meta.headers, "content-type"))
                    .expect("preferred format is accepted"),
                body,
                &etag,
                "revalidated-hit",
            ));
        }

        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if let Some(ref entry) = cached {
                let _ = self.cache.retire_generation(&key, entry.generation).await;
            }
            let mut headers = HeaderMap::new();
            if let Some(ty) = media {
                headers.insert(http::header::CONTENT_TYPE, ty.clone());
            }
            headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
            headers.insert("x-ocp-cache", HeaderValue::from_static("origin-error"));
            return Ok(ProxyHttpResponse {
                status,
                headers,
                body: resp.bytes().await.unwrap_or_default(),
            });
        }
        if status == StatusCode::NOT_ACCEPTABLE {
            return Ok(not_acceptable());
        }
        if status != StatusCode::OK {
            return Err(format!("PyPI upstream returned HTTP {status}"));
        }

        let format = actual.ok_or("unsupported PyPI project index Content-Type")?;
        let Some(content_type) = accept.content_type(format, origin_type) else {
            return Ok(not_acceptable());
        };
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
        let decoded = maybe_gunzip(&resp_headers, raw_bytes)?;

        // Validate and rewrite once, before publishing the original index.
        // Other replicas generate their own sealed links on a cache hit.
        let (body, etag) = self.rewrite_project_index(
            route_id,
            route,
            Some(&index_path),
            project,
            format,
            &decoded,
        )?;
        let mut label = "origin-pass-through";
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let mut headers = vec![
                (
                    "content-type".into(),
                    origin_type.unwrap_or(content_type).into(),
                ),
                (INDEX_PATH.into(), index_path),
            ];
            if format != preferred {
                headers.push((INDEX_FALLBACK.into(), preferred.repr_key().into()));
            }
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers,
                sha256_hex: hex::encode(Sha256::digest(&decoded)),
                content_length: decoded.len() as u64,
                config_revision: self.config_revision,
            };
            let actual_key = project_index_cache_key(route_id, project, format);
            if matches!(
                self.cache
                    .fill_bytes(
                        &actual_key,
                        &meta,
                        &decoded,
                        extract_validator_summary(&resp_headers),
                        route.metadata_retention_ttl_secs as i64,
                    )
                    .await,
                FillOutcome::Published(_)
            ) {
                label = "origin-fill";
            }
        }
        Ok(build_simple_response(content_type, body, &etag, label))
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

        let files = doc
            .get_mut("files")
            .and_then(|v| v.as_array_mut())
            .ok_or("invalid PEP 691 project index: missing files array")?;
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
            let Some(raw_url) = obj.get("url").and_then(|v| v.as_str()).map(str::to_owned) else {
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
        method: &Method,
        file_rest: &str,
        client_headers: &HeaderMap,
    ) -> Response {
        let Some((token_str, requested_filename)) = file_rest.split_once('/') else {
            return file_error(StatusCode::BAD_REQUEST, "invalid PyPI sealed file URL");
        };
        if requested_filename.is_empty() || requested_filename.contains('/') {
            return file_error(StatusCode::BAD_REQUEST, "invalid PyPI filename");
        }

        let now = self.clock.now_secs();
        let file_ref = match verify_pypi_file_ref(&self.signing_keys, token_str, route_id, now) {
            Ok(r) => r,
            Err(e) => {
                return file_error(
                    StatusCode::FORBIDDEN,
                    &format!("invalid or expired PyPI file reference: {e}"),
                );
            }
        };

        let is_metadata = requested_filename == format!("{}.metadata", file_ref.filename);
        if !is_metadata && requested_filename != file_ref.filename {
            return file_error(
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
                Err(msg) => return file_error(StatusCode::BAD_GATEWAY, &msg),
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

        let allow_cache = shareable_request(client_headers);
        if allow_cache
            && let Some(ref key) = cache_key
            && let LookupResult::Hit(entry) = self.cache.lookup(key).await
        {
            if method == Method::HEAD {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return cached_archive_head(&entry, content_type).into_axum_response(method);
            }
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
                return buffered(resp);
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
                return buffered(ProxyHttpResponse {
                    status: StatusCode::OK,
                    headers,
                    body: opened.body,
                });
            }
        }

        let full_get = method == Method::GET
            && !client_headers.contains_key(header::RANGE)
            && !client_headers.contains_key(header::IF_RANGE);
        let leader = if allow_cache
            && full_get
            && let Some(ref key) = cache_key
        {
            match self.downloads.claim(key, &upstream_url).await {
                Claim::Joined(response) => return response,
                Claim::Lead(leader) => Some(leader),
                Claim::Bypass => None,
            }
        } else {
            None
        };

        let upstream = match self
            .fetch_file_with_redirects(&upstream_url, route, method, client_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return file_error(StatusCode::BAD_GATEWAY, &msg),
        };
        if method == Method::HEAD {
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            return forwarded_archive_head(&upstream).into_axum_response(method);
        }
        let status = upstream.status();
        let mut headers = HeaderMap::new();
        for name in [
            header::CONTENT_LENGTH,
            header::CONTENT_RANGE,
            header::CONTENT_ENCODING,
            header::ACCEPT_RANGES,
            header::CONTENT_TYPE,
            header::ETAG,
            header::LAST_MODIFIED,
            header::RETRY_AFTER,
            header::CACHE_CONTROL,
            header::VARY,
        ] {
            for value in upstream.headers().get_all(&name) {
                headers.append(name.clone(), value.clone());
            }
        }
        if status != StatusCode::OK {
            self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
            return download::response(
                status,
                headers,
                Body::new(upstream.into_body().map_frame({
                    let metrics = self.metrics.clone();
                    move |frame| {
                        if let Some(data) = frame.data_ref() {
                            metrics
                                .origin_body_bytes
                                .fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                        frame
                    }
                })),
                "pass-through",
            );
        }
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        let length = upstream.content_length();
        // With a declared zero length the client may never poll the body.
        if length == Some(0)
            && let Some(sha) = &expected_sha
            && !sha.eq_ignore_ascii_case(&hex::encode(Sha256::digest([])))
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return file_error(StatusCode::BAD_GATEWAY, "invalid empty PyPI download");
        }
        let cacheable = shareable_file(upstream.headers());
        let validator = extract_validator_summary(upstream.headers());
        let ttl = if is_metadata {
            route.metadata_retention_ttl_secs
        } else {
            route.artifact_retention_ttl_secs
        };
        let stream = download::verified(upstream, expected_sha.clone(), self.metrics.clone());

        if let (Some(leader), Some(key), Some(sha)) = (leader, cache_key, expected_sha.as_ref())
            && cacheable
            && let Some(writer) = download::begin(self.spool.clone(), length).await
        {
            let publication = download::Publication {
                cache: self.cache.clone(),
                key,
                validator,
                ttl: ttl as i64,
                content_type,
                config_revision: self.config_revision,
                sha: sha.clone(),
            };
            return leader.start(headers, stream, writer, publication);
        }
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        let label = if expected_sha.is_some() {
            "origin-pass-through"
        } else {
            "pass-through-unverified"
        };
        download::response(status, headers, Body::from_stream(stream), label)
    }

    async fn fetch_file_with_redirects(
        &self,
        initial_url: &str,
        route: &PypiRouteConfig,
        method: &Method,
        client_headers: &HeaderMap,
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

            let mut request = self
                .client_for(route)
                .request(method.clone(), target.url.as_str())
                .map_err(|e| e.to_string())?
                .force_addr(target.peer_addr)
                .header(
                    header::ACCEPT_ENCODING,
                    HeaderValue::from_static("identity"),
                )
                .header(
                    http::header::USER_AGENT,
                    HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
                );
            for name in [
                header::RANGE,
                header::IF_RANGE,
                header::IF_MATCH,
                header::IF_NONE_MATCH,
                header::IF_MODIFIED_SINCE,
                header::IF_UNMODIFIED_SINCE,
            ] {
                // Do not replay client validators on a redirected target.
                if hop > 0
                    && (name != header::RANGE || client_headers.contains_key(header::IF_RANGE))
                {
                    continue;
                }
                if let Some(value) = client_headers.get(&name) {
                    request = request.header(name, value.clone());
                }
            }
            let resp = request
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

    /// Refresh each supported representation. Static indexes may offer only HTML.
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
        let mut supported = false;
        for fmt in [SimpleFormat::Json, SimpleFormat::Html] {
            let key = project_index_cache_key(route_id, &normalized, fmt);
            let prev_gen = match self.cache.lookup(&key).await {
                LookupResult::Hit(e) => Some(e.generation),
                _ => None,
            };
            match self
                .revalidate_project_index_from_origin(
                    route_id,
                    route,
                    &normalized,
                    &Accept::only(fmt),
                )
                .await
            {
                Ok(out) if out.status == StatusCode::OK => {
                    supported = true;
                    if let LookupResult::Hit(now_entry) = self.cache.lookup(&key).await
                        && prev_gen != Some(now_entry.generation)
                    {
                        any_updated = true;
                    }
                }
                Ok(out) if out.status == StatusCode::NOT_ACCEPTABLE => continue,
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

        if !supported {
            return ResourceRefreshResult {
                resource: normalized,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("no supported PyPI index format".into()),
            };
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

// Version 1 could store an HTML response under the JSON key before parsing it.
fn project_index_cache_key(route_id: &str, project: &str, format: SimpleFormat) -> CacheKey {
    CacheKey {
        contract_version: 2,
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

fn maybe_gunzip(headers: &HeaderMap, raw: Bytes) -> Result<Bytes, String> {
    let is_gzip = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.eq_ignore_ascii_case("gzip"));
    if !is_gzip {
        return Ok(raw);
    }
    let mut decoder = GzDecoder::new(raw.as_ref());
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    Ok(Bytes::from(out))
}

fn shareable_request(headers: &HeaderMap) -> bool {
    let cc = CacheControl::parse_headers(headers);
    !cc.no_cache
        && cc.max_age != Some(0)
        && !cc.forbids_shared_storage()
        && ![
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
            header::AUTHORIZATION,
            header::COOKIE,
        ]
        .iter()
        .any(|h| headers.contains_key(h))
}

fn shareable_file(headers: &HeaderMap) -> bool {
    // All file hops request identity. Other variation dimensions are
    // not part of the raw cache key and cannot be safely replayed.
    let known_vary = headers.get_all(header::VARY).iter().all(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .all(|name| name.trim().eq_ignore_ascii_case("accept-encoding"))
        })
    });
    let policy = CacheControl::parse_headers(headers);
    known_vary
        && !policy.forbids_shared_storage()
        && !policy.no_cache
        && policy.shared_max_age() != Some(0)
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !headers.contains_key(header::CONTENT_RANGE)
        && !headers.contains_key(header::SET_COOKIE)
}

fn buffered(response: ProxyHttpResponse) -> Response {
    response.into_http_response().map(Body::from)
}

fn file_error(status: StatusCode, msg: &str) -> Response {
    buffered(text_error(status, msg))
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

fn not_acceptable() -> ProxyHttpResponse {
    let mut response = text_error(
        StatusCode::NOT_ACCEPTABLE,
        "no acceptable PyPI Simple index format",
    );
    response
        .headers
        .insert(http::header::VARY, HeaderValue::from_static("Accept"));
    response
}

fn build_simple_response(
    content_type: &'static str,
    body: Bytes,
    etag: &str,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(http::header::ETAG, val);
    }
    headers.insert("x-ocp-cache", HeaderValue::from_static(cache_status));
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
