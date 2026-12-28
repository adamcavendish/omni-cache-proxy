//! Helm Chart Repository HTTP protocol adapter (`/helm/<route>/...`).
//!
//! Supports standard HTTP/HTTPS Helm repositories (`charts.jetstack.io`, Bitnami,
//! Prometheus Community, Ingress-NGINX, ChartMuseum, GitHub Pages Helm repos):
//! - `/index.yaml`: caches raw upstream `index.yaml` with singleflight coalescing,
//!   conditional `304` revalidation, and bounded `max_index_bytes` cap; rewrites external
//!   absolute `urls:` entries to `<public_base_url>/helm/<route>/charts/<filename>.tgz`
//!   so native `helm pull` / `helm install` always downloads through this proxy.
//! - `/<path>.tgz` (e.g. `/charts/<name>-<ver>.tgz`): resolves the authoritative upstream
//!   download URL and SHA-256 `digest` from cached `index.yaml`, streams via `SpoolManager`,
//!   verifies byte-for-byte SHA-256 before publishing to RustFS/S3, and serves RFC 9110 `Range`.
//! - `/<path>.tgz.prov`: cached provenance signature file for `helm verify`.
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
use url::Url;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::HelmRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header, maybe_gunzip,
    merge_revalidated_validator, send_get_following_redirects, sha256_hex, sidecar_url, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_PROV_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelmSurface {
    IndexYaml,
    ChartArchive { rel_path: String },
    ChartProvenance { rel_path: String },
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

/// Classifies and validates a `/helm/<route>/<remainder>` relative path.
pub fn parse_helm_path(remainder: &str) -> Result<HelmSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Helm repository path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in Helm repository path".into());
    }

    if trimmed == "index.yaml" {
        return Ok(HelmSurface::IndexYaml);
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|s| !is_safe_segment(s)) {
        return Err(format!("invalid Helm path segment in `{trimmed}`"));
    }

    let leaf = *segments.last().unwrap();
    if leaf.ends_with(".tgz") && leaf.len() > 4 {
        return Ok(HelmSurface::ChartArchive {
            rel_path: trimmed.to_owned(),
        });
    }
    if leaf.ends_with(".tgz.prov") && leaf.len() > 9 {
        return Ok(HelmSurface::ChartProvenance {
            rel_path: trimmed.to_owned(),
        });
    }

    Err(format!("unsupported Helm repository surface `{trimmed}`"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelmChartEntry {
    pub upstream_url: String,
    pub sha256_hex: Option<String>,
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn extract_leaf_filename(raw_url: &str) -> Option<String> {
    let without_query = raw_url.split(['?', '#']).next().unwrap_or(raw_url);
    let leaf = without_query.rsplit('/').next()?;
    if is_safe_segment(leaf) && leaf.ends_with(".tgz") {
        Some(leaf.to_owned())
    } else {
        None
    }
}

fn resolve_chart_upstream_url(upstream_base_url: &str, raw_url: &str) -> Result<String, String> {
    if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        return Ok(raw_url.to_owned());
    }
    let base_with_slash = format!("{}/", upstream_base_url.trim_end_matches('/'));
    let base =
        Url::parse(&base_with_slash).map_err(|e| format!("invalid Helm upstream_base_url: {e}"))?;
    base.join(raw_url.trim_start_matches('/'))
        .map(|u| u.to_string())
        .map_err(|e| format!("invalid relative Helm chart URL `{raw_url}`: {e}"))
}

/// Parses a standard Helm `index.yaml` into a lookup map from normalized relative path
/// (e.g. `charts/cert-manager-v1.22.0.tgz`) and unambiguous leaf filename to `HelmChartEntry`.
pub fn parse_helm_index_yaml(
    raw: &[u8],
    upstream_base_url: &str,
    max_bytes: usize,
) -> Result<HashMap<String, HelmChartEntry>, String> {
    if raw.len() > max_bytes {
        return Err(format!("Helm index.yaml exceeded {} byte cap", max_bytes));
    }
    let text =
        std::str::from_utf8(raw).map_err(|e| format!("Helm index.yaml is not valid UTF-8: {e}"))?;

    let mut map = HashMap::new();
    let mut in_entries = false;
    let mut item_indent: Option<usize> = None;
    let mut in_urls_indent: Option<usize> = None;
    let mut cur_digest: Option<String> = None;
    let mut cur_urls: Vec<String> = Vec::new();

    let flush = |map: &mut HashMap<String, HelmChartEntry>,
                 digest: &mut Option<String>,
                 urls: &mut Vec<String>| {
        let d = digest.take();
        for raw_u in urls.drain(..) {
            let Ok(resolved) = resolve_chart_upstream_url(upstream_base_url, &raw_u) else {
                continue;
            };
            let entry = HelmChartEntry {
                upstream_url: resolved,
                sha256_hex: d.clone(),
            };
            if raw_u.starts_with("http://") || raw_u.starts_with("https://") {
                if let Some(leaf) = extract_leaf_filename(&raw_u) {
                    map.insert(format!("charts/{leaf}"), entry.clone());
                    map.entry(leaf).or_insert(entry);
                }
            } else {
                let rel = raw_u.trim_start_matches("./").trim_start_matches('/');
                if !rel.is_empty() {
                    map.insert(rel.to_owned(), entry.clone());
                    if let Some(leaf) = extract_leaf_filename(rel) {
                        map.entry(leaf).or_insert(entry);
                    }
                }
            }
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 {
            flush(&mut map, &mut cur_digest, &mut cur_urls);
            in_entries = trimmed == "entries:" || trimmed.starts_with("entries:");
            item_indent = None;
            in_urls_indent = None;
            continue;
        }
        if !in_entries {
            continue;
        }

        // Check if we are reading items inside a `urls:` list.
        if let Some(u_indent) = in_urls_indent {
            if let Some(after_dash) = trimmed.strip_prefix('-')
                && indent >= u_indent
            {
                let u = unquote_yaml_scalar(after_dash);
                if !u.is_empty() {
                    cur_urls.push(u.to_owned());
                }
                continue;
            }
            if indent <= u_indent {
                in_urls_indent = None;
            }
        }

        // Detect start of a new chart version entry (`- ...` at list level).
        if trimmed.starts_with("- ") || trimmed == "-" {
            let is_new_version_item = match item_indent {
                None => true,
                Some(expected) => indent <= expected,
            };
            if is_new_version_item {
                flush(&mut map, &mut cur_digest, &mut cur_urls);
                item_indent = Some(indent);
                let after = trimmed.strip_prefix('-').unwrap().trim();
                if let Some((k, v)) = after.split_once(':') {
                    parse_entry_field(
                        k.trim(),
                        v.trim(),
                        indent + 2,
                        &mut cur_digest,
                        &mut cur_urls,
                        &mut in_urls_indent,
                    );
                }
                continue;
            }
        }

        if let Some(base_indent) = item_indent {
            if indent <= base_indent {
                // New chart name key (e.g. `  other-chart:`)
                flush(&mut map, &mut cur_digest, &mut cur_urls);
                item_indent = None;
                in_urls_indent = None;
                continue;
            }
            // Only inspect top-level fields of the version item (indent == base_indent + 2).
            if indent == base_indent + 2
                && let Some((k, v)) = trimmed.split_once(':')
            {
                parse_entry_field(
                    k.trim(),
                    v.trim(),
                    indent,
                    &mut cur_digest,
                    &mut cur_urls,
                    &mut in_urls_indent,
                );
            }
        }
    }
    flush(&mut map, &mut cur_digest, &mut cur_urls);

    Ok(map)
}

fn parse_entry_field(
    key: &str,
    val: &str,
    field_indent: usize,
    cur_digest: &mut Option<String>,
    cur_urls: &mut Vec<String>,
    in_urls_indent: &mut Option<usize>,
) {
    match key {
        "digest" => {
            let unq = unquote_yaml_scalar(val);
            let hex_part = unq.strip_prefix("sha256:").unwrap_or(unq);
            if hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                *cur_digest = Some(hex_part.to_ascii_lowercase());
            }
        }
        "urls" => {
            if val.is_empty() {
                *in_urls_indent = Some(field_indent);
            } else if val.starts_with('[') && val.ends_with(']') {
                for item in val[1..val.len() - 1].split(',') {
                    let u = unquote_yaml_scalar(item);
                    if !u.is_empty() {
                        cur_urls.push(u.to_owned());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Rewrites external absolute `http://` / `https://` URLs inside `urls:` blocks of `index.yaml`
/// to `<public_base_url>/helm/<route>/charts/<leaf>.tgz`, preserving relative URLs and all digests.
pub fn rewrite_helm_index_yaml(
    raw: &[u8],
    public_base_url: &str,
    route_id: &str,
    max_bytes: usize,
) -> Result<Bytes, String> {
    if raw.len() > max_bytes {
        return Err(format!("Helm index.yaml exceeded {} byte cap", max_bytes));
    }
    let text =
        std::str::from_utf8(raw).map_err(|e| format!("Helm index.yaml is not valid UTF-8: {e}"))?;
    let base = public_base_url.trim_end_matches('/');

    let mut out = String::with_capacity(text.len());
    let mut in_urls_indent: Option<usize> = None;

    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim();
        let indent = body.len() - body.trim_start_matches(' ').len();

        if let Some(u_indent) = in_urls_indent
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
        {
            if let Some(after_dash) = trimmed.strip_prefix('-')
                && indent >= u_indent
            {
                let raw_u = unquote_yaml_scalar(after_dash);
                if (raw_u.starts_with("http://") || raw_u.starts_with("https://"))
                    && let Some(leaf) = extract_leaf_filename(raw_u)
                {
                    let spaces = &body[..indent];
                    out.push_str(&format!(
                        "{spaces}- {base}/helm/{route_id}/charts/{leaf}{nl}"
                    ));
                    continue;
                }
                out.push_str(line);
                continue;
            }
            if indent <= u_indent {
                in_urls_indent = None;
            }
        }

        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim() == "urls"
        {
            let v_trim = v.trim();
            if v_trim.is_empty() {
                in_urls_indent = Some(indent);
            } else if v_trim.starts_with('[') && v_trim.ends_with(']') {
                let mut rewritten_items = Vec::new();
                for item in v_trim[1..v_trim.len() - 1].split(',') {
                    let raw_u = unquote_yaml_scalar(item);
                    if (raw_u.starts_with("http://") || raw_u.starts_with("https://"))
                        && let Some(leaf) = extract_leaf_filename(raw_u)
                    {
                        rewritten_items.push(format!("\"{base}/helm/{route_id}/charts/{leaf}\""));
                    } else if !raw_u.is_empty() {
                        rewritten_items.push(format!("\"{raw_u}\""));
                    }
                }
                let spaces = &body[..indent];
                out.push_str(&format!(
                    "{spaces}urls: [{}]{nl}",
                    rewritten_items.join(", ")
                ));
                continue;
            }
        }

        out.push_str(line);
    }

    Ok(Bytes::from(out))
}

type IndexFlightRx = watch::Receiver<Option<Result<IndexFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct IndexFetchOutcome {
    status: StatusCode,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct HelmAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, HelmRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_index: Mutex<HashMap<String, IndexFlightRx>>,
}

impl HelmAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, HelmRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public Helm client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private Helm client: {e}"))?;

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

    pub fn route_config(&self, route_id: &str) -> Option<&HelmRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn repo_base_url(&self, route_id: &str) -> String {
        format!(
            "{}/helm/{route_id}",
            self.public_base_url.trim_end_matches('/')
        )
    }

    fn client_for(&self, route: &HelmRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn policy_for(&self, route: &HelmRouteConfig) -> Result<TargetPolicy, String> {
        build_target_policy(
            &route.upstream_base_url,
            &route.allowed_chart_hosts,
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
                &format!("unknown Helm route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "Helm chart push/write operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
        {
            self.metrics
                .helm_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_helm_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            HelmSurface::IndexYaml => {
                self.metrics
                    .helm_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_index_yaml(route_id, route, client_headers)
                    .await
            }
            HelmSurface::ChartArchive { rel_path } => {
                self.metrics
                    .helm_chart_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_chart_archive(route_id, route, &rel_path, client_headers)
                    .await
            }
            HelmSurface::ChartProvenance { rel_path } => {
                self.metrics
                    .helm_chart_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_chart_provenance(route_id, route, &rel_path, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for Helm `index.yaml`.
    pub async fn force_refresh_index(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown Helm route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/');
        if trimmed != "index.yaml" && trimmed != "index" && trimmed != "*" {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("Helm refresh resource must be `index.yaml`".into()),
            };
        }

        match self.fetch_or_revalidate_index(route_id, route, true).await {
            Ok(out) if out.status.is_success() => ResourceRefreshResult {
                resource: "index.yaml".into(),
                outcome: if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                },
                detail: Some(format!("index={}", out.cache_status)),
            },
            Ok(out) => ResourceRefreshResult {
                resource: "index.yaml".into(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(e) => ResourceRefreshResult {
                resource: "index.yaml".into(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(e),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &HelmRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid Helm path");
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
            "Helm",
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
                    &format!("private Helm body failed: {e}"),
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

    async fn handle_index_yaml(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = helm_cache_key(route_id, "index", "index.yaml");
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
                match rewrite_helm_index_yaml(
                    &opened.body,
                    &self.public_base_url,
                    route_id,
                    route.max_index_bytes as usize,
                ) {
                    Ok(rewritten) => {
                        self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .cache_served_bytes
                            .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                        return build_simple_response(
                            "text/yaml; charset=utf-8",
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
            .fetch_or_revalidate_index(route_id, route, force_revalidate)
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                match rewrite_helm_index_yaml(
                    &out.body,
                    &self.public_base_url,
                    route_id,
                    route.max_index_bytes as usize,
                ) {
                    Ok(rewritten) => build_simple_response(
                        "text/yaml; charset=utf-8",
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
                &format!(
                    "Helm index.yaml upstream returned HTTP {}",
                    out.status.as_u16()
                ),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_revalidate_index(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let flight_key = format!("{route_id}:index.yaml:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_index.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("Helm index singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("Helm singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_index_inner(route_id, route, force_revalidate)
            .await;

        if is_leader {
            let mut guard = self.in_flight_index.lock().await;
            guard.remove(&flight_key);
            let _ = tx.send(Some(result.clone()));
        }
        result
    }

    async fn fetch_or_revalidate_index_inner(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let key = helm_cache_key(route_id, "index", "index.yaml");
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
            return Ok(IndexFetchOutcome {
                status: StatusCode::OK,
                body: opened.body,
                etag: e.validator.etag.clone(),
                last_modified: e.validator.last_modified.clone(),
                cache_status: "direct-hit",
            });
        }

        let policy = self.policy_for(route)?;
        let upstream_url = format!(
            "{}/index.yaml",
            route.upstream_base_url.trim_end_matches('/')
        );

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
            "Helm",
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
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(IndexFetchOutcome {
                    status: StatusCode::OK,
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
                body: Bytes::new(),
                etag: None,
                last_modified: None,
                cache_status: "upstream-error",
            });
        }

        let raw_wire = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading Helm index.yaml: {e}"))?;
        let raw = maybe_gunzip(&resp_headers, &raw_wire)?;
        if raw.len() > route.max_index_bytes as usize {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "Helm index.yaml exceeded {} byte cap",
                route.max_index_bytes
            ));
        }

        // Validate UTF-8 and index structure before caching.
        parse_helm_index_yaml(
            &raw,
            &route.upstream_base_url,
            route.max_index_bytes as usize,
        )
        .inspect_err(|_| {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
        })?;

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/yaml; charset=utf-8")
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
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status,
        })
    }

    async fn resolve_chart(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        rel_path: &str,
    ) -> Result<Option<HelmChartEntry>, ProxyHttpResponse> {
        let idx_out = match self.fetch_or_revalidate_index(route_id, route, false).await {
            Ok(out) if out.status.is_success() => out,
            Ok(out) => {
                return Err(text_error(
                    out.status,
                    &format!("Helm index.yaml returned HTTP {}", out.status.as_u16()),
                ));
            }
            Err(msg) => return Err(text_error(StatusCode::BAD_GATEWAY, &msg)),
        };
        let entries = match parse_helm_index_yaml(
            &idx_out.body,
            &route.upstream_base_url,
            route.max_index_bytes as usize,
        ) {
            Ok(m) => m,
            Err(e) => return Err(text_error(StatusCode::BAD_GATEWAY, &e)),
        };

        let leaf = rel_path.rsplit('/').next().unwrap_or(rel_path);
        Ok(entries.get(rel_path).or_else(|| entries.get(leaf)).cloned())
    }

    async fn handle_chart_archive(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = helm_cache_key(route_id, "chart", rel_path);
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

        let chart_entry = match self.resolve_chart(route_id, route, rel_path).await {
            Ok(entry) => entry,
            Err(response) => return response,
        };
        let (upstream_url, expected_sha256) = match chart_entry {
            Some(ce) => (ce.upstream_url, ce.sha256_hex),
            None if route.require_digest => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::NOT_FOUND,
                    &format!("Helm chart `{rel_path}` not found in index.yaml"),
                );
            }
            None => (
                format!(
                    "{}/{}",
                    route.upstream_base_url.trim_end_matches('/'),
                    rel_path
                ),
                None,
            ),
        };

        if route.require_digest && expected_sha256.is_none() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("Helm index.yaml missing SHA-256 digest for `{rel_path}`"),
            );
        }

        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "Helm",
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
                &format!("Helm chart upstream returned HTTP {}", status.as_u16()),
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
                            &format!("oversize Helm chart stream failed: {e}"),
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
                        "oversize Helm chart failed index.yaml SHA-256 verification",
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
                        &format!("Helm chart stream failed: {e}"),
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
                        "Helm chart exceeded single-object limit mid-stream",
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
                    "Helm chart `{rel_path}` SHA-256 mismatch (expected {expected}, got {actual_sha256})"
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

    async fn handle_chart_provenance(
        &self,
        route_id: &str,
        route: &HelmRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = helm_cache_key(route_id, "prov", rel_path);
        let default_ct = "text/plain; charset=utf-8";

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let etag = entry.validator.etag.as_deref();
            let last_mod = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, "direct-hit");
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

        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let Some(chart_path) = rel_path.strip_suffix(".prov") else {
            return text_error(StatusCode::BAD_REQUEST, "invalid chart provenance path");
        };
        let upstream_url = match self.resolve_chart(route_id, route, chart_path).await {
            Ok(Some(chart)) => match sidecar_url(&chart.upstream_url, ".prov") {
                Ok(url) => url,
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            },
            Ok(None) => format!(
                "{}/{}",
                route.upstream_base_url.trim_end_matches('/'),
                rel_path
            ),
            Err(response) => return response,
        };
        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "Helm",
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
                &format!("Helm provenance returned HTTP {}", status.as_u16()),
            );
        }
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed reading Helm provenance: {e}"),
                );
            }
        };
        if body.len() > MAX_PROV_BYTES {
            return text_error(StatusCode::BAD_GATEWAY, "Helm .prov exceeded 512 KiB cap");
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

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
                sha256_hex: sha256_hex(&body),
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

fn helm_cache_key(route_id: &str, surface: &str, resource_id: &str) -> CacheKey {
    CacheKey {
        contract_version: if surface == "prov" { 2 } else { 1 },
        ecosystem: Ecosystem::Helm.as_str().to_owned(),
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
    fn parses_helm_paths_and_rejects_traversal() {
        assert_eq!(parse_helm_path("index.yaml"), Ok(HelmSurface::IndexYaml));
        assert_eq!(
            parse_helm_path("charts/cert-manager-v1.22.0.tgz"),
            Ok(HelmSurface::ChartArchive {
                rel_path: "charts/cert-manager-v1.22.0.tgz".into()
            })
        );
        assert_eq!(
            parse_helm_path("charts/cert-manager-v1.22.0.tgz.prov"),
            Ok(HelmSurface::ChartProvenance {
                rel_path: "charts/cert-manager-v1.22.0.tgz.prov".into()
            })
        );
        assert!(parse_helm_path("../secret.tgz").is_err());
        assert!(parse_helm_path("api/charts").is_err());
    }

    #[test]
    fn parses_and_rewrites_helm_index_yaml_for_relative_and_external_urls() {
        let sample = br#"apiVersion: v1
entries:
  cert-manager:
  - apiVersion: v2
    digest: 32282a777ad6a5719960dc9792877520bfa209dd5344e27f642860f28bd19301
    name: cert-manager
    urls:
    - charts/cert-manager-v1.22.0.tgz
    version: v1.22.0
  prom:
  - apiVersion: v2
    digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    name: prom
    urls:
    - https://github.com/prometheus-community/helm-charts/releases/download/prom-1.0.0/prom-1.0.0.tgz
    version: 1.0.0
generated: "2026-12-22T00:00:00Z"
"#;

        let map = parse_helm_index_yaml(sample, "https://charts.jetstack.io", 64 * 1024).unwrap();
        let cm = map.get("charts/cert-manager-v1.22.0.tgz").unwrap();
        assert_eq!(
            cm.upstream_url,
            "https://charts.jetstack.io/charts/cert-manager-v1.22.0.tgz"
        );
        assert_eq!(
            cm.sha256_hex.as_deref(),
            Some("32282a777ad6a5719960dc9792877520bfa209dd5344e27f642860f28bd19301")
        );

        let prom = map.get("charts/prom-1.0.0.tgz").unwrap();
        assert_eq!(
            prom.upstream_url,
            "https://github.com/prometheus-community/helm-charts/releases/download/prom-1.0.0/prom-1.0.0.tgz"
        );
        assert_eq!(
            prom.sha256_hex.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let rewritten =
            rewrite_helm_index_yaml(sample, "https://cache.internal", "jetstack", 64 * 1024)
                .unwrap();
        let txt = std::str::from_utf8(&rewritten).unwrap();
        assert!(txt.contains("- charts/cert-manager-v1.22.0.tgz"));
        assert!(txt.contains("- https://cache.internal/helm/jetstack/charts/prom-1.0.0.tgz"));
    }
}
