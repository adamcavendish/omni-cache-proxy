//! OCI Distribution v1.1 / Docker Registry v2 read-only caching adapter.
//!
//! Accessible via standard `/v2/<route>/<name>/{manifests,blobs,tags}/...` (plus
//! `/v2/` version ping and `/oci/<route>/v2/...` mirror alias):
//! - Content-addressed blobs (`/blobs/sha256:<hex>`) and digest-addressed manifests
//!   (`/manifests/sha256:<hex>`) are strictly SHA-256 verified against the digest in
//!   the URL before publishing to shared RustFS cache, with RFC 9110 `206`/`416` Range.
//! - Tag-addressed manifests (`/manifests/<tag>`) and `/tags/list` honor
//!   `revalidate_after_secs`, conditional `If-None-Match` (`304`), `Accept` media-type
//!   representation isolation, singleflight coalescing, and `Docker-Content-Digest`
//!   verification.
//! - Public pulls automatically complete standard upstream `401 WWW-Authenticate: Bearer`
//!   anonymous token handshakes (`ghcr.io`, `registry-1.docker.io`, `quay.io`,
//!   `registry.k8s.io`) against SSRF-approved `allowed_auth_hosts`, while stripping
//!   `Authorization` on cross-host blob CDN redirects.
//! - Authenticated client requests (`Authorization` or `Cookie`) strictly bypass shared
//!   cache (`private-pass-through`, `Cache-Control: private, no-store`).
//! - All write methods (`PUT`, `POST`, `PATCH`, `DELETE`) are blocked (`403 Forbidden`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use serde::Deserialize;
use tokio::sync::{Mutex, watch};
use url::Url;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::OciRouteConfig;
use crate::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, RedirectMode, build_target_policy, find_header,
    merge_revalidated_validator, send_get_following_redirects, send_read_following_redirects,
    sha256_hex,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 5;
const DEFAULT_OCI_INDEX_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const DEFAULT_OCI_SINGLE_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciSurface {
    Ping,
    TagsList { name: String },
    ManifestByTag { name: String, tag: String },
    ManifestByDigest { name: String, digest: String },
    Blob { name: String, digest: String },
}

pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_repo_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 256 {
        return Err("invalid OCI repository name length".into());
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid OCI repository name segment `{seg}`"));
        }
        if !seg.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        }) {
            return Err(format!("invalid characters in OCI repository `{name}`"));
        }
    }
    Ok(())
}

/// Classifies and validates the remainder after `/v2/<route>/` or `/oci/<route>/v2/`.
pub fn parse_oci_path(remainder: &str) -> Result<OciSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(OciSurface::Ping);
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in OCI path".into());
    }

    if let Some(name) = trimmed.strip_suffix("/tags/list") {
        validate_repo_name(name)?;
        return Ok(OciSurface::TagsList {
            name: name.to_owned(),
        });
    }

    if let Some((name, reference)) = trimmed.rsplit_once("/manifests/") {
        validate_repo_name(name)?;
        if reference.is_empty() || reference.contains('/') || reference == "." || reference == ".."
        {
            return Err(format!("invalid OCI manifest reference `{reference}`"));
        }
        if reference.contains(':') {
            if is_valid_sha256_digest(reference) {
                return Ok(OciSurface::ManifestByDigest {
                    name: name.to_owned(),
                    digest: reference.to_owned(),
                });
            }
            return Err(format!("unsupported OCI manifest digest `{reference}`"));
        }
        return Ok(OciSurface::ManifestByTag {
            name: name.to_owned(),
            tag: reference.to_owned(),
        });
    }

    if let Some((name, digest)) = trimmed.rsplit_once("/blobs/") {
        validate_repo_name(name)?;
        if !is_valid_sha256_digest(digest) {
            return Err(format!("unsupported OCI blob digest `{digest}`"));
        }
        return Ok(OciSurface::Blob {
            name: name.to_owned(),
            digest: digest.to_owned(),
        });
    }

    Err(format!("unsupported OCI distribution path `{trimmed}`"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

/// Parses an RFC 6750 / Docker Registry v2 `WWW-Authenticate: Bearer ...` challenge.
pub fn parse_www_authenticate_bearer(header: &str) -> Option<BearerChallenge> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;

    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='

        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // skip opening quote
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let v = &rest[val_start..i];
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            v.to_owned()
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' && bytes[i] != b' ' {
                i += 1;
            }
            rest[val_start..i].trim().to_owned()
        };

        match key.as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }

    let realm = realm.filter(|r| !r.is_empty())?;
    Some(BearerChallenge {
        realm,
        service: service.filter(|s| !s.is_empty()),
        scope: scope.filter(|s| !s.is_empty()),
    })
}

/// Canonicalizes client `Accept` headers for OCI tag manifests into two clean
/// representations (`index` vs `manifest`) to prevent serving a single-arch manifest
/// to an index-capable client (or vice versa).
pub fn canonical_manifest_accept(client_headers: &HeaderMap) -> (&'static str, String) {
    let mut joined = Vec::new();
    for val in client_headers.get_all(http::header::ACCEPT) {
        if let Ok(s) = val.to_str() {
            joined.push(s);
        }
    }
    if joined.is_empty() {
        return ("index", DEFAULT_OCI_INDEX_ACCEPT.to_owned());
    }
    let combined = joined.join(", ");
    let lower = combined.to_ascii_lowercase();
    let has_oci_or_docker =
        lower.contains("application/vnd.oci.") || lower.contains("application/vnd.docker.");
    if !has_oci_or_docker {
        return ("index", DEFAULT_OCI_INDEX_ACCEPT.to_owned());
    }
    let wants_index = lower.contains("image.index.v1") || lower.contains("manifest.list.v2");
    if wants_index {
        ("index", combined)
    } else {
        ("manifest", combined)
    }
}

/// Standard `GET /v2/` ping response.
pub fn oci_v2_ping_response() -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body: Bytes::from_static(b"{}"),
    }
}

#[derive(Debug, Clone)]
struct CachedBearerToken {
    token: String,
    expires_at_secs: i64,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

type MetaFlightRx = watch::Receiver<Option<Result<OciMetaOutcome, String>>>;

#[derive(Debug, Clone)]
struct OciMetaOutcome {
    status: StatusCode,
    content_type: String,
    digest: String,
    etag: Option<String>,
    last_modified: Option<String>,
    body: Bytes,
    cache_status: &'static str,
}

pub struct OciAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, OciRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
    anon_tokens: Mutex<HashMap<String, CachedBearerToken>>,
}

impl OciAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, OciRouteConfig>,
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
            in_flight_meta: Mutex::new(HashMap::new()),
            anon_tokens: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&OciRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn registry_host_prefix(&self, route_id: &str) -> String {
        let stripped = self
            .public_base_url
            .strip_prefix("https://")
            .or_else(|| self.public_base_url.strip_prefix("http://"))
            .unwrap_or(&self.public_base_url);
        format!("{stripped}/{route_id}")
    }

    fn client_for(&self, route: &OciRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/v2/<route_id>/<remainder>` and `/oci/<route_id>/v2/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return oci_error(
                StatusCode::FORBIDDEN,
                "DENIED",
                "write operations are forbidden on read-only OCI registry routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return oci_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown OCI route");
        };

        let surface = match parse_oci_path(remainder) {
            Ok(s) => s,
            Err(msg) => return oci_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", &msg),
        };

        let is_head = *method == Method::HEAD;

        if matches!(surface, OciSurface::Ping) {
            let mut resp = oci_v2_ping_response();
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let is_private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private {
            let upstream_path = match query {
                Some(q) if !q.is_empty() => format!("v2/{remainder}?{q}"),
                _ => format!("v2/{remainder}"),
            };
            let mut resp = self
                .private_pass_through(route, &upstream_path, client_headers)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            OciSurface::Ping => unreachable!(),
            OciSurface::TagsList { name } => {
                self.metrics
                    .oci_manifest_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_tags_list(route_id, route, &name, query, client_headers)
                    .await
            }
            OciSurface::ManifestByTag { name, tag } => {
                self.metrics
                    .oci_manifest_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_tag_manifest(route_id, route, &name, &tag, client_headers)
                    .await
            }
            OciSurface::ManifestByDigest { name, digest } => {
                self.metrics
                    .oci_manifest_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_digest_manifest(route_id, route, &name, &digest, client_headers)
                    .await
            }
            OciSurface::Blob { name, digest } => {
                self.metrics
                    .oci_blob_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_blob(route_id, route, &name, &digest, client_headers)
                    .await
            }
        };

        if is_head {
            if !resp.headers.contains_key(http::header::CONTENT_LENGTH)
                && !resp.body.is_empty()
                && let Ok(v) = HeaderValue::from_str(&resp.body.len().to_string())
            {
                resp.headers.insert(http::header::CONTENT_LENGTH, v);
            }
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for an OCI tag reference (`homebrew/core/jq:1.7.1`).
    pub async fn force_refresh_manifest(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown OCI route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/');
        let Some((name, tag)) = trimmed.rsplit_once(':') else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("expected `<repo>:<tag>` (e.g. `homebrew/core/jq:1.7.1`)".into()),
            };
        };
        if validate_repo_name(name).is_err() || tag.is_empty() || tag.contains('/') {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid OCI `<repo>:<tag>` reference".into()),
            };
        }

        match self
            .fetch_or_revalidate_tag_manifest(
                route_id,
                route,
                name,
                tag,
                "index",
                DEFAULT_OCI_INDEX_ACCEPT,
                true,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let outcome = if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                };
                ResourceRefreshResult {
                    resource: format!("{name}:{tag}"),
                    outcome,
                    detail: Some(format!("manifest={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: format!("{name}:{tag}"),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: format!("{name}:{tag}"),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_tags_list(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        query: Option<&str>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let resource_id = match query {
            Some(q) if !q.is_empty() => format!("{name}?{q}"),
            _ => name.to_owned(),
        };
        let key = oci_cache_key(route_id, "tags", &resource_id, "json");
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
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, None, "direct-hit");
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_oci_response(
                    "application/json",
                    None,
                    etag,
                    entry.validator.last_modified.as_deref(),
                    opened.body,
                    "direct-hit",
                );
            }
        }

        let upstream_path = match query {
            Some(q) if !q.is_empty() => format!("v2/{name}/tags/list?{q}"),
            _ => format!("v2/{name}/tags/list"),
        };
        let resp = match self
            .send_oci_get(route_id, route, &upstream_path, &HeaderMap::new())
            .await
        {
            Ok(r) => r,
            Err(msg) => return oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return oci_error(
                    StatusCode::BAD_GATEWAY,
                    "UNAVAILABLE",
                    &format!("failed reading OCI tags list: {e}"),
                );
            }
        };
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        if !status.is_success() {
            return oci_error(
                status,
                "NAME_UNKNOWN",
                &format!("OCI upstream returned HTTP {}", status.as_u16()),
            );
        }
        if serde_json::from_slice::<serde_json::Value>(&raw).is_err() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return oci_error(
                StatusCode::BAD_GATEWAY,
                "UNAVAILABLE",
                "OCI tags/list response is not valid JSON",
            );
        }

        let digest_hex = sha256_hex(&raw);
        let mut validator = extract_validator_summary(&resp_headers);
        if validator.etag.is_none() {
            validator.etag = Some(format!("\"sha256-{}\"", &digest_hex[..16]));
        }
        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                sha256_hex: digest_hex,
                content_length: raw.len() as u64,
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

        build_oci_response(
            "application/json",
            None,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            raw,
            cache_status,
        )
    }

    async fn handle_tag_manifest(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        tag: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let (rep, upstream_accept) = canonical_manifest_accept(client_headers);
        let resource_id = format!("{name}:{tag}");
        let key = oci_cache_key(route_id, "manifest-tag", &resource_id, rep);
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
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, None, "direct-hit");
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_owned();
                let digest = format!("sha256:{}", opened.meta.sha256_hex);
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_oci_response(
                    &ct,
                    Some(&digest),
                    etag,
                    entry.validator.last_modified.as_deref(),
                    opened.body,
                    "direct-hit",
                );
            }
        }

        match self
            .fetch_or_revalidate_tag_manifest(
                route_id,
                route,
                name,
                tag,
                rep,
                &upstream_accept,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(
                        out.etag.as_deref(),
                        Some(&out.digest),
                        out.cache_status,
                    );
                }
                build_oci_response(
                    &out.content_type,
                    Some(&out.digest),
                    out.etag.as_deref(),
                    out.last_modified.as_deref(),
                    out.body,
                    out.cache_status,
                )
            }
            Ok(out) => oci_error(
                out.status,
                "MANIFEST_UNKNOWN",
                &format!("OCI upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_tag_manifest(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        tag: &str,
        rep: &str,
        upstream_accept: &str,
        force_revalidate: bool,
    ) -> Result<OciMetaOutcome, String> {
        let flight_key = format!("{route_id}:{name}:{tag}:{rep}");
        let (tx, existing_rx) = {
            let mut map = self.in_flight_meta.lock().await;
            if let Some(rx) = map.get(&flight_key) {
                (None, Some(rx.clone()))
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(flight_key.clone(), rx);
                (Some(tx), None)
            }
        };

        if let Some(mut rx) = existing_rx {
            loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Err("OCI manifest singleflight leader dropped".into());
                }
            }
        }

        let result = self
            .fetch_tag_manifest_leader(
                route_id,
                route,
                name,
                tag,
                rep,
                upstream_accept,
                force_revalidate,
            )
            .await;

        {
            let mut map = self.in_flight_meta.lock().await;
            map.remove(&flight_key);
        }
        if let Some(tx) = tx {
            let _ = tx.send(Some(result.clone()));
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_tag_manifest_leader(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        tag: &str,
        rep: &str,
        upstream_accept: &str,
        force_revalidate: bool,
    ) -> Result<OciMetaOutcome, String> {
        let resource_id = format!("{name}:{tag}");
        let key = oci_cache_key(route_id, "manifest-tag", &resource_id, rep);
        let now = self.clock.now_secs();
        let existing = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => {
                if !force_revalidate
                    && can_reuse_without_revalidation(
                        &entry,
                        route.revalidate_after_secs,
                        &HeaderMap::new(),
                        now,
                    )
                    && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
                {
                    let ct = find_header(&opened.meta.headers, "content-type")
                        .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                        .to_owned();
                    let digest = format!("sha256:{}", opened.meta.sha256_hex);
                    self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                    return Ok(OciMetaOutcome {
                        status: StatusCode::OK,
                        content_type: ct,
                        digest,
                        etag: entry.validator.etag.clone(),
                        last_modified: entry.validator.last_modified.clone(),
                        body: opened.body,
                        cache_status: "direct-hit",
                    });
                }
                Some(entry)
            }
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let mut req_headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(upstream_accept) {
            req_headers.insert(http::header::ACCEPT, v);
        }
        if let Some(ref entry) = existing
            && let Some(ref etag) = entry.validator.etag
            && let Ok(v) = HeaderValue::from_str(etag)
        {
            req_headers.insert(http::header::IF_NONE_MATCH, v);
        }

        let upstream_path = format!("v2/{name}/manifests/{tag}");
        let resp = self
            .send_oci_get(route_id, route, &upstream_path, &req_headers)
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(entry) = existing
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
        {
            let refreshed = merge_revalidated_validator(&entry.validator, &resp_headers);
            let _ = self
                .cache
                .revise_revalidated(&key, &entry, refreshed.clone())
                .await;
            let ct = find_header(&opened.meta.headers, "content-type")
                .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                .to_owned();
            let digest = format!("sha256:{}", opened.meta.sha256_hex);
            self.metrics
                .revalidated_hits
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
            return Ok(OciMetaOutcome {
                status: StatusCode::OK,
                content_type: ct,
                digest,
                etag: refreshed.etag,
                last_modified: refreshed.last_modified,
                body: opened.body,
                cache_status: "revalidated-hit",
            });
        }

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading OCI tag manifest: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        if !status.is_success() {
            return Ok(OciMetaOutcome {
                status,
                content_type: "application/json".into(),
                digest: String::new(),
                etag: None,
                last_modified: None,
                body: raw,
                cache_status: "upstream-error",
            });
        }

        if (raw.len() as u64) > route.max_manifest_bytes {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "OCI manifest exceeded max_manifest_bytes ({})",
                route.max_manifest_bytes
            ));
        }

        if serde_json::from_slice::<serde_json::Value>(&raw).is_err() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("OCI manifest is not valid JSON".into());
        }

        let actual_sha256 = sha256_hex(&raw);
        let actual_digest = format!("sha256:{actual_sha256}");

        // If upstream declared Docker-Content-Digest, enforce exact SHA-256 match!
        if let Some(declared) = resp_headers
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            && declared.starts_with("sha256:")
            && !declared.eq_ignore_ascii_case(&actual_digest)
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "OCI tag manifest digest mismatch: header={declared}, actual={actual_digest}"
            ));
        }

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/vnd.oci.image.manifest.v1+json")
            .to_owned();
        let mut validator = extract_validator_summary(&resp_headers);
        if validator.etag.is_none() {
            validator.etag = Some(format!("\"{actual_digest}\""));
        }

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), ct.clone())],
                sha256_hex: actual_sha256,
                content_length: raw.len() as u64,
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

        Ok(OciMetaOutcome {
            status: StatusCode::OK,
            content_type: ct,
            digest: actual_digest,
            etag: validator.etag,
            last_modified: validator.last_modified,
            body: raw,
            cache_status,
        })
    }

    async fn handle_digest_manifest(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        digest: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let resource_id = format!("{name}@{digest}");
        let key = oci_cache_key(route_id, "manifest-digest", &resource_id, "raw");

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let etag = entry.validator.etag.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, Some(digest), "direct-hit");
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_oci_response(
                    &ct,
                    Some(digest),
                    etag,
                    entry.validator.last_modified.as_deref(),
                    opened.body,
                    "direct-hit",
                );
            }
        }

        let (_, upstream_accept) = canonical_manifest_accept(client_headers);
        let mut req_headers = HeaderMap::new();
        let accept_val = if upstream_accept.is_empty() {
            DEFAULT_OCI_SINGLE_ACCEPT
        } else {
            upstream_accept.as_str()
        };
        if let Ok(v) = HeaderValue::from_str(accept_val) {
            req_headers.insert(http::header::ACCEPT, v);
        }

        let upstream_path = format!("v2/{name}/manifests/{digest}");
        let resp = match self
            .send_oci_get(route_id, route, &upstream_path, &req_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return oci_error(
                    StatusCode::BAD_GATEWAY,
                    "UNAVAILABLE",
                    &format!("failed reading OCI digest manifest: {e}"),
                );
            }
        };
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        if !status.is_success() {
            return oci_error(
                status,
                "MANIFEST_UNKNOWN",
                &format!("OCI upstream returned HTTP {}", status.as_u16()),
            );
        }
        if (raw.len() as u64) > route.max_manifest_bytes {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return oci_error(
                StatusCode::BAD_GATEWAY,
                "DIGEST_INVALID",
                "OCI manifest exceeded max_manifest_bytes",
            );
        }

        let actual_sha256 = sha256_hex(&raw);
        let expected_hex = digest.strip_prefix("sha256:").unwrap_or("");
        if actual_sha256 != expected_hex {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return oci_error(
                StatusCode::BAD_GATEWAY,
                "DIGEST_INVALID",
                "OCI digest manifest failed SHA-256 verification",
            );
        }

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/vnd.oci.image.manifest.v1+json")
            .to_owned();
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = Some(format!("\"{digest}\""));
        validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), ct.clone())],
                sha256_hex: actual_sha256,
                content_length: raw.len() as u64,
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &raw,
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

        build_oci_response(
            &ct,
            Some(digest),
            etag.as_deref(),
            validator.last_modified.as_deref(),
            raw,
            cache_status,
        )
    }

    async fn handle_blob(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        name: &str,
        digest: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let resource_id = format!("{name}@{digest}");
        let key = oci_cache_key(route_id, "blob", &resource_id, "raw");
        let expected_hex = digest.strip_prefix("sha256:").unwrap_or("");

        // Fast path: already verified & published in shared RustFS cache.
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let etag = entry.validator.etag.as_deref();
            let last_mod = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                return build_not_modified(etag, Some(digest), "direct-hit");
            }
            if let Some((mut range_resp, served)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                "application/octet-stream",
                etag,
                last_mod,
                "direct-hit",
            )
            .await
            {
                attach_oci_headers(&mut range_resp.headers, Some(digest));
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(served, Ordering::Relaxed);
                return range_resp;
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/octet-stream")
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_oci_blob_response(
                    &ct,
                    digest,
                    etag,
                    last_mod,
                    opened.body,
                    "direct-hit",
                );
            }
        }

        let upstream_path = format!("v2/{name}/blobs/{digest}");
        let resp = match self
            .send_oci_get(route_id, route, &upstream_path, &HeaderMap::new())
            .await
        {
            Ok(r) => r,
            Err(msg) => return oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if !status.is_success() {
            return oci_error(
                status,
                "BLOB_UNKNOWN",
                &format!("OCI blob upstream returned HTTP {}", status.as_u16()),
            );
        }

        let declared_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();

        let mut spool_writer = match self.spool.begin(declared_len) {
            Ok(w) => w,
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return oci_error(
                            StatusCode::BAD_GATEWAY,
                            "UNAVAILABLE",
                            &format!("oversize OCI blob stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if sha256_hex(&body) != expected_hex {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return oci_error(
                        StatusCode::BAD_GATEWAY,
                        "DIGEST_INVALID",
                        "oversize OCI blob failed SHA-256 digest verification",
                    );
                }
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                return build_oci_blob_response(
                    &ct,
                    digest,
                    None,
                    None,
                    body,
                    "oversize-pass-through",
                );
            }
            Err(e) => {
                return oci_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "UNAVAILABLE",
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
                    return oci_error(
                        StatusCode::BAD_GATEWAY,
                        "UNAVAILABLE",
                        &format!("upstream OCI blob stream failed: {e}"),
                    );
                }
            };
            if let Some(chunk) = frame.data_ref() {
                if let Err(
                    SpoolError::ObjectTooLarge { .. }
                    | SpoolError::ConcurrentBudgetExhausted { .. },
                ) = spool_writer.write_chunk(chunk)
                {
                    return oci_error(
                        StatusCode::BAD_GATEWAY,
                        "UNAVAILABLE",
                        "upstream OCI blob exceeded single-object limit mid-stream",
                    );
                }
                raw_bytes.extend_from_slice(chunk);
            }
        }

        let staged = match spool_writer.finish() {
            Ok(s) => s,
            Err(e) => {
                return oci_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "UNAVAILABLE",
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

        if actual_sha256 != expected_hex {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return oci_error(
                StatusCode::BAD_GATEWAY,
                "DIGEST_INVALID",
                "OCI blob failed SHA-256 digest verification",
            );
        }

        let body = Bytes::from(raw_bytes);
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = Some(format!("\"{digest}\""));
        validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), ct.clone())],
                sha256_hex: actual_sha256,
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
            && let Some((mut range_resp, _)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                &ct,
                etag.as_deref(),
                validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            attach_oci_headers(&mut range_resp.headers, Some(digest));
            return range_resp;
        }

        build_oci_blob_response(
            &ct,
            digest,
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn send_oci_get(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        upstream_path: &str,
        extra_headers: &HeaderMap,
    ) -> Result<aioduct::Response, String> {
        let initial_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            upstream_path.trim_start_matches('/')
        );
        let policy = build_oci_policy(route)?;

        // Attempt 1: send without Bearer (or with whatever extra_headers were provided).
        let resp = self
            .send_registry_get(route, &initial_url, &policy, extra_headers)
            .await?;

        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        // Handle standard public OCI anonymous Bearer token challenge.
        let Some(www_auth) = resp
            .headers()
            .get(http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return Ok(resp);
        };

        let Some(challenge) = parse_www_authenticate_bearer(&www_auth) else {
            return Ok(resp);
        };

        let bearer_token = self
            .exchange_anonymous_token(route_id, route, &challenge)
            .await?;
        let mut retry_headers = extra_headers.clone();
        let auth_val = HeaderValue::from_str(&format!("Bearer {bearer_token}"))
            .map_err(|e| format!("invalid bearer token header: {e}"))?;
        retry_headers.insert(http::header::AUTHORIZATION, auth_val);

        self.send_registry_get(route, &initial_url, &policy, &retry_headers)
            .await
    }

    async fn exchange_anonymous_token(
        &self,
        route_id: &str,
        route: &OciRouteConfig,
        challenge: &BearerChallenge,
    ) -> Result<String, String> {
        let cache_key = format!(
            "{route_id}:{}:{}:{}",
            challenge.realm,
            challenge.service.as_deref().unwrap_or(""),
            challenge.scope.as_deref().unwrap_or("")
        );
        let now = self.clock.now_secs();
        {
            let guard = self.anon_tokens.lock().await;
            if let Some(tok) = guard.get(&cache_key)
                && now < tok.expires_at_secs
            {
                return Ok(tok.token.clone());
            }
        }

        let mut token_url = Url::parse(&challenge.realm)
            .map_err(|e| format!("invalid OCI Bearer realm URL: {e}"))?;
        {
            let mut pairs = token_url.query_pairs_mut();
            if let Some(ref svc) = challenge.service {
                pairs.append_pair("service", svc);
            }
            if let Some(ref scope) = challenge.scope {
                pairs.append_pair("scope", scope);
            }
        }

        let auth_policy = build_oci_auth_policy(route)?;
        let target = ApprovedTarget::approve(token_url.as_str(), &auth_policy)
            .await
            .map_err(|e| format!("OCI auth realm rejected: {e}"))?;

        let resp = self
            .client_for(route)
            .get(target.url.as_str())
            .map_err(|e| format!("OCI token request build failed: {e}"))?
            .force_addr(target.peer_addr)
            .header(
                http::header::USER_AGENT,
                HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
            )
            .send()
            .await
            .map_err(|e| format!("OCI anonymous token exchange failed: {e}"))?;
        tracing::debug!(
            surface = "oci_token",
            status = resp.status().as_u16(),
            "origin response"
        );

        if !resp.status().is_success() {
            return Err(format!(
                "OCI token endpoint returned HTTP {}",
                resp.status().as_u16()
            ));
        }

        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading OCI token response: {e}"))?;
        let parsed: TokenEndpointResponse = serde_json::from_slice(&body)
            .map_err(|e| format!("invalid OCI token JSON response: {e}"))?;
        let token = parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "OCI token response missing token/access_token".to_owned())?;

        let ttl = parsed
            .expires_in
            .unwrap_or(60)
            .saturating_sub(15)
            .clamp(15, 240) as i64;
        let mut guard = self.anon_tokens.lock().await;
        if guard.len() > 512 {
            guard.clear();
        }
        guard.insert(
            cache_key,
            CachedBearerToken {
                token: token.clone(),
                expires_at_secs: now.saturating_add(ttl),
            },
        );
        Ok(token)
    }

    async fn private_pass_through(
        &self,
        route: &OciRouteConfig,
        upstream_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            upstream_path.trim_start_matches('/')
        );
        let policy = match build_oci_policy(route) {
            Ok(p) => p,
            Err(msg) => return oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        };
        let mut req_headers = HeaderMap::new();
        for name in [
            http::header::AUTHORIZATION,
            http::header::COOKIE,
            http::header::ACCEPT,
            http::header::RANGE,
        ] {
            if let Some(val) = client_headers.get(&name) {
                req_headers.insert(name, val.clone());
            }
        }

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "OCI",
        )
        .await
        {
            Ok(r) => r,
            Err(msg) => return oci_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);

        let mut headers = HeaderMap::new();
        for name in [
            http::header::CONTENT_TYPE,
            http::header::WWW_AUTHENTICATE,
            HeaderName::from_static("docker-content-digest"),
        ] {
            if let Some(val) = resp_headers.get(&name) {
                headers.insert(name, val.clone());
            }
        }
        headers.insert(
            HeaderName::from_static("docker-distribution-api-version"),
            HeaderValue::from_static("registry/2.0"),
        );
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

    async fn send_registry_get(
        &self,
        route: &OciRouteConfig,
        initial_url: &str,
        policy: &TargetPolicy,
        extra_headers: &HeaderMap,
    ) -> Result<aioduct::Response, String> {
        send_read_following_redirects(
            self.client_for(route),
            &Method::GET,
            initial_url,
            policy,
            extra_headers,
            MAX_REDIRECT_HOPS,
            RedirectMode::Negotiated,
            "OCI",
        )
        .await
    }
}

fn oci_cache_key(
    route_id: &str,
    surface: &str,
    resource_id: &str,
    representation: &str,
) -> CacheKey {
    CacheKey {
        contract_version: if surface == "manifest-tag" { 2 } else { 1 },
        ecosystem: Ecosystem::Oci.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: resource_id.to_owned(),
        representation: representation.to_owned(),
    }
}

fn build_oci_policy(route: &OciRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn build_oci_auth_policy(route: &OciRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_auth_hosts,
        route.allow_private_upstream,
    )
}

fn attach_oci_headers(headers: &mut HeaderMap, digest: Option<&str>) {
    headers.insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    if let Some(dig) = digest
        && let Ok(v) = HeaderValue::from_str(dig)
    {
        headers.insert(HeaderName::from_static("docker-content-digest"), v);
    }
}

fn oci_error(status: StatusCode, code: &str, message: &str) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    let body = serde_json::json!({
        "errors": [{
            "code": code,
            "message": message,
        }]
    })
    .to_string();
    ProxyHttpResponse {
        status,
        headers,
        body: Bytes::from(body),
    }
}

fn build_not_modified(
    etag: Option<&str>,
    digest: Option<&str>,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    attach_oci_headers(&mut headers, digest);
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
        status: StatusCode::NOT_MODIFIED,
        headers,
        body: Bytes::new(),
    }
}

fn build_oci_response(
    content_type: &str,
    digest: Option<&str>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    attach_oci_headers(&mut headers, digest);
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
        status: StatusCode::OK,
        headers,
        body,
    }
}

fn build_oci_blob_response(
    content_type: &str,
    digest: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut resp = build_oci_response(
        content_type,
        Some(digest),
        etag,
        last_modified,
        body,
        cache_status,
    );
    resp.headers.insert(
        http::header::ACCEPT_RANGES,
        HeaderValue::from_static("bytes"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_oci_paths_and_rejects_traversal_or_bad_digests() {
        assert_eq!(parse_oci_path("").unwrap(), OciSurface::Ping);
        assert_eq!(
            parse_oci_path("homebrew/core/jq/tags/list").unwrap(),
            OciSurface::TagsList {
                name: "homebrew/core/jq".into()
            }
        );
        assert_eq!(
            parse_oci_path("homebrew/core/jq/manifests/1.7.1").unwrap(),
            OciSurface::ManifestByTag {
                name: "homebrew/core/jq".into(),
                tag: "1.7.1".into()
            }
        );
        let d = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            parse_oci_path(&format!("homebrew/core/jq/manifests/{d}")).unwrap(),
            OciSurface::ManifestByDigest {
                name: "homebrew/core/jq".into(),
                digest: d.clone(),
            }
        );
        assert_eq!(
            parse_oci_path(&format!("homebrew/core/jq/blobs/{d}")).unwrap(),
            OciSurface::Blob {
                name: "homebrew/core/jq".into(),
                digest: d,
            }
        );

        assert!(parse_oci_path("homebrew/../etc/manifests/latest").is_err());
        assert!(parse_oci_path("homebrew/core/jq/blobs/sha256:short").is_err());
        assert!(parse_oci_path("homebrew/core/jq/blobs/uploads/").is_err());
        assert!(parse_oci_path("UPPERCASE/repo/manifests/latest").is_err());
    }

    #[test]
    fn parses_www_authenticate_bearer_challenges() {
        let ghcr = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:homebrew/core/jq:pull""#;
        let parsed = parse_www_authenticate_bearer(ghcr).unwrap();
        assert_eq!(parsed.realm, "https://ghcr.io/token");
        assert_eq!(parsed.service.as_deref(), Some("ghcr.io"));
        assert_eq!(
            parsed.scope.as_deref(),
            Some("repository:homebrew/core/jq:pull")
        );

        let quay = r#"Bearer realm="https://quay.io/v2/auth",service="quay.io""#;
        let parsed_q = parse_www_authenticate_bearer(quay).unwrap();
        assert_eq!(parsed_q.realm, "https://quay.io/v2/auth");
        assert_eq!(parsed_q.service.as_deref(), Some("quay.io"));
        assert_eq!(parsed_q.scope, None);

        assert!(parse_www_authenticate_bearer("Basic realm=\"x\"").is_none());
    }

    #[test]
    fn canonicalizes_oci_manifest_accept_headers() {
        let empty = HeaderMap::new();
        assert_eq!(canonical_manifest_accept(&empty).0, "index");

        let mut idx = HeaderMap::new();
        idx.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
        );
        assert_eq!(canonical_manifest_accept(&idx).0, "index");

        let mut single = HeaderMap::new();
        single.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
        );
        assert_eq!(canonical_manifest_accept(&single).0, "manifest");
    }
}
