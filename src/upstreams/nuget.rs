//! NuGet v3 API protocol adapter (`/nuget/<route>/...`).
//!
//! Supports official `https://api.nuget.org/v3/index.json`, Azure Artifacts, GitHub Packages
//! NuGet feeds, and self-hosted NuGet v3 servers:
//! - `/v3/index.json` (or `/index.json`): caches raw upstream Service Index JSON with
//!   singleflight coalescing and conditional `304` revalidation, rewriting
//!   `PackageBaseAddress/3.0.0` -> `<public_base_url>/nuget/<route>/flatcontainer/` and
//!   `RegistrationsBaseUrl*` -> `<public_base_url>/nuget/<route>/registration/`.
//! - `/flatcontainer/<id>/index.json`: mutable package version list JSON.
//! - `/flatcontainer/<id>/<ver>/<id>.<ver>.nupkg`: immutable `.nupkg` archive verified via
//!   `SpoolManager` against ZIP magic (`PK\x03\x04`), `x-ms-meta-SHA512` (SHA-512 base64) when
//!   present, and `Content-MD5` (RFC 1321 MD5 base64) when present, with RFC 9110 `Range` support.
//! - `/flatcontainer/<id>/<ver>/<id>.nuspec`: immutable `.nuspec` XML verified against `Content-MD5`
//!   when present.
//! - `/registration/<id>/<file>.json`: Registration metadata pages/leaves fetched from the upstream
//!   `RegistrationsBaseUrl` discovered via Service Index, transparently gunzipped, with
//!   `packageContent` and `@id` URLs rewritten to this proxy.
//! - Strict read-only enforcement (`POST`/`PUT`/`DELETE`/`PATCH` -> `403`) and strict
//!   `private-pass-through` for `Authorization`/`Cookie`/`X-NuGet-ApiKey`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use base64::Engine as _;
use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha512};
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::NuGetRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header, maybe_gunzip,
    merge_revalidated_validator, send_get_following_redirects, sha256_hex, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::md5_util::md5_digest;

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_NUSPEC_BYTES: usize = 4 * 1024 * 1024;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NuGetSurface {
    ServiceIndex,
    FlatVersions {
        id: String,
    },
    FlatNupkg {
        id: String,
        version: String,
        filename: String,
    },
    FlatNuspec {
        id: String,
        version: String,
        filename: String,
    },
    Registration {
        rel_path: String,
    },
}

fn is_safe_nuget_segment(seg: &str) -> bool {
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

/// Classifies and validates a `/nuget/<route>/<remainder>` relative path.
pub fn parse_nuget_path(remainder: &str) -> Result<NuGetSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty NuGet path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in NuGet path".into());
    }

    if trimmed == "v3/index.json" || trimmed == "index.json" {
        return Ok(NuGetSurface::ServiceIndex);
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|s| !is_safe_nuget_segment(s)) {
        return Err(format!("invalid NuGet path segment in `{trimmed}`"));
    }

    match segments.as_slice() {
        ["flatcontainer", id, "index.json"] => Ok(NuGetSurface::FlatVersions {
            id: id.to_ascii_lowercase(),
        }),
        ["flatcontainer", id, ver, filename]
            if filename.to_ascii_lowercase().ends_with(".nupkg") =>
        {
            Ok(NuGetSurface::FlatNupkg {
                id: id.to_ascii_lowercase(),
                version: ver.to_ascii_lowercase(),
                filename: filename.to_ascii_lowercase(),
            })
        }
        ["flatcontainer", id, ver, filename]
            if filename.to_ascii_lowercase().ends_with(".nuspec") =>
        {
            Ok(NuGetSurface::FlatNuspec {
                id: id.to_ascii_lowercase(),
                version: ver.to_ascii_lowercase(),
                filename: filename.to_ascii_lowercase(),
            })
        }
        ["registration", rest @ ..]
            if !rest.is_empty() && rest.last().unwrap().ends_with(".json") =>
        {
            let rel = rest
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join("/");
            Ok(NuGetSurface::Registration { rel_path: rel })
        }
        _ => Err(format!("unsupported NuGet v3 surface `{trimmed}`")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NuGetUpstreamEndpoints {
    pub package_base_address: String,
    pub registration_base_url: Option<String>,
}

/// Extracts `PackageBaseAddress/3.0.0` and preferred `RegistrationsBaseUrl` from an upstream
/// NuGet v3 `index.json`.
pub fn parse_nuget_service_index(
    raw: &[u8],
    max_bytes: usize,
) -> Result<NuGetUpstreamEndpoints, String> {
    if raw.len() > max_bytes {
        return Err(format!(
            "NuGet Service Index exceeded {} byte cap",
            max_bytes
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| format!("invalid NuGet service index JSON: {e}"))?;
    let resources = val
        .get("resources")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "NuGet service index missing `resources` array".to_owned())?;

    let mut package_base = None;
    let mut reg_best: Option<(u8, String)> = None;

    for res in resources {
        let Some(id) = res.get("@id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(ty) = res.get("@type").and_then(|v| v.as_str()) else {
            continue;
        };
        if ty.starts_with("PackageBaseAddress") && package_base.is_none() {
            package_base = Some(id.to_owned());
        }
        let reg_rank = match ty {
            "RegistrationsBaseUrl/3.6.0" => Some(4),
            "RegistrationsBaseUrl/3.4.0" => Some(3),
            "RegistrationsBaseUrl/3.0.0-rc" => Some(2),
            "RegistrationsBaseUrl" => Some(1),
            _ if ty.starts_with("RegistrationsBaseUrl") => Some(1),
            _ => None,
        };
        if let Some(rank) = reg_rank
            && reg_best.as_ref().is_none_or(|(best, _)| rank > *best)
        {
            reg_best = Some((rank, id.to_owned()));
        }
    }

    let package_base_address = package_base
        .ok_or_else(|| "NuGet service index missing PackageBaseAddress/3.0.0".to_owned())?;
    Ok(NuGetUpstreamEndpoints {
        package_base_address,
        registration_base_url: reg_best.map(|(_, url)| url),
    })
}

/// Rewrites `PackageBaseAddress*` and `RegistrationsBaseUrl*` entries in a NuGet v3 Service Index
/// to point through this proxy.
pub fn rewrite_nuget_service_index(
    raw: &[u8],
    public_base_url: &str,
    route_id: &str,
    max_bytes: usize,
) -> Result<Bytes, String> {
    if raw.len() > max_bytes {
        return Err(format!(
            "NuGet Service Index exceeded {} byte cap",
            max_bytes
        ));
    }
    let mut val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| format!("invalid NuGet service index JSON: {e}"))?;
    let base = public_base_url.trim_end_matches('/');
    let flat_url = format!("{base}/nuget/{route_id}/flatcontainer/");
    let reg_url = format!("{base}/nuget/{route_id}/registration/");

    if let Some(resources) = val.get_mut("resources").and_then(|v| v.as_array_mut()) {
        for res in resources {
            let Some(obj) = res.as_object_mut() else {
                continue;
            };
            let Some(ty) = obj.get("@type").and_then(|v| v.as_str()).map(str::to_owned) else {
                continue;
            };
            if ty.starts_with("PackageBaseAddress") {
                obj.insert(
                    "@id".to_owned(),
                    serde_json::Value::String(flat_url.clone()),
                );
            } else if ty.starts_with("RegistrationsBaseUrl") {
                obj.insert("@id".to_owned(), serde_json::Value::String(reg_url.clone()));
            }
        }
    }

    let bytes = serde_json::to_vec(&val)
        .map_err(|e| format!("failed serializing rewritten NuGet service index: {e}"))?;
    Ok(Bytes::from(bytes))
}

/// Rewrites upstream `PackageBaseAddress` and `RegistrationsBaseUrl` prefixes inside NuGet
/// Registration JSON responses so NuGet clients download `.nupkg` & sub-pages through this proxy.
pub fn rewrite_nuget_registration_json(
    raw: &[u8],
    upstream_pkg_base: &str,
    upstream_reg_base: &str,
    public_base_url: &str,
    route_id: &str,
) -> Result<Bytes, String> {
    let mut val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid NuGet registration JSON: {e}"))?;
    let base = public_base_url.trim_end_matches('/');
    let proxy_flat = format!("{base}/nuget/{route_id}/flatcontainer/");
    let proxy_reg = format!("{base}/nuget/{route_id}/registration/");
    let up_flat = format!("{}/", upstream_pkg_base.trim_end_matches('/'));
    let up_reg = format!("{}/", upstream_reg_base.trim_end_matches('/'));

    // A registration endpoint can be a subdirectory of the package base (or vice versa).
    let mut prefixes = [(up_flat, proxy_flat), (up_reg, proxy_reg)];
    prefixes.sort_by_key(|(up, _)| std::cmp::Reverse(up.len()));
    fn rewrite_value(v: &mut serde_json::Value, prefixes: &[(String, String)]) {
        match v {
            serde_json::Value::String(s) => {
                for (up, proxy) in prefixes {
                    if let Some(rest) = s.strip_prefix(up) {
                        *s = format!("{proxy}{rest}");
                        break;
                    }
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    rewrite_value(item, prefixes);
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values_mut() {
                    rewrite_value(val, prefixes);
                }
            }
            _ => {}
        }
    }
    rewrite_value(&mut val, &prefixes);
    let bytes = serde_json::to_vec(&val)
        .map_err(|e| format!("failed serializing rewritten NuGet registration JSON: {e}"))?;
    Ok(Bytes::from(bytes))
}

/// Verifies `.nupkg` ZIP magic and any `x-ms-meta-SHA512` / `Content-MD5` integrity headers.
pub fn verify_nuget_package_bytes(
    body: &[u8],
    headers: &HeaderMap,
    require_zip_magic: bool,
) -> Result<(), String> {
    if require_zip_magic && !body.starts_with(ZIP_MAGIC) {
        return Err("NuGet .nupkg missing ZIP magic header (PK\\x03\\x04)".into());
    }
    if let Some(expected_sha512_b64) = headers
        .get("x-ms-meta-sha512")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let actual_sha512 = Sha512::digest(body);
        let actual_b64 = base64::engine::general_purpose::STANDARD.encode(actual_sha512);
        if actual_b64 != expected_sha512_b64 {
            return Err(format!(
                "NuGet x-ms-meta-SHA512 mismatch (expected {expected_sha512_b64}, got {actual_b64})"
            ));
        }
    }
    if let Some(expected_md5_b64) = headers
        .get("content-md5")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let actual_md5 = md5_digest(body);
        let actual_b64 = base64::engine::general_purpose::STANDARD.encode(actual_md5);
        if actual_b64 != expected_md5_b64 {
            return Err(format!(
                "NuGet Content-MD5 mismatch (expected {expected_md5_b64}, got {actual_b64})"
            ));
        }
    }
    Ok(())
}

type MetaFlightRx = watch::Receiver<Option<Result<MetaFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct MetaFetchOutcome {
    status: StatusCode,
    content_type: String,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct NuGetAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, NuGetRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
}

impl NuGetAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, NuGetRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public NuGet client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private NuGet client: {e}"))?;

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
            in_flight_meta: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&NuGetRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn service_index_proxy_url(&self, route_id: &str) -> String {
        format!(
            "{}/nuget/{route_id}/v3/index.json",
            self.public_base_url.trim_end_matches('/')
        )
    }

    fn client_for(&self, route: &NuGetRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn policy_for(&self, route: &NuGetRouteConfig) -> Result<TargetPolicy, String> {
        build_target_policy(
            &route.service_index_url,
            &route.allowed_resource_hosts,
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
                &format!("unknown NuGet route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "NuGet push/write operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
            || client_headers.contains_key("x-nuget-apikey")
        {
            self.metrics
                .nuget_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_nuget_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            NuGetSurface::ServiceIndex => {
                self.metrics
                    .nuget_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_service_index(route_id, route, client_headers)
                    .await
            }
            NuGetSurface::FlatVersions { id } => {
                self.metrics
                    .nuget_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_flat_versions(route_id, route, &id, client_headers)
                    .await
            }
            NuGetSurface::FlatNupkg {
                id,
                version,
                filename,
            } => {
                self.metrics
                    .nuget_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("{id}/{version}/{filename}");
                self.handle_flat_artifact(route_id, route, &rel, true, client_headers)
                    .await
            }
            NuGetSurface::FlatNuspec {
                id,
                version,
                filename,
            } => {
                self.metrics
                    .nuget_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("{id}/{version}/{filename}");
                self.handle_flat_artifact(route_id, route, &rel, false, client_headers)
                    .await
            }
            NuGetSurface::Registration { rel_path } => {
                self.metrics
                    .nuget_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_registration(route_id, route, &rel_path, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for a NuGet package ID (e.g. `newtonsoft.json`) or `index`.
    pub async fn force_refresh_resource(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown NuGet route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/').to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid NuGet resource name".into()),
            };
        }

        if trimmed == "index" || trimmed == "v3/index.json" || trimmed == "index.json" {
            return match self
                .fetch_or_revalidate_json(
                    route_id,
                    route,
                    "service_index",
                    "v3/index.json",
                    &route.service_index_url,
                    true,
                )
                .await
            {
                Ok(out) if out.status.is_success() => ResourceRefreshResult {
                    resource: "v3/index.json".into(),
                    outcome: if out.cache_status == "revalidated-hit" {
                        ResourceRefreshOutcome::Unchanged
                    } else {
                        ResourceRefreshOutcome::Updated
                    },
                    detail: Some(format!("index={}", out.cache_status)),
                },
                Ok(out) => ResourceRefreshResult {
                    resource: "v3/index.json".into(),
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
                },
                Err(e) => ResourceRefreshResult {
                    resource: "v3/index.json".into(),
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(e),
                },
            };
        }

        if !is_safe_nuget_segment(&trimmed) {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid NuGet package ID".into()),
            };
        }

        let endpoints = match self.resolve_upstream_endpoints(route_id, route).await {
            Ok(ep) => ep,
            Err(e) => {
                return ResourceRefreshResult {
                    resource: trimmed,
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(e),
                };
            }
        };

        let rel = format!("{trimmed}/index.json");
        let upstream_url = format!(
            "{}/{rel}",
            endpoints.package_base_address.trim_end_matches('/')
        );
        match self
            .fetch_or_revalidate_json(route_id, route, "flat_versions", &rel, &upstream_url, true)
            .await
        {
            Ok(out) if out.status.is_success() => ResourceRefreshResult {
                resource: trimmed,
                outcome: if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                },
                detail: Some(format!("versions={}", out.cache_status)),
            },
            Ok(out) => ResourceRefreshResult {
                resource: trimmed,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(e) => ResourceRefreshResult {
                resource: trimmed,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(e),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &NuGetRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid NuGet path");
        }
        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let base_origin = route
            .service_index_url
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or(&route.service_index_url);
        let upstream_url = if trimmed == "v3/index.json" || trimmed == "index.json" {
            route.service_index_url.clone()
        } else {
            format!("{}/{trimmed}", base_origin.trim_end_matches('/'))
        };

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
        if let Some(v) = client_headers.get("x-nuget-apikey") {
            forward_hdrs.insert(HeaderName::from_static("x-nuget-apikey"), v.clone());
        }

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &forward_hdrs,
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "NuGet",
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
            .unwrap_or("application/json")
            .to_owned();
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("private NuGet body failed: {e}"),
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

    async fn resolve_upstream_endpoints(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
    ) -> Result<NuGetUpstreamEndpoints, String> {
        let out = self
            .fetch_or_revalidate_json(
                route_id,
                route,
                "service_index",
                "v3/index.json",
                &route.service_index_url,
                false,
            )
            .await?;
        if !out.status.is_success() {
            return Err(format!(
                "NuGet service index returned HTTP {}",
                out.status.as_u16()
            ));
        }
        parse_nuget_service_index(&out.body, route.max_metadata_bytes as usize)
    }

    async fn handle_service_index(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = nuget_cache_key(route_id, "service_index", "v3/index.json");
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
                match rewrite_nuget_service_index(
                    &opened.body,
                    &self.public_base_url,
                    route_id,
                    route.max_metadata_bytes as usize,
                ) {
                    Ok(rewritten) => {
                        self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .cache_served_bytes
                            .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                        return build_simple_response(
                            "application/json",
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
            .fetch_or_revalidate_json(
                route_id,
                route,
                "service_index",
                "v3/index.json",
                &route.service_index_url,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                match rewrite_nuget_service_index(
                    &out.body,
                    &self.public_base_url,
                    route_id,
                    route.max_metadata_bytes as usize,
                ) {
                    Ok(rewritten) => build_simple_response(
                        "application/json",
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
                &format!("NuGet service index returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn handle_flat_versions(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        id: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel = format!("{id}/index.json");
        let key = nuget_cache_key(route_id, "flat_versions", &rel);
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
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/json")
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        let endpoints = match self.resolve_upstream_endpoints(route_id, route).await {
            Ok(ep) => ep,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e),
        };
        let upstream_url = format!(
            "{}/{rel}",
            endpoints.package_base_address.trim_end_matches('/')
        );

        match self
            .fetch_or_revalidate_json(
                route_id,
                route,
                "flat_versions",
                &rel,
                &upstream_url,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                build_simple_response(
                    &out.content_type,
                    out.body,
                    out.etag.as_deref(),
                    out.last_modified.as_deref(),
                    out.cache_status,
                )
            }
            Ok(out) => text_error(
                out.status,
                &format!("NuGet versions index returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn handle_registration(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let endpoints = match self.resolve_upstream_endpoints(route_id, route).await {
            Ok(ep) => ep,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e),
        };
        let Some(ref reg_base) = endpoints.registration_base_url else {
            return text_error(
                StatusCode::NOT_FOUND,
                "upstream NuGet feed does not advertise RegistrationsBaseUrl",
            );
        };

        let key = nuget_cache_key(route_id, "registration", rel_path);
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
                match rewrite_nuget_registration_json(
                    &opened.body,
                    &endpoints.package_base_address,
                    reg_base,
                    &self.public_base_url,
                    route_id,
                ) {
                    Ok(rewritten) => {
                        self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .cache_served_bytes
                            .fetch_add(rewritten.len() as u64, Ordering::Relaxed);
                        return build_simple_response(
                            "application/json",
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

        let upstream_url = format!("{}/{}", reg_base.trim_end_matches('/'), rel_path);
        match self
            .fetch_or_revalidate_json(
                route_id,
                route,
                "registration",
                rel_path,
                &upstream_url,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                match rewrite_nuget_registration_json(
                    &out.body,
                    &endpoints.package_base_address,
                    reg_base,
                    &self.public_base_url,
                    route_id,
                ) {
                    Ok(rewritten) => build_simple_response(
                        "application/json",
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
                &format!("NuGet registration returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_revalidate_json(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        surface_name: &str,
        resource_id: &str,
        upstream_url: &str,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let flight_key = format!("{route_id}:{surface_name}:{resource_id}:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_meta.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("NuGet metadata singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("NuGet singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_json_inner(
                route_id,
                route,
                surface_name,
                resource_id,
                upstream_url,
                force_revalidate,
            )
            .await;

        if is_leader {
            let mut guard = self.in_flight_meta.lock().await;
            guard.remove(&flight_key);
            let _ = tx.send(Some(result.clone()));
        }
        result
    }

    async fn fetch_or_revalidate_json_inner(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        surface_name: &str,
        resource_id: &str,
        upstream_url: &str,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let key = nuget_cache_key(route_id, surface_name, resource_id);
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
            let ct = find_header(&opened.meta.headers, "content-type")
                .unwrap_or("application/json")
                .to_owned();
            return Ok(MetaFetchOutcome {
                status: StatusCode::OK,
                content_type: ct,
                body: opened.body,
                etag: e.validator.etag.clone(),
                last_modified: e.validator.last_modified.clone(),
                cache_status: "direct-hit",
            });
        }

        let policy = self.policy_for(route)?;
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
            upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "NuGet",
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
                let ct = find_header(&opened.meta.headers, "content-type")
                    .unwrap_or("application/json")
                    .to_owned();
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(MetaFetchOutcome {
                    status: StatusCode::OK,
                    content_type: ct,
                    body: opened.body,
                    etag: merged_validator.etag,
                    last_modified: merged_validator.last_modified,
                    cache_status: "revalidated-hit",
                });
            }
        }

        if !status.is_success() {
            return Ok(MetaFetchOutcome {
                status,
                content_type: "text/plain; charset=utf-8".into(),
                body: Bytes::new(),
                etag: None,
                last_modified: None,
                cache_status: "upstream-error",
            });
        }

        let raw_wire = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading NuGet metadata body: {e}"))?;
        let raw = maybe_gunzip(&resp_headers, &raw_wire)?;
        if raw.len() > route.max_metadata_bytes as usize {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "NuGet metadata `{resource_id}` exceeded cap ({} > {})",
                raw.len(),
                route.max_metadata_bytes
            ));
        }
        if serde_json::from_slice::<serde_json::Value>(&raw).is_err() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!("NuGet `{resource_id}` returned invalid JSON"));
        }

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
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

        Ok(MetaFetchOutcome {
            status: StatusCode::OK,
            content_type: ct,
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status,
        })
    }

    async fn handle_flat_artifact(
        &self,
        route_id: &str,
        route: &NuGetRouteConfig,
        rel_path: &str,
        is_nupkg: bool,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let surface = if is_nupkg { "nupkg" } else { "nuspec" };
        let key = nuget_cache_key(route_id, surface, rel_path);
        let default_ct = if is_nupkg {
            "application/octet-stream"
        } else {
            "text/xml; charset=utf-8"
        };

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

        let endpoints = match self.resolve_upstream_endpoints(route_id, route).await {
            Ok(ep) => ep,
            Err(e) => return text_error(StatusCode::BAD_GATEWAY, &e),
        };
        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!(
            "{}/{rel_path}",
            endpoints.package_base_address.trim_end_matches('/')
        );

        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "NuGet",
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
                &format!("NuGet artifact upstream returned HTTP {}", status.as_u16()),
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
                            &format!("oversize NuGet package stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if let Err(msg) = verify_nuget_package_bytes(&body, &resp_headers, is_nupkg) {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(StatusCode::BAD_GATEWAY, &msg);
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
                        &format!("NuGet artifact stream failed: {e}"),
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
                        "NuGet artifact exceeded single-object limit mid-stream",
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

        let body = Bytes::from(raw_bytes);
        if !is_nupkg && body.len() > MAX_NUSPEC_BYTES {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_GATEWAY, "NuGet .nuspec exceeded 4 MiB cap");
        }
        if let Err(msg) = verify_nuget_package_bytes(&body, &resp_headers, is_nupkg) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_GATEWAY, &msg);
        }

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
}

fn nuget_cache_key(route_id: &str, surface: &str, resource_id: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::NuGet.as_str().to_owned(),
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
    fn parses_nuget_paths_and_normalizes_case() {
        assert_eq!(
            parse_nuget_path("v3/index.json"),
            Ok(NuGetSurface::ServiceIndex)
        );
        assert_eq!(
            parse_nuget_path("flatcontainer/Newtonsoft.Json/index.json"),
            Ok(NuGetSurface::FlatVersions {
                id: "newtonsoft.json".into()
            })
        );
        assert_eq!(
            parse_nuget_path("flatcontainer/Newtonsoft.Json/13.0.3/Newtonsoft.Json.13.0.3.nupkg"),
            Ok(NuGetSurface::FlatNupkg {
                id: "newtonsoft.json".into(),
                version: "13.0.3".into(),
                filename: "newtonsoft.json.13.0.3.nupkg".into(),
            })
        );
        assert_eq!(
            parse_nuget_path("registration/Newtonsoft.Json/index.json"),
            Ok(NuGetSurface::Registration {
                rel_path: "newtonsoft.json/index.json".into()
            })
        );
        assert!(parse_nuget_path("flatcontainer/../etc/passwd").is_err());
        assert!(parse_nuget_path("api/v2/package").is_err());
    }

    #[test]
    fn nested_registration_endpoint_wins_over_flat_parent() {
        let doc = rewrite_nuget_registration_json(
            br#"{
                "@id": "https://m/v3/reg/example/page/1.json",
                "packageContent": "https://m/v3/example/1/example.1.nupkg"
            }"#,
            "https://m/v3/",
            "https://m/v3/reg",
            "https://proxy",
            "test",
        )
        .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&doc).unwrap();
        assert_eq!(
            doc["@id"],
            "https://proxy/nuget/test/registration/example/page/1.json"
        );
        assert_eq!(
            doc["packageContent"],
            "https://proxy/nuget/test/flatcontainer/example/1/example.1.nupkg"
        );
    }

    #[test]
    fn rewrites_service_index_registration_and_verifies_sha512_and_md5() {
        let index = br#"{
          "version": "3.0.0",
          "resources": [
            {"@id": "https://api.nuget.org/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
            {"@id": "https://api.nuget.org/v3/registration5-gz-semver2/", "@type": "RegistrationsBaseUrl/3.6.0"}
          ]
        }"#;
        let eps = parse_nuget_service_index(index, 4096).unwrap();
        assert_eq!(
            eps.package_base_address,
            "https://api.nuget.org/v3-flatcontainer/"
        );
        assert_eq!(
            eps.registration_base_url.as_deref(),
            Some("https://api.nuget.org/v3/registration5-gz-semver2/")
        );

        let rewritten =
            rewrite_nuget_service_index(index, "https://cache.internal", "nugetorg", 4096).unwrap();
        let val: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            val["resources"][0]["@id"],
            "https://cache.internal/nuget/nugetorg/flatcontainer/"
        );
        assert_eq!(
            val["resources"][1]["@id"],
            "https://cache.internal/nuget/nugetorg/registration/"
        );

        let payload = b"PK\x03\x04fake-nupkg-payload";
        let sha512_b64 = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(payload));
        let md5_b64 = base64::engine::general_purpose::STANDARD.encode(md5_digest(payload));
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("x-ms-meta-sha512"),
            HeaderValue::from_str(&sha512_b64).unwrap(),
        );
        hdrs.insert(
            HeaderName::from_static("content-md5"),
            HeaderValue::from_str(&md5_b64).unwrap(),
        );
        assert!(verify_nuget_package_bytes(payload, &hdrs, true).is_ok());
        assert!(verify_nuget_package_bytes(b"NOT_A_ZIP", &HeaderMap::new(), true).is_err());
        assert!(verify_nuget_package_bytes(b"PK\x03\x04tampered", &hdrs, true).is_err());
    }
}
