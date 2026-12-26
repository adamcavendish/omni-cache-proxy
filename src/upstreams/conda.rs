//! Conda / Anaconda / Mamba channel protocol adapter (`/conda/<route>/...`).
//!
//! Covers:
//! - Mutable channel metadata (`channeldata.json`) and subdir repodata
//!   (`repodata.json`, `repodata.json.zst`, `current_repodata.json`, `current_repodata.json.zst`)
//!   with singleflight coalescing, conditional `304` revalidation, and bounded
//!   zstd decompression-bomb protection (`max_repodata_decompressed_bytes`, `max_repodata_entries`).
//! - Immutable package artifacts (`.conda`, `.tar.bz2`) anchored to subdir repodata
//!   (`packages` and `packages.conda`) with streaming SHA-256 and exact byte-size
//!   verification in `SpoolManager` before cache publication, plus RFC 9110 `206`/`416` Range.
//! - Strict `private-pass-through` for requests carrying `Authorization` or `Cookie`.
//! - Read-only enforcement (`GET`/`HEAD` only).

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::CondaRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header,
    merge_revalidated_validator, send_get_following_redirects, sha256_hex, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};

const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondaSurface {
    ChannelData {
        rel_path: String,
    },
    Repodata {
        subdir_prefix: String,
        filename: String,
        is_zst: bool,
    },
    Package {
        subdir_prefix: String,
        filename: String,
    },
}

/// Parses and validates a `/conda/<route>/<remainder>` relative path.
pub fn parse_conda_path(remainder: &str) -> Result<CondaSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Conda channel path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in Conda channel path".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid Conda path segment `{seg}`"));
        }
    }

    let (prefix, leaf) = match trimmed.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", trimmed),
    };

    if leaf == "channeldata.json" {
        return Ok(CondaSurface::ChannelData {
            rel_path: trimmed.to_owned(),
        });
    }

    if prefix.is_empty() {
        return Err(format!(
            "missing Conda subdir prefix before `{leaf}` (expected <subdir>/repodata.json or <subdir>/<pkg>)"
        ));
    }

    match leaf {
        "repodata.json" | "current_repodata.json" => Ok(CondaSurface::Repodata {
            subdir_prefix: prefix.to_owned(),
            filename: leaf.to_owned(),
            is_zst: false,
        }),
        "repodata.json.zst" | "current_repodata.json.zst" => Ok(CondaSurface::Repodata {
            subdir_prefix: prefix.to_owned(),
            filename: leaf.to_owned(),
            is_zst: true,
        }),
        _ if (leaf.ends_with(".conda") && leaf.len() > ".conda".len())
            || (leaf.ends_with(".tar.bz2") && leaf.len() > ".tar.bz2".len()) =>
        {
            Ok(CondaSurface::Package {
                subdir_prefix: prefix.to_owned(),
                filename: leaf.to_owned(),
            })
        }
        _ => Err(format!("unsupported Conda channel path `{trimmed}`")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CondaPackageAnchor {
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawRepodata {
    #[serde(default)]
    packages: HashMap<String, RawPackageRecord>,
    #[serde(default, rename = "packages.conda")]
    packages_conda: HashMap<String, RawPackageRecord>,
}

#[derive(Debug, Deserialize)]
struct RawPackageRecord {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

/// Parses plain or zstd-compressed Conda `repodata.json` enforcing strict
/// decompression-bomb byte and entry-count caps.
pub fn parse_conda_repodata(
    raw: &[u8],
    is_zst: bool,
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, CondaPackageAnchor>, String> {
    let json_bytes: Vec<u8> = if is_zst {
        let decoder = zstd::stream::read::Decoder::new(raw)
            .map_err(|e| format!("invalid zstd repodata stream: {e}"))?;
        let mut limited = decoder.take(max_decompressed_bytes.saturating_add(1));
        let mut out = Vec::new();
        limited
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd repodata decompression failed: {e}"))?;
        if (out.len() as u64) > max_decompressed_bytes {
            return Err(format!(
                "decompressed repodata exceeded max_repodata_decompressed_bytes ({max_decompressed_bytes})"
            ));
        }
        out
    } else {
        if (raw.len() as u64) > max_decompressed_bytes {
            return Err(format!(
                "repodata.json exceeded max_repodata_decompressed_bytes ({max_decompressed_bytes})"
            ));
        }
        raw.to_vec()
    };

    let parsed: RawRepodata = serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("invalid Conda repodata JSON: {e}"))?;

    let total_entries = parsed
        .packages
        .len()
        .saturating_add(parsed.packages_conda.len()) as u64;
    if total_entries > max_entries {
        return Err(format!(
            "repodata entry count {total_entries} exceeded max_repodata_entries ({max_entries})"
        ));
    }

    let mut anchors = HashMap::with_capacity(total_entries as usize);
    for (name, rec) in parsed.packages.into_iter().chain(parsed.packages_conda) {
        let normalized_sha256 = rec
            .sha256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        anchors.insert(
            name,
            CondaPackageAnchor {
                sha256: normalized_sha256,
                size: rec.size,
            },
        );
    }
    Ok(anchors)
}

type MetaFlightRx = watch::Receiver<Option<Result<MetaFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct MetaFetchOutcome {
    status: StatusCode,
    content_type: String,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    sha256_hex: String,
    cache_status: &'static str,
}

#[derive(Debug, Clone)]
struct ParsedRepodataCacheEntry {
    repodata_sha256: String,
    anchors: Arc<HashMap<String, CondaPackageAnchor>>,
}

pub struct CondaAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, CondaRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
    parsed_repodata: RwLock<HashMap<String, ParsedRepodataCacheEntry>>,
}

impl CondaAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, CondaRouteConfig>,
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
            parsed_repodata: RwLock::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&CondaRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn channel_base_url(&self, route_id: &str) -> String {
        format!("{}/conda/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &CondaRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/conda/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on Conda channel routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Conda route");
        };

        let surface = match parse_conda_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        let is_private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private {
            let rel_path = match &surface {
                CondaSurface::ChannelData { rel_path } => rel_path.clone(),
                CondaSurface::Repodata {
                    subdir_prefix,
                    filename,
                    ..
                } => format!("{subdir_prefix}/{filename}"),
                CondaSurface::Package {
                    subdir_prefix,
                    filename,
                } => format!("{subdir_prefix}/{filename}"),
            };
            let mut resp = self
                .private_pass_through(route, &rel_path, client_headers)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            CondaSurface::ChannelData { rel_path } => {
                self.metrics
                    .conda_repodata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_metadata(
                    route_id,
                    route,
                    &rel_path,
                    "channeldata",
                    "application/json",
                    false,
                    false,
                    client_headers,
                )
                .await
            }
            CondaSurface::Repodata {
                subdir_prefix,
                filename,
                is_zst,
            } => {
                self.metrics
                    .conda_repodata_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel_path = format!("{subdir_prefix}/{filename}");
                let rep = if is_zst {
                    "repodata-zst"
                } else {
                    "repodata-json"
                };
                let ct = if is_zst {
                    "application/zstd"
                } else {
                    "application/json"
                };
                self.handle_metadata(
                    route_id,
                    route,
                    &rel_path,
                    rep,
                    ct,
                    true,
                    is_zst,
                    client_headers,
                )
                .await
            }
            CondaSurface::Package {
                subdir_prefix,
                filename,
            } => {
                self.metrics
                    .conda_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package(route_id, route, &subdir_prefix, &filename, client_headers)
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

    /// Scoped admin refresh for a Conda subdir (`pkgs/main/noarch`, etc.).
    pub async fn force_refresh_subdir(
        &self,
        route_id: &str,
        subdir_raw: &str,
    ) -> ResourceRefreshResult {
        let subdir = subdir_raw.trim().trim_matches('/');
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: subdir_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown Conda route `{route_id}`")),
            };
        };
        if subdir.is_empty()
            || subdir.contains("..")
            || subdir.contains('\\')
            || subdir.contains('?')
        {
            return ResourceRefreshResult {
                resource: subdir_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid Conda subdir path".into()),
            };
        }

        // Try repodata.json.zst first, falling back to repodata.json when upstream has no .zst.
        let zst_path = format!("{subdir}/repodata.json.zst");
        let zst_res = self
            .fetch_or_revalidate_metadata(
                route_id,
                route,
                &zst_path,
                "repodata-zst",
                "application/zstd",
                true,
                true,
                true,
            )
            .await;

        let outcome = match zst_res {
            Ok(out) if out.status == StatusCode::NOT_FOUND => {
                let json_path = format!("{subdir}/repodata.json");
                self.fetch_or_revalidate_metadata(
                    route_id,
                    route,
                    &json_path,
                    "repodata-json",
                    "application/json",
                    true,
                    false,
                    true,
                )
                .await
            }
            other => other,
        };

        match outcome {
            Ok(out) if out.status.is_success() => {
                let refresh_outcome = if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                };
                ResourceRefreshResult {
                    resource: subdir.to_owned(),
                    outcome: refresh_outcome,
                    detail: Some(format!("repodata={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: subdir.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: subdir.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_metadata(
        &self,
        route_id: &str,
        route: &CondaRouteConfig,
        rel_path: &str,
        representation: &str,
        default_ct: &str,
        is_repodata: bool,
        is_zst: bool,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let surface_name = if is_repodata {
            "repodata"
        } else {
            "channeldata"
        };
        let key = conda_cache_key(route_id, surface_name, rel_path, representation);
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
                    .unwrap_or(default_ct)
                    .to_owned();
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_meta_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        match self
            .fetch_or_revalidate_metadata(
                route_id,
                route,
                rel_path,
                representation,
                default_ct,
                is_repodata,
                is_zst,
                force_revalidate,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                if client_if_none_match_matches(client_headers, out.etag.as_deref()) {
                    return build_not_modified(out.etag.as_deref(), out.cache_status);
                }
                build_meta_response(
                    &out.content_type,
                    out.body,
                    out.etag.as_deref(),
                    out.last_modified.as_deref(),
                    out.cache_status,
                )
            }
            Ok(out) => text_error(
                out.status,
                &format!("Conda upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_metadata(
        &self,
        route_id: &str,
        route: &CondaRouteConfig,
        rel_path: &str,
        representation: &str,
        default_ct: &str,
        is_repodata: bool,
        is_zst: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let flight_key = format!("{route_id}:{rel_path}:{representation}");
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
                    return Err("Conda metadata singleflight leader dropped".into());
                }
            }
        }

        let result = self
            .fetch_metadata_leader(
                route_id,
                route,
                rel_path,
                representation,
                default_ct,
                is_repodata,
                is_zst,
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
    async fn fetch_metadata_leader(
        &self,
        route_id: &str,
        route: &CondaRouteConfig,
        rel_path: &str,
        representation: &str,
        default_ct: &str,
        is_repodata: bool,
        is_zst: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let surface_name = if is_repodata {
            "repodata"
        } else {
            "channeldata"
        };
        let key = conda_cache_key(route_id, surface_name, rel_path, representation);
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
                        .unwrap_or(default_ct)
                        .to_owned();
                    self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cache_served_bytes
                        .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                    return Ok(MetaFetchOutcome {
                        status: StatusCode::OK,
                        content_type: ct,
                        body: opened.body,
                        etag: entry.validator.etag.clone(),
                        last_modified: entry.validator.last_modified.clone(),
                        sha256_hex: opened.meta.sha256_hex,
                        cache_status: "direct-hit",
                    });
                }
                Some(entry)
            }
            LookupResult::Miss | LookupResult::Unavailable(_) => None,
        };

        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = build_conda_policy(route)?;
        let mut req_headers = HeaderMap::new();
        if let Some(ref entry) = existing {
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

        let resp = self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(entry) = existing
            && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
        {
            let refreshed_validator = merge_revalidated_validator(&entry.validator, &resp_headers);
            let _ = self
                .cache
                .revise_revalidated(&key, &entry, refreshed_validator.clone())
                .await;
            let ct = find_header(&opened.meta.headers, "content-type")
                .unwrap_or(default_ct)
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
                etag: refreshed_validator.etag,
                last_modified: refreshed_validator.last_modified,
                sha256_hex: opened.meta.sha256_hex,
                cache_status: "revalidated-hit",
            });
        }

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading Conda metadata body: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);

        if !status.is_success() {
            return Ok(MetaFetchOutcome {
                status,
                content_type: "text/plain; charset=utf-8".into(),
                body: raw,
                etag: None,
                last_modified: None,
                sha256_hex: String::new(),
                cache_status: "upstream-error",
            });
        }

        // Validate payload integrity & bomb caps before publishing.
        let parsed_anchors = if is_repodata {
            match parse_conda_repodata(
                &raw,
                is_zst,
                route.max_repodata_decompressed_bytes,
                route.max_repodata_entries,
            ) {
                Ok(map) => Some(Arc::new(map)),
                Err(err) => {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(format!("Conda repodata validation failed: {err}"));
                }
            }
        } else {
            if serde_json::from_slice::<serde_json::Value>(&raw).is_err() {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err("Conda channeldata.json is not valid JSON".into());
            }
            None
        };

        let sha256_hex = sha256_hex(&raw);
        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_ct)
            .to_owned();
        let mut validator = extract_validator_summary(&resp_headers);
        if validator.etag.is_none() {
            validator.etag = Some(format!("\"sha256-{}\"", &sha256_hex[..16]));
        }

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), ct.clone())],
                sha256_hex: sha256_hex.clone(),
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

        // Prime parsed repodata cache for canonical repodata.json(.zst).
        if let Some(anchors) = parsed_anchors
            && let Some((subdir, fname)) = rel_path.rsplit_once('/')
            && (fname == "repodata.json.zst" || fname == "repodata.json")
        {
            let cache_k = format!("{route_id}:{subdir}");
            let mut guard = self.parsed_repodata.write().await;
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(
                cache_k,
                ParsedRepodataCacheEntry {
                    repodata_sha256: sha256_hex.clone(),
                    anchors,
                },
            );
        }

        Ok(MetaFetchOutcome {
            status: StatusCode::OK,
            content_type: ct,
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            sha256_hex,
            cache_status,
        })
    }

    async fn resolve_package_anchor(
        &self,
        route_id: &str,
        route: &CondaRouteConfig,
        subdir_prefix: &str,
        filename: &str,
    ) -> Result<Option<CondaPackageAnchor>, String> {
        // Prefer repodata.json.zst (dramatically smaller on wire); fall back to repodata.json on 404.
        let zst_path = format!("{subdir_prefix}/repodata.json.zst");
        let (is_zst, outcome) = match self
            .fetch_or_revalidate_metadata(
                route_id,
                route,
                &zst_path,
                "repodata-zst",
                "application/zstd",
                true,
                true,
                false,
            )
            .await
        {
            Ok(out) if out.status.is_success() => (true, out),
            Ok(out) if out.status == StatusCode::NOT_FOUND => {
                let json_path = format!("{subdir_prefix}/repodata.json");
                let out = self
                    .fetch_or_revalidate_metadata(
                        route_id,
                        route,
                        &json_path,
                        "repodata-json",
                        "application/json",
                        true,
                        false,
                        false,
                    )
                    .await?;
                if !out.status.is_success() {
                    return Err(format!(
                        "upstream repodata.json returned HTTP {}",
                        out.status.as_u16()
                    ));
                }
                (false, out)
            }
            Ok(out) => {
                return Err(format!(
                    "upstream repodata.json.zst returned HTTP {}",
                    out.status.as_u16()
                ));
            }
            Err(e) => return Err(e),
        };

        let cache_k = format!("{route_id}:{subdir_prefix}");
        {
            let guard = self.parsed_repodata.read().await;
            if let Some(cached) = guard.get(&cache_k)
                && cached.repodata_sha256 == outcome.sha256_hex
            {
                return Ok(cached.anchors.get(filename).cloned());
            }
        }

        let parsed = Arc::new(parse_conda_repodata(
            &outcome.body,
            is_zst,
            route.max_repodata_decompressed_bytes,
            route.max_repodata_entries,
        )?);
        let anchor = parsed.get(filename).cloned();
        let mut guard = self.parsed_repodata.write().await;
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(
            cache_k,
            ParsedRepodataCacheEntry {
                repodata_sha256: outcome.sha256_hex,
                anchors: parsed,
            },
        );
        Ok(anchor)
    }

    async fn handle_package(
        &self,
        route_id: &str,
        route: &CondaRouteConfig,
        subdir_prefix: &str,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel_path = format!("{subdir_prefix}/{filename}");
        let key = conda_cache_key(route_id, "package", &rel_path, "pkg");

        // Fast path: already verified & published in shared RustFS cache.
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
                "application/octet-stream",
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
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_artifact_response(etag, last_mod, opened.body, "direct-hit");
            }
        }

        // Cold miss: anchor package against subdir repodata before fetching bytes.
        let anchor = match self
            .resolve_package_anchor(route_id, route, subdir_prefix, filename)
            .await
        {
            Ok(Some(a)) => a,
            Ok(None) => {
                return text_error(
                    StatusCode::NOT_FOUND,
                    &format!("Conda package `{filename}` not present in subdir repodata"),
                );
            }
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let Some(expected_sha256) = anchor.sha256 else {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("Conda package `{filename}` lacks a valid SHA-256 anchor in repodata"),
            );
        };

        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_conda_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &HeaderMap::new())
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
                &format!("Conda package upstream returned HTTP {}", status.as_u16()),
            );
        }

        let declared_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .or(anchor.size);

        let mut spool_writer = match self.spool.begin(declared_len) {
            Ok(w) => w,
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("oversize Conda package stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if sha256_hex(&body) != expected_sha256
                    || anchor.size.is_some_and(|sz| sz != body.len() as u64)
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "oversize Conda package failed repodata SHA-256/size verification",
                    );
                }
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                return build_artifact_response(None, None, body, "oversize-pass-through");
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
                        &format!("upstream Conda package stream failed: {e}"),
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
                        "upstream Conda package exceeded single-object limit mid-stream",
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

        if actual_sha256 != expected_sha256 || anchor.size.is_some_and(|sz| sz != actual_len) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Conda package failed repodata SHA-256/size verification",
            );
        }

        let body = Bytes::from(raw_bytes);
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"sha256-{}\"", &actual_sha256[..16])));
        validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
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
            && let Some((range_resp, _)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                "application/octet-stream",
                etag.as_deref(),
                validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            return range_resp;
        }

        build_artifact_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn private_pass_through(
        &self,
        route: &CondaRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_conda_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let mut req_headers = HeaderMap::new();
        if let Some(auth) = client_headers.get(http::header::AUTHORIZATION) {
            req_headers.insert(http::header::AUTHORIZATION, auth.clone());
        }
        if let Some(cookie) = client_headers.get(http::header::COOKIE) {
            req_headers.insert(http::header::COOKIE, cookie.clone());
        }

        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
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

    async fn send_following_redirects(
        &self,
        route: &CondaRouteConfig,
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
            "Conda",
        )
        .await
    }
}

fn conda_cache_key(
    route_id: &str,
    surface: &str,
    resource_id: &str,
    representation: &str,
) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::Conda.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: resource_id.to_owned(),
        representation: representation.to_owned(),
    }
}

fn build_conda_policy(route: &CondaRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn build_meta_response(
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

fn build_artifact_response(
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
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
    fn parses_conda_paths_and_rejects_traversal() {
        assert_eq!(
            parse_conda_path("pkgs/main/channeldata.json").unwrap(),
            CondaSurface::ChannelData {
                rel_path: "pkgs/main/channeldata.json".into()
            }
        );
        assert_eq!(
            parse_conda_path("pkgs/main/noarch/repodata.json.zst").unwrap(),
            CondaSurface::Repodata {
                subdir_prefix: "pkgs/main/noarch".into(),
                filename: "repodata.json.zst".into(),
                is_zst: true,
            }
        );
        assert_eq!(
            parse_conda_path("cloud/conda-forge/linux-64/demo-1.0-py_0.conda").unwrap(),
            CondaSurface::Package {
                subdir_prefix: "cloud/conda-forge/linux-64".into(),
                filename: "demo-1.0-py_0.conda".into(),
            }
        );
        assert_eq!(
            parse_conda_path("pkgs/main/noarch/legacy-1.0-0.tar.bz2").unwrap(),
            CondaSurface::Package {
                subdir_prefix: "pkgs/main/noarch".into(),
                filename: "legacy-1.0-0.tar.bz2".into(),
            }
        );

        assert!(parse_conda_path("../etc/passwd").is_err());
        assert!(parse_conda_path("pkgs/main/noarch/..").is_err());
        assert!(parse_conda_path("repodata.json").is_err());
        assert!(parse_conda_path("pkgs/main/noarch/unknown.zip").is_err());
    }

    #[test]
    fn parses_plain_and_zstd_repodata_and_enforces_bomb_caps() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let json = format!(
            r#"{{
              "info": {{"subdir": "noarch"}},
              "packages": {{
                "legacy-1.0-0.tar.bz2": {{"sha256": "{sha_a}", "size": 123}}
              }},
              "packages.conda": {{
                "demo-1.0-py_0.conda": {{"sha256": "{sha_b}", "size": 456}}
              }}
            }}"#
        );

        let plain = parse_conda_repodata(json.as_bytes(), false, 1024 * 1024, 100).unwrap();
        assert_eq!(plain.len(), 2);
        assert_eq!(
            plain["legacy-1.0-0.tar.bz2"].sha256.as_deref(),
            Some(sha_a.as_str())
        );
        assert_eq!(plain["legacy-1.0-0.tar.bz2"].size, Some(123));
        assert_eq!(
            plain["demo-1.0-py_0.conda"].sha256.as_deref(),
            Some(sha_b.as_str())
        );
        assert_eq!(plain["demo-1.0-py_0.conda"].size, Some(456));

        let compressed = zstd::stream::encode_all(json.as_bytes(), 3).unwrap();
        let from_zst = parse_conda_repodata(&compressed, true, 1024 * 1024, 100).unwrap();
        assert_eq!(from_zst, plain);

        // Enforce decompressed byte cap on zstd stream.
        assert!(parse_conda_repodata(&compressed, true, 32, 100).is_err());
        // Enforce entry-count cap.
        assert!(parse_conda_repodata(&compressed, true, 1024 * 1024, 1).is_err());
    }
}
