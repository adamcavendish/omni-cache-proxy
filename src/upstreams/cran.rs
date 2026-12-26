//! CRAN & Bioconductor R package repository protocol adapter (`/cran/<route>/...`).
//!
//! Supports official `https://cloud.r-project.org`, TUNA `https://mirrors.tuna.tsinghua.edu.cn/CRAN`,
//! Bioconductor mirrors, and private R repositories (e.g. Posit Package Manager):
//! - Source & binary `contrib` indices (`src/contrib/PACKAGES{,.gz,.rds}`,
//!   `bin/macosx/.../contrib/<rver>/PACKAGES{,.gz,.rds}`, `bin/windows/contrib/<rver>/PACKAGES{,.gz,.rds}`,
//!   and `src/contrib/Meta/{archive,current}.rds`) with singleflight coalescing, conditional `304`
//!   revalidation, and bounded anti-decompression-bomb parsing caps.
//! - Immutable current packages (`<contrib_dir>/<Pkg>_<Ver>.{tar.gz,tgz,zip}`) verified
//!   byte-for-byte via `SpoolManager` against RFC 1321 `MD5sum` from `<contrib_dir>/PACKAGES.gz`
//!   (or `PACKAGES`) before publishing to RustFS/S3, with RFC 9110 `Range` support.
//! - Immutable historical archive tarballs (`src/contrib/Archive/<Pkg>/<Pkg>_<Ver>.tar.gz`).
//! - Strict read-only enforcement (`POST`/`PUT`/`DELETE`/`PATCH` blocked `403`) and strict
//!   `private-pass-through` for `Authorization`/`Cookie`.

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::CranRouteConfig;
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
use crate::upstreams::md5_util::md5_hex;

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_RDS_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CranSurface {
    PackagesIndex {
        contrib_dir: String,
        filename: String,
    },
    MetaRds {
        rel_path: String,
    },
    PackageArtifact {
        contrib_dir: String,
        filename: String,
        package: String,
        version: String,
    },
    ArchivePackage {
        rel_path: String,
    },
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

fn split_package_version(filename: &str) -> Option<(String, String)> {
    let stem = filename
        .strip_suffix(".tar.gz")
        .or_else(|| filename.strip_suffix(".tgz"))
        .or_else(|| filename.strip_suffix(".zip"))?;
    let (pkg, ver) = stem.split_once('_')?;
    if pkg.is_empty() || ver.is_empty() {
        return None;
    }
    Some((pkg.to_owned(), ver.to_owned()))
}

fn is_valid_contrib_dir(segments: &[&str]) -> bool {
    match segments {
        // Source packages: `src/contrib`
        ["src", "contrib"] => true,
        // Windows binaries: `bin/windows/contrib/<rver>`
        ["bin", "windows", "contrib", rver] if is_safe_segment(rver) => true,
        // macOS binaries: `bin/macosx/contrib/<rver>` or `bin/macosx/<arch>/contrib/<rver>`
        ["bin", "macosx", "contrib", rver] if is_safe_segment(rver) => true,
        ["bin", "macosx", arch, "contrib", rver]
            if is_safe_segment(arch) && is_safe_segment(rver) =>
        {
            true
        }
        // Bioconductor sub-repos (e.g. `packages/3.20/bioc/src/contrib`)
        segs if segs.len() >= 3
            && segs[segs.len() - 2] == "src"
            && segs[segs.len() - 1] == "contrib" =>
        {
            segs.iter().all(|s| is_safe_segment(s))
        }
        segs if segs.len() >= 4
            && segs[segs.len() - 2] == "contrib"
            && is_safe_segment(segs[segs.len() - 1])
            && segs.contains(&"bin") =>
        {
            segs.iter().all(|s| is_safe_segment(s))
        }
        _ => false,
    }
}

/// Classifies and validates a `/cran/<route>/<remainder>` relative path.
pub fn parse_cran_path(remainder: &str) -> Result<CranSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty CRAN path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in CRAN path".into());
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 3 || segments.iter().any(|s| !is_safe_segment(s)) {
        return Err(format!("invalid CRAN path `{trimmed}`"));
    }

    // Historical archive tarball: `<prefix>/src/contrib/Archive/<Pkg>/<Pkg>_<Ver>.tar.gz`
    if segments.len() >= 5
        && segments[segments.len() - 3] == "Archive"
        && segments[segments.len() - 4] == "contrib"
        && segments[segments.len() - 1].ends_with(".tar.gz")
    {
        return Ok(CranSurface::ArchivePackage {
            rel_path: trimmed.to_owned(),
        });
    }

    // Meta RDS indices: `<prefix>/src/contrib/Meta/{archive,current}.rds`
    if segments.len() >= 4
        && segments[segments.len() - 2] == "Meta"
        && segments[segments.len() - 3] == "contrib"
        && segments[segments.len() - 1].ends_with(".rds")
    {
        return Ok(CranSurface::MetaRds {
            rel_path: trimmed.to_owned(),
        });
    }

    let (dir_segs, leaf) = (
        &segments[..segments.len() - 1],
        segments[segments.len() - 1],
    );
    if !is_valid_contrib_dir(dir_segs) {
        return Err(format!("unsupported CRAN contrib path `{trimmed}`"));
    }
    let contrib_dir = dir_segs.join("/");

    if matches!(leaf, "PACKAGES" | "PACKAGES.gz" | "PACKAGES.rds") {
        return Ok(CranSurface::PackagesIndex {
            contrib_dir,
            filename: leaf.to_owned(),
        });
    }

    if let Some((package, version)) = split_package_version(leaf) {
        return Ok(CranSurface::PackageArtifact {
            contrib_dir,
            filename: leaf.to_owned(),
            package,
            version,
        });
    }

    Err(format!("unsupported CRAN file `{trimmed}`"))
}

/// Parses CRAN `PACKAGES` or `PACKAGES.gz` (DCF stanza format) into a map of
/// `(Package, Version) -> lowercase 32-hex MD5sum`, enforcing strict anti-decompression-bomb caps.
pub fn parse_cran_packages_md5(
    raw: &[u8],
    is_gz: bool,
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<(String, String), String>, String> {
    let text_bytes = if is_gz {
        let mut decoder = GzDecoder::new(raw).take(max_decompressed_bytes.saturating_add(1));
        let mut buf = Vec::new();
        decoder
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to gunzip CRAN PACKAGES.gz: {e}"))?;
        if buf.len() as u64 > max_decompressed_bytes {
            return Err(format!(
                "CRAN PACKAGES.gz decompressed size exceeded {} byte cap",
                max_decompressed_bytes
            ));
        }
        buf
    } else {
        if raw.len() as u64 > max_decompressed_bytes {
            return Err(format!(
                "CRAN PACKAGES size exceeded {} byte cap",
                max_decompressed_bytes
            ));
        }
        raw.to_vec()
    };

    let text = std::str::from_utf8(&text_bytes)
        .map_err(|e| format!("CRAN PACKAGES is not valid UTF-8: {e}"))?;

    let mut out = HashMap::new();
    let mut cur_pkg: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut cur_md5: Option<String> = None;
    let mut entry_count: u64 = 0;

    let flush = |out: &mut HashMap<(String, String), String>,
                 pkg: &mut Option<String>,
                 ver: &mut Option<String>,
                 md5: &mut Option<String>,
                 count: &mut u64|
     -> Result<(), String> {
        let p = pkg.take();
        let v = ver.take();
        let m = md5.take();
        if let (Some(p), Some(v)) = (p, v) {
            *count += 1;
            if *count > max_entries {
                return Err(format!("CRAN PACKAGES exceeded {} entry cap", max_entries));
            }
            if let Some(hex_md5) = m {
                out.insert((p, v), hex_md5);
            }
        }
        Ok(())
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut out,
                &mut cur_pkg,
                &mut cur_ver,
                &mut cur_md5,
                &mut entry_count,
            )?;
            continue;
        }
        // Continuation lines start with whitespace in Debian/CRAN DCF format.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "Package" => cur_pkg = Some(val.to_owned()),
                "Version" => cur_ver = Some(val.to_owned()),
                "MD5sum" if val.len() == 32 && val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    cur_md5 = Some(val.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
    flush(
        &mut out,
        &mut cur_pkg,
        &mut cur_ver,
        &mut cur_md5,
        &mut entry_count,
    )?;

    Ok(out)
}

type IndexFlightRx = watch::Receiver<Option<Result<IndexFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct IndexFetchOutcome {
    status: StatusCode,
    content_type: String,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

pub struct CranAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, CranRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_index: Mutex<HashMap<String, IndexFlightRx>>,
}

impl CranAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, CranRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public CRAN client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private CRAN client: {e}"))?;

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

    pub fn route_config(&self, route_id: &str) -> Option<&CranRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn repo_base_url(&self, route_id: &str) -> String {
        format!(
            "{}/cran/{route_id}",
            self.public_base_url.trim_end_matches('/')
        )
    }

    fn client_for(&self, route: &CranRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn policy_for(&self, route: &CranRouteConfig) -> Result<TargetPolicy, String> {
        build_target_policy(
            &route.upstream_base_url,
            &route.allowed_redirect_hosts,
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
                &format!("unknown CRAN route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "CRAN write/upload operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
        {
            self.metrics
                .cran_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_cran_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            CranSurface::PackagesIndex {
                contrib_dir,
                filename,
            } => {
                self.metrics
                    .cran_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("{contrib_dir}/{filename}");
                let ct = match filename.as_str() {
                    "PACKAGES.gz" => "application/x-gzip",
                    "PACKAGES.rds" => "application/octet-stream",
                    _ => "text/plain; charset=utf-8",
                };
                self.handle_index_surface(route_id, route, &rel, &filename, ct, client_headers)
                    .await
            }
            CranSurface::MetaRds { rel_path } => {
                self.metrics
                    .cran_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_index_surface(
                    route_id,
                    route,
                    &rel_path,
                    "Meta.rds",
                    "application/octet-stream",
                    client_headers,
                )
                .await
            }
            CranSurface::PackageArtifact {
                contrib_dir,
                filename,
                package,
                version,
            } => {
                self.metrics
                    .cran_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package_artifact(
                    route_id,
                    route,
                    &contrib_dir,
                    &filename,
                    &package,
                    &version,
                    client_headers,
                )
                .await
            }
            CranSurface::ArchivePackage { rel_path } => {
                self.metrics
                    .cran_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_archive_package(route_id, route, &rel_path, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for a CRAN contrib directory (e.g. `src/contrib`,
    /// `bin/macosx/big-sur-arm64/contrib/4.4`) or explicit `PACKAGES*` path.
    pub async fn force_refresh_contrib(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown CRAN route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('\\')
            || trimmed.contains('?')
        {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid CRAN contrib path".into()),
            };
        }

        let (rel_path, filename, ct) = if trimmed.ends_with("/PACKAGES") {
            (trimmed.to_owned(), "PACKAGES", "text/plain; charset=utf-8")
        } else if trimmed.ends_with("/PACKAGES.gz") {
            (trimmed.to_owned(), "PACKAGES.gz", "application/x-gzip")
        } else if trimmed.ends_with("/PACKAGES.rds") {
            (
                trimmed.to_owned(),
                "PACKAGES.rds",
                "application/octet-stream",
            )
        } else {
            (
                format!("{trimmed}/PACKAGES.gz"),
                "PACKAGES.gz",
                "application/x-gzip",
            )
        };

        match self
            .fetch_or_revalidate_index(route_id, route, &rel_path, filename, ct, true)
            .await
        {
            Ok(out) if out.status.is_success() => {
                let outcome = if out.cache_status == "revalidated-hit" {
                    ResourceRefreshOutcome::Unchanged
                } else {
                    ResourceRefreshOutcome::Updated
                };
                ResourceRefreshResult {
                    resource: rel_path,
                    outcome,
                    detail: Some(format!("index={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: rel_path,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: rel_path,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &CranRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid CRAN path");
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
            "CRAN",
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
                    &format!("private CRAN body failed: {e}"),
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

    async fn handle_index_surface(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        rel_path: &str,
        filename: &str,
        default_ct: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = cran_cache_key(route_id, "index", rel_path);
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
                return build_simple_response(&ct, opened.body, etag, last_mod, "direct-hit");
            }
        }

        match self
            .fetch_or_revalidate_index(
                route_id,
                route,
                rel_path,
                filename,
                default_ct,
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
                &format!("CRAN index upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_or_revalidate_index(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        rel_path: &str,
        filename: &str,
        default_ct: &str,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let flight_key = format!("{route_id}:{rel_path}:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_index.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("CRAN index singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("CRAN singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_index_inner(
                route_id,
                route,
                rel_path,
                filename,
                default_ct,
                force_revalidate,
            )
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
        route: &CranRouteConfig,
        rel_path: &str,
        filename: &str,
        default_ct: &str,
        force_revalidate: bool,
    ) -> Result<IndexFetchOutcome, String> {
        let key = cran_cache_key(route_id, "index", rel_path);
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
                .unwrap_or(default_ct)
                .to_owned();
            return Ok(IndexFetchOutcome {
                status: StatusCode::OK,
                content_type: ct,
                body: opened.body,
                etag: e.validator.etag.clone(),
                last_modified: e.validator.last_modified.clone(),
                cache_status: "direct-hit",
            });
        }

        let policy = self.policy_for(route)?;
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_path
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
            "CRAN",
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
                    .unwrap_or(default_ct)
                    .to_owned();
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return Ok(IndexFetchOutcome {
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
            return Ok(IndexFetchOutcome {
                status,
                content_type: "text/plain; charset=utf-8".into(),
                body: Bytes::new(),
                etag: None,
                last_modified: None,
                cache_status: "upstream-error",
            });
        }

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading CRAN index body: {e}"))?;

        if filename == "PACKAGES" || filename == "PACKAGES.gz" {
            parse_cran_packages_md5(
                &raw,
                filename == "PACKAGES.gz",
                route.max_packages_decompressed_bytes,
                route.max_packages_entries,
            )
            .inspect_err(|_| {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
            })?;
        } else if raw.len() > MAX_RDS_BYTES {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("CRAN .rds index exceeded 64 MiB cap".into());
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
            .unwrap_or(default_ct)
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
            content_type: ct,
            body: raw,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status,
        })
    }

    async fn resolve_package_md5(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        contrib_dir: &str,
        package: &str,
        version: &str,
    ) -> Result<Option<String>, String> {
        let gz_rel = format!("{contrib_dir}/PACKAGES.gz");
        match self
            .fetch_or_revalidate_index(
                route_id,
                route,
                &gz_rel,
                "PACKAGES.gz",
                "application/x-gzip",
                false,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let map = parse_cran_packages_md5(
                    &out.body,
                    true,
                    route.max_packages_decompressed_bytes,
                    route.max_packages_entries,
                )?;
                return Ok(map.get(&(package.to_owned(), version.to_owned())).cloned());
            }
            Ok(out) if out.status == StatusCode::NOT_FOUND => {}
            Ok(out) => {
                return Err(format!(
                    "CRAN {gz_rel} returned HTTP {}",
                    out.status.as_u16()
                ));
            }
            Err(e) => return Err(e),
        }

        let plain_rel = format!("{contrib_dir}/PACKAGES");
        match self
            .fetch_or_revalidate_index(
                route_id,
                route,
                &plain_rel,
                "PACKAGES",
                "text/plain; charset=utf-8",
                false,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let map = parse_cran_packages_md5(
                    &out.body,
                    false,
                    route.max_packages_decompressed_bytes,
                    route.max_packages_entries,
                )?;
                Ok(map.get(&(package.to_owned(), version.to_owned())).cloned())
            }
            Ok(out) if out.status == StatusCode::NOT_FOUND => Ok(None),
            Ok(out) => Err(format!(
                "CRAN {plain_rel} returned HTTP {}",
                out.status.as_u16()
            )),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_package_artifact(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        contrib_dir: &str,
        filename: &str,
        package: &str,
        version: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel_path = format!("{contrib_dir}/{filename}");
        let expected_md5 = match self
            .resolve_package_md5(route_id, route, contrib_dir, package, version)
            .await
        {
            Ok(Some(m)) => Some(m),
            Ok(None) if route.require_md5 => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("CRAN PACKAGES missing MD5sum for `{package}_{version}`"),
                );
            }
            Ok(None) => None,
            Err(msg) if route.require_md5 => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(StatusCode::BAD_GATEWAY, &msg);
            }
            Err(_) => None,
        };

        self.serve_immutable_artifact(route_id, route, &rel_path, expected_md5, client_headers)
            .await
    }

    async fn handle_archive_package(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        self.serve_immutable_artifact(route_id, route, rel_path, None, client_headers)
            .await
    }

    async fn serve_immutable_artifact(
        &self,
        route_id: &str,
        route: &CranRouteConfig,
        rel_path: &str,
        expected_md5: Option<String>,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = cran_cache_key(route_id, "package", rel_path);
        let default_ct = if rel_path.ends_with(".zip") {
            "application/zip"
        } else {
            "application/x-gzip"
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

        let policy = match self.policy_for(route) {
            Ok(p) => p,
            Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            rel_path
        );
        let resp = match send_get_following_redirects(
            self.client_for(route),
            &upstream_url,
            &policy,
            &HeaderMap::new(),
            MAX_REDIRECT_HOPS,
            Some(DEFAULT_PROXY_USER_AGENT),
            "CRAN",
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
                &format!("CRAN package upstream returned HTTP {}", status.as_u16()),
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
                            &format!("oversize CRAN package stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if let Some(ref expected) = expected_md5
                    && md5_hex(&body) != *expected
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "oversize CRAN package failed MD5sum verification",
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
                        &format!("CRAN package stream failed: {e}"),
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
                        "CRAN package exceeded single-object limit mid-stream",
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
        if let Some(ref expected) = expected_md5 {
            let actual_md5 = md5_hex(&body);
            if actual_md5 != *expected {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return text_error(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "CRAN package `{rel_path}` MD5sum mismatch (expected {expected}, got {actual_md5})"
                    ),
                );
            }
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

fn cran_cache_key(route_id: &str, surface: &str, rel_path: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::Cran.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: rel_path.to_owned(),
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
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn parses_cran_source_binary_and_archive_paths_and_rejects_traversal() {
        assert_eq!(
            parse_cran_path("src/contrib/PACKAGES.gz"),
            Ok(CranSurface::PackagesIndex {
                contrib_dir: "src/contrib".into(),
                filename: "PACKAGES.gz".into(),
            })
        );
        assert_eq!(
            parse_cran_path("bin/macosx/big-sur-arm64/contrib/4.4/PACKAGES.rds"),
            Ok(CranSurface::PackagesIndex {
                contrib_dir: "bin/macosx/big-sur-arm64/contrib/4.4".into(),
                filename: "PACKAGES.rds".into(),
            })
        );
        assert_eq!(
            parse_cran_path("src/contrib/a11yShiny_0.1.4.tar.gz"),
            Ok(CranSurface::PackageArtifact {
                contrib_dir: "src/contrib".into(),
                filename: "a11yShiny_0.1.4.tar.gz".into(),
                package: "a11yShiny".into(),
                version: "0.1.4".into(),
            })
        );
        assert_eq!(
            parse_cran_path("bin/windows/contrib/4.4/ggplot2_3.5.1.zip"),
            Ok(CranSurface::PackageArtifact {
                contrib_dir: "bin/windows/contrib/4.4".into(),
                filename: "ggplot2_3.5.1.zip".into(),
                package: "ggplot2".into(),
                version: "3.5.1".into(),
            })
        );
        assert_eq!(
            parse_cran_path("src/contrib/Archive/dplyr/dplyr_1.0.0.tar.gz"),
            Ok(CranSurface::ArchivePackage {
                rel_path: "src/contrib/Archive/dplyr/dplyr_1.0.0.tar.gz".into(),
            })
        );
        assert_eq!(
            parse_cran_path("src/contrib/Meta/archive.rds"),
            Ok(CranSurface::MetaRds {
                rel_path: "src/contrib/Meta/archive.rds".into(),
            })
        );
        assert!(parse_cran_path("src/contrib/../etc/passwd").is_err());
        assert!(parse_cran_path("unknown/path/PACKAGES").is_err());
    }

    #[test]
    fn parses_plain_and_gzipped_cran_packages_and_enforces_bomb_caps() {
        let sample = b"Package: a11yShiny\n\
Version: 0.1.4\n\
Suggests: devtools,\n\
        testthat\n\
MD5sum: 7d459dbea2fc8efaa5d670ba6433c558\n\
\n\
Package: a5R\n\
Version: 1.0.0\n\
MD5sum: CCFFDA79D56DD3E935DD3DE1D60E4820\n";

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(sample).unwrap();
        let gz = enc.finish().unwrap();

        let map = parse_cran_packages_md5(&gz, true, 1024 * 1024, 100).unwrap();
        assert_eq!(
            map.get(&("a11yShiny".into(), "0.1.4".into()))
                .map(String::as_str),
            Some("7d459dbea2fc8efaa5d670ba6433c558")
        );
        assert_eq!(
            map.get(&("a5R".into(), "1.0.0".into())).map(String::as_str),
            Some("ccffda79d56dd3e935dd3de1d60e4820")
        );

        // Bomb cap by bytes and by entries.
        assert!(parse_cran_packages_md5(&gz, true, 32, 100).is_err());
        assert!(parse_cran_packages_md5(&gz, true, 1024 * 1024, 1).is_err());
    }
}
