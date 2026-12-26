use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use base64::Engine as _;
use bytes::Bytes;
use flate2::bufread::{GzDecoder, MultiGzDecoder};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::ApkRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy,
    send_get_following_redirects, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::sha1_util::sha1_digest;

const MAX_REDIRECT_HOPS: usize = 3;
const MAX_APK_CONTROL_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap for .SIGN / .PKGINFO streams

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApkSurface {
    /// Mutable signed repository index: `<repo_prefix>/APKINDEX.tar.gz`
    Index { repo_prefix: String },
    /// Immutable signed package: `<repo_prefix>/<filename>.apk`
    Package {
        repo_prefix: String,
        filename: String,
    },
}

/// Parses a path remainder under `/apk/<route_id>/` into a typed Alpine APK surface.
pub fn parse_apk_path(remainder: &str) -> Result<ApkSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Alpine APK path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in Alpine APK path".into());
    }

    let (repo_prefix, leaf) = trimmed
        .rsplit_once('/')
        .ok_or_else(|| "Alpine APK path must include <branch>/<repo>/<arch>/<file>".to_owned())?;
    validate_repo_prefix(repo_prefix)?;

    if leaf == "APKINDEX.tar.gz" {
        return Ok(ApkSurface::Index {
            repo_prefix: repo_prefix.to_owned(),
        });
    }

    if leaf.ends_with(".apk") && !leaf.contains("..") && leaf.len() > 4 {
        return Ok(ApkSurface::Package {
            repo_prefix: repo_prefix.to_owned(),
            filename: leaf.to_owned(),
        });
    }

    Err(format!("unsupported Alpine APK file `{leaf}`"))
}

fn validate_repo_prefix(prefix: &str) -> Result<(), String> {
    let segs: Vec<&str> = prefix.split('/').collect();
    if segs.len() < 2 || segs.len() > 5 {
        return Err(format!(
            "Alpine APK repo prefix `{prefix}` must have 2..=5 path segments"
        ));
    }
    for seg in segs {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        {
            return Err(format!("invalid Alpine APK repo segment `{seg}`"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkPackageSpec {
    pub size: u64,
    pub checksum_c: String,
    pub digest_tag: String,
}

/// Parses an Alpine `APKINDEX.tar.gz` (multi-member gzip tar stream) with hard decompression
/// and entry-count limits to prevent gzip bombs.
pub fn parse_apkindex_tar_gz(
    raw_tar_gz: &[u8],
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, ApkPackageSpec>, String> {
    let decoder = MultiGzDecoder::new(Cursor::new(raw_tar_gz));
    let mut limited = decoder.take(max_decompressed_bytes.saturating_add(1));
    let mut tar_bytes = Vec::new();
    limited
        .read_to_end(&mut tar_bytes)
        .map_err(|e| format!("failed decompressing APKINDEX.tar.gz: {e}"))?;

    if tar_bytes.len() as u64 > max_decompressed_bytes {
        return Err(format!(
            "APKINDEX.tar.gz decompressed size exceeds limit ({max_decompressed_bytes} bytes)"
        ));
    }

    let apkindex_text = extract_tar_member(&tar_bytes, "APKINDEX")
        .ok_or_else(|| "APKINDEX.tar.gz does not contain an `APKINDEX` member".to_owned())?;
    let text = std::str::from_utf8(apkindex_text)
        .map_err(|e| format!("APKINDEX member is not valid UTF-8: {e}"))?;

    parse_apkindex_text(text, max_entries)
}

fn parse_apkindex_text(
    text: &str,
    max_entries: u64,
) -> Result<HashMap<String, ApkPackageSpec>, String> {
    let mut map = HashMap::new();
    let mut pkg_name: Option<&str> = None;
    let mut pkg_ver: Option<&str> = None;
    let mut pkg_size: Option<u64> = None;
    let mut pkg_cksum: Option<&str> = None;

    let flush = |map: &mut HashMap<String, ApkPackageSpec>,
                 name: &mut Option<&str>,
                 ver: &mut Option<&str>,
                 size: &mut Option<u64>,
                 cksum: &mut Option<&str>|
     -> Result<(), String> {
        if let (Some(p), Some(v), Some(s), Some(c)) = (*name, *ver, *size, *cksum) {
            if map.len() as u64 >= max_entries {
                return Err(format!(
                    "APKINDEX exceeds max_index_entries ({max_entries})"
                ));
            }
            let digest_tag = hex::encode(Sha256::digest(c.as_bytes()))[..16].to_owned();
            map.insert(
                format!("{p}-{v}.apk"),
                ApkPackageSpec {
                    size: s,
                    checksum_c: c.to_owned(),
                    digest_tag,
                },
            );
        }
        *name = None;
        *ver = None;
        *size = None;
        *cksum = None;
        Ok(())
    };

    for line in text.lines() {
        if line.is_empty() {
            flush(
                &mut map,
                &mut pkg_name,
                &mut pkg_ver,
                &mut pkg_size,
                &mut pkg_cksum,
            )?;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k {
                "P" => pkg_name = Some(v),
                "V" => pkg_ver = Some(v),
                "S" => pkg_size = v.trim().parse::<u64>().ok(),
                "C" => pkg_cksum = Some(v.trim()),
                _ => {}
            }
        }
    }
    flush(
        &mut map,
        &mut pkg_name,
        &mut pkg_ver,
        &mut pkg_size,
        &mut pkg_cksum,
    )?;

    if map.is_empty() {
        return Err("APKINDEX contained zero valid package entries".into());
    }
    Ok(map)
}

/// Scans POSIX ustar tar blocks (including across concatenated tar streams where a 1024-byte
/// zero trailer separates streams) and returns the bytes of the named member.
fn extract_tar_member<'a>(tar_bytes: &'a [u8], target_name: &str) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let header = &tar_bytes[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            pos += 512;
            continue;
        }
        let name = parse_tar_cstr(&header[0..100]);
        let size = parse_tar_octal(&header[124..136])?;
        let data_start = pos + 512;
        let data_end = data_start.checked_add(size)?;
        if data_end > tar_bytes.len() {
            return None;
        }
        let normalized = name.trim_start_matches("./");
        if normalized == target_name {
            return Some(&tar_bytes[data_start..data_end]);
        }
        let padded = (size + 511) & !511;
        pos = data_start.checked_add(padded)?;
    }
    None
}

fn first_tar_member_name(tar_bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let header = &tar_bytes[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            pos += 512;
            continue;
        }
        let name = parse_tar_cstr(&header[0..100]);
        return Some(name.trim_start_matches("./").to_owned());
    }
    None
}

fn parse_tar_cstr(slice: &[u8]) -> &str {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).unwrap_or("")
}

fn parse_tar_octal(slice: &[u8]) -> Option<usize> {
    let s = parse_tar_cstr(slice).trim();
    if s.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(s, 8).ok()
}

/// Verifies an Alpine `.apk` v2 package against its `APKINDEX` entry (`S:` exact size and
/// `C: Q1<base64(sha1)>` of the compressed control gzip stream containing `.PKGINFO`).
pub fn verify_apk_package(apk_bytes: &[u8], spec: &ApkPackageSpec) -> Result<(), String> {
    if apk_bytes.len() as u64 != spec.size {
        return Err(format!(
            "APK size mismatch: got {} bytes, expected {} bytes",
            apk_bytes.len(),
            spec.size
        ));
    }

    let expected_sha1_b64 = spec
        .checksum_c
        .strip_prefix("Q1")
        .ok_or_else(|| format!("unsupported Alpine checksum format `{}`", spec.checksum_c))?;
    let expected_sha1 = base64::engine::general_purpose::STANDARD
        .decode(expected_sha1_b64)
        .map_err(|e| format!("invalid base64 in APKINDEX C: field: {e}"))?;
    if expected_sha1.len() != 20 {
        return Err("APKINDEX Q1 checksum did not decode to 20-byte SHA-1".into());
    }

    // Read stream 0 (either `.SIGN.*` for signed APK or `.PKGINFO` for unsigned APK).
    let (stream0_end, stream0_tar) = read_single_gzip_member(apk_bytes, 0)?;
    let stream0_first = first_tar_member_name(&stream0_tar)
        .ok_or_else(|| "APK first gzip stream contained no tar header".to_owned())?;

    let (control_slice, data_start) = if stream0_first.starts_with(".SIGN.") {
        let (stream1_end, stream1_tar) = read_single_gzip_member(apk_bytes, stream0_end)?;
        if extract_tar_member(&stream1_tar, ".PKGINFO").is_none() {
            return Err("signed APK control stream missing `.PKGINFO`".into());
        }
        (&apk_bytes[stream0_end..stream1_end], stream1_end)
    } else if extract_tar_member(&stream0_tar, ".PKGINFO").is_some() {
        (&apk_bytes[..stream0_end], stream0_end)
    } else {
        return Err(format!(
            "APK first stream unexpected member `{stream0_first}`"
        ));
    };

    // Ensure the trailing data gzip stream exists and starts with valid gzip magic (1f 8b).
    if data_start + 2 > apk_bytes.len()
        || apk_bytes[data_start] != 0x1f
        || apk_bytes[data_start + 1] != 0x8b
    {
        return Err("APK missing valid data gzip stream header".into());
    }

    let actual_sha1 = sha1_digest(control_slice);
    if actual_sha1.as_slice() != expected_sha1.as_slice() {
        return Err("APK control stream failed Q1 SHA-1 integrity verification".into());
    }

    Ok(())
}

/// Decompresses exactly one gzip member starting at `offset` in `buf`, returning
/// `(next_offset, decompressed_bytes)` with a strict memory cap.
fn read_single_gzip_member(buf: &[u8], offset: usize) -> Result<(usize, Vec<u8>), String> {
    if offset + 2 > buf.len() || buf[offset] != 0x1f || buf[offset + 1] != 0x8b {
        return Err(format!("missing gzip header at offset {offset}"));
    }
    let cursor = Cursor::new(&buf[offset..]);
    let mut decoder = GzDecoder::new(cursor);
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|e| format!("gzip member decode failed at offset {offset}: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_APK_CONTROL_DECOMPRESSED_BYTES {
            return Err("APK control/signature gzip member exceeds safety cap".into());
        }
        out.extend_from_slice(&chunk[..n]);
    }
    let consumed = decoder.into_inner().position() as usize;
    if consumed == 0 {
        return Err("gzip member consumed zero bytes".into());
    }
    Ok((offset + consumed, out))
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

#[derive(Debug, Clone)]
struct ParsedIndexCacheEntry {
    index_sha256: String,
    packages: Arc<HashMap<String, ApkPackageSpec>>,
}

pub struct ApkAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, ApkRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_indexes: Mutex<HashMap<String, IndexFlightRx>>,
    parsed_indexes: RwLock<HashMap<String, ParsedIndexCacheEntry>>,
}

impl ApkAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, ApkRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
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
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
            in_flight_indexes: Mutex::new(HashMap::new()),
            parsed_indexes: RwLock::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&ApkRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn repo_base_url(&self, route_id: &str) -> String {
        format!("{}/apk/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &ApkRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/apk/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on Alpine APK routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Alpine APK route");
        };

        let surface = match parse_apk_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        let is_private_req = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private_req {
            let mut resp = self
                .private_pass_through(route, remainder, client_headers)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            ApkSurface::Index { repo_prefix } => {
                self.metrics
                    .apk_index_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_apkindex(route_id, route, &repo_prefix, client_headers, false)
                    .await
            }
            ApkSurface::Package {
                repo_prefix,
                filename,
            } => {
                self.metrics
                    .apk_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_apk_package(route_id, route, &repo_prefix, &filename, client_headers)
                    .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of `<repo_prefix>/APKINDEX.tar.gz` (e.g. `v3.21/main/aarch64`).
    pub async fn force_refresh_repo(
        &self,
        route_id: &str,
        raw_repo_prefix: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_repo_prefix.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown apk route `{route_id}`")),
            };
        };
        let repo_prefix = raw_repo_prefix.trim().trim_matches('/');
        let repo_prefix = repo_prefix
            .strip_suffix("/APKINDEX.tar.gz")
            .unwrap_or(repo_prefix);
        if let Err(msg) = validate_repo_prefix(repo_prefix) {
            return ResourceRefreshResult {
                resource: raw_repo_prefix.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(msg),
            };
        }

        let empty = HeaderMap::new();
        let resp = self
            .handle_apkindex(route_id, route, repo_prefix, &empty, true)
            .await;
        if resp.status == StatusCode::OK {
            let state = resp
                .headers
                .get("x-ocp-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown");
            let outcome = if state == "revalidated-hit" {
                ResourceRefreshOutcome::Unchanged
            } else {
                ResourceRefreshOutcome::Updated
            };
            ResourceRefreshResult {
                resource: repo_prefix.to_owned(),
                outcome,
                detail: Some(format!("apkindex={state}")),
            }
        } else {
            ResourceRefreshResult {
                resource: repo_prefix.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream APKINDEX returned HTTP {}", resp.status)),
            }
        }
    }

    async fn handle_apkindex(
        &self,
        route_id: &str,
        route: &ApkRouteConfig,
        repo_prefix: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = apkindex_cache_key(route_id, repo_prefix);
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
            return build_apkindex_response(
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{repo_prefix}");
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_indexes.lock().await;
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
                    build_apkindex_response(
                        outcome.body,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(StatusCode::BAD_GATEWAY, "APKINDEX singleflight aborted"),
            };
        }

        let result = self
            .fetch_apkindex_from_origin(route_id, route, &key, cached.as_ref(), repo_prefix)
            .await;

        {
            let mut guard = self.in_flight_indexes.lock().await;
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
                build_apkindex_response(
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

    async fn fetch_apkindex_from_origin(
        &self,
        route_id: &str,
        route: &ApkRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        repo_prefix: &str,
    ) -> Result<IndexFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{repo_prefix}/APKINDEX.tar.gz",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = build_apk_policy(route)?;

        let mut req_headers = HeaderMap::new();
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

        let resp = self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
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
                return Ok(IndexFetchOutcome {
                    status: StatusCode::OK,
                    body: opened.body,
                    etag: entry.validator.etag.clone(),
                    last_modified: entry.validator.last_modified.clone(),
                    cache_status: "revalidated-hit",
                });
            }
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading upstream APKINDEX.tar.gz: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(IndexFetchOutcome {
                status,
                body: raw_bytes,
                etag: None,
                last_modified: None,
                cache_status: "pass-through",
            });
        }

        // Validate and parse APKINDEX.tar.gz before caching (preserves original signed bytes intact).
        let parsed = match parse_apkindex_tar_gz(
            &raw_bytes,
            route.max_index_decompressed_bytes,
            route.max_index_entries,
        ) {
            Ok(p) => p,
            Err(msg) => {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(msg);
            }
        };

        let sha_hex = hex::encode(Sha256::digest(&raw_bytes));
        {
            let cache_key_str = format!("{route_id}:{repo_prefix}");
            self.parsed_indexes.write().await.insert(
                cache_key_str,
                ParsedIndexCacheEntry {
                    index_sha256: sha_hex.clone(),
                    packages: Arc::new(parsed),
                },
            );
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/gzip".into())],
                sha256_hex: sha_hex,
                content_length: raw_bytes.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(
                    key,
                    &meta,
                    &raw_bytes,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }

        Ok(IndexFetchOutcome {
            status: StatusCode::OK,
            body: raw_bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status: "origin-fill",
        })
    }

    async fn resolve_trusted_apk_spec(
        &self,
        route_id: &str,
        route: &ApkRouteConfig,
        repo_prefix: &str,
        filename: &str,
    ) -> Result<ApkPackageSpec, String> {
        let index_key = apkindex_cache_key(route_id, repo_prefix);
        let mem_key = format!("{route_id}:{repo_prefix}");

        // 1. Check shared cache for current APKINDEX generation and reuse parsed map if SHA matches.
        if let LookupResult::Hit(entry) = self.cache.lookup(&index_key).await {
            if let Some(cached_parsed) = self.parsed_indexes.read().await.get(&mem_key).cloned()
                && cached_parsed.index_sha256 == entry.sha256_hex
                && let Some(spec) = cached_parsed.packages.get(filename)
            {
                return Ok(spec.clone());
            }

            if let OpenResult::Hit(opened) = self.cache.open_full(&index_key, &entry).await {
                let parsed = parse_apkindex_tar_gz(
                    &opened.body,
                    route.max_index_decompressed_bytes,
                    route.max_index_entries,
                )?;
                let spec_opt = parsed.get(filename).cloned();
                self.parsed_indexes.write().await.insert(
                    mem_key.clone(),
                    ParsedIndexCacheEntry {
                        index_sha256: entry.sha256_hex.clone(),
                        packages: Arc::new(parsed),
                    },
                );
                if let Some(spec) = spec_opt {
                    return Ok(spec);
                }
            }
        }

        // 2. Fetch fresh APKINDEX.tar.gz from origin and resolve the package spec.
        let outcome = self
            .fetch_apkindex_from_origin(route_id, route, &index_key, None, repo_prefix)
            .await?;
        if outcome.status != StatusCode::OK {
            return Err(format!(
                "upstream APKINDEX for `{repo_prefix}` returned HTTP {}",
                outcome.status
            ));
        }
        let guard = self.parsed_indexes.read().await;
        guard
            .get(&mem_key)
            .and_then(|e| e.packages.get(filename))
            .cloned()
            .ok_or_else(|| {
                format!("package `{filename}` not found in APKINDEX for `{repo_prefix}`")
            })
    }

    async fn handle_apk_package(
        &self,
        route_id: &str,
        route: &ApkRouteConfig,
        repo_prefix: &str,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let spec = match self
            .resolve_trusted_apk_spec(route_id, route, repo_prefix, filename)
            .await
        {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "apk".into(),
            route_id: route_id.into(),
            surface: "package".into(),
            share_scope: "public".into(),
            resource_id: format!("{repo_prefix}/{filename}#{}", spec.digest_tag),
            representation: "apk".into(),
        };

        let now = self.clock.now_secs();
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && now < entry.expires_at
        {
            let etag = entry.validator.etag.as_deref();
            let last_modified = entry.validator.last_modified.as_deref();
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
                last_modified,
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
                return build_package_response(etag, last_modified, opened.body, "direct-hit");
            }
        }

        let upstream_url = format!(
            "{}/{repo_prefix}/{filename}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_apk_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let empty = HeaderMap::new();
        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &empty)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if status != StatusCode::OK {
            let body = resp.bytes().await.unwrap_or_default();
            self.metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .origin_body_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let declared_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let mut spool_writer = match self.spool.begin(declared_len) {
            Ok(w) => w,
            Err(SpoolError::ObjectTooLarge { .. })
            | Err(SpoolError::ConcurrentBudgetExhausted { .. }) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("failed reading oversize APK package: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_package_response(None, None, body, "oversize-pass-through");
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
                        &format!("upstream APK stream failed: {e}"),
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
                        "upstream APK package exceeded single-object limit mid-stream",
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
        let sha256_hex = staged.sha256_hex().to_owned();
        drop(staged);

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(actual_len, Ordering::Relaxed);

        if let Err(msg) = verify_apk_package(&raw_bytes, &spec) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_GATEWAY, &msg);
        }

        let body = Bytes::from(raw_bytes);
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"sha256-{}\"", &sha256_hex[..16])));
        validator.etag = etag.clone();

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                sha256_hex,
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

        build_package_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn private_pass_through(
        &self,
        route: &ApkRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            remainder.trim_start_matches('/')
        );
        let policy = match build_apk_policy(route) {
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
        route: &ApkRouteConfig,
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
            "APK",
        )
        .await
    }
}

fn apkindex_cache_key(route_id: &str, repo_prefix: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "apk".into(),
        route_id: route_id.into(),
        surface: "apkindex".into(),
        share_scope: "public".into(),
        resource_id: format!("{repo_prefix}/APKINDEX.tar.gz"),
        representation: "tar-gz".into(),
    }
}

fn build_apk_policy(route: &ApkRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(&route.upstream_base_url, &[], route.allow_private_upstream)
}

fn build_apkindex_response(
    body: Bytes,
    etag: Option<&str>,
    last_modified: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    if client_if_none_match_matches(client_headers, etag) {
        return build_not_modified(etag, cache_status);
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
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

fn build_package_response(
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
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn tar_member_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (path, content) in entries {
            let mut header = [0u8; 512];
            header[..path.len()].copy_from_slice(path.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", content.len());
            header[124..136].copy_from_slice(size_oct.as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].copy_from_slice(b"        ");
            header[156] = b'0';
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(content);
            let pad = (512 - (content.len() % 512)) % 512;
            tar.resize(tar.len() + pad, 0);
        }
        tar.resize(tar.len() + 1024, 0);
        tar
    }

    fn gzip_slice(data: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn parses_alpine_paths_and_rejects_traversal() {
        assert_eq!(
            parse_apk_path("v3.21/main/aarch64/APKINDEX.tar.gz"),
            Ok(ApkSurface::Index {
                repo_prefix: "v3.21/main/aarch64".into(),
            })
        );
        assert_eq!(
            parse_apk_path("v3.21/main/aarch64/alpine-keys-2.5-r0.apk"),
            Ok(ApkSurface::Package {
                repo_prefix: "v3.21/main/aarch64".into(),
                filename: "alpine-keys-2.5-r0.apk".into(),
            })
        );
        assert!(parse_apk_path("v3.21/../etc/passwd").is_err());
        assert!(parse_apk_path("v3.21/main/aarch64/random.txt").is_err());
    }

    #[test]
    fn parses_signed_apkindex_and_verifies_three_stream_signed_apk() {
        let sign_stream = gzip_slice(&tar_member_bytes(&[(
            ".SIGN.RSA.alpine-test.rsa.pub",
            b"fake-rsa-sig",
        )]));
        let control_stream = gzip_slice(&tar_member_bytes(&[(
            ".PKGINFO",
            b"pkgname = tiny-apk\npkgver = 1.0-r0\n",
        )]));
        let data_stream = gzip_slice(&tar_member_bytes(&[("usr/bin/tiny", b"hello-alpine\n")]));

        let mut apk = Vec::new();
        apk.extend_from_slice(&sign_stream);
        apk.extend_from_slice(&control_stream);
        apk.extend_from_slice(&data_stream);

        let q1 = format!(
            "Q1{}",
            base64::engine::general_purpose::STANDARD.encode(sha1_digest(&control_stream))
        );
        let idx_text = format!("C:{q1}\nP:tiny-apk\nV:1.0-r0\nS:{}\n\n", apk.len());
        let mut apkindex = Vec::new();
        apkindex.extend_from_slice(&sign_stream);
        apkindex.extend_from_slice(&gzip_slice(&tar_member_bytes(&[
            ("DESCRIPTION", b"v3.21-test"),
            ("APKINDEX", idx_text.as_bytes()),
        ])));

        let parsed = parse_apkindex_tar_gz(&apkindex, 1024 * 1024, 1000).unwrap();
        let spec = parsed.get("tiny-apk-1.0-r0.apk").expect("package parsed");
        assert_eq!(spec.size, apk.len() as u64);
        assert_eq!(spec.checksum_c, q1);
        assert!(verify_apk_package(&apk, spec).is_ok());

        // Tampering a byte in control stream must fail Q1 SHA-1 check.
        let mut tampered = apk.clone();
        let idx_to_flip = sign_stream.len() + 12;
        tampered[idx_to_flip] ^= 0xff;
        assert!(verify_apk_package(&tampered, spec).is_err());

        // Decompression bomb cap rejects oversized index.
        assert!(parse_apkindex_tar_gz(&apkindex, 128, 1000).is_err());
    }
}
