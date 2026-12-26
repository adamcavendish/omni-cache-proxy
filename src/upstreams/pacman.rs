use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use base64::Engine as _;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock, watch};
use xz2::read::XzDecoder;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::PacmanRouteConfig;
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

const MAX_REDIRECT_HOPS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacmanSurface {
    /// Mutable repository database: `<repo_prefix>/<repo>.db` (or `.files`, `.db.tar.*`)
    RepoDb {
        repo_prefix: String,
        filename: String,
    },
    /// Mutable detached database signature: `<repo_prefix>/<repo>.db.sig`
    RepoDbSig {
        repo_prefix: String,
        filename: String,
    },
    /// Immutable package archive: `<repo_prefix>/<pkg>.pkg.tar.{zst,xz,gz,bz2}`
    Package {
        repo_prefix: String,
        filename: String,
    },
    /// Immutable detached package signature: `<repo_prefix>/<pkg>.pkg.tar.{zst,xz,gz,bz2}.sig`
    PackageSig {
        repo_prefix: String,
        filename: String,
        pkg_filename: String,
    },
}

/// Parses a path remainder under `/pacman/<route_id>/` into a typed Pacman repository surface.
pub fn parse_pacman_path(remainder: &str) -> Result<PacmanSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Pacman repository path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in Pacman repository path".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid Pacman path segment `{seg}`"));
        }
    }

    let (repo_prefix, leaf) = match trimmed.rsplit_once('/') {
        Some((p, l)) => (p.to_owned(), l),
        None => (String::new(), trimmed),
    };

    if let Some(pkg_file) = leaf.strip_suffix(".sig") {
        if is_pacman_pkg_filename(pkg_file) {
            return Ok(PacmanSurface::PackageSig {
                repo_prefix,
                filename: leaf.to_owned(),
                pkg_filename: pkg_file.to_owned(),
            });
        }
        if is_pacman_db_filename(pkg_file) {
            return Ok(PacmanSurface::RepoDbSig {
                repo_prefix,
                filename: leaf.to_owned(),
            });
        }
        return Err(format!("unsupported Pacman signature file `{leaf}`"));
    }

    if is_pacman_db_filename(leaf) {
        return Ok(PacmanSurface::RepoDb {
            repo_prefix,
            filename: leaf.to_owned(),
        });
    }

    if is_pacman_pkg_filename(leaf) {
        return Ok(PacmanSurface::Package {
            repo_prefix,
            filename: leaf.to_owned(),
        });
    }

    Err(format!("unsupported Pacman file `{leaf}`"))
}

fn is_pacman_db_filename(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        ".db",
        ".db.tar.gz",
        ".db.tar.zst",
        ".db.tar.xz",
        ".files",
        ".files.tar.gz",
        ".files.tar.zst",
        ".files.tar.xz",
    ];
    SUFFIXES
        .iter()
        .any(|suf| name.len() > suf.len() && name.ends_with(suf))
}

fn is_pacman_pkg_filename(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2"];
    SUFFIXES
        .iter()
        .any(|suf| name.len() > suf.len() && name.ends_with(suf))
}

/// Derives candidate `<db>.db` filenames for a `repo_prefix` so a cold replica without in-RAM
/// hints can locate the authoritative cached `.db` in shared storage.
pub fn candidate_db_filenames(repo_prefix: &str, known_dbs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |name: String| {
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    };

    for db in known_dbs {
        push(db.clone());
    }

    let segs: Vec<&str> = repo_prefix.split('/').filter(|s| !s.is_empty()).collect();
    if let Some(first) = segs.first() {
        push(format!("{first}.db"));
    }
    if let Some(last) = segs.last() {
        push(format!("{last}.db"));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacmanPackageSpec {
    pub csize: u64,
    pub sha256_hex: String,
    pub pgpsig_bytes: Option<Vec<u8>>,
    pub digest_tag: String,
}

/// Decompresses (gzip / zstd / xz / uncompressed tar) and parses all `<pkg>/desc` entries from
/// an Arch/Pacman `.db` archive under hard byte and entry-count limits.
pub fn parse_pacman_db(
    raw: &[u8],
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, PacmanPackageSpec>, String> {
    let tar_bytes = decompress_db_bounded(raw, max_decompressed_bytes)?;
    let mut packages = HashMap::new();

    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let header = &tar_bytes[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            pos += 512;
            continue;
        }
        let name = parse_tar_cstr(&header[0..100]);
        let prefix = parse_tar_cstr(&header[345..500]);
        let full_name = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let Some(size) = parse_tar_octal(&header[124..136]) else {
            return Err("invalid tar size header in Pacman .db".into());
        };
        let typeflag = header[156];
        let data_start = pos + 512;
        let Some(data_end) = data_start.checked_add(size) else {
            return Err("tar member overflow in Pacman .db".into());
        };
        if data_end > tar_bytes.len() {
            return Err("truncated tar member in Pacman .db".into());
        }

        if (typeflag == b'0' || typeflag == 0) && full_name.ends_with("/desc") {
            let desc_text = std::str::from_utf8(&tar_bytes[data_start..data_end])
                .map_err(|e| format!("Pacman desc `{full_name}` is not valid UTF-8: {e}"))?;
            if let Some((filename, spec)) = parse_pacman_desc(desc_text) {
                if packages.len() as u64 >= max_entries {
                    return Err(format!("Pacman .db exceeds max_db_entries ({max_entries})"));
                }
                packages.insert(filename, spec);
            }
        }

        let padded = (size + 511) & !511;
        pos = match data_start.checked_add(padded) {
            Some(next) => next,
            None => break,
        };
    }

    if packages.is_empty() {
        return Err("Pacman .db contained zero valid package desc entries".into());
    }
    Ok(packages)
}

fn parse_pacman_desc(desc: &str) -> Option<(String, PacmanPackageSpec)> {
    let mut section = "";
    let mut filename: Option<String> = None;
    let mut csize: Option<u64> = None;
    let mut sha256_hex: Option<String> = None;
    let mut pgpsig_b64 = String::new();

    for raw_line in desc.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            section = "";
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') {
            section = line;
            continue;
        }
        match section {
            "%FILENAME%" => filename = Some(line.to_owned()),
            "%CSIZE%" => csize = line.parse::<u64>().ok(),
            "%SHA256SUM%" => {
                let lower = line.to_ascii_lowercase();
                if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                    sha256_hex = Some(lower);
                }
            }
            "%PGPSIG%" => pgpsig_b64.push_str(line),
            _ => {}
        }
    }

    let filename = filename?;
    let csize = csize?;
    let sha256_hex = sha256_hex?;
    let pgpsig_bytes = if pgpsig_b64.is_empty() {
        None
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(&pgpsig_b64)
            .ok()
    };
    let digest_tag = format!("sha256-{}", &sha256_hex[..16]);
    Some((
        filename,
        PacmanPackageSpec {
            csize,
            sha256_hex,
            pgpsig_bytes,
            digest_tag,
        },
    ))
}

fn decompress_db_bounded(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, String> {
    let limit = max_bytes.saturating_add(1);
    let mut out = Vec::new();
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut dec = GzDecoder::new(Cursor::new(raw)).take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing gzip Pacman .db: {e}"))?;
    } else if raw.len() >= 4 && raw[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw))
            .map_err(|e| format!("failed initializing zstd decoder for Pacman .db: {e}"))?;
        let mut dec = decoder.take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing zstd Pacman .db: {e}"))?;
    } else if raw.len() >= 6 && raw[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        let mut dec = XzDecoder::new(Cursor::new(raw)).take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing xz Pacman .db: {e}"))?;
    } else {
        if raw.len() as u64 > max_bytes {
            return Err(format!(
                "Pacman .db exceeds max_db_decompressed_bytes ({max_bytes})"
            ));
        }
        return Ok(raw.to_vec());
    }

    if out.len() as u64 > max_bytes {
        return Err(format!(
            "Pacman .db decompressed size exceeds max_db_decompressed_bytes ({max_bytes})"
        ));
    }
    Ok(out)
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

type DbFlightRx = watch::Receiver<Option<Result<DbFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct DbFetchOutcome {
    status: StatusCode,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

#[derive(Debug, Clone)]
struct ParsedDbCacheEntry {
    db_sha256: String,
    packages: Arc<HashMap<String, PacmanPackageSpec>>,
}

pub struct PacmanAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, PacmanRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_dbs: Mutex<HashMap<String, DbFlightRx>>,
    parsed_dbs: RwLock<HashMap<String, ParsedDbCacheEntry>>,
}

impl PacmanAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, PacmanRouteConfig>,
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
            in_flight_dbs: Mutex::new(HashMap::new()),
            parsed_dbs: RwLock::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&PacmanRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn mirror_base_url(&self, route_id: &str) -> String {
        format!("{}/pacman/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &PacmanRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/pacman/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on Pacman repository routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Pacman route");
        };

        let surface = match parse_pacman_path(remainder) {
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
            PacmanSurface::RepoDb {
                repo_prefix,
                filename,
            } => {
                self.metrics
                    .pacman_db_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_repo_db(
                    route_id,
                    route,
                    &repo_prefix,
                    &filename,
                    client_headers,
                    false,
                )
                .await
            }
            PacmanSurface::RepoDbSig {
                repo_prefix,
                filename,
            } => {
                self.metrics
                    .pacman_db_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_repo_db_sig(route_id, route, &repo_prefix, &filename, client_headers)
                    .await
            }
            PacmanSurface::Package {
                repo_prefix,
                filename,
            } => {
                self.metrics
                    .pacman_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package(route_id, route, &repo_prefix, &filename, client_headers)
                    .await
            }
            PacmanSurface::PackageSig {
                repo_prefix,
                filename,
                pkg_filename,
            } => {
                self.metrics
                    .pacman_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_package_sig(
                    route_id,
                    route,
                    &repo_prefix,
                    &filename,
                    &pkg_filename,
                    client_headers,
                )
                .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of a Pacman repo database (accepts either
    /// `core/os/x86_64/core.db` or `core/os/x86_64`).
    pub async fn force_refresh_db(
        &self,
        route_id: &str,
        raw_resource: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_resource.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown pacman route `{route_id}`")),
            };
        };
        let cleaned = raw_resource.trim().trim_matches('/');
        if cleaned.is_empty() || cleaned.contains("..") || cleaned.contains('\\') {
            return ResourceRefreshResult {
                resource: raw_resource.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid Pacman database resource".into()),
            };
        }

        let (repo_prefix, db_filename) = match cleaned.rsplit_once('/') {
            Some((prefix, leaf)) if is_pacman_db_filename(leaf) => {
                (prefix.to_owned(), leaf.to_owned())
            }
            _ => {
                let first = cleaned.split('/').next().unwrap_or("core");
                (cleaned.to_owned(), format!("{first}.db"))
            }
        };

        let empty = HeaderMap::new();
        let resp = self
            .handle_repo_db(route_id, route, &repo_prefix, &db_filename, &empty, true)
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
                resource: format!("{repo_prefix}/{db_filename}"),
                outcome,
                detail: Some(format!("db={state}")),
            }
        } else {
            ResourceRefreshResult {
                resource: format!("{repo_prefix}/{db_filename}"),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream .db returned HTTP {}", resp.status)),
            }
        }
    }

    async fn handle_repo_db(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        repo_prefix: &str,
        filename: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = db_cache_key(route_id, repo_prefix, filename);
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
            return build_db_response(
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{repo_prefix}:{filename}");
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_dbs.lock().await;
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
                    build_db_response(
                        outcome.body,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(StatusCode::BAD_GATEWAY, "Pacman .db singleflight aborted"),
            };
        }

        let result = self
            .fetch_repo_db_from_origin(
                route_id,
                route,
                &key,
                cached.as_ref(),
                repo_prefix,
                filename,
            )
            .await;

        {
            let mut guard = self.in_flight_dbs.lock().await;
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
                build_db_response(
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

    async fn fetch_repo_db_from_origin(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        repo_prefix: &str,
        filename: &str,
    ) -> Result<DbFetchOutcome, String> {
        let upstream_url = join_repo_url(&route.upstream_base_url, repo_prefix, filename);
        let policy = build_pacman_policy(route)?;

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
                return Ok(DbFetchOutcome {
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
            .map_err(|e| format!("failed reading upstream Pacman .db: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(DbFetchOutcome {
                status,
                body: raw_bytes,
                etag: None,
                last_modified: None,
                cache_status: "pass-through",
            });
        }

        // Validate and parse .db tar archive under hard caps before caching.
        let parsed = match parse_pacman_db(
            &raw_bytes,
            route.max_db_decompressed_bytes,
            route.max_db_entries,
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
            let mem_key = format!("{route_id}:{repo_prefix}:{filename}");
            self.parsed_dbs.write().await.insert(
                mem_key,
                ParsedDbCacheEntry {
                    db_sha256: sha_hex.clone(),
                    packages: Arc::new(parsed),
                },
            );
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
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

        Ok(DbFetchOutcome {
            status: StatusCode::OK,
            body: raw_bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status: "origin-fill",
        })
    }

    async fn handle_repo_db_sig(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        repo_prefix: &str,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "pacman".into(),
            route_id: route_id.into(),
            surface: "repo_db_sig".into(),
            share_scope: "public".into(),
            resource_id: join_rel(repo_prefix, filename),
            representation: "sig".into(),
        };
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
            self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .cache_served_bytes
                .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
            return build_db_response(
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let upstream_url = join_repo_url(&route.upstream_base_url, repo_prefix, filename);
        let policy = match build_pacman_policy(route) {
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
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        if status != StatusCode::OK {
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                sha256_hex: hex::encode(Sha256::digest(&body)),
                content_length: body.len() as u64,
                config_revision: self.config_revision,
            };
            let _ = self
                .cache
                .fill_bytes(
                    &key,
                    &meta,
                    &body,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await;
        }
        build_db_response(
            body,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            client_headers,
            "origin-fill",
        )
    }

    async fn resolve_package_spec(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        repo_prefix: &str,
        pkg_filename: &str,
    ) -> Result<PacmanPackageSpec, String> {
        let prefix_tag = format!("{route_id}:{repo_prefix}:");
        let known_dbs: Vec<String> = self
            .parsed_dbs
            .read()
            .await
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix_tag).map(str::to_owned))
            .collect();
        let candidates = candidate_db_filenames(repo_prefix, &known_dbs);

        // Pass 1: Stateless shared-cache lookup across candidate .db names (0 origin calls on Replica B!).
        for db_file in &candidates {
            let key = db_cache_key(route_id, repo_prefix, db_file);
            let mem_key = format!("{route_id}:{repo_prefix}:{db_file}");
            if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
                if let Some(cached_parsed) = self.parsed_dbs.read().await.get(&mem_key).cloned()
                    && cached_parsed.db_sha256 == entry.sha256_hex
                    && let Some(spec) = cached_parsed.packages.get(pkg_filename)
                {
                    return Ok(spec.clone());
                }
                if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
                    && let Ok(parsed) = parse_pacman_db(
                        &opened.body,
                        route.max_db_decompressed_bytes,
                        route.max_db_entries,
                    )
                {
                    let spec_opt = parsed.get(pkg_filename).cloned();
                    self.parsed_dbs.write().await.insert(
                        mem_key,
                        ParsedDbCacheEntry {
                            db_sha256: entry.sha256_hex.clone(),
                            packages: Arc::new(parsed),
                        },
                    );
                    if let Some(spec) = spec_opt {
                        return Ok(spec);
                    }
                }
            }
        }

        // Pass 2: Fetch primary candidate .db from origin and resolve the package spec.
        for db_file in &candidates {
            let key = db_cache_key(route_id, repo_prefix, db_file);
            let mem_key = format!("{route_id}:{repo_prefix}:{db_file}");
            if let Ok(outcome) = self
                .fetch_repo_db_from_origin(route_id, route, &key, None, repo_prefix, db_file)
                .await
                && outcome.status == StatusCode::OK
                && let Some(spec) = self
                    .parsed_dbs
                    .read()
                    .await
                    .get(&mem_key)
                    .and_then(|e| e.packages.get(pkg_filename))
                    .cloned()
            {
                return Ok(spec);
            }
        }

        Err(format!(
            "package `{pkg_filename}` not found in trusted Pacman .db for `{repo_prefix}`"
        ))
    }

    async fn handle_package(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        repo_prefix: &str,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let spec = match self
            .resolve_package_spec(route_id, route, repo_prefix, filename)
            .await
        {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "pacman".into(),
            route_id: route_id.into(),
            surface: "package".into(),
            share_scope: "public".into(),
            resource_id: format!("{}#{}", join_rel(repo_prefix, filename), spec.digest_tag),
            representation: "pkg".into(),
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
                return build_binary_response(etag, last_modified, opened.body, true, "direct-hit");
            }
        }

        let upstream_url = join_repo_url(&route.upstream_base_url, repo_prefix, filename);
        let policy = match build_pacman_policy(route) {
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
            Err(
                SpoolError::ObjectTooLarge { .. } | SpoolError::ConcurrentBudgetExhausted { .. },
            ) => {
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        return text_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("failed reading oversize Pacman package: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_binary_response(None, None, body, false, "oversize-pass-through");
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
                        &format!("upstream Pacman package stream failed: {e}"),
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
                        "upstream Pacman package exceeded single-object limit mid-stream",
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

        if actual_len != spec.csize {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "Pacman package %CSIZE% mismatch: got {actual_len}, expected {}",
                    spec.csize
                ),
            );
        }

        if sha256_hex != spec.sha256_hex {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Pacman package failed %SHA256SUM% integrity verification",
            );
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

        build_binary_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            true,
            cache_status,
        )
    }

    async fn handle_package_sig(
        &self,
        route_id: &str,
        route: &PacmanRouteConfig,
        repo_prefix: &str,
        filename: &str,
        pkg_filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let spec = match self
            .resolve_package_spec(route_id, route, repo_prefix, pkg_filename)
            .await
        {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "pacman".into(),
            route_id: route_id.into(),
            surface: "package_sig".into(),
            share_scope: "public".into(),
            resource_id: format!("{}#{}", join_rel(repo_prefix, filename), spec.digest_tag),
            representation: "sig".into(),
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
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                self.metrics.direct_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_served_bytes
                    .fetch_add(opened.body.len() as u64, Ordering::Relaxed);
                return build_binary_response(
                    etag,
                    last_modified,
                    opened.body,
                    false,
                    "direct-hit",
                );
            }
        }

        let upstream_url = join_repo_url(&route.upstream_base_url, repo_prefix, filename);
        let policy = match build_pacman_policy(route) {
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
        let body = resp.bytes().await.unwrap_or_default();
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        if status != StatusCode::OK {
            return ProxyHttpResponse {
                status,
                headers: HeaderMap::new(),
                body,
            };
        }

        // Verify detached .sig matches %PGPSIG% from .db byte-for-byte when declared.
        if let Some(ref expected_sig) = spec.pgpsig_bytes
            && body.as_ref() != expected_sig.as_slice()
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Pacman .pkg.sig does not match %PGPSIG% declared in repository .db",
            );
        }

        let sha256_hex = hex::encode(Sha256::digest(&body));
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

        build_binary_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            false,
            cache_status,
        )
    }

    async fn private_pass_through(
        &self,
        route: &PacmanRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            remainder.trim_start_matches('/')
        );
        let policy = match build_pacman_policy(route) {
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
        route: &PacmanRouteConfig,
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
            "Pacman",
        )
        .await
    }
}

fn join_rel(repo_prefix: &str, filename: &str) -> String {
    if repo_prefix.is_empty() {
        filename.to_owned()
    } else {
        format!("{repo_prefix}/{filename}")
    }
}

fn join_repo_url(base: &str, repo_prefix: &str, filename: &str) -> String {
    let base = base.trim_end_matches('/');
    let rel = join_rel(repo_prefix, filename);
    format!("{base}/{rel}")
}

fn db_cache_key(route_id: &str, repo_prefix: &str, filename: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "pacman".into(),
        route_id: route_id.into(),
        surface: "repo_db".into(),
        share_scope: "public".into(),
        resource_id: join_rel(repo_prefix, filename),
        representation: "tar".into(),
    }
}

fn build_pacman_policy(route: &PacmanRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(&route.upstream_base_url, &[], route.allow_private_upstream)
}

fn build_db_response(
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
        HeaderValue::from_static("application/octet-stream"),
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

fn build_binary_response(
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    accept_ranges: bool,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if accept_ranges {
        headers.insert(
            http::header::ACCEPT_RANGES,
            HeaderValue::from_static("bytes"),
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn parses_pacman_surfaces_and_rejects_traversal() {
        assert_eq!(
            parse_pacman_path("core/os/x86_64/core.db"),
            Ok(PacmanSurface::RepoDb {
                repo_prefix: "core/os/x86_64".into(),
                filename: "core.db".into(),
            })
        );
        assert_eq!(
            parse_pacman_path("core/os/x86_64/core.db.sig"),
            Ok(PacmanSurface::RepoDbSig {
                repo_prefix: "core/os/x86_64".into(),
                filename: "core.db.sig".into(),
            })
        );
        assert_eq!(
            parse_pacman_path("core/os/x86_64/acl-2.4.0-1-x86_64.pkg.tar.zst"),
            Ok(PacmanSurface::Package {
                repo_prefix: "core/os/x86_64".into(),
                filename: "acl-2.4.0-1-x86_64.pkg.tar.zst".into(),
            })
        );
        assert_eq!(
            parse_pacman_path("core/os/x86_64/acl-2.4.0-1-x86_64.pkg.tar.zst.sig"),
            Ok(PacmanSurface::PackageSig {
                repo_prefix: "core/os/x86_64".into(),
                filename: "acl-2.4.0-1-x86_64.pkg.tar.zst.sig".into(),
                pkg_filename: "acl-2.4.0-1-x86_64.pkg.tar.zst".into(),
            })
        );
        assert!(parse_pacman_path("core/../secret.db").is_err());
        assert!(parse_pacman_path("core/os/x86_64/random.txt").is_err());
    }

    #[test]
    fn parses_pacman_db_desc_and_enforces_bomb_cap() {
        let pkg_bytes = b"zstd-pkg-bytes-demo";
        let sha = hex::encode(Sha256::digest(pkg_bytes));
        let sig_bytes = b"detached-sig-payload";
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig_bytes);
        let desc = format!(
            "%FILENAME%\ntiny-1.0-1-x86_64.pkg.tar.zst\n\n%CSIZE%\n{}\n\n%SHA256SUM%\n{sha}\n\n%PGPSIG%\n{sig_b64}\n\n",
            pkg_bytes.len()
        );
        let db = build_tar_gz(&[("tiny-1.0-1/desc", desc.as_bytes())]);
        let parsed = parse_pacman_db(&db, 1024 * 1024, 1000).unwrap();
        let spec = parsed.get("tiny-1.0-1-x86_64.pkg.tar.zst").unwrap();
        assert_eq!(spec.csize, pkg_bytes.len() as u64);
        assert_eq!(spec.sha256_hex, sha);
        assert_eq!(spec.pgpsig_bytes.as_deref(), Some(sig_bytes.as_slice()));

        assert!(parse_pacman_db(&db, 128, 1000).is_err());
    }
}
