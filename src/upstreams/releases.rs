use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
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
use crate::config::{ReleaseManifestMode, ReleasesRouteConfig};
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::apt_verify::AptKeyring;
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
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024; // 4 MiB safety cap

/// Parses a standard `SHASUMS256.txt` / `SHA256SUMS` / `*.sha256` text file into
/// `filename -> 64-char lowercase SHA-256 hex`.
///
/// Accepts both `<sha256>  <filename>` and `<sha256> *<filename>`, as well as
/// single-token `<sha256>` sidecar files (mapped under `""` when no filename is listed).
pub fn parse_sha256_manifest(raw: &[u8]) -> Result<HashMap<String, String>, String> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err("checksum manifest exceeds 4 MiB safety cap".into());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| format!("checksum manifest is not valid UTF-8: {e}"))?;

    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("-----") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_token) = parts.next() else {
            continue;
        };
        let hash_lower = hash_token.to_ascii_lowercase();
        if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }

        if let Some(raw_name) = parts.next() {
            let clean = raw_name
                .trim_start_matches('*')
                .trim_start_matches("./")
                .trim_start_matches('/');
            if !clean.is_empty() && !clean.contains("..") && !clean.contains('\\') {
                map.insert(clean.to_owned(), hash_lower.clone());
                if let Some((_, leaf)) = clean.rsplit_once('/') {
                    map.entry(leaf.to_owned()).or_insert(hash_lower);
                }
            }
        } else {
            // Bare 64-hex sidecar file (e.g. `<file>.sha256` containing only the digest).
            map.insert(String::new(), hash_lower);
        }
    }

    if map.is_empty() {
        return Err("checksum manifest contained zero valid SHA-256 entries".into());
    }
    Ok(map)
}

fn validate_release_rel_path(remainder: &str) -> Result<String, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty release artifact path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in release path".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid release path segment `{seg}`"));
        }
    }
    Ok(trimmed.to_owned())
}

fn split_dir_leaf(rel_path: &str) -> (&str, &str) {
    match rel_path.rsplit_once('/') {
        Some((d, l)) => (d, l),
        None => ("", rel_path),
    }
}

fn join_rel(dir: &str, leaf: &str) -> String {
    if dir.is_empty() {
        leaf.to_owned()
    } else {
        format!("{dir}/{leaf}")
    }
}

fn is_manifest_file(route: &ReleasesRouteConfig, leaf: &str) -> bool {
    match route.manifest_mode {
        ReleaseManifestMode::ChecksumFile => route.manifest_filenames.iter().any(|m| m == leaf),
        ReleaseManifestMode::SidecarSha256 => leaf.ends_with(".sha256") && leaf.len() > 7,
    }
}

fn is_manifest_sig_file(route: &ReleasesRouteConfig, leaf: &str) -> bool {
    if let Some(stem) = leaf
        .strip_suffix(".asc")
        .or_else(|| leaf.strip_suffix(".sig"))
    {
        is_manifest_file(route, stem)
    } else {
        false
    }
}

type ManifestFlightRx = watch::Receiver<Option<Result<ManifestFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct ManifestFetchOutcome {
    status: StatusCode,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

#[derive(Debug, Clone)]
struct ParsedManifestCacheEntry {
    manifest_sha256: String,
    entries: Arc<HashMap<String, String>>,
}

pub struct ReleasesAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, ReleasesRouteConfig>,
    keyrings: HashMap<String, AptKeyring>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_manifests: Mutex<HashMap<String, ManifestFlightRx>>,
    parsed_manifests: RwLock<HashMap<String, ParsedManifestCacheEntry>>,
}

impl ReleasesAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, ReleasesRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let mut keyrings = HashMap::new();
        for (route_id, cfg) in &routes {
            if let Some(ref kp) = cfg.keyring_path
                && kp.exists()
            {
                let kr = AptKeyring::from_file(kp).map_err(|e| {
                    format!("failed loading Releases keyring for `{route_id}`: {e}")
                })?;
                keyrings.insert(route_id.clone(), kr);
            }
        }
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
            keyrings,
            cache,
            spool,
            clock,
            metrics,
            public_client,
            private_client,
            in_flight_manifests: Mutex::new(HashMap::new()),
            parsed_manifests: RwLock::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&ReleasesRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_loaded_keyring(&self, route_id: &str) -> bool {
        self.keyrings.contains_key(route_id)
    }

    pub fn release_base_url(&self, route_id: &str) -> String {
        format!("{}/releases/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &ReleasesRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/releases/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on static release routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown releases route");
        };

        let rel_path = match validate_release_rel_path(remainder) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        let is_private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private {
            let mut resp = self
                .pass_through(route, &rel_path, client_headers, true)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let (_, leaf) = split_dir_leaf(&rel_path);
        let mut resp = if is_manifest_file(route, leaf) {
            self.metrics
                .releases_manifest_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_manifest(route_id, route, &rel_path, client_headers, false)
                .await
        } else if is_manifest_sig_file(route, leaf) {
            self.metrics
                .releases_manifest_requests
                .fetch_add(1, Ordering::Relaxed);
            self.pass_through(route, &rel_path, client_headers, false)
                .await
        } else {
            self.metrics
                .releases_artifact_requests
                .fetch_add(1, Ordering::Relaxed);
            self.handle_artifact(route_id, route, &rel_path, client_headers)
                .await
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of a checksum manifest or `.sha256` sidecar.
    pub async fn force_refresh_manifest(
        &self,
        route_id: &str,
        raw_resource: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_resource.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown releases route `{route_id}`")),
            };
        };
        let cleaned = match validate_release_rel_path(raw_resource) {
            Ok(p) => p,
            Err(msg) => {
                return ResourceRefreshResult {
                    resource: raw_resource.to_owned(),
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(msg),
                };
            }
        };

        let (_, leaf) = split_dir_leaf(&cleaned);
        let target_manifest = match route.manifest_mode {
            ReleaseManifestMode::ChecksumFile => {
                if is_manifest_file(route, leaf) {
                    cleaned
                } else {
                    let default_name = route
                        .manifest_filenames
                        .first()
                        .map(String::as_str)
                        .unwrap_or("SHASUMS256.txt");
                    join_rel(&cleaned, default_name)
                }
            }
            ReleaseManifestMode::SidecarSha256 => {
                if cleaned.ends_with(".sha256") {
                    cleaned
                } else {
                    format!("{cleaned}.sha256")
                }
            }
        };

        let empty = HeaderMap::new();
        let resp = self
            .handle_manifest(route_id, route, &target_manifest, &empty, true)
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
                resource: target_manifest,
                outcome,
                detail: Some(format!("manifest={state}")),
            }
        } else {
            ResourceRefreshResult {
                resource: target_manifest,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream manifest returned HTTP {}", resp.status)),
            }
        }
    }

    async fn handle_manifest(
        &self,
        route_id: &str,
        route: &ReleasesRouteConfig,
        manifest_rel_path: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = manifest_cache_key(route_id, manifest_rel_path);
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
            return build_text_response(
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{manifest_rel_path}");
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_manifests.lock().await;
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
                    build_text_response(
                        outcome.body,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(StatusCode::BAD_GATEWAY, "manifest singleflight aborted"),
            };
        }

        let result = self
            .fetch_manifest_from_origin(route_id, route, &key, cached.as_ref(), manifest_rel_path)
            .await;

        {
            let mut guard = self.in_flight_manifests.lock().await;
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
                build_text_response(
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

    async fn fetch_manifest_from_origin(
        &self,
        route_id: &str,
        route: &ReleasesRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        manifest_rel_path: &str,
    ) -> Result<ManifestFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{manifest_rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = build_releases_policy(route)?;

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
                return Ok(ManifestFetchOutcome {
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
            .map_err(|e| format!("failed reading upstream release manifest: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(ManifestFetchOutcome {
                status,
                body: raw_bytes,
                etag: None,
                last_modified: None,
                cache_status: "pass-through",
            });
        }

        // If route specifies an OpenPGP keyring, verify detached signature (.asc or .sig) first.
        if route.keyring_path.is_some() {
            let Some(keyring) = self.keyrings.get(route_id) else {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "Releases keyring not loaded for route `{route_id}`"
                ));
            };
            let mut verified = false;
            for ext in [".asc", ".sig"] {
                let sig_url = format!("{upstream_url}{ext}");
                if let Ok(sig_resp) = self
                    .send_following_redirects(route, &sig_url, &policy, &HeaderMap::new())
                    .await
                    && sig_resp.status() == StatusCode::OK
                    && let Ok(sig_bytes) = sig_resp.bytes().await
                    && keyring.verify_detached(&raw_bytes, &sig_bytes)
                {
                    verified = true;
                    break;
                }
            }
            if !verified {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "manifest `{manifest_rel_path}` failed OpenPGP detached signature verification"
                ));
            }
        }

        let parsed = match parse_sha256_manifest(&raw_bytes) {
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
            let mem_key = format!("{route_id}:{manifest_rel_path}");
            self.parsed_manifests.write().await.insert(
                mem_key,
                ParsedManifestCacheEntry {
                    manifest_sha256: sha_hex.clone(),
                    entries: Arc::new(parsed),
                },
            );
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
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

        Ok(ManifestFetchOutcome {
            status: StatusCode::OK,
            body: raw_bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status: "origin-fill",
        })
    }

    async fn resolve_expected_sha256(
        &self,
        route_id: &str,
        route: &ReleasesRouteConfig,
        artifact_rel_path: &str,
    ) -> Option<String> {
        let (dir, leaf) = split_dir_leaf(artifact_rel_path);
        let candidate_manifests: Vec<String> = match route.manifest_mode {
            ReleaseManifestMode::ChecksumFile => route
                .manifest_filenames
                .iter()
                .map(|m| join_rel(dir, m))
                .collect(),
            ReleaseManifestMode::SidecarSha256 => vec![format!("{artifact_rel_path}.sha256")],
        };

        // Pass 1: Check shared cache first (0 origin calls on cold Replica B!).
        for mpath in &candidate_manifests {
            let key = manifest_cache_key(route_id, mpath);
            let mem_key = format!("{route_id}:{mpath}");
            if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
                if let Some(cached_parsed) =
                    self.parsed_manifests.read().await.get(&mem_key).cloned()
                    && cached_parsed.manifest_sha256 == entry.sha256_hex
                    && let Some(sha) = lookup_sha_in_manifest(&cached_parsed.entries, leaf)
                {
                    return Some(sha);
                }
                if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
                    && let Ok(parsed) = parse_sha256_manifest(&opened.body)
                {
                    let sha_opt = lookup_sha_in_manifest(&parsed, leaf);
                    self.parsed_manifests.write().await.insert(
                        mem_key,
                        ParsedManifestCacheEntry {
                            manifest_sha256: entry.sha256_hex.clone(),
                            entries: Arc::new(parsed),
                        },
                    );
                    if sha_opt.is_some() {
                        return sha_opt;
                    }
                }
            }
        }

        // Pass 2: Fetch candidate manifest(s) from origin.
        for mpath in &candidate_manifests {
            let key = manifest_cache_key(route_id, mpath);
            let mem_key = format!("{route_id}:{mpath}");
            if let Ok(outcome) = self
                .fetch_manifest_from_origin(route_id, route, &key, None, mpath)
                .await
                && outcome.status == StatusCode::OK
                && let Some(cached_parsed) =
                    self.parsed_manifests.read().await.get(&mem_key).cloned()
                && let Some(sha) = lookup_sha_in_manifest(&cached_parsed.entries, leaf)
            {
                return Some(sha);
            }
        }

        None
    }

    async fn handle_artifact(
        &self,
        route_id: &str,
        route: &ReleasesRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let Some(expected_sha256) = self
            .resolve_expected_sha256(route_id, route, rel_path)
            .await
        else {
            if route.require_manifest_match {
                return text_error(
                    StatusCode::FORBIDDEN,
                    "release artifact is not listed in any verified SHA-256 manifest",
                );
            }
            return self
                .pass_through(route, rel_path, client_headers, false)
                .await;
        };

        let digest_tag = format!("sha256-{}", &expected_sha256[..16]);
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "releases".into(),
            route_id: route_id.into(),
            surface: "artifact".into(),
            share_scope: "public".into(),
            resource_id: format!("{rel_path}#{digest_tag}"),
            representation: "raw".into(),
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
                return build_artifact_response(etag, last_modified, opened.body, "direct-hit");
            }
        }

        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_releases_policy(route) {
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
                            &format!("failed reading oversize release artifact: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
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
                        &format!("upstream release stream failed: {e}"),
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
                        "upstream release artifact exceeded single-object limit mid-stream",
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

        if sha256_hex != expected_sha256 {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "release artifact failed manifest SHA-256 integrity verification",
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

        build_artifact_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn pass_through(
        &self,
        route: &ReleasesRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
        is_private: bool,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_releases_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let mut req_headers = HeaderMap::new();
        if is_private {
            if let Some(auth) = client_headers.get(http::header::AUTHORIZATION) {
                req_headers.insert(http::header::AUTHORIZATION, auth.clone());
            }
            if let Some(cookie) = client_headers.get(http::header::COOKIE) {
                req_headers.insert(http::header::COOKIE, cookie.clone());
            }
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
            HeaderValue::from_static(if is_private {
                "private, no-store"
            } else {
                "no-store"
            }),
        );
        headers.insert(
            HeaderName::from_static("x-ocp-cache"),
            HeaderValue::from_static(if is_private {
                "private-pass-through"
            } else {
                "unverified-pass-through"
            }),
        );
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    async fn send_following_redirects(
        &self,
        route: &ReleasesRouteConfig,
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
            "Releases",
        )
        .await
    }
}

fn lookup_sha_in_manifest(entries: &HashMap<String, String>, leaf: &str) -> Option<String> {
    entries.get(leaf).or_else(|| entries.get("")).cloned()
}

fn manifest_cache_key(route_id: &str, manifest_rel_path: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "releases".into(),
        route_id: route_id.into(),
        surface: "manifest".into(),
        share_scope: "public".into(),
        resource_id: manifest_rel_path.into(),
        representation: "utf8-sha256".into(),
    }
}

fn build_releases_policy(route: &ReleasesRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn build_text_response(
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
        HeaderValue::from_static("text/plain; charset=utf-8"),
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
    fn parses_shasums256_and_rustup_sidecar_formats() {
        let shasums = b"\
# comment\n\
ddec69aded8f826efbef8b4af09baa451f5ed8b057e84d836accf33de04d2d7a  node-v22.14.0-aix-ppc64.tar.gz\n\
e9404633bc02a5162c5c573b1e2490f5fb44648345d64a958b17e325729a5e42 *./node-v22.14.0-darwin-arm64.tar.gz\n";
        let map = parse_sha256_manifest(shasums).unwrap();
        assert_eq!(
            map.get("node-v22.14.0-aix-ppc64.tar.gz")
                .map(String::as_str),
            Some("ddec69aded8f826efbef8b4af09baa451f5ed8b057e84d836accf33de04d2d7a")
        );
        assert_eq!(
            map.get("node-v22.14.0-darwin-arm64.tar.gz")
                .map(String::as_str),
            Some("e9404633bc02a5162c5c573b1e2490f5fb44648345d64a958b17e325729a5e42")
        );

        let rustup =
            b"e19d70445cb9b3f4b5e930713ffdde68f690a6301b19846b6d15c87e8f66f8ad  channel-rust-stable.toml\n";
        let rmap = parse_sha256_manifest(rustup).unwrap();
        assert_eq!(
            lookup_sha_in_manifest(&rmap, "channel-rust-stable.toml").as_deref(),
            Some("e19d70445cb9b3f4b5e930713ffdde68f690a6301b19846b6d15c87e8f66f8ad")
        );

        let bare = b"e19d70445cb9b3f4b5e930713ffdde68f690a6301b19846b6d15c87e8f66f8ad\n";
        let bmap = parse_sha256_manifest(bare).unwrap();
        assert_eq!(
            lookup_sha_in_manifest(&bmap, "anything.tar.xz").as_deref(),
            Some("e19d70445cb9b3f4b5e930713ffdde68f690a6301b19846b6d15c87e8f66f8ad")
        );

        assert!(parse_sha256_manifest(b"not-a-hash file.bin").is_err());
    }
}
