//! Maven 2 / Gradle repository protocol adapter (`/maven/<route>/...`).
//!
//! Covers Maven Central (`repo1.maven.org/maven2`), Clojars, Google Maven, Gradle
//! Plugin Portal, and private read-only Maven 2 mirrors:
//! - Mutable repository metadata (`maven-metadata.xml`, `archetype-catalog.xml`, and
//!   their checksum/signature sidecars) with singleflight coalescing, conditional `304`
//!   revalidation, and scoped refresh.
//! - Immutable release artifacts (`.jar`, `.pom`, `.aar`, `.war`, `.module`, `.klib`,
//!   etc.) anchored by upstream `.sha256` (preferred) or `.sha1` sidecar checksums
//!   and optional OpenPGP `.asc` detached signatures (`keyring_path`), verified in
//!   `SpoolManager` before cache publication, with RFC 9110 `206`/`416` Range support.
//! - Mutable `-SNAPSHOT` paths revalidated via `revalidate_after_secs` (never cached
//!   with immutable release TTL).
//! - Unconditional read-only enforcement (`PUT`/`POST`/`DELETE`/`PATCH` blocked `403`)
//!   and strict `private-pass-through` for `Authorization`/`Cookie`.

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

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::MavenRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::Ecosystem;
use crate::upstreams::apt_verify::AptKeyring;
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, build_not_modified, build_target_policy, find_header,
    merge_revalidated_validator, send_get_following_redirects, sha256_hex, text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::sha1_util::sha1_digest;

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_SIDECAR_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MavenSidecarKind {
    Sha256,
    Sha512,
    Sha1,
    Md5,
    Asc,
}

impl MavenSidecarKind {
    fn from_leaf(leaf: &str) -> Option<(Self, &str)> {
        if let Some(stem) = leaf.strip_suffix(".sha256") {
            Some((Self::Sha256, stem))
        } else if let Some(stem) = leaf.strip_suffix(".sha512") {
            Some((Self::Sha512, stem))
        } else if let Some(stem) = leaf.strip_suffix(".sha1") {
            Some((Self::Sha1, stem))
        } else if let Some(stem) = leaf.strip_suffix(".md5") {
            Some((Self::Md5, stem))
        } else if let Some(stem) = leaf.strip_suffix(".asc") {
            Some((Self::Asc, stem))
        } else {
            None
        }
    }

    fn expected_hex_len(self) -> Option<usize> {
        match self {
            Self::Sha256 => Some(64),
            Self::Sha512 => Some(128),
            Self::Sha1 => Some(40),
            Self::Md5 => Some(32),
            Self::Asc => None,
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Asc => "application/pgp-signature",
            _ => "text/plain; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MavenSurface {
    Metadata {
        rel_path: String,
        sidecar: Option<MavenSidecarKind>,
    },
    Sidecar {
        rel_path: String,
        kind: MavenSidecarKind,
        is_snapshot: bool,
    },
    Artifact {
        rel_path: String,
        is_snapshot: bool,
    },
}

/// Classifies and validates a `/maven/<route>/<remainder>` relative path.
pub fn parse_maven_path(remainder: &str) -> Result<MavenSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Maven repository path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in Maven repository path".into());
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 2 {
        return Err(format!(
            "Maven path `{trimmed}` must contain group/artifact segments"
        ));
    }
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(format!("invalid Maven path segment `{seg}`"));
        }
    }

    let leaf = *segments.last().unwrap();
    if leaf.starts_with('.') {
        return Err(format!("invalid Maven filename `{leaf}`"));
    }

    let is_snapshot = segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .any(|seg| seg.ends_with("-SNAPSHOT"));

    if leaf == "maven-metadata.xml" || leaf == "archetype-catalog.xml" {
        return Ok(MavenSurface::Metadata {
            rel_path: trimmed.to_owned(),
            sidecar: None,
        });
    }

    if let Some((kind, stem)) = MavenSidecarKind::from_leaf(leaf) {
        if stem.is_empty() {
            return Err(format!("invalid Maven sidecar filename `{leaf}`"));
        }
        if stem == "maven-metadata.xml" || stem == "archetype-catalog.xml" {
            return Ok(MavenSurface::Metadata {
                rel_path: trimmed.to_owned(),
                sidecar: Some(kind),
            });
        }
        return Ok(MavenSurface::Sidecar {
            rel_path: trimmed.to_owned(),
            kind,
            is_snapshot,
        });
    }

    Ok(MavenSurface::Artifact {
        rel_path: trimmed.to_owned(),
        is_snapshot,
    })
}

/// Parses a Maven checksum sidecar file (bare hex, `sha*sum` format, or OpenSSL format).
pub fn parse_maven_checksum(raw: &[u8], expected_hex_len: usize) -> Result<String, String> {
    if raw.len() > MAX_SIDECAR_BYTES {
        return Err("Maven checksum sidecar exceeded 64 KiB cap".into());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| format!("Maven checksum sidecar is not valid UTF-8: {e}"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty Maven checksum sidecar".into());
    }

    // Handle bare hex, `<hex>  <filename>`, or `SHA1(file)= <hex>`.
    for token in trimmed.split_whitespace() {
        let candidate = token.trim_matches(|c| c == '*' || c == ',');
        if candidate.len() == expected_hex_len && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(candidate.to_ascii_lowercase());
        }
    }

    Err(format!(
        "Maven checksum sidecar did not contain a valid {expected_hex_len}-char hex digest"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedDigest {
    Sha256(String),
    Sha1(String),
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

pub struct MavenAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, MavenRouteConfig>,
    keyrings: HashMap<String, AptKeyring>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
}

impl MavenAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, MavenRouteConfig>,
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

        let mut keyrings = HashMap::new();
        for (route_id, cfg) in &routes {
            if let Some(ref path) = cfg.keyring_path {
                let kr = AptKeyring::from_file(path).map_err(|e| {
                    format!(
                        "failed to load OpenPGP keyring for Maven route `{route_id}` ({}): {e}",
                        path.display()
                    )
                })?;
                keyrings.insert(route_id.clone(), kr);
            }
        }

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
            in_flight_meta: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&MavenRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_loaded_keyring(&self, route_id: &str) -> bool {
        self.keyrings.contains_key(route_id)
    }

    pub fn repo_base_url(&self, route_id: &str) -> String {
        format!("{}/maven/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &MavenRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/maven/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::FORBIDDEN,
                "write methods are forbidden on read-only Maven repository routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown Maven route");
        };

        let surface = match parse_maven_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let is_head = *method == Method::HEAD;

        let is_private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        if is_private {
            let rel_path = match &surface {
                MavenSurface::Metadata { rel_path, .. }
                | MavenSurface::Sidecar { rel_path, .. }
                | MavenSurface::Artifact { rel_path, .. } => rel_path.as_str(),
            };
            let mut resp = self
                .pass_through(route, rel_path, client_headers, true)
                .await;
            if is_head {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let mut resp = match surface {
            MavenSurface::Metadata { rel_path, sidecar } => {
                self.metrics
                    .maven_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                let ct = sidecar
                    .map(MavenSidecarKind::content_type)
                    .unwrap_or("application/xml; charset=utf-8");
                self.handle_mutable_or_sidecar(
                    route_id,
                    route,
                    &rel_path,
                    "metadata",
                    ct,
                    sidecar,
                    true,
                    client_headers,
                )
                .await
            }
            MavenSurface::Sidecar {
                rel_path,
                kind,
                is_snapshot,
            } => {
                self.metrics
                    .maven_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_mutable_or_sidecar(
                    route_id,
                    route,
                    &rel_path,
                    "sidecar",
                    kind.content_type(),
                    Some(kind),
                    is_snapshot,
                    client_headers,
                )
                .await
            }
            MavenSurface::Artifact {
                rel_path,
                is_snapshot,
            } => {
                self.metrics
                    .maven_artifact_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_artifact(route_id, route, &rel_path, is_snapshot, client_headers)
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

    /// Scoped admin refresh for a Maven coordinate or metadata path
    /// (e.g. `org/slf4j/slf4j-api` or `org/slf4j/slf4j-api/maven-metadata.xml`).
    pub async fn force_refresh_metadata(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown Maven route `{route_id}`")),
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
                detail: Some("invalid Maven metadata coordinate".into()),
            };
        }

        let rel_path = if trimmed.ends_with(".xml") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/maven-metadata.xml")
        };

        match self
            .fetch_or_revalidate_meta(
                route_id,
                route,
                &rel_path,
                "metadata",
                "application/xml; charset=utf-8",
                None,
                true,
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
                    resource: rel_path,
                    outcome,
                    detail: Some(format!("metadata={}", out.cache_status)),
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

    #[allow(clippy::too_many_arguments)]
    async fn handle_mutable_or_sidecar(
        &self,
        route_id: &str,
        route: &MavenRouteConfig,
        rel_path: &str,
        surface_name: &str,
        default_ct: &str,
        sidecar: Option<MavenSidecarKind>,
        is_mutable: bool,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = maven_cache_key(route_id, surface_name, rel_path, "raw");
        let now = self.clock.now_secs();
        let force_revalidate = is_mutable
            && client_headers
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.to_ascii_lowercase().contains("no-cache"));

        if !force_revalidate && let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let reusable = !is_mutable
                || can_reuse_without_revalidation(
                    &entry,
                    route.revalidate_after_secs,
                    client_headers,
                    now,
                );
            if reusable {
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
        }

        match self
            .fetch_or_revalidate_meta(
                route_id,
                route,
                rel_path,
                surface_name,
                default_ct,
                sidecar,
                is_mutable,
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
                &format!("Maven upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_meta(
        &self,
        route_id: &str,
        route: &MavenRouteConfig,
        rel_path: &str,
        surface_name: &str,
        default_ct: &str,
        sidecar: Option<MavenSidecarKind>,
        is_mutable: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let flight_key = format!("{route_id}:{surface_name}:{rel_path}");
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
                    return Err("Maven metadata singleflight leader dropped".into());
                }
            }
        }

        let result = self
            .fetch_meta_leader(
                route_id,
                route,
                rel_path,
                surface_name,
                default_ct,
                sidecar,
                is_mutable,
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
    async fn fetch_meta_leader(
        &self,
        route_id: &str,
        route: &MavenRouteConfig,
        rel_path: &str,
        surface_name: &str,
        default_ct: &str,
        sidecar: Option<MavenSidecarKind>,
        is_mutable: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let key = maven_cache_key(route_id, surface_name, rel_path, "raw");
        let now = self.clock.now_secs();
        let existing = match self.cache.lookup(&key).await {
            LookupResult::Hit(entry) => {
                let reusable = !force_revalidate
                    && (!is_mutable
                        || can_reuse_without_revalidation(
                            &entry,
                            route.revalidate_after_secs,
                            &HeaderMap::new(),
                            now,
                        ));
                if reusable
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
        let policy = build_maven_policy(route)?;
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
            let refreshed = merge_revalidated_validator(&entry.validator, &resp_headers);
            let _ = self
                .cache
                .revise_revalidated(&key, &entry, refreshed.clone())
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
                etag: refreshed.etag,
                last_modified: refreshed.last_modified,
                cache_status: "revalidated-hit",
            });
        }

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading Maven response body: {e}"))?;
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
                cache_status: "upstream-error",
            });
        }

        // Validate payload syntax before publishing.
        if let Some(kind) = sidecar {
            if let Some(hex_len) = kind.expected_hex_len() {
                if let Err(err) = parse_maven_checksum(&raw, hex_len) {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            } else {
                // .asc signature sanity check
                if raw.len() > MAX_SIDECAR_BYTES
                    || !std::str::from_utf8(&raw)
                        .is_ok_and(|s| s.contains("-----BEGIN PGP SIGNATURE-----"))
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err("invalid Maven .asc PGP signature sidecar".into());
                }
            }
        } else {
            // XML metadata sanity check
            if raw.len() > MAX_METADATA_BYTES {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err("Maven XML metadata exceeds 16 MiB safety cap".into());
            }
            let text = std::str::from_utf8(&raw)
                .map_err(|e| format!("Maven XML metadata is not valid UTF-8: {e}"))?;
            if !text.contains("<metadata") && !text.contains("<archetype-catalog") {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err("Maven metadata XML missing expected root element".into());
            }
        }

        let digest_hex = sha256_hex(&raw);
        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_ct)
            .to_owned();
        let mut validator = extract_validator_summary(&resp_headers);
        if validator.etag.is_none() {
            validator.etag = Some(format!("\"sha256-{}\"", &digest_hex[..16]));
        }

        let retention_ttl = if is_mutable {
            route.metadata_retention_ttl_secs as i64
        } else {
            route.artifact_retention_ttl_secs as i64
        };

        let cc = CacheControl::parse_headers(&resp_headers);
        let cache_status = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), ct.clone())],
                sha256_hex: digest_hex,
                content_length: raw.len() as u64,
                config_revision: self.config_revision,
            };
            if let FillOutcome::Published(_) = self
                .cache
                .fill_bytes(&key, &meta, &raw, validator.clone(), retention_ttl)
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

    async fn resolve_artifact_digest(
        &self,
        route_id: &str,
        route: &MavenRouteConfig,
        rel_path: &str,
        is_snapshot: bool,
    ) -> Result<Option<ExpectedDigest>, String> {
        // Prefer .sha256 when published upstream; fall back seamlessly to .sha1 (Maven Central / Clojars standard).
        let sha256_path = format!("{rel_path}.sha256");
        match self
            .fetch_or_revalidate_meta(
                route_id,
                route,
                &sha256_path,
                "sidecar",
                MavenSidecarKind::Sha256.content_type(),
                Some(MavenSidecarKind::Sha256),
                is_snapshot,
                false,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let hex = parse_maven_checksum(&out.body, 64)?;
                return Ok(Some(ExpectedDigest::Sha256(hex)));
            }
            Ok(out) if out.status == StatusCode::NOT_FOUND => {}
            Ok(out) => {
                return Err(format!(
                    "upstream .sha256 sidecar returned HTTP {}",
                    out.status.as_u16()
                ));
            }
            Err(e) => return Err(e),
        }

        let sha1_path = format!("{rel_path}.sha1");
        match self
            .fetch_or_revalidate_meta(
                route_id,
                route,
                &sha1_path,
                "sidecar",
                MavenSidecarKind::Sha1.content_type(),
                Some(MavenSidecarKind::Sha1),
                is_snapshot,
                false,
            )
            .await
        {
            Ok(out) if out.status.is_success() => {
                let hex = parse_maven_checksum(&out.body, 40)?;
                Ok(Some(ExpectedDigest::Sha1(hex)))
            }
            Ok(out) if out.status == StatusCode::NOT_FOUND => Ok(None),
            Ok(out) => Err(format!(
                "upstream .sha1 sidecar returned HTTP {}",
                out.status.as_u16()
            )),
            Err(e) => Err(e),
        }
    }

    async fn handle_artifact(
        &self,
        route_id: &str,
        route: &MavenRouteConfig,
        rel_path: &str,
        is_snapshot: bool,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = maven_cache_key(route_id, "artifact", rel_path, "raw");
        let now = self.clock.now_secs();
        let default_ct = guess_maven_content_type(rel_path);

        // Fast path: check shared RustFS cache first.
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            let reusable = !is_snapshot
                || can_reuse_without_revalidation(
                    &entry,
                    route.revalidate_after_secs,
                    client_headers,
                    now,
                );
            if reusable {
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
                    return build_artifact_response(&ct, etag, last_mod, opened.body, "direct-hit");
                }
            }
        }

        // Cold miss: resolve expected checksum sidecar (.sha256 preferred, .sha1 fallback).
        let expected_digest = match self
            .resolve_artifact_digest(route_id, route, rel_path, is_snapshot)
            .await
        {
            Ok(Some(d)) => d,
            Ok(None) => {
                if route.require_checksum {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "Maven artifact lacks required .sha256/.sha1 checksum sidecar",
                    );
                }
                return self
                    .pass_through(route, rel_path, client_headers, false)
                    .await;
            }
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        // Optional OpenPGP .asc sidecar when keyring_path is configured.
        let asc_bytes = if self.keyrings.contains_key(route_id) {
            let asc_path = format!("{rel_path}.asc");
            match self
                .fetch_or_revalidate_meta(
                    route_id,
                    route,
                    &asc_path,
                    "sidecar",
                    MavenSidecarKind::Asc.content_type(),
                    Some(MavenSidecarKind::Asc),
                    is_snapshot,
                    false,
                )
                .await
            {
                Ok(out) if out.status.is_success() => Some(out.body),
                Ok(out) => {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        &format!(
                            "required Maven OpenPGP .asc signature returned HTTP {}",
                            out.status.as_u16()
                        ),
                    );
                }
                Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
            }
        } else {
            None
        };

        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_maven_policy(route) {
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
                &format!("Maven artifact upstream returned HTTP {}", status.as_u16()),
            );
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
                            &format!("oversize Maven artifact stream failed: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_full_fetches
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if !verify_digest(&body, &sha256_hex(&body), &expected_digest) {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "oversize Maven artifact failed sidecar checksum verification",
                    );
                }
                if let (Some(kr), Some(sig)) = (self.keyrings.get(route_id), asc_bytes.as_deref())
                    && !kr.verify_detached(&body, sig)
                {
                    self.metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return text_error(
                        StatusCode::BAD_GATEWAY,
                        "Maven artifact OpenPGP .asc verification failed",
                    );
                }
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                return build_artifact_response(
                    default_ct,
                    None,
                    None,
                    body,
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
                        &format!("upstream Maven artifact stream failed: {e}"),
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
                        "upstream Maven artifact exceeded single-object limit mid-stream",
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
        if !verify_digest(&body, &actual_sha256, &expected_digest) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Maven artifact failed sidecar checksum verification",
            );
        }

        if let (Some(kr), Some(sig)) = (self.keyrings.get(route_id), asc_bytes.as_deref())
            && !kr.verify_detached(&body, sig)
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "Maven artifact OpenPGP .asc verification failed",
            );
        }

        let ct = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_ct)
            .to_owned();
        let mut validator = extract_validator_summary(&resp_headers);
        let etag = validator
            .etag
            .clone()
            .or_else(|| Some(format!("\"sha256-{}\"", &actual_sha256[..16])));
        validator.etag = etag.clone();

        let retention_ttl = if is_snapshot {
            route.metadata_retention_ttl_secs as i64
        } else {
            route.artifact_retention_ttl_secs as i64
        };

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
                .fill_bytes(&key, &meta, &body, validator.clone(), retention_ttl)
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
                &ct,
                etag.as_deref(),
                validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            return range_resp;
        }

        build_artifact_response(
            &ct,
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn pass_through(
        &self,
        route: &MavenRouteConfig,
        rel_path: &str,
        client_headers: &HeaderMap,
        is_private: bool,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{rel_path}",
            route.upstream_base_url.trim_end_matches('/')
        );
        let policy = match build_maven_policy(route) {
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
        route: &MavenRouteConfig,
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
            "Maven",
        )
        .await
    }
}

fn verify_digest(body: &[u8], actual_sha256: &str, expected: &ExpectedDigest) -> bool {
    match expected {
        ExpectedDigest::Sha256(exp) => actual_sha256 == exp,
        ExpectedDigest::Sha1(exp) => hex::encode(sha1_digest(body)) == *exp,
    }
}

fn maven_cache_key(
    route_id: &str,
    surface: &str,
    resource_id: &str,
    representation: &str,
) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::Maven.as_str().to_owned(),
        route_id: route_id.to_owned(),
        surface: surface.to_owned(),
        share_scope: "public".to_owned(),
        resource_id: resource_id.to_owned(),
        representation: representation.to_owned(),
    }
}

fn build_maven_policy(route: &MavenRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_base_url,
        &route.allowed_redirect_hosts,
        route.allow_private_upstream,
    )
}

fn guess_maven_content_type(rel_path: &str) -> &'static str {
    if rel_path.ends_with(".jar") || rel_path.ends_with(".war") || rel_path.ends_with(".ear") {
        "application/java-archive"
    } else if rel_path.ends_with(".pom") || rel_path.ends_with(".xml") {
        "application/xml; charset=utf-8"
    } else if rel_path.ends_with(".module") || rel_path.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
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
    content_type: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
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
    fn parses_maven_paths_snapshots_and_rejects_traversal() {
        assert_eq!(
            parse_maven_path("org/slf4j/slf4j-api/maven-metadata.xml").unwrap(),
            MavenSurface::Metadata {
                rel_path: "org/slf4j/slf4j-api/maven-metadata.xml".into(),
                sidecar: None,
            }
        );
        assert_eq!(
            parse_maven_path("org/slf4j/slf4j-api/maven-metadata.xml.sha1").unwrap(),
            MavenSurface::Metadata {
                rel_path: "org/slf4j/slf4j-api/maven-metadata.xml.sha1".into(),
                sidecar: Some(MavenSidecarKind::Sha1),
            }
        );
        assert_eq!(
            parse_maven_path("org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar").unwrap(),
            MavenSurface::Artifact {
                rel_path: "org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar".into(),
                is_snapshot: false,
            }
        );
        assert_eq!(
            parse_maven_path("org/example/app/1.0-SNAPSHOT/app-1.0-20261222.jar").unwrap(),
            MavenSurface::Artifact {
                rel_path: "org/example/app/1.0-SNAPSHOT/app-1.0-20261222.jar".into(),
                is_snapshot: true,
            }
        );
        assert_eq!(
            parse_maven_path("org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha1").unwrap(),
            MavenSurface::Sidecar {
                rel_path: "org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha1".into(),
                kind: MavenSidecarKind::Sha1,
                is_snapshot: false,
            }
        );

        assert!(parse_maven_path("single-segment.jar").is_err());
        assert!(parse_maven_path("org/../etc/passwd").is_err());
        assert!(parse_maven_path("org/slf4j/.hidden").is_err());
    }

    #[test]
    fn parses_maven_checksum_formats_and_rejects_malformed() {
        let sha1 = "0172931663a09a1fa515567af5fbef00897d3c04";
        assert_eq!(parse_maven_checksum(sha1.as_bytes(), 40).unwrap(), sha1);
        assert_eq!(
            parse_maven_checksum(format!("{sha1}  slf4j-api-2.0.16.jar\n").as_bytes(), 40).unwrap(),
            sha1
        );
        assert_eq!(
            parse_maven_checksum(
                format!(
                    "SHA1(slf4j-api-2.0.16.jar)= {}\n",
                    sha1.to_ascii_uppercase()
                )
                .as_bytes(),
                40
            )
            .unwrap(),
            sha1
        );

        let sha256 = "a".repeat(64);
        assert_eq!(parse_maven_checksum(sha256.as_bytes(), 64).unwrap(), sha256);

        assert!(parse_maven_checksum(b"not-a-hash", 40).is_err());
        assert!(parse_maven_checksum(sha1.as_bytes(), 64).is_err());
    }
}
