use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::TokioClient;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::watch;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::NpmRouteConfig;
use crate::transport::{TargetPolicy, build_upstream_client};
use crate::upstreams::common::{
    DEFAULT_PROXY_USER_AGENT, RedirectMode, build_not_modified, build_target_policy,
    cached_archive_head, forwarded_archive_head, maybe_gunzip, send_read_following_redirects,
    text_error,
};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::{
    CacheControl, can_reuse_without_revalidation, client_if_none_match_matches,
    extract_validator_summary, has_vary_star, try_serve_cached_range,
};
use crate::upstreams::sha1_util::sha1_digest;

const MAX_REDIRECT_HOPS: usize = 3;
const CORGI_ACCEPT: &str = "application/vnd.npm.install-v1+json";

// These markers are set by the adapter, never copied from the registry.
const DIRECT_HIT: &str = "direct-hit";
const REVALIDATED_HIT: &str = "revalidated-hit";
const ORIGIN_FILL: &str = "origin-fill";
const PASS_THROUGH: &str = "pass-through";
const PRIVATE_PASS_THROUGH: &str = "private-pass-through";
const OVERSIZE_PASS_THROUGH: &str = "oversize-pass-through";

fn cache_marker(response: &ProxyHttpResponse) -> &str {
    response
        .headers
        .get("x-ocp-cache")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackumentVariant {
    Corgi,
    Full,
}

impl PackumentVariant {
    pub fn from_accept_headers(headers: &HeaderMap) -> Self {
        for val in headers.get_all(http::header::ACCEPT) {
            if let Ok(raw) = val.to_str()
                && raw.contains(CORGI_ACCEPT)
            {
                return Self::Corgi;
            }
        }
        Self::Full
    }

    fn representation(self) -> &'static str {
        match self {
            Self::Corgi => "corgi-json",
            Self::Full => "full-json",
        }
    }

    fn upstream_accept(self) -> &'static str {
        match self {
            Self::Corgi => CORGI_ACCEPT,
            Self::Full => "application/json",
        }
    }

    fn response_content_type(self) -> &'static str {
        match self {
            Self::Corgi => "application/vnd.npm.install-v1+json",
            Self::Full => "application/json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpmSurface {
    Packument {
        package: String,
    },
    Tarball {
        package: String,
        filename: String,
    },
    Attestations {
        package: String,
        version: semver::Version,
    },
}

/// Parses a path remainder under `/npm/<route_id>/` into a typed npm Registry surface.
///
/// Handles both encoded (`@scope%2fpkg`) and unencoded (`@scope/pkg`) scoped package names,
/// as well as rewritten tarball paths (`tarballs/<pkg>/-/<file>.tgz`) and direct tarball paths
/// (`<pkg>/-/<file>.tgz`).
pub fn parse_npm_path(remainder: &str) -> Result<NpmSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty npm registry path".into());
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control or backslash character in npm path".into());
    }

    if let Some(spec) = trimmed.strip_prefix("-/npm/v1/attestations/") {
        if remainder != trimmed {
            return Err("invalid npm attestation path".into());
        }
        let (name, version) = spec
            .rsplit_once('@')
            .ok_or("missing npm attestation version")?;
        return Ok(NpmSurface::Attestations {
            package: normalize_npm_package_name(name)?,
            version: version
                .parse()
                .map_err(|_| "invalid npm attestation version")?,
        });
    }

    if let Some(tb_rest) = trimmed.strip_prefix("tarballs/") {
        return parse_tarball_subpath(tb_rest);
    }

    if trimmed.contains("/-/") {
        return parse_tarball_subpath(trimmed);
    }

    let package = normalize_npm_package_name(trimmed)?;
    Ok(NpmSurface::Packument { package })
}

fn parse_tarball_subpath(subpath: &str) -> Result<NpmSurface, String> {
    let Some((raw_pkg, filename)) = subpath.split_once("/-/") else {
        return Err("invalid npm tarball path (expected <pkg>/-/<file>)".into());
    };
    let package = normalize_npm_package_name(raw_pkg)?;
    validate_tarball_filename(filename)?;
    Ok(NpmSurface::Tarball {
        package,
        filename: filename.to_owned(),
    })
}

/// Normalizes an npm package name (`pkg`, `@scope/pkg`, `@scope%2fpkg`, `@scope%2Fpkg`).
pub fn normalize_npm_package_name(raw: &str) -> Result<String, String> {
    let decoded = raw.replace("%2f", "/").replace("%2F", "/");
    if decoded.is_empty()
        || decoded.contains("..")
        || decoded.contains('?')
        || decoded.contains('#')
    {
        return Err(format!("invalid npm package name `{raw}`"));
    }
    if let Some(rest) = decoded.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return Err(format!("invalid scoped npm package name `{raw}`"));
        };
        if !is_valid_npm_segment(scope) || !is_valid_npm_segment(name) || name.contains('/') {
            return Err(format!("invalid scoped npm package name `{raw}`"));
        }
        Ok(format!("@{scope}/{name}"))
    } else {
        if decoded.contains('/') || !is_valid_npm_segment(&decoded) {
            return Err(format!("invalid npm package name `{raw}`"));
        }
        Ok(decoded)
    }
}

fn is_valid_npm_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('.')
        && !seg.starts_with('_')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn validate_tarball_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains("..")
        || filename.contains('?')
        || filename.contains('#')
        || !filename.ends_with(".tgz")
    {
        return Err(format!("invalid npm tarball filename `{filename}`"));
    }
    Ok(())
}

/// Encodes a canonical npm package name for upstream registry requests (`@scope/pkg` -> `@scope%2Fpkg`).
fn encode_package_for_upstream(package: &str) -> String {
    if package.starts_with('@') {
        package.replace('/', "%2F")
    } else {
        package.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedTarballSpec {
    upstream_url: String,
    integrity_sha512: Option<Vec<u8>>,
    shasum_sha1_hex: Option<String>,
    digest_tag: String,
}

type PackumentResult = Result<PackumentFetchOutcome, String>;
type PackumentFlights = Mutex<HashMap<String, watch::Receiver<Option<PackumentResult>>>>;

// Never hold the map lock across I/O. If the leading request is dropped,
// remove its receiver before a retry can join an abandoned download.
struct PackumentLeader<'a> {
    flights: &'a PackumentFlights,
    key: String,
    tx: watch::Sender<Option<PackumentResult>>,
}

impl Drop for PackumentLeader<'_> {
    fn drop(&mut self) {
        self.flights.lock().unwrap().remove(&self.key);
    }
}

#[derive(Debug, Clone)]
enum PackumentFetchOutcome {
    Ready {
        raw_body: Bytes,
        last_modified: Option<String>,
        cache_status: &'static str,
    },
    RegistryError(ProxyHttpResponse),
}

#[derive(Debug)]
enum TarballLookupError {
    Missing,
    Registry(StatusCode, Option<HeaderValue>),
    InvalidMetadata,
}

impl TarballLookupError {
    fn into_response(self) -> ProxyHttpResponse {
        match self {
            Self::Missing => text_error(StatusCode::NOT_FOUND, "tarball not found in npm metadata"),
            Self::Registry(status, retry_after) => {
                let mut response = text_error(status, "upstream npm metadata lookup failed");
                if let Some(delay) = retry_after {
                    response.headers.insert(http::header::RETRY_AFTER, delay);
                }
                response
            }
            Self::InvalidMetadata => text_error(
                StatusCode::BAD_GATEWAY,
                "could not obtain trusted npm metadata",
            ),
        }
    }
}

fn retry_after(headers: &HeaderMap) -> Option<HeaderValue> {
    let value = headers.get(http::header::RETRY_AFTER)?;
    let text = value.to_str().ok()?;
    (!text.is_empty()
        && (text.bytes().all(|b| b.is_ascii_digit()) || httpdate::parse_http_date(text).is_ok()))
    .then(|| value.clone())
}

// Only forward representation headers when returning the original bytes.
fn registry_response_headers(upstream: &HeaderMap, private: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in [http::header::CONTENT_TYPE, http::header::CONTENT_ENCODING] {
        if let Some(value) = upstream.get(&name) {
            headers.insert(name, value.clone());
        }
    }
    if let Some(delay) = retry_after(upstream) {
        headers.insert(http::header::RETRY_AFTER, delay);
    }
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static(if private {
            "private, no-store"
        } else {
            "no-store"
        }),
    );
    headers.insert(
        "x-ocp-cache",
        HeaderValue::from_static(if private {
            PRIVATE_PASS_THROUGH
        } else {
            PASS_THROUGH
        }),
    );
    headers
}

pub struct NpmAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, NpmRouteConfig>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_packuments: PackumentFlights,
}

impl NpmAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, NpmRouteConfig>,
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
            in_flight_packuments: Mutex::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&NpmRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn registry_url(&self, route_id: &str) -> String {
        format!("{}/npm/{route_id}/", self.public_base_url)
    }

    fn client_for(&self, route: &NpmRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/npm/<route_id>/<remainder>`.
    pub async fn handle(
        &self,
        route_id: &str,
        method: &Method,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        // Publish, dist-tag writes, user/token writes are explicitly forbidden.
        if matches!(
            *method,
            Method::PUT | Method::POST | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "write and publish operations are forbidden on npm proxy routes",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "only GET and HEAD are permitted on npm proxy routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown npm registry route");
        };

        let surface = match parse_npm_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let counter = match &surface {
            NpmSurface::Packument { .. } => &self.metrics.npm_packument_requests,
            NpmSurface::Tarball { .. } => &self.metrics.npm_tarball_requests,
            NpmSurface::Attestations { .. } => &self.metrics.npm_attestation_requests,
        };
        let private = client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE);
        let mut resp = match &surface {
            NpmSurface::Packument { package } if !private => {
                let variant = PackumentVariant::from_accept_headers(client_headers);
                self.handle_packument(route_id, route, package, variant, client_headers, false)
                    .await
            }
            NpmSurface::Tarball { package, filename } if !private => {
                self.handle_tarball(route_id, route, package, filename, method, client_headers)
                    .await
            }
            // Attestations are always fetched from the configured registry, including 404s.
            _ => {
                self.pass_through(route_id, route, &surface, method, client_headers, private)
                    .await
            }
        };
        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        counter.fetch_add(1, Ordering::Relaxed);
        self.record_client_response(&resp);
        resp
    }

    // Only the outer request gets a terminal outcome. Refreshes skip this path.
    fn record_client_response(&self, response: &ProxyHttpResponse) {
        let metrics = &self.metrics;
        let outcome = if response.status.is_client_error() || response.status.is_server_error() {
            &metrics.npm_errors
        } else {
            match cache_marker(response) {
                marker @ (DIRECT_HIT | REVALIDATED_HIT) => {
                    metrics
                        .cache_served_bytes
                        .fetch_add(response.body.len() as u64, Ordering::Relaxed);
                    if marker == DIRECT_HIT {
                        &metrics.direct_hits
                    } else {
                        &metrics.revalidated_hits
                    }
                }
                ORIGIN_FILL => &metrics.origin_full_fetches,
                other => {
                    debug_assert!(
                        matches!(
                            other,
                            PASS_THROUGH | PRIVATE_PASS_THROUGH | OVERSIZE_PASS_THROUGH
                        ),
                        "unexpected npm cache marker {other}"
                    );
                    &metrics.pass_through
                }
            }
        };
        outcome.fetch_add(1, Ordering::Relaxed);
    }

    /// Forces fresh origin revalidation of both `corgi` and `full` packuments for `package`.
    pub async fn force_refresh_package(
        &self,
        route_id: &str,
        raw_package: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_package.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown npm route `{route_id}`")),
            };
        };
        let package = match normalize_npm_package_name(raw_package.trim()) {
            Ok(p) => p,
            Err(msg) => {
                return ResourceRefreshResult {
                    resource: raw_package.to_owned(),
                    outcome: ResourceRefreshOutcome::Failed,
                    detail: Some(msg),
                };
            }
        };

        let empty = HeaderMap::new();
        let corgi = self
            .handle_packument(
                route_id,
                route,
                &package,
                PackumentVariant::Corgi,
                &empty,
                true,
            )
            .await;
        let full = self
            .handle_packument(
                route_id,
                route,
                &package,
                PackumentVariant::Full,
                &empty,
                true,
            )
            .await;

        if corgi.status == StatusCode::OK && full.status == StatusCode::OK {
            let cs = cache_marker(&corgi);
            let fs = cache_marker(&full);
            let outcome = match (cs, fs) {
                (REVALIDATED_HIT, REVALIDATED_HIT) => ResourceRefreshOutcome::Unchanged,
                (ORIGIN_FILL | REVALIDATED_HIT, ORIGIN_FILL | REVALIDATED_HIT) => {
                    ResourceRefreshOutcome::Updated
                }
                _ => ResourceRefreshOutcome::Failed,
            };
            ResourceRefreshResult {
                resource: package,
                outcome,
                detail: Some(format!("corgi={cs}, full={fs}")),
            }
        } else {
            ResourceRefreshResult {
                resource: package,
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!(
                    "upstream returned corgi={} full={}",
                    corgi.status, full.status
                )),
            }
        }
    }

    async fn handle_packument(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        variant: PackumentVariant,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = packument_cache_key(route_id, package, variant);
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
            && let Ok((rewritten, downstream_etag)) =
                self.rewrite_packument(route_id, package, &opened.body)
        {
            return build_packument_response(
                variant,
                rewritten,
                &downstream_etag,
                entry.validator.last_modified.as_deref(),
                client_headers,
                DIRECT_HIT,
            );
        }

        let flight_key = format!("{route_id}:{}:{package}", variant.representation());
        let (mut rx, leader) = {
            let mut flights = self.in_flight_packuments.lock().unwrap();
            if let Some(existing) = flights.get(&flight_key) {
                (existing.clone(), None)
            } else {
                let (tx, rx) = watch::channel(None);
                flights.insert(flight_key.clone(), rx.clone());
                (
                    rx,
                    Some(PackumentLeader {
                        flights: &self.in_flight_packuments,
                        key: flight_key,
                        tx,
                    }),
                )
            }
        };
        let result = if let Some(leader) = leader {
            let result = self
                .fetch_packument_from_origin(route, &key, cached.as_ref(), package, variant)
                .await;
            let _ = leader.tx.send(Some(result.clone()));
            result
        } else {
            let _ = rx.changed().await;
            rx.borrow()
                .clone()
                .unwrap_or_else(|| Err("packument singleflight aborted".into()))
        };

        match result {
            Ok(PackumentFetchOutcome::RegistryError(response)) => response,
            Ok(PackumentFetchOutcome::Ready {
                raw_body,
                last_modified,
                cache_status,
            }) => match self.rewrite_packument(route_id, package, &raw_body) {
                Ok((rewritten, downstream_etag)) => build_packument_response(
                    variant,
                    rewritten,
                    &downstream_etag,
                    last_modified.as_deref(),
                    client_headers,
                    cache_status,
                ),
                Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
            },
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    async fn fetch_packument_from_origin(
        &self,
        route: &NpmRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        package: &str,
        variant: PackumentVariant,
    ) -> Result<PackumentFetchOutcome, String> {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_registry_url.trim_end_matches('/'),
            encode_package_for_upstream(package)
        );
        let policy = build_registry_policy(route)?;

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(variant.upstream_accept()),
        );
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

        self.metrics
            .npm_packument_origin_operations
            .fetch_add(1, Ordering::Relaxed);
        let resp = send_read_following_redirects(
            self.client_for(route),
            &Method::GET,
            &upstream_url,
            &policy,
            &req_headers,
            MAX_REDIRECT_HOPS,
            RedirectMode::Negotiated,
            "npm",
        )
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
                return Ok(PackumentFetchOutcome::Ready {
                    raw_body: opened.body,
                    last_modified: entry.validator.last_modified.clone(),
                    cache_status: REVALIDATED_HIT,
                });
            }
        }

        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading npm packument: {e}"))?;
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(PackumentFetchOutcome::RegistryError(ProxyHttpResponse {
                status,
                headers: registry_response_headers(&resp_headers, false),
                body: raw_bytes,
            }));
        }

        let decoded = maybe_gunzip(&resp_headers, &raw_bytes)?;
        // Validate that the packument is a valid JSON object before caching.
        let parsed: serde_json::Value = serde_json::from_slice(&decoded)
            .map_err(|e| format!("upstream npm packument is not valid JSON: {e}"))?;
        if !parsed.is_object() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err("upstream npm packument must be a JSON object".into());
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        let published = if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let sha = hex::encode(Sha256::digest(&decoded));
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![(
                    "content-type".into(),
                    variant.response_content_type().into(),
                )],
                sha256_hex: sha,
                content_length: decoded.len() as u64,
                config_revision: self.config_revision,
            };
            match self
                .cache
                .fill_bytes(
                    key,
                    &meta,
                    &decoded,
                    validator.clone(),
                    route.metadata_retention_ttl_secs as i64,
                )
                .await
            {
                FillOutcome::Published(_) => true,
                FillOutcome::Skipped(reason) => {
                    tracing::debug!(?variant, ?reason, "npm metadata publication skipped");
                    false
                }
                FillOutcome::Unavailable(_) => {
                    tracing::debug!(?variant, "npm metadata publication unavailable");
                    false
                }
            }
        } else {
            false
        };

        Ok(PackumentFetchOutcome::Ready {
            raw_body: decoded,
            last_modified: validator.last_modified,
            cache_status: if published { ORIGIN_FILL } else { PASS_THROUGH },
        })
    }

    async fn resolve_trusted_tarball(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        filename: &str,
    ) -> Result<TrustedTarballSpec, TarballLookupError> {
        // 1. Try cached Corgi or Full packuments first.
        for variant in [PackumentVariant::Corgi, PackumentVariant::Full] {
            let key = packument_cache_key(route_id, package, variant);
            if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
                && let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await
                && let Ok(spec) = extract_tarball_spec(&opened.body, filename)
            {
                return Ok(spec);
            }
        }

        // 2. Fetch fresh Corgi packument from origin to anchor tarball URL & integrity digest.
        let key = packument_cache_key(route_id, package, PackumentVariant::Corgi);
        let outcome = self
            .fetch_packument_from_origin(route, &key, None, package, PackumentVariant::Corgi)
            .await
            .map_err(|_| TarballLookupError::InvalidMetadata)?;
        match outcome {
            PackumentFetchOutcome::Ready { raw_body, .. } => {
                extract_tarball_spec(&raw_body, filename)
            }
            PackumentFetchOutcome::RegistryError(response)
                if response.status.is_client_error() || response.status.is_server_error() =>
            {
                Err(TarballLookupError::Registry(
                    response.status,
                    response.headers.get(http::header::RETRY_AFTER).cloned(),
                ))
            }
            PackumentFetchOutcome::RegistryError(_) => Err(TarballLookupError::InvalidMetadata),
        }
    }

    async fn handle_tarball(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        package: &str,
        filename: &str,
        method: &Method,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let spec = match self
            .resolve_trusted_tarball(route_id, route, package, filename)
            .await
        {
            Ok(s) => s,
            Err(error) => return error.into_response(),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "npm".into(),
            route_id: route_id.into(),
            surface: "tarball".into(),
            share_scope: "public".into(),
            resource_id: format!("{package}/-/{filename}#{}", spec.digest_tag),
            representation: "tgz".into(),
        };

        let now = self.clock.now_secs();
        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await
            && now < entry.expires_at
        {
            let etag = entry.validator.etag.as_deref();
            let last_modified = entry.validator.last_modified.as_deref();
            if client_if_none_match_matches(client_headers, etag) {
                return build_not_modified(etag, DIRECT_HIT);
            }
            if *method == Method::HEAD {
                return cached_archive_head(&entry, "application/octet-stream");
            }
            if let Some((range_resp, _)) = try_serve_cached_range(
                &self.cache,
                &key,
                &entry,
                client_headers,
                "application/octet-stream",
                etag,
                last_modified,
                DIRECT_HIT,
            )
            .await
            {
                return range_resp;
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                return build_tarball_response(etag, last_modified, opened.body, DIRECT_HIT);
            }
        }

        let policy = match build_tarball_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let empty = HeaderMap::new();
        self.metrics
            .npm_tarball_origin_operations
            .fetch_add(1, Ordering::Relaxed);
        let resp = match self
            .send_following_redirects(route, method, &spec.upstream_url, &policy, &empty)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };

        if *method == Method::HEAD {
            return forwarded_archive_head(&resp);
        }
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if status != StatusCode::OK {
            let body = resp.bytes().await.unwrap_or_default();
            self.metrics
                .origin_body_bytes
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            return ProxyHttpResponse {
                status,
                headers: registry_response_headers(&resp_headers, false),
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
                            &format!("failed reading oversize npm tarball: {e}"),
                        );
                    }
                };
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_tarball_response(None, None, body, OVERSIZE_PASS_THROUGH);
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
                        &format!("upstream npm tarball stream failed: {e}"),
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
                        "upstream npm tarball exceeded single-object limit mid-stream",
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
            .origin_body_bytes
            .fetch_add(actual_len, Ordering::Relaxed);

        if let Some(expected_len) = declared_len
            && actual_len != expected_len
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "upstream npm tarball truncated (Content-Length mismatch)",
            );
        }

        if let Err(msg) = verify_tarball_integrity(&raw_bytes, &spec) {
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
                ORIGIN_FILL
            } else {
                PASS_THROUGH
            }
        } else {
            PASS_THROUGH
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

        build_tarball_response(
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            cache_status,
        )
    }

    async fn pass_through(
        &self,
        route_id: &str,
        route: &NpmRouteConfig,
        surface: &NpmSurface,
        method: &Method,
        client_headers: &HeaderMap,
        private: bool,
    ) -> ProxyHttpResponse {
        let base = route.upstream_registry_url.trim_end_matches('/');
        let (upstream_url, counter, policy) = match surface {
            NpmSurface::Packument { package } => (
                format!("{base}/{}", encode_package_for_upstream(package)),
                &self.metrics.npm_packument_origin_operations,
                build_tarball_policy(route),
            ),
            NpmSurface::Tarball { package, filename } => (
                format!("{base}/{package}/-/{filename}"),
                &self.metrics.npm_tarball_origin_operations,
                build_tarball_policy(route),
            ),
            NpmSurface::Attestations { package, version } => (
                format!("{base}/-/npm/v1/attestations/{package}@{version}"),
                &self.metrics.npm_attestation_origin_operations,
                build_registry_policy(route),
            ),
        };
        let policy = match policy {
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
        if let Some(accept) = client_headers.get(http::header::ACCEPT) {
            req_headers.insert(http::header::ACCEPT, accept.clone());
        }

        counter.fetch_add(1, Ordering::Relaxed);
        let resp = match self
            .send_following_redirects(route, method, &upstream_url, &policy, &req_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let raw_body = match resp.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => return text_error(StatusCode::BAD_GATEWAY, "failed reading npm response"),
        };
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_body.len() as u64, Ordering::Relaxed);

        let mut headers = registry_response_headers(&resp_headers, private);
        if *method == Method::HEAD
            && !matches!(surface, NpmSurface::Packument { .. })
            && let Some(length) = resp_headers.get(http::header::CONTENT_LENGTH)
        {
            headers.insert(http::header::CONTENT_LENGTH, length.clone());
        }
        let body = if let NpmSurface::Packument { package } = surface
            && *method == Method::GET
            && status == StatusCode::OK
            && let Ok(decoded) = maybe_gunzip(&resp_headers, &raw_body)
            && let Ok((rewritten, _)) = self.rewrite_packument(route_id, package, &decoded)
        {
            headers.remove(http::header::CONTENT_ENCODING);
            rewritten
        } else {
            raw_body
        };
        ProxyHttpResponse {
            status,
            headers,
            body,
        }
    }

    fn rewrite_packument(
        &self,
        route_id: &str,
        package: &str,
        raw_json: &[u8],
    ) -> Result<(Bytes, String), String> {
        let mut val: serde_json::Value = serde_json::from_slice(raw_json)
            .map_err(|e| format!("invalid npm packument JSON: {e}"))?;
        if let Some(versions) = val.get_mut("versions").and_then(|v| v.as_object_mut()) {
            for (_ver, ver_obj) in versions.iter_mut() {
                if let Some(dist) = ver_obj.get_mut("dist").and_then(|d| d.as_object_mut())
                    && let Some(orig_url) = dist.get("tarball").and_then(|t| t.as_str())
                    && let Some(filename) = extract_tarball_filename_from_url(orig_url)
                {
                    let rewritten_url = format!(
                        "{}/npm/{route_id}/tarballs/{package}/-/{filename}",
                        self.public_base_url
                    );
                    dist.insert("tarball".into(), serde_json::Value::String(rewritten_url));
                }
            }
        }
        let rewritten = Bytes::from(serde_json::to_vec(&val).expect("valid JSON"));
        let sha_hex = hex::encode(Sha256::digest(&rewritten));
        let downstream_etag = format!("\"ocp-npm-r{}-{}\"", self.config_revision, &sha_hex[..16]);
        Ok((rewritten, downstream_etag))
    }

    async fn send_following_redirects(
        &self,
        route: &NpmRouteConfig,
        method: &Method,
        initial_url: &str,
        policy: &TargetPolicy,
        extra_headers: &HeaderMap,
    ) -> Result<aioduct::Response, String> {
        send_read_following_redirects(
            self.client_for(route),
            method,
            initial_url,
            policy,
            extra_headers,
            MAX_REDIRECT_HOPS,
            RedirectMode::FirstHop(Some(DEFAULT_PROXY_USER_AGENT)),
            "npm",
        )
        .await
    }
}

fn packument_cache_key(route_id: &str, package: &str, variant: PackumentVariant) -> CacheKey {
    CacheKey {
        // Older entries may have lost negotiation on a redirect.
        contract_version: 2,
        ecosystem: "npm".into(),
        route_id: route_id.into(),
        surface: "packument_raw".into(),
        share_scope: "public".into(),
        resource_id: package.into(),
        representation: variant.representation().into(),
    }
}

fn extract_tarball_filename_from_url(raw_url: &str) -> Option<&str> {
    let without_query = raw_url.split('?').next().unwrap_or(raw_url);
    let (_, file) = without_query.rsplit_once("/-/")?;
    if file.is_empty() || file.contains('/') || !file.ends_with(".tgz") {
        return None;
    }
    Some(file)
}

fn extract_tarball_spec(
    raw_packument: &[u8],
    filename: &str,
) -> Result<TrustedTarballSpec, TarballLookupError> {
    let val: serde_json::Value =
        serde_json::from_slice(raw_packument).map_err(|_| TarballLookupError::InvalidMetadata)?;
    let versions = val
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .ok_or(TarballLookupError::InvalidMetadata)?;
    // An incomplete entry cannot prove absence. Still accept a matching
    // version when an unrelated entry in the same packument is malformed.
    let mut missing = TarballLookupError::Missing;
    for ver_obj in versions.values() {
        let dist = &ver_obj["dist"];
        let Some((tarball_url, candidate)) = dist["tarball"]
            .as_str()
            .and_then(|url| extract_tarball_filename_from_url(url).map(|name| (url, name)))
        else {
            missing = TarballLookupError::InvalidMetadata;
            continue;
        };
        if candidate != filename {
            continue;
        }
        let integrity_sha512 = dist
            .get("integrity")
            .and_then(|i| i.as_str())
            .and_then(parse_sri_sha512);
        let shasum_sha1_hex = dist
            .get("shasum")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|s| s.to_ascii_lowercase());

        let digest_tag = if let Some(ref s512) = integrity_sha512 {
            format!("sha512-{}", &hex::encode(s512)[..16])
        } else if let Some(ref s1) = shasum_sha1_hex {
            format!("sha1-{}", &s1[..16])
        } else {
            return Err(TarballLookupError::InvalidMetadata);
        };

        return Ok(TrustedTarballSpec {
            upstream_url: tarball_url.to_owned(),
            integrity_sha512,
            shasum_sha1_hex,
            digest_tag,
        });
    }
    Err(missing)
}

fn parse_sri_sha512(integrity: &str) -> Option<Vec<u8>> {
    for token in integrity.split_whitespace() {
        if let Some(b64) = token.strip_prefix("sha512-")
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
            && bytes.len() == 64
        {
            return Some(bytes);
        }
    }
    None
}

fn verify_tarball_integrity(body: &[u8], spec: &TrustedTarballSpec) -> Result<(), String> {
    if let Some(ref expected_sha512) = spec.integrity_sha512 {
        let actual = Sha512::digest(body);
        if actual.as_slice() != expected_sha512.as_slice() {
            return Err("npm tarball failed SRI sha512 integrity check".into());
        }
        return Ok(());
    }
    if let Some(ref expected_sha1) = spec.shasum_sha1_hex {
        let actual = hex::encode(sha1_digest(body));
        if &actual != expected_sha1 {
            return Err("npm tarball failed dist.shasum SHA-1 integrity check".into());
        }
        return Ok(());
    }
    Err("npm tarball has no verifiable integrity digest".into())
}

fn build_registry_policy(route: &NpmRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_registry_url,
        &[],
        route.allow_private_upstream,
    )
}

fn build_tarball_policy(route: &NpmRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(
        &route.upstream_registry_url,
        &route.allowed_tarball_hosts,
        route.allow_private_upstream,
    )
}

fn build_packument_response(
    variant: PackumentVariant,
    body: Bytes,
    etag: &str,
    last_modified: Option<&str>,
    client_headers: &HeaderMap,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    if client_if_none_match_matches(client_headers, Some(etag)) {
        return build_not_modified(Some(etag), cache_status);
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(variant.response_content_type()),
    );
    headers.insert(http::header::VARY, HeaderValue::from_static("Accept"));
    if cache_status == PASS_THROUGH {
        headers.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    if let Ok(v) = HeaderValue::from_str(etag) {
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

fn build_tarball_response(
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
    fn parses_unscoped_scoped_and_tarball_npm_paths() {
        assert_eq!(
            parse_npm_path("is-odd"),
            Ok(NpmSurface::Packument {
                package: "is-odd".into(),
            })
        );
        assert_eq!(
            parse_npm_path("@types%2fnode"),
            Ok(NpmSurface::Packument {
                package: "@types/node".into(),
            })
        );
        assert_eq!(
            parse_npm_path("@types/node"),
            Ok(NpmSurface::Packument {
                package: "@types/node".into(),
            })
        );
        assert_eq!(
            parse_npm_path("tarballs/@types/node/-/node-20.0.0.tgz"),
            Ok(NpmSurface::Tarball {
                package: "@types/node".into(),
                filename: "node-20.0.0.tgz".into(),
            })
        );
        assert_eq!(
            parse_npm_path("is-odd/-/is-odd-3.0.1.tgz"),
            Ok(NpmSurface::Tarball {
                package: "is-odd".into(),
                filename: "is-odd-3.0.1.tgz".into(),
            })
        );
        assert!(parse_npm_path("../etc/passwd").is_err());
        assert!(parse_npm_path("is-odd/-/evil.zip").is_err());
    }

    #[test]
    fn negotiates_corgi_vs_full_accept_variants() {
        let mut hdrs = HeaderMap::new();
        assert_eq!(
            PackumentVariant::from_accept_headers(&hdrs),
            PackumentVariant::Full
        );
        hdrs.insert(
            http::header::ACCEPT,
            HeaderValue::from_static(
                "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
            ),
        );
        assert_eq!(
            PackumentVariant::from_accept_headers(&hdrs),
            PackumentVariant::Corgi
        );
    }

    #[test]
    fn verifies_sri_sha512_and_shasum_sha1_integrity() {
        let payload = b"fake-tarball-payload";
        let sha512_b64 = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(payload));
        let sha1_hex = hex::encode(sha1_digest(payload));

        let packument = serde_json::json!({
            "name": "tiny",
            "versions": {
                "1.0.0": {
                    "dist": {
                        "tarball": "https://registry.npmjs.org/tiny/-/tiny-1.0.0.tgz",
                        "integrity": format!("sha512-{sha512_b64}"),
                        "shasum": sha1_hex
                    }
                }
            }
        });
        let raw = serde_json::to_vec(&packument).unwrap();
        let spec = extract_tarball_spec(&raw, "tiny-1.0.0.tgz").expect("spec extracted");
        assert!(verify_tarball_integrity(payload, &spec).is_ok());
        assert!(verify_tarball_integrity(b"tampered", &spec).is_err());
    }
}
