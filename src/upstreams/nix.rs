//! Nix Binary Cache HTTP protocol adapter (`/nix/<route>/...`).
//!
//! Supports official `cache.nixos.org`, TUNA `nix-channels/store`, Attic, Harmonia, and
//! self-hosted S3/HTTP Nix binary caches:
//! - `/nix-cache-info` mutable metadata with short-TTL revalidation.
//! - `/<32-nixbase32>.narinfo` validated text metadata with optional Ed25519 signature
//!   verification (`trusted_public_keys`, using `ring::signature::ED25519` over the
//!   canonical Nix fingerprint `1;<StorePath>;<NarHash>;<NarSize>;<sorted-full-refs>`).
//! - `/nar/<filename>` immutable content-addressed compressed NAR archives verified
//!   byte-for-byte in `SpoolManager` against the SHA-256 digest embedded in the NAR
//!   filename (52-char Nix base32 or 64-char hex) before publishing to RustFS/S3, with
//!   RFC 9110 `Range` support.
//! - `/realisations/<name>.doi` and `/log/<name>.drv` surfaces.
//! - Strict read-only enforcement (`POST`/`PUT`/`DELETE`/`PATCH` blocked `403`) and strict
//!   `private-pass-through` for `Authorization`/`Cookie`.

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
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::sync::{Mutex, watch};

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::NixRouteConfig;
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
const MAX_CACHE_INFO_BYTES: usize = 64 * 1024;
const MAX_LOG_BYTES: usize = 32 * 1024 * 1024;

/// Official Nix base32 alphabet (omits `e`, `o`, `u`, `t`).
const NIXBASE32_CHARS: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Encodes raw bytes using the official Nix base32 encoding (MSB-first reversed byte order).
pub fn nixbase32_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let len = (bytes.len() * 8 - 1) / 5 + 1;
    let mut out = Vec::with_capacity(len);
    for n in (0..len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let c = (bytes[i] >> j)
            | if i + 1 < bytes.len() && j > 3 {
                bytes[i + 1] << (8 - j)
            } else {
                0
            };
        out.push(NIXBASE32_CHARS[(c & 0x1f) as usize]);
    }
    // Safety: all bytes come from ASCII NIXBASE32_CHARS.
    String::from_utf8(out).unwrap()
}

/// Decodes a Nix base32 string into raw bytes (strict validation of alphabet and padding bits).
pub fn nixbase32_decode(encoded: &str) -> Result<Vec<u8>, String> {
    let chars = encoded.as_bytes();
    if chars.is_empty() {
        return Ok(Vec::new());
    }
    let out_len = (chars.len() * 5) / 8;
    let mut out = vec![0u8; out_len];
    for n in 0..chars.len() {
        let ch = chars[chars.len() - 1 - n];
        let digit = NIXBASE32_CHARS
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| format!("invalid Nix base32 character `{}`", ch as char))?
            as u8;
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        out[i] |= digit << j;
        if j > 3 {
            let overflow = digit >> (8 - j);
            if i + 1 < out_len {
                out[i + 1] |= overflow;
            } else if overflow != 0 {
                return Err("non-zero trailing padding bits in Nix base32".into());
            }
        }
    }
    Ok(out)
}

pub fn is_nixbase32_str(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| NIXBASE32_CHARS.contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixTrustedKey {
    pub name: String,
    pub public_key: [u8; 32],
}

/// Parses a Nix `trusted-public-keys` entry (`<name>:<base64(32-byte-ed25519-key)>`).
pub fn parse_nix_public_key(raw: &str) -> Result<NixTrustedKey, String> {
    let trimmed = raw.trim();
    let (name, b64) = trimmed
        .split_once(':')
        .ok_or_else(|| "expected `<key-name>:<base64>` format".to_owned())?;
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err("empty or whitespace key name".into());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 public key: {e}"))?;
    let public_key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "Ed25519 public key must be exactly 32 bytes".to_owned())?;
    Ok(NixTrustedKey {
        name: name.to_owned(),
        public_key,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNarInfo {
    pub store_path: String,
    pub url: String,
    pub nar_hash: String,
    pub nar_size: u64,
    pub file_hash: Option<String>,
    pub file_size: Option<u64>,
    pub references: Vec<String>,
    pub signatures: Vec<(String, Vec<u8>)>,
}

impl ParsedNarInfo {
    /// Computes the canonical Nix Ed25519 signature fingerprint:
    /// `1;<StorePath>;<NarHash>;<NarSize>;<sorted-full-store-path-refs-comma-joined>`.
    pub fn fingerprint(&self) -> Result<String, String> {
        let store_dir = self
            .store_path
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .filter(|d| !d.is_empty())
            .ok_or_else(|| format!("invalid StorePath `{}`", self.store_path))?;

        let mut full_refs: Vec<String> = self
            .references
            .iter()
            .map(|r| {
                if r.starts_with('/') {
                    r.clone()
                } else {
                    format!("{store_dir}/{r}")
                }
            })
            .collect();
        full_refs.sort();
        Ok(format!(
            "1;{};{};{};{}",
            self.store_path,
            self.nar_hash,
            self.nar_size,
            full_refs.join(",")
        ))
    }

    /// Verifies that at least one `Sig:` line validly signs `fingerprint()` under `trusted_keys`.
    pub fn verify_any_signature(&self, trusted_keys: &[NixTrustedKey]) -> Result<(), String> {
        if trusted_keys.is_empty() {
            return Ok(());
        }
        let fp = self.fingerprint()?;
        for (sig_key_name, sig_bytes) in &self.signatures {
            for trusted in trusted_keys {
                if trusted.name == *sig_key_name
                    && UnparsedPublicKey::new(&ED25519, &trusted.public_key)
                        .verify(fp.as_bytes(), sig_bytes)
                        .is_ok()
                {
                    return Ok(());
                }
            }
        }
        Err("no .narinfo Sig matched any configured trusted_public_keys".into())
    }
}

/// Parses and structurally validates a Nix `.narinfo` payload.
pub fn parse_narinfo(raw: &[u8], max_bytes: usize) -> Result<ParsedNarInfo, String> {
    if raw.len() > max_bytes {
        return Err(format!(".narinfo exceeded {} byte cap", max_bytes));
    }
    let text = std::str::from_utf8(raw).map_err(|e| format!(".narinfo is not valid UTF-8: {e}"))?;

    let mut store_path = None;
    let mut url = None;
    let mut nar_hash = None;
    let mut nar_size = None;
    let mut file_hash = None;
    let mut file_size = None;
    let mut references = Vec::new();
    let mut signatures = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(format!("malformed .narinfo line `{trimmed}`"));
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "StorePath" => store_path = Some(val.to_owned()),
            "URL" => url = Some(val.to_owned()),
            "NarHash" => nar_hash = Some(val.to_owned()),
            "NarSize" => {
                nar_size = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid NarSize `{val}`: {e}"))?,
                );
            }
            "FileHash" => file_hash = Some(val.to_owned()),
            "FileSize" => {
                file_size = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid FileSize `{val}`: {e}"))?,
                );
            }
            "References" => {
                references = val.split_whitespace().map(str::to_owned).collect();
            }
            "Sig" => {
                if let Some((sig_name, sig_b64)) = val.split_once(':')
                    && let Ok(sig_bytes) =
                        base64::engine::general_purpose::STANDARD.decode(sig_b64.trim())
                    && sig_bytes.len() == 64
                {
                    signatures.push((sig_name.trim().to_owned(), sig_bytes));
                }
            }
            _ => {}
        }
    }

    let store_path = store_path.ok_or_else(|| ".narinfo missing StorePath".to_owned())?;
    if !store_path.starts_with('/') {
        return Err(format!(
            ".narinfo StorePath `{store_path}` must be absolute"
        ));
    }
    let url = url.ok_or_else(|| ".narinfo missing URL".to_owned())?;
    if url.is_empty() || url.contains("..") || url.starts_with('/') || url.contains("://") {
        return Err(format!(".narinfo contains unsafe URL `{url}`"));
    }
    let nar_hash = nar_hash.ok_or_else(|| ".narinfo missing NarHash".to_owned())?;
    let nar_size = nar_size.ok_or_else(|| ".narinfo missing NarSize".to_owned())?;

    Ok(ParsedNarInfo {
        store_path,
        url,
        nar_hash,
        nar_size,
        file_hash,
        file_size,
        references,
        signatures,
    })
}

/// Extracts the expected lowercase 64-hex SHA-256 digest embedded in a content-addressed
/// Nix `/nar/<filename>` path:
/// - `<52-nixbase32>.nar[.<comp>]`
/// - `<32-nixbase32>-<52-nixbase32>.nar[.<comp>]`
/// - `<64-hex>.nar[.<comp>]`
pub fn extract_expected_nar_sha256(filename: &str) -> Option<String> {
    let stem = filename.split_once(".nar")?.0;
    let hash_part = if stem.len() == 52 {
        stem
    } else if stem.len() == 64 {
        if stem.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(stem.to_ascii_lowercase());
        }
        return None;
    } else if let Some((prefix, rest)) = stem.split_once('-')
        && is_nixbase32_str(prefix, 32)
        && rest.len() == 52
    {
        rest
    } else {
        return None;
    };

    if !is_nixbase32_str(hash_part, 52) {
        return None;
    }
    let bytes = nixbase32_decode(hash_part).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    Some(hex::encode(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NixSurface {
    CacheInfo,
    NarInfo { store_hash: String },
    NarArchive { filename: String },
    Realisation { filename: String },
    BuildLog { filename: String },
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

/// Classifies and validates a `/nix/<route>/<remainder>` relative path.
pub fn parse_nix_path(remainder: &str) -> Result<NixSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty Nix binary cache path".into());
    }
    if trimmed.contains('\\') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("invalid characters in Nix binary cache path".into());
    }

    if trimmed == "nix-cache-info" {
        return Ok(NixSurface::CacheInfo);
    }

    if let Some(hash) = trimmed.strip_suffix(".narinfo") {
        if is_nixbase32_str(hash, 32) {
            return Ok(NixSurface::NarInfo {
                store_hash: hash.to_owned(),
            });
        }
        return Err(format!("invalid .narinfo store hash `{hash}`"));
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|s| !is_safe_segment(s)) {
        return Err(format!("invalid Nix path segment in `{trimmed}`"));
    }

    match segments.as_slice() {
        ["nar", filename] if filename.contains(".nar") => Ok(NixSurface::NarArchive {
            filename: (*filename).to_owned(),
        }),
        ["realisations", filename] if filename.ends_with(".doi") && filename.len() > 4 => {
            Ok(NixSurface::Realisation {
                filename: (*filename).to_owned(),
            })
        }
        ["log", filename] if filename.ends_with(".drv") && filename.len() > 4 => {
            Ok(NixSurface::BuildLog {
                filename: (*filename).to_owned(),
            })
        }
        _ => Err(format!("unsupported Nix binary cache surface `{trimmed}`")),
    }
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

pub struct NixAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, NixRouteConfig>,
    trusted_keys: HashMap<String, Vec<NixTrustedKey>>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_meta: Mutex<HashMap<String, MetaFlightRx>>,
}

impl NixAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, NixRouteConfig>,
        cache: Arc<SharedCache>,
        spool: Arc<SpoolManager>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>, String> {
        let mut trusted_keys = HashMap::new();
        for (id, cfg) in &routes {
            let mut parsed = Vec::with_capacity(cfg.trusted_public_keys.len());
            for raw_key in &cfg.trusted_public_keys {
                parsed.push(parse_nix_public_key(raw_key).map_err(|e| {
                    format!("routes.nix.{id}.trusted_public_keys invalid `{raw_key}`: {e}")
                })?);
            }
            trusted_keys.insert(id.clone(), parsed);
        }

        let public_client =
            build_upstream_client(false, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build public Nix client: {e}"))?;
        let private_client =
            build_upstream_client(true, Duration::from_secs(10), Duration::from_secs(120))
                .map_err(|e| format!("failed to build private Nix client: {e}"))?;

        Ok(Arc::new(Self {
            public_base_url,
            config_revision,
            routes,
            trusted_keys,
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

    pub fn route_config(&self, route_id: &str) -> Option<&NixRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    pub fn cache_base_url(&self, route_id: &str) -> String {
        format!(
            "{}/nix/{route_id}",
            self.public_base_url.trim_end_matches('/')
        )
    }

    pub fn trusted_key_names(&self, route_id: &str) -> Vec<String> {
        self.trusted_keys
            .get(route_id)
            .map(|keys| keys.iter().map(|k| k.name.clone()).collect())
            .unwrap_or_default()
    }

    fn client_for(&self, route: &NixRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    fn policy_for(&self, route: &NixRouteConfig) -> Result<TargetPolicy, String> {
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
                &format!("unknown Nix route `{route_id}`"),
            );
        };

        if matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        ) {
            return text_error(
                StatusCode::FORBIDDEN,
                "Nix binary cache write/upload operations are forbidden on read-only cache proxy",
            );
        }
        if *method != Method::GET && *method != Method::HEAD {
            return text_error(StatusCode::METHOD_NOT_ALLOWED, "only GET/HEAD allowed");
        }

        if client_headers.contains_key(http::header::AUTHORIZATION)
            || client_headers.contains_key(http::header::COOKIE)
        {
            self.metrics
                .nix_private_pass_through
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = self
                .handle_private_pass_through(route, remainder, client_headers)
                .await;
            if *method == Method::HEAD {
                resp.body = Bytes::new();
            }
            return resp;
        }

        let surface = match parse_nix_path(remainder) {
            Ok(s) => s,
            Err(msg) => return text_error(StatusCode::BAD_REQUEST, &msg),
        };

        let mut resp = match surface {
            NixSurface::CacheInfo => {
                self.metrics
                    .nix_narinfo_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_metadata_surface(
                    route_id,
                    route,
                    "cache_info",
                    "nix-cache-info",
                    "text/x-nix-cache-info",
                    MAX_CACHE_INFO_BYTES,
                    false,
                    client_headers,
                )
                .await
            }
            NixSurface::NarInfo { store_hash } => {
                self.metrics
                    .nix_narinfo_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("{store_hash}.narinfo");
                self.handle_metadata_surface(
                    route_id,
                    route,
                    "narinfo",
                    &rel,
                    "text/x-nix-narinfo",
                    route.max_narinfo_bytes as usize,
                    true,
                    client_headers,
                )
                .await
            }
            NixSurface::Realisation { filename } => {
                self.metrics
                    .nix_narinfo_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("realisations/{filename}");
                self.handle_metadata_surface(
                    route_id,
                    route,
                    "realisation",
                    &rel,
                    "application/json",
                    route.max_narinfo_bytes as usize,
                    false,
                    client_headers,
                )
                .await
            }
            NixSurface::BuildLog { filename } => {
                self.metrics
                    .nix_nar_requests
                    .fetch_add(1, Ordering::Relaxed);
                let rel = format!("log/{filename}");
                self.handle_metadata_surface(
                    route_id,
                    route,
                    "log",
                    &rel,
                    "text/plain; charset=utf-8",
                    MAX_LOG_BYTES,
                    false,
                    client_headers,
                )
                .await
            }
            NixSurface::NarArchive { filename } => {
                self.metrics
                    .nix_nar_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_nar_archive(route_id, route, &filename, client_headers)
                    .await
            }
        };

        if *method == Method::HEAD {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Scoped admin refresh for a Nix `.narinfo` (32-char nixbase32 hash or `<hash>.narinfo`)
    /// or `nix-cache-info`.
    pub async fn force_refresh_resource(
        &self,
        route_id: &str,
        resource_raw: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown Nix route `{route_id}`")),
            };
        };

        let trimmed = resource_raw.trim().trim_matches('/');
        if trimmed == "nix-cache-info" {
            return self
                .run_refresh_meta(
                    route_id,
                    route,
                    "cache_info",
                    "nix-cache-info",
                    "text/x-nix-cache-info",
                    MAX_CACHE_INFO_BYTES,
                    false,
                )
                .await;
        }

        let hash = trimmed.strip_suffix(".narinfo").unwrap_or(trimmed);
        if !is_nixbase32_str(hash, 32) {
            return ResourceRefreshResult {
                resource: resource_raw.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(
                    "expected 32-char Nix base32 store hash, `<hash>.narinfo`, or `nix-cache-info`"
                        .into(),
                ),
            };
        }

        let rel = format!("{hash}.narinfo");
        self.run_refresh_meta(
            route_id,
            route,
            "narinfo",
            &rel,
            "text/x-nix-narinfo",
            route.max_narinfo_bytes as usize,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_refresh_meta(
        &self,
        route_id: &str,
        route: &NixRouteConfig,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        verify_narinfo: bool,
    ) -> ResourceRefreshResult {
        match self
            .fetch_or_revalidate_meta(
                route_id,
                route,
                surface_name,
                rel_path,
                default_ct,
                max_bytes,
                verify_narinfo,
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
                    resource: rel_path.to_owned(),
                    outcome,
                    detail: Some(format!("meta={}", out.cache_status)),
                }
            }
            Ok(out) => ResourceRefreshResult {
                resource: rel_path.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream returned HTTP {}", out.status.as_u16())),
            },
            Err(err) => ResourceRefreshResult {
                resource: rel_path.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(err),
            },
        }
    }

    async fn handle_private_pass_through(
        &self,
        route: &NixRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let trimmed = remainder.trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return text_error(StatusCode::BAD_REQUEST, "invalid Nix path");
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
            "Nix",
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
                    &format!("private Nix body failed: {e}"),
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

    #[allow(clippy::too_many_arguments)]
    async fn handle_metadata_surface(
        &self,
        route_id: &str,
        route: &NixRouteConfig,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        verify_narinfo: bool,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let key = nix_cache_key(route_id, surface_name, rel_path);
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
            .fetch_or_revalidate_meta(
                route_id,
                route,
                surface_name,
                rel_path,
                default_ct,
                max_bytes,
                verify_narinfo,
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
                &format!("Nix upstream returned HTTP {}", out.status.as_u16()),
            ),
            Err(msg) => text_error(StatusCode::BAD_GATEWAY, &msg),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_meta(
        &self,
        route_id: &str,
        route: &NixRouteConfig,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        verify_narinfo: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let flight_key = format!("{route_id}:{surface_name}:{rel_path}:{force_revalidate}");
        let (tx, is_leader) = {
            let mut guard = self.in_flight_meta.lock().await;
            if let Some(existing) = guard.get(&flight_key) {
                let mut rx = existing.clone();
                drop(guard);
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err("Nix metadata singleflight leader aborted".into());
                    }
                }
                return rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Err("Nix singleflight missing result".into()));
            }
            let (tx, rx) = watch::channel(None);
            guard.insert(flight_key.clone(), rx);
            (tx, true)
        };

        let result = self
            .fetch_or_revalidate_meta_inner(
                route_id,
                route,
                surface_name,
                rel_path,
                default_ct,
                max_bytes,
                verify_narinfo,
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

    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_revalidate_meta_inner(
        &self,
        route_id: &str,
        route: &NixRouteConfig,
        surface_name: &str,
        rel_path: &str,
        default_ct: &str,
        max_bytes: usize,
        verify_narinfo: bool,
        force_revalidate: bool,
    ) -> Result<MetaFetchOutcome, String> {
        let key = nix_cache_key(route_id, surface_name, rel_path);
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
            "Nix",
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

        let raw = resp
            .bytes()
            .await
            .map_err(|e| format!("failed to read Nix metadata body: {e}"))?;
        if raw.len() > max_bytes {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "Nix metadata `{rel_path}` exceeded cap ({} > {})",
                raw.len(),
                max_bytes
            ));
        }

        if verify_narinfo {
            let parsed = parse_narinfo(&raw, max_bytes).inspect_err(|_| {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
            })?;
            let keys = self
                .trusted_keys
                .get(route_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            parsed.verify_any_signature(keys).inspect_err(|_| {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
            })?;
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
        let ttl = if surface_name == "log" {
            route.artifact_retention_ttl_secs
        } else {
            route.metadata_retention_ttl_secs
        };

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
                .fill_bytes(&key, &meta, &raw, validator.clone(), ttl as i64)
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

    async fn handle_nar_archive(
        &self,
        route_id: &str,
        route: &NixRouteConfig,
        filename: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let rel_path = format!("nar/{filename}");
        let key = nix_cache_key(route_id, "nar", &rel_path);
        let default_ct = "application/x-nix-nar";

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

        let expected_sha256 = extract_expected_nar_sha256(filename);
        if expected_sha256.is_none() {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_REQUEST,
                &format!("Nix NAR path `{filename}` must contain a content-addressed SHA-256 hash"),
            );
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
            "Nix",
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
                &format!("Nix NAR upstream returned HTTP {}", status.as_u16()),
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
                            &format!("oversize Nix NAR stream failed: {e}"),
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
                        "oversize Nix NAR failed content-addressed SHA-256 verification",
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
                        &format!("Nix NAR stream failed: {e}"),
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
                        "Nix NAR exceeded single-object limit mid-stream",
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
                    "Nix NAR `{filename}` SHA-256 mismatch (expected {expected}, got {actual_sha256})"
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
}

fn nix_cache_key(route_id: &str, surface: &str, rel_path: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: Ecosystem::Nix.as_str().to_owned(),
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
    use sha2::Digest;

    #[test]
    fn nixbase32_round_trips_and_extracts_nar_sha256() {
        let digest = sha2::Sha256::digest(b"hello nix binary cache");
        let encoded = nixbase32_encode(&digest);
        assert_eq!(encoded.len(), 52);
        let decoded = nixbase32_decode(&encoded).unwrap();
        assert_eq!(decoded.as_slice(), digest.as_slice());

        let nar_name = format!("{encoded}.nar.xz");
        assert_eq!(
            extract_expected_nar_sha256(&nar_name),
            Some(hex::encode(digest))
        );
        let prefixed = format!("0000a7qwwma4vxdm85w0q3c855fmyndn-{encoded}.nar.zst");
        assert_eq!(
            extract_expected_nar_sha256(&prefixed),
            Some(hex::encode(digest))
        );
        assert_eq!(extract_expected_nar_sha256("not-a-hash.nar.xz"), None);
    }

    #[test]
    fn parses_nix_paths_and_rejects_traversal() {
        assert_eq!(parse_nix_path("nix-cache-info"), Ok(NixSurface::CacheInfo));
        assert_eq!(
            parse_nix_path("0000a7qwwma4vxdm85w0q3c855fmyndn.narinfo"),
            Ok(NixSurface::NarInfo {
                store_hash: "0000a7qwwma4vxdm85w0q3c855fmyndn".into()
            })
        );
        assert_eq!(
            parse_nix_path("nar/1ggxsy5ssf6dqrp8qbi3kl7qvp1mykpndq88vryw6bdaq37ymld4.nar.xz"),
            Ok(NixSurface::NarArchive {
                filename: "1ggxsy5ssf6dqrp8qbi3kl7qvp1mykpndq88vryw6bdaq37ymld4.nar.xz".into()
            })
        );
        assert!(parse_nix_path("../secret.narinfo").is_err());
        assert!(parse_nix_path("invalid-short.narinfo").is_err());
        assert!(parse_nix_path("nar/foo.txt").is_err());
    }

    #[test]
    fn verifies_real_cache_nixos_org_ed25519_narinfo_signature_and_rejects_tamper() {
        // Real production .narinfo fetched from https://cache.nixos.org/0000a7qwwma4vxdm85w0q3c855fmyndn.narinfo
        let real_narinfo = b"\
StorePath: /nix/store/0000a7qwwma4vxdm85w0q3c855fmyndn-osi-0.108.11\n\
URL: nar/1ggxsy5ssf6dqrp8qbi3kl7qvp1mykpndq88vryw6bdaq37ymld4.nar.xz\n\
Compression: xz\n\
FileHash: sha256:1ggxsy5ssf6dqrp8qbi3kl7qvp1mykpndq88vryw6bdaq37ymld4\n\
FileSize: 340908\n\
NarHash: sha256:094q57rxljxp82nrs0xwgcvfjzcq7f2zpmrn2hplspx9dasgms5w\n\
NarSize: 1316320\n\
References: 0000a7qwwma4vxdm85w0q3c855fmyndn-osi-0.108.11 2fpq75vnj08csabjfji8pqspkc5jlcd6-coinutils-2.11.10 5m9amsvvh2z8sl7jrnc87hzy21glw6k1-glibc-2.40-66 hh698a2nnpqr47lh52n26wi8fiah3hid-gcc-13.3.0-lib\n\
Deriver: 98sb6m9nnx3v8p8y9qzig7vl8z9sby8j-osi-0.108.11.drv\n\
Sig: cache.nixos.org-1:GNePeuvGDr2EnFnFKqd2caiikN7FxmuInR0Qxeba+9Dr/p3d9/msEmV6cMFqLvhLInMmyiY2ixtJpYYNp2LYAg==\n";

        let official_key =
            parse_nix_public_key("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
                .unwrap();

        let parsed = parse_narinfo(real_narinfo, 64 * 1024).unwrap();
        parsed
            .verify_any_signature(std::slice::from_ref(&official_key))
            .expect("real cache.nixos.org Ed25519 signature must verify");

        // Tampering NarSize must break signature verification.
        let mut tampered = parsed.clone();
        tampered.nar_size += 1;
        assert!(
            tampered
                .verify_any_signature(std::slice::from_ref(&official_key))
                .is_err()
        );
    }
}
