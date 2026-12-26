use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aioduct::TokioClient;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::{Mutex, RwLock, watch};
use xz2::read::XzDecoder;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::{ResourceRefreshOutcome, ResourceRefreshResult};
use crate::cache::CacheKey;
use crate::cache::clock::Clock;
use crate::cache::engine::{FillOutcome, LookupResult, OpenResult, SharedCache};
use crate::cache::ledger::ObjectEnvelopeMeta;
use crate::cache::spool::{SpoolError, SpoolManager};
use crate::config::RpmRouteConfig;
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
use crate::upstreams::sha1_util::sha1_digest;

const MAX_REDIRECT_HOPS: usize = 3;
const MAX_REPOMD_XML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB safety cap

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmSurface {
    /// Mutable repository manifest: `<repo_prefix>/repodata/repomd.xml`
    RepomdXml { repo_prefix: String },
    /// Mutable OpenPGP detached signature: `<repo_prefix>/repodata/repomd.xml.asc`
    RepomdAsc { repo_prefix: String },
    /// Content-addressed metadata artifact: `<repo_prefix>/repodata/<file>`
    RepodataFile {
        repo_prefix: String,
        rel_href: String,
    },
    /// Immutable RPM package: `<repo_prefix>/<location_href>.rpm`
    PackageRpm { full_rel_path: String },
}

/// Parses a path remainder under `/rpm/<route_id>/` into a typed RPM/repomd surface.
pub fn parse_rpm_path(remainder: &str) -> Result<RpmSurface, String> {
    let trimmed = remainder.trim_matches('/');
    if trimmed.is_empty() {
        return Err("empty RPM repository path".into());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid characters in RPM repository path".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid RPM path segment `{seg}`"));
        }
    }

    if let Some(prefix) = trimmed.strip_suffix("/repodata/repomd.xml") {
        return Ok(RpmSurface::RepomdXml {
            repo_prefix: prefix.to_owned(),
        });
    }
    if trimmed == "repodata/repomd.xml" {
        return Ok(RpmSurface::RepomdXml {
            repo_prefix: String::new(),
        });
    }

    if let Some(prefix) = trimmed.strip_suffix("/repodata/repomd.xml.asc") {
        return Ok(RpmSurface::RepomdAsc {
            repo_prefix: prefix.to_owned(),
        });
    }
    if trimmed == "repodata/repomd.xml.asc" {
        return Ok(RpmSurface::RepomdAsc {
            repo_prefix: String::new(),
        });
    }

    if let Some((prefix, file)) = trimmed.rsplit_once("/repodata/") {
        if file.is_empty() || file.contains('/') {
            return Err("invalid repodata filename".into());
        }
        return Ok(RpmSurface::RepodataFile {
            repo_prefix: prefix.to_owned(),
            rel_href: format!("repodata/{file}"),
        });
    }
    if let Some(file) = trimmed.strip_prefix("repodata/") {
        if file.is_empty() || file.contains('/') {
            return Err("invalid repodata filename".into());
        }
        return Ok(RpmSurface::RepodataFile {
            repo_prefix: String::new(),
            rel_href: format!("repodata/{file}"),
        });
    }

    if trimmed.ends_with(".rpm") {
        return Ok(RpmSurface::PackageRpm {
            full_rel_path: trimmed.to_owned(),
        });
    }

    Err(format!("unsupported RPM repository path `{trimmed}`"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmDigest {
    Sha256(String),
    Sha512(String),
    Sha1(String),
}

impl RpmDigest {
    pub fn parse(algo: &str, hex_val: &str) -> Option<Self> {
        let clean = hex_val.trim().to_ascii_lowercase();
        if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        match algo.trim().to_ascii_lowercase().as_str() {
            "sha256" if clean.len() == 64 => Some(Self::Sha256(clean)),
            "sha512" if clean.len() == 128 => Some(Self::Sha512(clean)),
            "sha" | "sha1" if clean.len() == 40 => Some(Self::Sha1(clean)),
            _ => None,
        }
    }

    pub fn verify(&self, data: &[u8]) -> bool {
        match self {
            Self::Sha256(exp) => hex::encode(Sha256::digest(data)) == *exp,
            Self::Sha512(exp) => hex::encode(Sha512::digest(data)) == *exp,
            Self::Sha1(exp) => hex::encode(sha1_digest(data)) == *exp,
        }
    }

    pub fn tag(&self) -> String {
        match self {
            Self::Sha256(h) => format!("sha256-{}", &h[..16]),
            Self::Sha512(h) => format!("sha512-{}", &h[..16]),
            Self::Sha1(h) => format!("sha1-{}", &h[..16]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepodataFileSpec {
    pub data_type: String,
    pub href: String,
    pub checksum: RpmDigest,
    pub size: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ParsedRepomd {
    pub primary_href: Option<String>,
    pub files: HashMap<String, RepodataFileSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackageSpec {
    pub checksum: RpmDigest,
    pub size: u64,
    pub digest_tag: String,
}

/// Parses a `repomd.xml` document into content-addressed `repodata/*` file expectations.
pub fn parse_repomd_xml(raw: &[u8]) -> Result<ParsedRepomd, String> {
    if raw.len() > MAX_REPOMD_XML_BYTES {
        return Err("repomd.xml exceeds 4 MiB safety limit".into());
    }
    let xml =
        std::str::from_utf8(raw).map_err(|e| format!("repomd.xml is not valid UTF-8: {e}"))?;
    if !xml.contains("<repomd") {
        return Err("repomd.xml missing <repomd> root element".into());
    }

    let mut files = HashMap::new();
    let mut primary_href = None;

    let mut cursor = xml;
    while let Some(start_idx) = cursor.find("<data") {
        let rest = &cursor[start_idx..];
        let Some(open_end) = rest.find('>') else {
            break;
        };
        let open_tag = &rest[..open_end];
        let Some(close_idx) = rest.find("</data>") else {
            break;
        };
        let body = &rest[open_end + 1..close_idx];
        cursor = &rest[close_idx + "</data>".len()..];

        let data_type = extract_xml_attr(open_tag, "type").unwrap_or_default();
        let Some(href_raw) = extract_tag_attr(body, "location", "href") else {
            continue;
        };
        let href = href_raw.trim_start_matches("./").trim_start_matches('/');
        if !href.starts_with("repodata/") || href.contains("..") || href.contains('\\') {
            continue;
        }
        let Some((algo, cksum_hex)) = extract_checksum_element(body, "checksum") else {
            continue;
        };
        let Some(checksum) = RpmDigest::parse(&algo, &cksum_hex) else {
            continue;
        };
        let size = extract_simple_tag_text(body, "size").and_then(|s| s.trim().parse::<u64>().ok());

        if data_type == "primary" && primary_href.is_none() {
            primary_href = Some(href.to_owned());
        }
        files.insert(
            href.to_owned(),
            RepodataFileSpec {
                data_type,
                href: href.to_owned(),
                checksum,
                size,
            },
        );
    }

    if files.is_empty() {
        return Err("repomd.xml contained zero valid <data> entries".into());
    }

    Ok(ParsedRepomd {
        primary_href,
        files,
    })
}

/// Decompresses (gz / xz / zst / plain) and parses an RPM `primary.xml` document with strict
/// decompression-byte and package-entry limits.
pub fn parse_primary_xml(
    raw: &[u8],
    href: &str,
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, RpmPackageSpec>, String> {
    let decompressed = decompress_bounded(raw, href, max_decompressed_bytes)?;
    let xml = std::str::from_utf8(&decompressed)
        .map_err(|e| format!("primary.xml is not valid UTF-8: {e}"))?;

    let mut packages = HashMap::new();
    let mut cursor = xml;
    while let Some(start_idx) = cursor.find("<package") {
        let rest = &cursor[start_idx..];
        let Some(open_end) = rest.find('>') else {
            break;
        };
        let Some(close_idx) = rest.find("</package>") else {
            break;
        };
        let body = &rest[open_end + 1..close_idx];
        cursor = &rest[close_idx + "</package>".len()..];

        let Some(href_raw) = extract_tag_attr(body, "location", "href") else {
            continue;
        };
        let rel_href = href_raw.trim_start_matches("./").trim_start_matches('/');
        if rel_href.is_empty() || rel_href.contains("..") || rel_href.contains('\\') {
            continue;
        }
        let Some((algo, cksum_hex)) = extract_checksum_element(body, "checksum") else {
            continue;
        };
        let Some(checksum) = RpmDigest::parse(&algo, &cksum_hex) else {
            continue;
        };
        let Some(size) =
            extract_tag_attr(body, "size", "package").and_then(|s| s.trim().parse::<u64>().ok())
        else {
            continue;
        };

        if packages.len() as u64 >= max_entries {
            return Err(format!(
                "primary.xml exceeds max_primary_entries ({max_entries})"
            ));
        }

        let digest_tag = checksum.tag();
        packages.insert(
            rel_href.to_owned(),
            RpmPackageSpec {
                checksum,
                size,
                digest_tag,
            },
        );
    }

    if packages.is_empty() {
        return Err("primary.xml contained zero valid RPM package entries".into());
    }
    Ok(packages)
}

fn decompress_bounded(raw: &[u8], href: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let limit = max_bytes.saturating_add(1);
    let mut out = Vec::new();
    if href.ends_with(".gz") || (raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) {
        let mut dec = GzDecoder::new(Cursor::new(raw)).take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing gzip primary.xml: {e}"))?;
    } else if href.ends_with(".xz")
        || (raw.len() >= 6 && raw[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
    {
        let mut dec = XzDecoder::new(Cursor::new(raw)).take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing xz primary.xml: {e}"))?;
    } else if href.ends_with(".zst") || (raw.len() >= 4 && raw[..4] == [0x28, 0xb5, 0x2f, 0xfd]) {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw))
            .map_err(|e| format!("failed initializing zstd decoder for primary.xml: {e}"))?;
        let mut dec = decoder.take(limit);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("failed decompressing zstd primary.xml: {e}"))?;
    } else {
        if raw.len() as u64 > max_bytes {
            return Err(format!(
                "primary.xml exceeds max_primary_decompressed_bytes ({max_bytes})"
            ));
        }
        return Ok(raw.to_vec());
    }

    if out.len() as u64 > max_bytes {
        return Err(format!(
            "primary.xml decompressed size exceeds max_primary_decompressed_bytes ({max_bytes})"
        ));
    }
    Ok(out)
}

fn extract_xml_attr(tag_slice: &str, attr_name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{attr_name}={quote}");
        if let Some(pos) = tag_slice.find(&needle) {
            let after = &tag_slice[pos + needle.len()..];
            if let Some(end) = after.find(quote) {
                return Some(after[..end].to_owned());
            }
        }
    }
    None
}

fn extract_tag_attr(xml: &str, tag_name: &str, attr_name: &str) -> Option<String> {
    let needle = format!("<{tag_name}");
    let mut cursor = xml;
    while let Some(pos) = cursor.find(&needle) {
        let rest = &cursor[pos + needle.len()..];
        let next_ch = rest.as_bytes().first().copied();
        if !matches!(next_ch, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
            cursor = rest;
            continue;
        }
        let end = rest.find('>')?;
        if let Some(val) = extract_xml_attr(&rest[..end], attr_name) {
            return Some(val);
        }
        cursor = &rest[end + 1..];
    }
    None
}

fn extract_simple_tag_text<'a>(xml: &'a str, tag_name: &str) -> Option<&'a str> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

fn extract_checksum_element(xml: &str, tag_name: &str) -> Option<(String, String)> {
    let open_prefix = format!("<{tag_name}");
    let close = format!("</{tag_name}>");
    let mut cursor = xml;
    while let Some(pos) = cursor.find(&open_prefix) {
        let rest = &cursor[pos + open_prefix.len()..];
        let next_ch = rest.as_bytes().first().copied();
        if !matches!(next_ch, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>')) {
            cursor = rest;
            continue;
        }
        let open_end = rest.find('>')?;
        let attrs = &rest[..open_end];
        let after_open = &rest[open_end + 1..];
        let close_pos = after_open.find(&close)?;
        if let Some(algo) = extract_xml_attr(attrs, "type") {
            let value = after_open[..close_pos].trim().to_owned();
            return Some((algo, value));
        }
        cursor = &after_open[close_pos + close.len()..];
    }
    None
}

/// Derives candidate `(repo_prefix, location_href)` splits for a `.rpm` path so even a cold
/// replica without in-RAM state can locate the authoritative cached `repomd.xml` in shared S3.
pub fn candidate_rpm_repo_splits(
    full_rel_path: &str,
    known_prefixes: &[String],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push_unique = |prefix: String, href: String| {
        if !href.is_empty() && !out.iter().any(|(p, h)| p == &prefix && h == &href) {
            out.push((prefix, href));
        }
    };

    // 1. Longest known repo_prefix from in-memory repomd cache.
    let mut sorted_known = known_prefixes.to_vec();
    sorted_known.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for prefix in sorted_known {
        if prefix.is_empty() {
            push_unique(String::new(), full_rel_path.to_owned());
        } else if let Some(rest) = full_rel_path.strip_prefix(&format!("{prefix}/")) {
            push_unique(prefix, rest.to_owned());
        }
    }

    // 2. Standard RPM repository directory markers (`/Packages/`, `/RPMS/`, `/packages/`, `/rpms/`).
    for marker in ["/Packages/", "/RPMS/", "/packages/", "/rpms/"] {
        if let Some(idx) = full_rel_path.find(marker) {
            let prefix = full_rel_path[..idx].to_owned();
            let href = full_rel_path[idx + 1..].to_owned();
            push_unique(prefix, href);
        }
    }
    for root_marker in ["Packages/", "RPMS/", "packages/", "rpms/"] {
        if full_rel_path.starts_with(root_marker) {
            push_unique(String::new(), full_rel_path.to_owned());
        }
    }

    // 3. Flat repository fallback (RPM lives directly inside `<repo_prefix>/<pkg>.rpm` or at root).
    if let Some((parent, leaf)) = full_rel_path.rsplit_once('/') {
        push_unique(parent.to_owned(), leaf.to_owned());
    }
    push_unique(String::new(), full_rel_path.to_owned());
    out
}

type RepomdFlightRx = watch::Receiver<Option<Result<RepomdFetchOutcome, String>>>;

#[derive(Debug, Clone)]
struct RepomdFetchOutcome {
    status: StatusCode,
    body: Bytes,
    etag: Option<String>,
    last_modified: Option<String>,
    cache_status: &'static str,
}

#[derive(Debug, Clone)]
struct ParsedRepomdCacheEntry {
    repomd_sha256: String,
    parsed: Arc<ParsedRepomd>,
}

#[derive(Debug, Clone)]
struct ParsedPrimaryCacheEntry {
    primary_sha256: String,
    packages: Arc<HashMap<String, RpmPackageSpec>>,
}

pub struct RpmAdapter {
    public_base_url: String,
    config_revision: u64,
    routes: HashMap<String, RpmRouteConfig>,
    keyrings: HashMap<String, AptKeyring>,
    cache: Arc<SharedCache>,
    spool: Arc<SpoolManager>,
    clock: Arc<dyn Clock>,
    metrics: Arc<ProxyMetrics>,
    public_client: TokioClient,
    private_client: TokioClient,
    in_flight_repomd: Mutex<HashMap<String, RepomdFlightRx>>,
    parsed_repomds: RwLock<HashMap<String, ParsedRepomdCacheEntry>>,
    parsed_primaries: RwLock<HashMap<String, ParsedPrimaryCacheEntry>>,
}

impl RpmAdapter {
    pub fn new(
        public_base_url: String,
        config_revision: u64,
        routes: HashMap<String, RpmRouteConfig>,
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
                let kr = AptKeyring::from_file(kp)
                    .map_err(|e| format!("failed loading RPM keyring for `{route_id}`: {e}"))?;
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
            in_flight_repomd: Mutex::new(HashMap::new()),
            parsed_repomds: RwLock::new(HashMap::new()),
            parsed_primaries: RwLock::new(HashMap::new()),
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

    pub fn route_config(&self, route_id: &str) -> Option<&RpmRouteConfig> {
        self.routes.get(route_id)
    }

    pub fn has_loaded_keyring(&self, route_id: &str) -> bool {
        self.keyrings.contains_key(route_id)
    }

    pub fn repo_base_url(&self, route_id: &str) -> String {
        format!("{}/rpm/{route_id}", self.public_base_url)
    }

    fn client_for(&self, route: &RpmRouteConfig) -> &TokioClient {
        if route.allow_private_upstream {
            &self.private_client
        } else {
            &self.public_client
        }
    }

    /// Main HTTP handler for `/rpm/<route_id>/<remainder>`.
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
                "only GET and HEAD are permitted on RPM repository routes",
            );
        }

        let Some(route) = self.routes.get(route_id) else {
            return text_error(StatusCode::NOT_FOUND, "unknown RPM route");
        };

        let surface = match parse_rpm_path(remainder) {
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
            RpmSurface::RepomdXml { repo_prefix } => {
                self.metrics
                    .rpm_repomd_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_repomd_xml(route_id, route, &repo_prefix, client_headers, false)
                    .await
            }
            RpmSurface::RepomdAsc { repo_prefix } => {
                self.metrics
                    .rpm_repomd_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_repomd_asc(route_id, route, &repo_prefix, client_headers, false)
                    .await
            }
            RpmSurface::RepodataFile {
                repo_prefix,
                rel_href,
            } => {
                self.metrics
                    .rpm_metadata_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_repodata_file(route_id, route, &repo_prefix, &rel_href, client_headers)
                    .await
            }
            RpmSurface::PackageRpm { full_rel_path } => {
                self.metrics
                    .rpm_package_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.handle_rpm_package(route_id, route, &full_rel_path, client_headers)
                    .await
            }
        };

        if is_head {
            resp.body = Bytes::new();
        }
        resp
    }

    /// Forces fresh origin revalidation of `<repo_prefix>/repodata/repomd.xml`.
    pub async fn force_refresh_repo(
        &self,
        route_id: &str,
        raw_repo_prefix: &str,
    ) -> ResourceRefreshResult {
        let Some(route) = self.routes.get(route_id) else {
            return ResourceRefreshResult {
                resource: raw_repo_prefix.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("unknown rpm route `{route_id}`")),
            };
        };
        let cleaned = raw_repo_prefix
            .trim()
            .trim_matches('/')
            .strip_suffix("/repodata/repomd.xml")
            .unwrap_or_else(|| raw_repo_prefix.trim().trim_matches('/'));
        if cleaned.contains("..") || cleaned.contains('\\') {
            return ResourceRefreshResult {
                resource: raw_repo_prefix.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some("invalid RPM repository prefix".into()),
            };
        }

        let empty = HeaderMap::new();
        let resp = self
            .handle_repomd_xml(route_id, route, cleaned, &empty, true)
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
                resource: if cleaned.is_empty() {
                    "/".to_owned()
                } else {
                    cleaned.to_owned()
                },
                outcome,
                detail: Some(format!("repomd={state}")),
            }
        } else {
            ResourceRefreshResult {
                resource: cleaned.to_owned(),
                outcome: ResourceRefreshOutcome::Failed,
                detail: Some(format!("upstream repomd.xml returned HTTP {}", resp.status)),
            }
        }
    }

    async fn handle_repomd_xml(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        repo_prefix: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = repomd_cache_key(route_id, repo_prefix);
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
            return build_xml_response(
                "application/xml",
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let flight_key = format!("{route_id}:{repo_prefix}");
        let (is_leader, mut rx, tx_opt) = {
            let mut guard = self.in_flight_repomd.lock().await;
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
                    build_xml_response(
                        "application/xml",
                        outcome.body,
                        outcome.etag.as_deref(),
                        outcome.last_modified.as_deref(),
                        client_headers,
                        outcome.cache_status,
                    )
                }
                Some(Err(msg)) => text_error(StatusCode::BAD_GATEWAY, &msg),
                None => text_error(StatusCode::BAD_GATEWAY, "repomd singleflight aborted"),
            };
        }

        let result = self
            .fetch_repomd_from_origin(route_id, route, &key, cached.as_ref(), repo_prefix)
            .await;

        {
            let mut guard = self.in_flight_repomd.lock().await;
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
                build_xml_response(
                    "application/xml",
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

    async fn handle_repomd_asc(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        repo_prefix: &str,
        client_headers: &HeaderMap,
        force_origin: bool,
    ) -> ProxyHttpResponse {
        let key = repomd_asc_cache_key(route_id, repo_prefix);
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
            return build_xml_response(
                "text/plain; charset=utf-8",
                opened.body,
                entry.validator.etag.as_deref(),
                entry.validator.last_modified.as_deref(),
                client_headers,
                "direct-hit",
            );
        }

        let upstream_url = join_repo_url(
            &route.upstream_base_url,
            repo_prefix,
            "repodata/repomd.xml.asc",
        );
        let policy = match build_rpm_policy(route) {
            Ok(p) => p,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let mut req_headers = HeaderMap::new();
        if let Some(ref entry) = cached {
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
        let resp = match self
            .send_following_redirects(route, &upstream_url, &policy, &req_headers)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::BAD_GATEWAY, &msg),
        };
        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED
            && let Some(ref entry) = cached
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
            let _ = self.cache.revise_revalidated(&key, entry, validator).await;
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, entry).await {
                self.metrics
                    .revalidated_hits
                    .fetch_add(1, Ordering::Relaxed);
                return build_xml_response(
                    "text/plain; charset=utf-8",
                    opened.body,
                    entry.validator.etag.as_deref(),
                    entry.validator.last_modified.as_deref(),
                    client_headers,
                    "revalidated-hit",
                );
            }
        }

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
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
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
        build_xml_response(
            "text/plain; charset=utf-8",
            body,
            validator.etag.as_deref(),
            validator.last_modified.as_deref(),
            client_headers,
            "origin-fill",
        )
    }

    async fn fetch_repomd_from_origin(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        key: &CacheKey,
        cached: Option<&crate::cache::ledger::PublishedEntry>,
        repo_prefix: &str,
    ) -> Result<RepomdFetchOutcome, String> {
        let upstream_url =
            join_repo_url(&route.upstream_base_url, repo_prefix, "repodata/repomd.xml");
        let policy = build_rpm_policy(route)?;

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
                return Ok(RepomdFetchOutcome {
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
            .map_err(|e| format!("failed reading upstream repomd.xml: {e}"))?;
        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(raw_bytes.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Ok(RepomdFetchOutcome {
                status,
                body: raw_bytes,
                etag: None,
                last_modified: None,
                cache_status: "pass-through",
            });
        }

        // If the route configures a keyring_path, require valid OpenPGP detached signature.
        if route.keyring_path.is_some() {
            let Some(keyring) = self.keyrings.get(route_id) else {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!("RPM keyring not loaded for route `{route_id}`"));
            };
            let asc_url = join_repo_url(
                &route.upstream_base_url,
                repo_prefix,
                "repodata/repomd.xml.asc",
            );
            let asc_resp = self
                .send_following_redirects(route, &asc_url, &policy, &HeaderMap::new())
                .await?;
            if asc_resp.status() != StatusCode::OK {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "repomd.xml.asc required by keyring_path returned HTTP {}",
                    asc_resp.status()
                ));
            }
            let asc_bytes = asc_resp
                .bytes()
                .await
                .map_err(|e| format!("failed reading repomd.xml.asc: {e}"))?;
            if !keyring.verify_detached(&raw_bytes, &asc_bytes) {
                self.metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(
                    "repomd.xml OpenPGP detached signature verification failed against route keyring"
                        .into(),
                );
            }
        }

        let parsed = match parse_repomd_xml(&raw_bytes) {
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
            let mem_key = format!("{route_id}:{repo_prefix}");
            self.parsed_repomds.write().await.insert(
                mem_key,
                ParsedRepomdCacheEntry {
                    repomd_sha256: sha_hex.clone(),
                    parsed: Arc::new(parsed),
                },
            );
        }

        let validator = extract_validator_summary(&resp_headers);
        let cc = CacheControl::parse_headers(&resp_headers);
        if !cc.forbids_shared_storage() && !has_vary_star(&resp_headers) {
            let meta = ObjectEnvelopeMeta {
                status_code: 200,
                headers: vec![("content-type".into(), "application/xml".into())],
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

        Ok(RepomdFetchOutcome {
            status: StatusCode::OK,
            body: raw_bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
            cache_status: "origin-fill",
        })
    }

    async fn resolve_repomd(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        repo_prefix: &str,
        allow_origin_fetch: bool,
    ) -> Result<Arc<ParsedRepomd>, String> {
        let key = repomd_cache_key(route_id, repo_prefix);
        let mem_key = format!("{route_id}:{repo_prefix}");

        if let LookupResult::Hit(entry) = self.cache.lookup(&key).await {
            if let Some(cached_parsed) = self.parsed_repomds.read().await.get(&mem_key).cloned()
                && cached_parsed.repomd_sha256 == entry.sha256_hex
            {
                return Ok(cached_parsed.parsed);
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&key, &entry).await {
                let parsed = Arc::new(parse_repomd_xml(&opened.body)?);
                self.parsed_repomds.write().await.insert(
                    mem_key,
                    ParsedRepomdCacheEntry {
                        repomd_sha256: entry.sha256_hex.clone(),
                        parsed: Arc::clone(&parsed),
                    },
                );
                return Ok(parsed);
            }
        }

        if !allow_origin_fetch {
            return Err("repomd.xml not present in shared cache".into());
        }

        let outcome = self
            .fetch_repomd_from_origin(route_id, route, &key, None, repo_prefix)
            .await?;
        if outcome.status != StatusCode::OK {
            return Err(format!(
                "upstream repomd.xml for `{repo_prefix}` returned HTTP {}",
                outcome.status
            ));
        }
        self.parsed_repomds
            .read()
            .await
            .get(&mem_key)
            .map(|e| Arc::clone(&e.parsed))
            .ok_or_else(|| "repomd.xml parsed cache missing after origin fetch".to_owned())
    }

    async fn handle_repodata_file(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        repo_prefix: &str,
        rel_href: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let repomd = match self
            .resolve_repomd(route_id, route, repo_prefix, true)
            .await
        {
            Ok(r) => r,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };
        let Some(spec) = repomd.files.get(rel_href) else {
            return text_error(
                StatusCode::NOT_FOUND,
                &format!("repodata artifact `{rel_href}` is not listed in current repomd.xml"),
            );
        };

        let key = repodata_file_cache_key(route_id, repo_prefix, rel_href, &spec.checksum.tag());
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
                    "application/octet-stream",
                    etag,
                    last_modified,
                    opened.body,
                    false,
                    "direct-hit",
                );
            }
        }

        match self
            .fetch_and_publish_repodata_file(route, &key, repo_prefix, spec)
            .await
        {
            Ok((body, etag, last_modified, cache_status)) => build_binary_response(
                "application/octet-stream",
                etag.as_deref(),
                last_modified.as_deref(),
                body,
                false,
                cache_status,
            ),
            Err((status, msg)) => text_error(status, &msg),
        }
    }

    async fn fetch_and_publish_repodata_file(
        &self,
        route: &RpmRouteConfig,
        key: &CacheKey,
        repo_prefix: &str,
        spec: &RepodataFileSpec,
    ) -> Result<(Bytes, Option<String>, Option<String>, &'static str), (StatusCode, String)> {
        let upstream_url = join_repo_url(&route.upstream_base_url, repo_prefix, &spec.href);
        let policy = build_rpm_policy(route).map_err(|m| (StatusCode::BAD_GATEWAY, m))?;
        let resp = self
            .send_following_redirects(route, &upstream_url, &policy, &HeaderMap::new())
            .await
            .map_err(|m| (StatusCode::BAD_GATEWAY, m))?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if status != StatusCode::OK {
            return Err((
                status,
                format!("upstream repodata `{}` returned HTTP {status}", spec.href),
            ));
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
                let body = resp.bytes().await.map_err(|e| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("oversize read failed: {e}"),
                    )
                })?;
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return Ok((body, None, None, "oversize-pass-through"));
            }
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("spool init failed: {e}"),
                ));
            }
        };

        let mut body_stream = resp.into_body();
        let mut raw_bytes = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("upstream repodata stream failed: {e}"),
                )
            })?;
            if let Some(chunk) = frame.data_ref() {
                if let Err(
                    SpoolError::ObjectTooLarge { .. }
                    | SpoolError::ConcurrentBudgetExhausted { .. },
                ) = spool_writer.write_chunk(chunk)
                {
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "upstream repodata file exceeded single-object limit mid-stream".into(),
                    ));
                }
                raw_bytes.extend_from_slice(chunk);
            }
        }

        let staged = spool_writer.finish().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("spool finalize failed: {e}"),
            )
        })?;
        let actual_len = staged.size();
        let sha256_hex = staged.sha256_hex().to_owned();
        drop(staged);

        self.metrics
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .origin_body_bytes
            .fetch_add(actual_len, Ordering::Relaxed);

        if let Some(expected_size) = spec.size
            && actual_len != expected_size
        {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::BAD_GATEWAY,
                format!(
                    "repodata `{}` size mismatch: got {actual_len}, expected {expected_size}",
                    spec.href
                ),
            ));
        }

        if !spec.checksum.verify(&raw_bytes) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::BAD_GATEWAY,
                format!(
                    "repodata `{}` failed repomd checksum verification",
                    spec.href
                ),
            ));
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
                    key,
                    &meta,
                    &body,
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

        Ok((body, etag, validator.last_modified, cache_status))
    }

    async fn resolve_primary_packages(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        repo_prefix: &str,
        repomd: &ParsedRepomd,
    ) -> Result<Arc<HashMap<String, RpmPackageSpec>>, String> {
        let Some(ref primary_href) = repomd.primary_href else {
            return Err("repomd.xml does not declare a `primary` metadata entry".into());
        };
        let Some(primary_spec) = repomd.files.get(primary_href) else {
            return Err("primary metadata spec missing from parsed repomd".into());
        };

        let primary_key = repodata_file_cache_key(
            route_id,
            repo_prefix,
            primary_href,
            &primary_spec.checksum.tag(),
        );
        let mem_key = format!("{route_id}:{repo_prefix}:{primary_href}");

        // 1. Check in-RAM parsed primary map against current shared cache entry SHA.
        if let LookupResult::Hit(entry) = self.cache.lookup(&primary_key).await {
            if let Some(cached_parsed) = self.parsed_primaries.read().await.get(&mem_key).cloned()
                && cached_parsed.primary_sha256 == entry.sha256_hex
            {
                return Ok(cached_parsed.packages);
            }
            if let OpenResult::Hit(opened) = self.cache.open_full(&primary_key, &entry).await {
                let parsed = Arc::new(parse_primary_xml(
                    &opened.body,
                    primary_href,
                    route.max_primary_decompressed_bytes,
                    route.max_primary_entries,
                )?);
                self.parsed_primaries.write().await.insert(
                    mem_key,
                    ParsedPrimaryCacheEntry {
                        primary_sha256: entry.sha256_hex.clone(),
                        packages: Arc::clone(&parsed),
                    },
                );
                return Ok(parsed);
            }
        }

        // 2. Fetch primary.xml.* from origin, verify against repomd checksum, publish, and parse.
        let (body, _, _, _) = self
            .fetch_and_publish_repodata_file(route, &primary_key, repo_prefix, primary_spec)
            .await
            .map_err(|(_, msg)| msg)?;
        let parsed = Arc::new(parse_primary_xml(
            &body,
            primary_href,
            route.max_primary_decompressed_bytes,
            route.max_primary_entries,
        )?);
        let sha_hex = hex::encode(Sha256::digest(&body));
        self.parsed_primaries.write().await.insert(
            mem_key,
            ParsedPrimaryCacheEntry {
                primary_sha256: sha_hex,
                packages: Arc::clone(&parsed),
            },
        );
        Ok(parsed)
    }

    async fn resolve_rpm_package_spec(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        full_rel_path: &str,
    ) -> Result<(String, String, RpmPackageSpec), String> {
        let route_prefix_tag = format!("{route_id}:");
        let known_prefixes: Vec<String> = self
            .parsed_repomds
            .read()
            .await
            .keys()
            .filter_map(|k| k.strip_prefix(&route_prefix_tag).map(str::to_owned))
            .collect();
        let candidates = candidate_rpm_repo_splits(full_rel_path, &known_prefixes);

        // Pass 1: Statelessly check shared cache across all candidate repo_prefixes (0 origin calls on Replica B!).
        for (repo_prefix, rel_href) in &candidates {
            if let Ok(repomd) = self
                .resolve_repomd(route_id, route, repo_prefix, false)
                .await
                && let Ok(pkgs) = self
                    .resolve_primary_packages(route_id, route, repo_prefix, &repomd)
                    .await
                && let Some(spec) = pkgs.get(rel_href)
            {
                return Ok((repo_prefix.clone(), rel_href.clone(), spec.clone()));
            }
        }

        // Pass 2: Fetch repomd + primary from origin for the best candidate split.
        for (repo_prefix, rel_href) in &candidates {
            if let Ok(repomd) = self
                .resolve_repomd(route_id, route, repo_prefix, true)
                .await
                && let Ok(pkgs) = self
                    .resolve_primary_packages(route_id, route, repo_prefix, &repomd)
                    .await
                && let Some(spec) = pkgs.get(rel_href)
            {
                return Ok((repo_prefix.clone(), rel_href.clone(), spec.clone()));
            }
        }

        Err(format!(
            "RPM package `{full_rel_path}` not found in trusted repository primary metadata"
        ))
    }

    async fn handle_rpm_package(
        &self,
        route_id: &str,
        route: &RpmRouteConfig,
        full_rel_path: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let (repo_prefix, rel_href, spec) = match self
            .resolve_rpm_package_spec(route_id, route, full_rel_path)
            .await
        {
            Ok(v) => v,
            Err(msg) => return text_error(StatusCode::NOT_FOUND, &msg),
        };

        let key = CacheKey {
            contract_version: 1,
            ecosystem: "rpm".into(),
            route_id: route_id.into(),
            surface: "package".into(),
            share_scope: "public".into(),
            resource_id: format!("{full_rel_path}#{}", spec.digest_tag),
            representation: "rpm".into(),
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
                "application/x-rpm",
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
                return build_binary_response(
                    "application/x-rpm",
                    etag,
                    last_modified,
                    opened.body,
                    true,
                    "direct-hit",
                );
            }
        }

        let upstream_url = join_repo_url(&route.upstream_base_url, &repo_prefix, &rel_href);
        let policy = match build_rpm_policy(route) {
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
                            &format!("failed reading oversize RPM package: {e}"),
                        );
                    }
                };
                self.metrics.pass_through.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .origin_body_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                return build_binary_response(
                    "application/x-rpm",
                    None,
                    None,
                    body,
                    false,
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
                        &format!("upstream RPM stream failed: {e}"),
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
                        "upstream RPM package exceeded single-object limit mid-stream",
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

        if actual_len != spec.size {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "RPM package size mismatch: got {actual_len} bytes, expected {} bytes",
                    spec.size
                ),
            );
        }

        if !spec.checksum.verify(&raw_bytes) {
            self.metrics
                .integrity_failures
                .fetch_add(1, Ordering::Relaxed);
            return text_error(
                StatusCode::BAD_GATEWAY,
                "RPM package failed primary.xml checksum integrity verification",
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
                headers: vec![("content-type".into(), "application/x-rpm".into())],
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
                "application/x-rpm",
                etag.as_deref(),
                validator.last_modified.as_deref(),
                cache_status,
            )
            .await
        {
            return range_resp;
        }

        build_binary_response(
            "application/x-rpm",
            etag.as_deref(),
            validator.last_modified.as_deref(),
            body,
            true,
            cache_status,
        )
    }

    async fn private_pass_through(
        &self,
        route: &RpmRouteConfig,
        remainder: &str,
        client_headers: &HeaderMap,
    ) -> ProxyHttpResponse {
        let upstream_url = format!(
            "{}/{}",
            route.upstream_base_url.trim_end_matches('/'),
            remainder.trim_start_matches('/')
        );
        let policy = match build_rpm_policy(route) {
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
        route: &RpmRouteConfig,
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
            "RPM",
        )
        .await
    }
}

fn join_repo_url(base: &str, repo_prefix: &str, rel_path: &str) -> String {
    let base = base.trim_end_matches('/');
    let rel = rel_path.trim_start_matches('/');
    if repo_prefix.is_empty() {
        format!("{base}/{rel}")
    } else {
        format!("{base}/{}/{rel}", repo_prefix.trim_matches('/'))
    }
}

fn repomd_cache_key(route_id: &str, repo_prefix: &str) -> CacheKey {
    let res = if repo_prefix.is_empty() {
        "repodata/repomd.xml".to_owned()
    } else {
        format!("{repo_prefix}/repodata/repomd.xml")
    };
    CacheKey {
        contract_version: 1,
        ecosystem: "rpm".into(),
        route_id: route_id.into(),
        surface: "repomd_xml".into(),
        share_scope: "public".into(),
        resource_id: res,
        representation: "xml".into(),
    }
}

fn repomd_asc_cache_key(route_id: &str, repo_prefix: &str) -> CacheKey {
    let res = if repo_prefix.is_empty() {
        "repodata/repomd.xml.asc".to_owned()
    } else {
        format!("{repo_prefix}/repodata/repomd.xml.asc")
    };
    CacheKey {
        contract_version: 1,
        ecosystem: "rpm".into(),
        route_id: route_id.into(),
        surface: "repomd_asc".into(),
        share_scope: "public".into(),
        resource_id: res,
        representation: "asc".into(),
    }
}

fn repodata_file_cache_key(
    route_id: &str,
    repo_prefix: &str,
    rel_href: &str,
    digest_tag: &str,
) -> CacheKey {
    let res = if repo_prefix.is_empty() {
        format!("{rel_href}#{digest_tag}")
    } else {
        format!("{repo_prefix}/{rel_href}#{digest_tag}")
    };
    CacheKey {
        contract_version: 1,
        ecosystem: "rpm".into(),
        route_id: route_id.into(),
        surface: "repodata".into(),
        share_scope: "public".into(),
        resource_id: res,
        representation: "raw".into(),
    }
}

fn build_rpm_policy(route: &RpmRouteConfig) -> Result<TargetPolicy, String> {
    build_target_policy(&route.upstream_base_url, &[], route.allow_private_upstream)
}

fn build_xml_response(
    content_type: &str,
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

fn build_binary_response(
    content_type: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    body: Bytes,
    accept_ranges: bool,
    cache_status: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, v);
    }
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

    #[test]
    fn parses_rpm_paths_and_stateless_repo_splits() {
        assert_eq!(
            parse_rpm_path("elrepo/el9/x86_64/repodata/repomd.xml"),
            Ok(RpmSurface::RepomdXml {
                repo_prefix: "elrepo/el9/x86_64".into(),
            })
        );
        assert_eq!(
            parse_rpm_path("repodata/repomd.xml.asc"),
            Ok(RpmSurface::RepomdAsc {
                repo_prefix: String::new(),
            })
        );
        assert_eq!(
            parse_rpm_path("elrepo/el9/x86_64/repodata/abc-primary.xml.gz"),
            Ok(RpmSurface::RepodataFile {
                repo_prefix: "elrepo/el9/x86_64".into(),
                rel_href: "repodata/abc-primary.xml.gz".into(),
            })
        );
        assert_eq!(
            parse_rpm_path("elrepo/el9/x86_64/RPMS/foo-1.0.x86_64.rpm"),
            Ok(RpmSurface::PackageRpm {
                full_rel_path: "elrepo/el9/x86_64/RPMS/foo-1.0.x86_64.rpm".into(),
            })
        );
        assert!(parse_rpm_path("elrepo/../secret.rpm").is_err());

        let splits = candidate_rpm_repo_splits("elrepo/el9/x86_64/RPMS/foo-1.0.x86_64.rpm", &[]);
        assert_eq!(
            splits[0],
            ("elrepo/el9/x86_64".into(), "RPMS/foo-1.0.x86_64.rpm".into())
        );
    }

    #[test]
    fn parses_repomd_and_gzipped_primary_xml_with_bomb_cap() {
        let rpm_bytes = b"synthetic-rpm-bytes-v1";
        let rpm_sha = hex::encode(Sha256::digest(rpm_bytes));
        let primary_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
  <package type="rpm">
    <name>tiny</name>
    <checksum type="sha256" pkgid="YES">{rpm_sha}</checksum>
    <size package="{}" installed="100" archive="200"/>
    <location href="RPMS/tiny-1.0.x86_64.rpm"/>
  </package>
</metadata>"#,
            rpm_bytes.len()
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(primary_xml.as_bytes()).unwrap();
        let primary_gz = gz.finish().unwrap();
        let primary_sha = hex::encode(Sha256::digest(&primary_gz));

        let repomd_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="primary">
    <checksum type="sha256">{primary_sha}</checksum>
    <location href="repodata/{primary_sha}-primary.xml.gz"/>
    <size>{}</size>
  </data>
</repomd>"#,
            primary_gz.len()
        );

        let parsed_md = parse_repomd_xml(repomd_xml.as_bytes()).unwrap();
        let href = parsed_md.primary_href.as_deref().unwrap();
        assert_eq!(href, format!("repodata/{primary_sha}-primary.xml.gz"));
        assert!(parsed_md.files[href].checksum.verify(&primary_gz));

        let pkgs = parse_primary_xml(&primary_gz, href, 1024 * 1024, 1000).unwrap();
        let spec = pkgs.get("RPMS/tiny-1.0.x86_64.rpm").unwrap();
        assert_eq!(spec.size, rpm_bytes.len() as u64);
        assert!(spec.checksum.verify(rpm_bytes));
        assert!(!spec.checksum.verify(b"tampered"));

        // Bomb cap rejects oversized primary.xml
        assert!(parse_primary_xml(&primary_gz, href, 64, 1000).is_err());
    }
}
