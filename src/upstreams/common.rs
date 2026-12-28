//! Shared mechanical HTTP, transport, redirect, validator, and digest helpers for
//! upstream protocol adapters.
//!
//! Strictly contains zero implicit cacheability decisions — every adapter retains full
//! ownership of its cache keys, revalidation policy, and cryptographic verification rules.

use std::io::Read;

use aioduct::TokioClient;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use sha2::{Digest, Sha256};
use url::Url;

use crate::cache::ledger::{PublishedEntry, ValidatorSummary};
use crate::transport::{ApprovedTarget, TargetPolicy};
use crate::upstreams::crates_io::ProxyHttpResponse;
use crate::upstreams::http_cache::extract_validator_summary;

/// Default `User-Agent` sent on upstream requests when the caller did not supply one.
/// Required by public mirrors (e.g. TUNA nginx WAF) that reject empty `User-Agent`.
pub const DEFAULT_PROXY_USER_AGENT: &str = "omni-cache-proxy/0.1";

/// Builds a `TargetPolicy` allowing `upstream_base_url`'s host (and explicit non-default port)
/// plus any explicitly configured `extra_allowed_hosts`.
pub fn build_target_policy(
    upstream_base_url: &str,
    extra_allowed_hosts: &[String],
    allow_private_upstream: bool,
) -> Result<TargetPolicy, String> {
    let parsed =
        Url::parse(upstream_base_url).map_err(|e| format!("invalid upstream_base_url: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "upstream_base_url missing host".to_owned())?
        .to_ascii_lowercase();
    let mut allowed_hosts = vec![host];
    for extra in extra_allowed_hosts {
        if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(extra)) {
            allowed_hosts.push(extra.to_ascii_lowercase());
        }
    }
    let mut allowed_ports = vec![80, 443];
    if let Some(p) = parsed.port()
        && !allowed_ports.contains(&p)
    {
        allowed_ports.push(p);
    }
    Ok(TargetPolicy {
        allowed_hosts,
        allow_private_upstream,
        allowed_ports,
    })
}

/// Executes a bounded-redirect `GET` through `aioduct`:
/// - Re-validates every hop against `policy` (SSRF + host/port allowlist + DNS `force_addr` pin).
/// - Sends `extra_headers` ONLY on `hop == 0` so credentials/cookies never leak to cross-host CDNs.
/// - Optionally injects `default_user_agent` when `User-Agent` is absent.
pub async fn send_get_following_redirects(
    client: &TokioClient,
    initial_url: &str,
    policy: &TargetPolicy,
    extra_headers: &HeaderMap,
    max_redirect_hops: usize,
    default_user_agent: Option<&'static str>,
    label: &str,
) -> Result<aioduct::Response, String> {
    send_read_following_redirects(
        client,
        &Method::GET,
        initial_url,
        policy,
        extra_headers,
        max_redirect_hops,
        RedirectMode::FirstHop(default_user_agent),
        label,
    )
    .await
}

/// Only adapters that negotiate an upstream representation opt in to replaying
/// Accept or Git-Protocol. Private pass-through requests keep first-hop semantics.
#[derive(Clone, Copy)]
pub(super) enum RedirectMode {
    FirstHop(Option<&'static str>),
    Negotiated,
    SameOriginIndex,
}

pub(super) async fn send_index_get(
    client: &TokioClient,
    url: &str,
    allow_private: bool,
    headers: &HeaderMap,
    max_hops: usize,
    label: &str,
) -> Result<aioduct::Response, String> {
    let policy = build_target_policy(url, &[], allow_private)?;
    let response = send_read_following_redirects(
        client,
        &Method::GET,
        url,
        &policy,
        headers,
        max_hops,
        RedirectMode::SameOriginIndex,
        label,
    )
    .await?;
    // Index responses are rewritten locally and cannot relay a broken redirect.
    if response.status().is_redirection() && response.status() != StatusCode::NOT_MODIFIED {
        return Err(format!("unusable {label} index redirect"));
    }
    Ok(response)
}

/// Append a sidecar suffix to the path without changing an encoded query.
pub(super) fn sidecar_url(raw: &str, suffix: &str) -> Result<String, String> {
    let mut url = Url::parse(raw).map_err(|e| e.to_string())?;
    url.set_path(&format!("{}{suffix}", url.path()));
    url.set_fragment(None);
    Ok(url.into())
}

/// Keep HEAD on every hop, using the same destination and header rules as GET.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_read_following_redirects(
    client: &TokioClient,
    method: &Method,
    initial_url: &str,
    policy: &TargetPolicy,
    extra_headers: &HeaderMap,
    max_redirect_hops: usize,
    mode: RedirectMode,
    label: &str,
) -> Result<aioduct::Response, String> {
    let default_user_agent = match mode {
        RedirectMode::FirstHop(ua) => ua,
        _ => Some(DEFAULT_PROXY_USER_AGENT),
    };
    let mut current_url = initial_url.to_owned();
    for hop in 0..=max_redirect_hops {
        let target = ApprovedTarget::approve(&current_url, policy)
            .await
            .map_err(|e| format!("{label} target rejected: {e}"))?;
        let mut req = match *method {
            Method::HEAD => client.head(target.url.as_str()),
            Method::GET => client.get(target.url.as_str()),
            _ => return Err(format!("unsupported {label} method {method}")),
        }
        .map_err(|e| format!("{label} request build failed: {e}"))?
        .force_addr(target.peer_addr);
        if let Some(ua) = default_user_agent
            && (hop > 0 || !extra_headers.contains_key(http::header::USER_AGENT))
        {
            req = req.header(http::header::USER_AGENT, HeaderValue::from_static(ua));
        }
        for (name, val) in extra_headers {
            // Never replay credentials, cookies, or conditional validators at a new URL.
            let negotiate = match mode {
                RedirectMode::FirstHop(_) => false,
                RedirectMode::Negotiated => name == http::header::ACCEPT || name == "git-protocol",
                RedirectMode::SameOriginIndex => name == http::header::ACCEPT,
            };
            if hop == 0 || negotiate {
                req = req.header(name.clone(), val.clone());
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("{label} upstream request failed: {e}"))?;
        tracing::debug!(
            surface = label,
            hop,
            status = resp.status().as_u16(),
            "origin response"
        );
        if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            if hop == max_redirect_hops {
                return Err(format!("too many redirects from {label} upstream"));
            }
            let next = target
                .url
                .join(loc)
                .map_err(|e| format!("invalid {label} redirect URL: {e}"))?;
            if matches!(mode, RedirectMode::SameOriginIndex) && next.origin() != target.url.origin()
            {
                return Err(format!("{label} index redirect changed origin"));
            }
            current_url = next.to_string();
            continue;
        }
        return Ok(resp);
    }
    Err(format!("too many redirects from {label} upstream"))
}

/// Serve metadata for a verified archive without reading or counting the body.
pub(super) fn cached_archive_head(
    entry: &PublishedEntry,
    content_type: &'static str,
) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert("x-ocp-cache", HeaderValue::from_static("direct-hit"));
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    headers.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from(entry.body_size),
    );
    headers.insert(
        http::header::ACCEPT_RANGES,
        HeaderValue::from_static("bytes"),
    );
    for (name, value) in [
        (http::header::ETAG, &entry.validator.etag),
        (http::header::LAST_MODIFIED, &entry.validator.last_modified),
    ] {
        if let Some(value) = value
            && let Ok(value) = HeaderValue::from_str(value)
        {
            headers.insert(name, value);
        }
    }
    ProxyHttpResponse {
        status: StatusCode::OK,
        headers,
        body: Bytes::new(),
    }
}

/// HEAD reports the upstream representation length but cannot publish a cache entry.
pub(super) fn forwarded_archive_head(resp: &aioduct::Response) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    for name in [
        http::header::CONTENT_TYPE,
        http::header::CONTENT_LENGTH,
        http::header::CONTENT_ENCODING,
        http::header::ETAG,
        http::header::LAST_MODIFIED,
        http::header::ACCEPT_RANGES,
        http::header::RETRY_AFTER,
    ] {
        if let Some(value) = resp.headers().get(&name) {
            headers.insert(name, value.clone());
        }
    }
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert("x-ocp-cache", HeaderValue::from_static("pass-through"));
    ProxyHttpResponse {
        status: resp.status(),
        headers,
        body: Bytes::new(),
    }
}

/// Merges fresh `304 Not Modified` validator headers onto an existing `ValidatorSummary`.
pub fn merge_revalidated_validator(
    prev: &ValidatorSummary,
    resp_headers: &HeaderMap,
) -> ValidatorSummary {
    let fresh = extract_validator_summary(resp_headers);
    ValidatorSummary {
        etag: fresh.etag.or_else(|| prev.etag.clone()),
        last_modified: fresh.last_modified.or_else(|| prev.last_modified.clone()),
        upstream_max_age_secs: fresh.upstream_max_age_secs,
        upstream_age_secs: fresh.upstream_age_secs,
    }
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Case-insensitive header lookup over stored envelope header pairs.
pub fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Decompresses a gzip buffer into `Bytes`.
pub fn gunzip_bytes(raw: &[u8]) -> Result<Bytes, String> {
    let mut decoder = GzDecoder::new(raw);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    Ok(Bytes::from(out))
}

/// Decompresses `raw` when `Content-Encoding: gzip` is present; otherwise copies `raw`.
pub fn maybe_gunzip(headers: &HeaderMap, raw: &[u8]) -> Result<Bytes, String> {
    let is_gz = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
    if is_gz {
        gunzip_bytes(raw)
    } else {
        Ok(Bytes::copy_from_slice(raw))
    }
}

/// Standard plain-text UTF-8 error response.
pub fn text_error(status: StatusCode, msg: &str) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    ProxyHttpResponse {
        status,
        headers,
        body: Bytes::from(msg.to_owned()),
    }
}

/// Standard `304 Not Modified` response with optional `ETag` and `x-ocp-cache`.
pub fn build_not_modified(etag: Option<&str>, cache_status: &'static str) -> ProxyHttpResponse {
    let mut headers = HeaderMap::new();
    if let Some(tag) = etag
        && let Ok(v) = HeaderValue::from_str(tag)
    {
        headers.insert(http::header::ETAG, v);
    }
    headers.insert(
        HeaderName::from_static("x-ocp-cache"),
        HeaderValue::from_static(cache_status),
    );
    ProxyHttpResponse {
        status: StatusCode::NOT_MODIFIED,
        headers,
        body: Bytes::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_target_policy_deduplicating_hosts_and_adding_custom_port() {
        let policy = build_target_policy(
            "http://example.test:8443/base",
            &["EXAMPLE.TEST".into(), "cdn.example.test".into()],
            false,
        )
        .unwrap();
        assert_eq!(
            policy.allowed_hosts,
            vec!["example.test", "cdn.example.test"]
        );
        assert_eq!(policy.allowed_ports, vec![80, 443, 8443]);
        assert!(!policy.allow_private_upstream);
    }

    #[test]
    fn merges_revalidated_validator_preserving_previous_etag_when_omitted() {
        let prev = ValidatorSummary {
            etag: Some("\"v1\"".into()),
            last_modified: Some("Mon, 01 Jan 2026 00:00:00 GMT".into()),
            upstream_max_age_secs: Some(60),
            upstream_age_secs: 10,
        };
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=120"),
        );
        let merged = merge_revalidated_validator(&prev, &hdrs);
        assert_eq!(merged.etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            merged.last_modified.as_deref(),
            Some("Mon, 01 Jan 2026 00:00:00 GMT")
        );
        assert_eq!(merged.upstream_max_age_secs, Some(120));
        assert_eq!(merged.upstream_age_secs, 0);
    }

    #[test]
    fn formats_sha256_find_header_and_not_modified() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let pairs = vec![("Content-Type".into(), "application/json".into())];
        assert_eq!(
            find_header(&pairs, "content-type"),
            Some("application/json")
        );
        let nm = build_not_modified(Some("\"abc\""), "direct-hit");
        assert_eq!(nm.status, StatusCode::NOT_MODIFIED);
        assert_eq!(nm.headers.get(http::header::ETAG).unwrap(), "\"abc\"");
        assert_eq!(nm.headers.get("x-ocp-cache").unwrap(), "direct-hit");
    }
}
