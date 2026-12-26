use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use crate::cache::CacheKey;
use crate::cache::engine::SharedCache;
use crate::cache::ledger::{PublishedEntry, ValidatorSummary};
use crate::upstreams::crates_io::ProxyHttpResponse;

/// Parsed subset of RFC 9111 `Cache-Control` directives needed for conservative cache decisions.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CacheControl {
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub must_revalidate: bool,
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
}

impl CacheControl {
    pub fn parse_headers(headers: &HeaderMap) -> Self {
        let mut cc = Self::default();
        for val in headers.get_all(http::header::CACHE_CONTROL) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            for part in raw.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                let (name, value) = match token.split_once('=') {
                    Some((n, v)) => (
                        n.trim().to_ascii_lowercase(),
                        Some(v.trim().trim_matches('"')),
                    ),
                    None => (token.to_ascii_lowercase(), None),
                };
                match name.as_str() {
                    "no-store" => cc.no_store = true,
                    "no-cache" => cc.no_cache = true,
                    "private" => cc.private = true,
                    "must-revalidate" => cc.must_revalidate = true,
                    "max-age" => {
                        if let Some(v) = value.and_then(|s| s.parse::<u64>().ok()) {
                            cc.max_age = Some(cc.max_age.map_or(v, |prev| prev.min(v)));
                        }
                    }
                    "s-maxage" => {
                        if let Some(v) = value.and_then(|s| s.parse::<u64>().ok()) {
                            cc.s_maxage = Some(cc.s_maxage.map_or(v, |prev| prev.min(v)));
                        }
                    }
                    _ => {}
                }
            }
        }
        cc
    }

    /// Per RFC 9111 §5.2.2.10, `s-maxage` overrides `max-age` for shared caches.
    pub fn shared_max_age(&self) -> Option<u64> {
        self.s_maxage.or(self.max_age)
    }

    /// True if an upstream response is forbidden from entering shared cache storage.
    pub fn forbids_shared_storage(&self) -> bool {
        self.no_store || self.private
    }
}

pub fn has_vary_star(headers: &HeaderMap) -> bool {
    headers.get_all(http::header::VARY).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|p| p.trim() == "*"))
    })
}

pub fn parse_age_secs(headers: &HeaderMap) -> u64 {
    headers
        .get(http::header::AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn extract_validator_summary(headers: &HeaderMap) -> ValidatorSummary {
    let cc = CacheControl::parse_headers(headers);
    ValidatorSummary {
        etag: headers
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        last_modified: headers
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        upstream_max_age_secs: cc.shared_max_age(),
        upstream_age_secs: parse_age_secs(headers),
    }
}

/// Decides whether `entry` can be served directly without origin revalidation at `now_secs`.
///
/// Honors the earliest cutoff among:
/// 1. `revalidated_at + revalidate_after_secs` (local configurable window; `0` disables direct reuse)
/// 2. `revalidated_at + upstream_max_age - upstream_age` (RFC 9111 shared freshness, when provided)
/// 3. `entry.expires_at` (hard retention TTL)
/// 4. Client `Cache-Control: no-cache` or stricter `max-age`
pub fn can_reuse_without_revalidation(
    entry: &PublishedEntry,
    revalidate_after_secs: u64,
    client_headers: &HeaderMap,
    now_secs: i64,
) -> bool {
    if revalidate_after_secs == 0 {
        return false;
    }
    if now_secs >= entry.expires_at {
        return false;
    }

    let client_cc = CacheControl::parse_headers(client_headers);
    if client_cc.no_cache || client_cc.no_store {
        return false;
    }

    let current_response_age = now_secs.saturating_sub(entry.revalidated_at).max(0) as u64
        + entry.validator.upstream_age_secs;

    if let Some(client_max_age) = client_cc.max_age
        && (client_max_age == 0 || current_response_age >= client_max_age)
    {
        return false;
    }

    let local_deadline = entry
        .revalidated_at
        .saturating_add(revalidate_after_secs as i64);
    let mut earliest_deadline = local_deadline.min(entry.expires_at);

    if let Some(up_max_age) = entry.validator.upstream_max_age_secs {
        let remaining_upstream = up_max_age.saturating_sub(entry.validator.upstream_age_secs);
        let upstream_deadline = entry
            .revalidated_at
            .saturating_add(remaining_upstream as i64);
        earliest_deadline = earliest_deadline.min(upstream_deadline);
    }

    now_secs < earliest_deadline
}

/// Evaluates a client's `If-None-Match` against the downstream entity's `ETag` (RFC 9110 §13.1.2).
///
/// Uses weak comparison for GET/HEAD as specified by RFC 9110.
pub fn client_if_none_match_matches(client_headers: &HeaderMap, entity_etag: Option<&str>) -> bool {
    let Some(entity_etag) = entity_etag else {
        return false;
    };
    let entity_opaque = strip_weak_prefix(entity_etag.trim());

    for val in client_headers.get_all(http::header::IF_NONE_MATCH) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            if strip_weak_prefix(trimmed) == entity_opaque {
                return true;
            }
        }
    }
    false
}

fn strip_weak_prefix(etag: &str) -> &str {
    etag.strip_prefix("W/").unwrap_or(etag)
}

/// Decision for RFC 9110 §14 single-range handling against a cached full representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeDecision {
    /// Serve the full `200 OK` representation (no `Range`, multi-range, unknown unit, or `If-Range` mismatch).
    ServeFull,
    /// Serve `206 Partial Content` for `[start..=end_inclusive]`.
    SingleRange { start: u64, end_inclusive: u64 },
    /// Serve `416 Range Not Satisfiable` (`Content-Range: bytes */<total>`).
    Unsatisfiable,
}

/// Evaluates `If-Range` (RFC 9110 §13.1.5 strong comparison) and single-range `Range: bytes=...`
/// (RFC 9110 §14.1.2) against a known complete object of `total_len` bytes.
pub fn evaluate_single_byte_range(
    client_headers: &HeaderMap,
    total_len: u64,
    entity_etag: Option<&str>,
    entity_last_modified: Option<&str>,
) -> ByteRangeDecision {
    let Some(raw_range) = client_headers
        .get(http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ByteRangeDecision::ServeFull;
    };

    // RFC 9110 §13.1.5: If-Range mismatch MUST fall back to full 200 OK (never 304).
    if let Some(if_range) = client_headers
        .get(http::header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !if_range_matches(if_range, entity_etag, entity_last_modified)
    {
        return ByteRangeDecision::ServeFull;
    }

    let Some((unit, spec)) = raw_range.split_once('=') else {
        return ByteRangeDecision::ServeFull;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return ByteRangeDecision::ServeFull;
    }
    let spec = spec.trim();
    // Multi-range requests are never synthesized/merged from cache; serve full or pass through.
    if spec.is_empty() || spec.contains(',') {
        return ByteRangeDecision::ServeFull;
    }

    let Some((start_str, end_str)) = spec.split_once('-') else {
        return ByteRangeDecision::ServeFull;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix range `-N`
        let Ok(suffix_len) = end_str.parse::<u64>() else {
            return ByteRangeDecision::ServeFull;
        };
        if suffix_len == 0 || total_len == 0 {
            return ByteRangeDecision::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix_len);
        return ByteRangeDecision::SingleRange {
            start,
            end_inclusive: total_len - 1,
        };
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return ByteRangeDecision::ServeFull;
    };
    if end_str.is_empty() {
        // Open-ended range `start-`
        if total_len == 0 || start >= total_len {
            return ByteRangeDecision::Unsatisfiable;
        }
        return ByteRangeDecision::SingleRange {
            start,
            end_inclusive: total_len - 1,
        };
    }

    let Ok(end) = end_str.parse::<u64>() else {
        return ByteRangeDecision::ServeFull;
    };
    if start > end {
        return ByteRangeDecision::ServeFull;
    }
    if total_len == 0 || start >= total_len {
        return ByteRangeDecision::Unsatisfiable;
    }
    ByteRangeDecision::SingleRange {
        start,
        end_inclusive: end.min(total_len - 1),
    }
}

fn if_range_matches(
    if_range: &str,
    entity_etag: Option<&str>,
    entity_last_modified: Option<&str>,
) -> bool {
    if if_range.starts_with('"') || if_range.starts_with("W/") {
        // RFC 9110 §13.1.5 requires strong comparison: weak ETags never match If-Range.
        if if_range.starts_with("W/") {
            return false;
        }
        match entity_etag.map(str::trim) {
            Some(etag) if !etag.starts_with("W/") => etag == if_range,
            _ => false,
        }
    } else {
        entity_last_modified.is_some_and(|lm| lm.trim() == if_range)
    }
}

/// Attempts to satisfy a single-range `Range` request directly from a cached published object
/// using a single S3 Range GET (`SharedCache::open_range`), returning `Some((resp, served_bytes))`
/// for `206 Partial Content` or `416 Range Not Satisfiable`, or `None` when the caller should
/// serve the full `200 OK` representation instead.
#[allow(clippy::too_many_arguments)]
pub async fn try_serve_cached_range(
    cache: &SharedCache,
    key: &CacheKey,
    entry: &PublishedEntry,
    client_headers: &HeaderMap,
    content_type: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    cache_status: &'static str,
) -> Option<(ProxyHttpResponse, u64)> {
    match evaluate_single_byte_range(client_headers, entry.body_size, etag, last_modified) {
        ByteRangeDecision::ServeFull => None,
        ByteRangeDecision::Unsatisfiable => {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::ACCEPT_RANGES,
                HeaderValue::from_static("bytes"),
            );
            if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{}", entry.body_size)) {
                headers.insert(http::header::CONTENT_RANGE, cr);
            }
            headers.insert(
                HeaderName::from_static("x-ocp-cache"),
                HeaderValue::from_static(cache_status),
            );
            Some((
                ProxyHttpResponse {
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    headers,
                    body: Bytes::new(),
                },
                0,
            ))
        }
        ByteRangeDecision::SingleRange {
            start,
            end_inclusive,
        } => {
            let slice = match cache.open_range(key, entry, start, end_inclusive).await {
                Ok(Some(bytes)) => bytes,
                _ => return None,
            };
            let served = slice.len() as u64;
            let mut headers = HeaderMap::new();
            if let Ok(ct) = HeaderValue::from_str(content_type) {
                headers.insert(http::header::CONTENT_TYPE, ct);
            }
            headers.insert(
                http::header::ACCEPT_RANGES,
                HeaderValue::from_static("bytes"),
            );
            if let Ok(cr) = HeaderValue::from_str(&format!(
                "bytes {start}-{end_inclusive}/{}",
                entry.body_size
            )) {
                headers.insert(http::header::CONTENT_RANGE, cr);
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
            Some((
                ProxyHttpResponse {
                    status: StatusCode::PARTIAL_CONTENT,
                    headers,
                    body: slice,
                },
                served,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn sample_entry(
        revalidated_at: i64,
        expires_at: i64,
        up_max: Option<u64>,
        up_age: u64,
    ) -> PublishedEntry {
        PublishedEntry {
            label: None,
            key_hash: "k".into(),
            generation: 1,
            meta_rev: 1,
            physical_key: "p".into(),
            body_offset: 64,
            body_size: 10,
            stored_bytes: 74,
            sha256_hex: "00".repeat(32),
            published_at: revalidated_at,
            revalidated_at,
            expires_at,
            validator: ValidatorSummary {
                etag: Some("\"v1\"".into()),
                last_modified: None,
                upstream_max_age_secs: up_max,
                upstream_age_secs: up_age,
            },
        }
    }

    #[test]
    fn honors_upstream_age_and_shorter_max_age_over_local_window() {
        // Upstream returned Age: 59, max-age=60 -> only 1 second fresh even if local window is 300s!
        let entry = sample_entry(1000, 2000, Some(60), 59);
        let empty = HeaderMap::new();
        assert!(can_reuse_without_revalidation(&entry, 300, &empty, 1000));
        assert!(!can_reuse_without_revalidation(&entry, 300, &empty, 1001));
    }

    #[test]
    fn honors_zero_window_and_client_no_cache() {
        let entry = sample_entry(1000, 2000, None, 0);
        let empty = HeaderMap::new();
        assert!(!can_reuse_without_revalidation(&entry, 0, &empty, 1000));
        assert!(can_reuse_without_revalidation(&entry, 60, &empty, 1030));

        let mut client_hdrs = HeaderMap::new();
        client_hdrs.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=0"),
        );
        assert!(!can_reuse_without_revalidation(
            &entry,
            60,
            &client_hdrs,
            1030
        ));
    }

    #[test]
    fn evaluates_client_if_none_match_independently() {
        let mut hdrs = HeaderMap::new();
        assert!(!client_if_none_match_matches(&hdrs, Some("\"v1\"")));
        hdrs.insert(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"v1\""),
        );
        assert!(client_if_none_match_matches(&hdrs, Some("\"v1\"")));
    }

    #[test]
    fn evaluates_single_byte_ranges_and_if_range_strictly() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(http::header::RANGE, HeaderValue::from_static("bytes=0-9"));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::SingleRange {
                start: 0,
                end_inclusive: 9
            }
        );

        // Suffix range `-10` on 100-byte object -> 90..=99
        hdrs.insert(http::header::RANGE, HeaderValue::from_static("bytes=-10"));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::SingleRange {
                start: 90,
                end_inclusive: 99
            }
        );

        // Open-ended range `95-` -> 95..=99
        hdrs.insert(http::header::RANGE, HeaderValue::from_static("bytes=95-"));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::SingleRange {
                start: 95,
                end_inclusive: 99
            }
        );

        // Out-of-bounds -> 416 Unsatisfiable
        hdrs.insert(
            http::header::RANGE,
            HeaderValue::from_static("bytes=100-120"),
        );
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::Unsatisfiable
        );

        // Multi-range -> ServeFull (never merged)
        hdrs.insert(
            http::header::RANGE,
            HeaderValue::from_static("bytes=0-4, 10-14"),
        );
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::ServeFull
        );

        // If-Range strong match vs mismatch vs weak tag rejection
        hdrs.insert(http::header::RANGE, HeaderValue::from_static("bytes=0-9"));
        hdrs.insert(http::header::IF_RANGE, HeaderValue::from_static("\"e1\""));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::SingleRange {
                start: 0,
                end_inclusive: 9
            }
        );
        hdrs.insert(http::header::IF_RANGE, HeaderValue::from_static("\"e2\""));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::ServeFull
        );
        hdrs.insert(http::header::IF_RANGE, HeaderValue::from_static("W/\"e1\""));
        assert_eq!(
            evaluate_single_byte_range(&hdrs, 100, Some("\"e1\""), None),
            ByteRangeDecision::ServeFull
        );
    }
}
