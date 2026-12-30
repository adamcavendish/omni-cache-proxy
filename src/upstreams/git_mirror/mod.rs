//! Shared public Git object mirrors. Negotiation is always per request. The
//! cache holds verified objects, never a prior client's upload-pack response.
mod protocol;
mod repo;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::time::Instant;

use super::common::DEFAULT_PROXY_USER_AGENT;
use super::crates_io::ProxyHttpResponse;
use super::http_cache::{CacheControl, has_vary_star};
use crate::cache::CacheKey;
use crate::cache::engine::{
    FillOutcome, LookupResult, OpenResult, ReserveOutcome, SharedCache, SkipReason,
};
use crate::cache::ledger::{ObjectEnvelopeMeta, PublicationTicket, ValidatorSummary};
use crate::cache::spool::SpoolManager;
use crate::metrics::ProxyMetrics;
use crate::transport::{ApprovedTarget, RouteClient, TargetPolicy};
use repo::Repository;

pub(super) struct Mirror<'a> {
    pub cache: &'a Arc<SharedCache>,
    pub spool: &'a SpoolManager,
    pub metrics: &'a ProxyMetrics,
    pub client: RouteClient<'a>,
    pub policy: &'a TargetPolicy,
    pub ecosystem: &'static str,
    pub route_id: &'a str,
    pub base: &'a str,
    pub repo: &'a str,
    pub revision: u64,
    pub ttl: u64,
}

pub(super) fn shareable(headers: &HeaderMap) -> bool {
    !CacheControl::parse_headers(headers).forbids_shared_storage()
        && !has_vary_star(headers)
        && !headers.contains_key(header::SET_COOKIE)
        && !headers.contains_key(header::CONTENT_ENCODING)
}

fn anonymous(headers: &HeaderMap) -> bool {
    headers
        .get("git-protocol")
        .is_some_and(|v| v == "version=2")
        && headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/x-git-upload-pack-request")
        && !CacheControl::parse_headers(headers).forbids_shared_storage()
        && headers.keys().all(|key| {
            matches!(
                key.as_str(),
                "host"
                    | "user-agent"
                    | "accept"
                    | "accept-encoding"
                    | "accept-language"
                    | "pragma"
                    | "cache-control"
                    | "connection"
                    | "content-length"
                    | "content-type"
                    | "content-encoding"
                    | "git-protocol"
                    | "transfer-encoding"
                    | "expect"
                    | "x-forwarded-for"
                    | "x-forwarded-host"
                    | "x-forwarded-proto"
                    | "x-real-ip"
            )
        })
}

fn valid_repo(repo: &str) -> bool {
    repo.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+".contains(&b))
    })
}

// Drop cancels only reservations for which a physical PUT has not begun.
// commit_fill owns all ambiguous write outcomes once the ticket is taken.
struct PendingFill {
    cache: Arc<SharedCache>,
    key: CacheKey,
    ticket: Option<PublicationTicket>,
}

impl PendingFill {
    async fn cancel(&mut self) {
        if let Some(ticket) = &self.ticket {
            let _ = self.cache.cancel_ticket(&self.key, ticket, false).await;
            self.ticket = None;
        }
    }
}

impl Drop for PendingFill {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            let cache = self.cache.clone();
            let key = self.key.clone();
            tokio::spawn(async move {
                let _ = cache.cancel_ticket(&key, &ticket, false).await;
            });
        }
    }
}

fn public_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("git-protocol", HeaderValue::from_static("version=2"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-upload-pack-request"),
    );
    headers.insert(header::ACCEPT, HeaderValue::from_static(protocol::RESULT));
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
    );
    headers
}

impl Mirror<'_> {
    fn key(&self) -> CacheKey {
        CacheKey {
            contract_version: 1,
            ecosystem: self.ecosystem.into(),
            route_id: self.route_id.into(),
            surface: "object_mirror".into(),
            share_scope: "public".into(),
            resource_id: self.repo.into(),
            representation: format!(
                "git-v2-sha1:{}:{}",
                self.revision,
                self.base.trim_end_matches('/')
            ),
        }
    }

    /// Never use the cached info/refs representation as an authorization signal.
    async fn require_visibility(&self) -> Result<(), Prepared> {
        let url = format!(
            "{}/{}/info/refs?service=git-upload-pack",
            self.base.trim_end_matches('/'),
            self.repo
        );
        let target = ApprovedTarget::approve(&url, self.policy)
            .await
            .map_err(|_| Prepared::Bypass)?;
        // Direct routes retain the existing pass-through behavior. A failed
        // proxy hop must not trigger another upstream request for the fetch.
        let on_failure = || {
            if self.client.uses_proxy(&target.url) {
                Prepared::Unavailable
            } else {
                Prepared::Bypass
            }
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2"),
        );
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(DEFAULT_PROXY_USER_AGENT),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        self.metrics.git_visibility_checks.fetch_add(1, Relaxed);
        let response = self
            .client
            .send(&target, http::Method::GET, headers, None)
            .await
            .map_err(|_| on_failure())?;
        if response.status() != StatusCode::OK
            || !shareable(response.headers())
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v == "application/x-git-upload-pack-advertisement")
        {
            return Err(Prepared::Bypass);
        }
        let body = response.bytes().await.map_err(|_| on_failure())?;
        self.metrics
            .origin_body_bytes
            .fetch_add(body.len() as u64, Relaxed);
        protocol::advertisement(&body)
            .then_some(())
            .ok_or(Prepared::Bypass)
    }

    fn hit(&self, result: Vec<u8>, pack_bytes: u64) -> ProxyHttpResponse {
        self.metrics.git_mirror_hits.fetch_add(1, Relaxed);
        self.metrics
            .git_mirror_pack_bytes
            .fetch_add(pack_bytes, Relaxed);
        self.metrics.direct_hits.fetch_add(1, Relaxed);
        self.metrics
            .cache_served_bytes
            .fetch_add(result.len() as u64, Relaxed);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(protocol::RESULT),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert("x-ocp-cache", HeaderValue::from_static("direct-hit"));
        ProxyHttpResponse {
            status: StatusCode::OK,
            headers,
            body: result.into(),
        }
    }

    async fn publish(
        &self,
        pending: &mut PendingFill,
        repo: Repository,
        snapshot: Bytes,
        pack: Vec<u8>,
    ) {
        let Some(pack) = repo.verify(pack).await else {
            pending.cancel().await;
            return;
        };
        let mut updated = Vec::with_capacity(snapshot.len() + 8 + pack.len());
        updated.extend_from_slice(&snapshot);
        updated.extend_from_slice(&(pack.len() as u64).to_be_bytes());
        updated.extend_from_slice(&pack);
        let meta = ObjectEnvelopeMeta {
            status_code: 200,
            headers: vec![],
            content_length: updated.len() as u64,
            sha256_hex: hex::encode(Sha256::digest(&updated)),
            config_revision: self.revision,
        };
        let ticket = pending.ticket.take().expect("reserved before origin fetch");
        let outcome = self
            .cache
            .commit_fill(
                &pending.key,
                &ticket,
                &meta,
                &updated,
                ValidatorSummary::default(),
                self.ttl as i64,
            )
            .await;
        if !matches!(outcome, FillOutcome::Published(_)) {
            tracing::debug!("Git mirror publication skipped");
        }
    }

    pub async fn upload<F, Fut>(
        &self,
        headers: &HeaderMap,
        body: Bytes,
        query: Option<&str>,
        forward: F,
    ) -> ProxyHttpResponse
    where
        F: FnOnce(HeaderMap, Bytes) -> Fut,
        Fut: Future<Output = ProxyHttpResponse>,
    {
        let raw = protocol::decode(headers, &body);
        if raw.as_deref().is_some_and(protocol::is_ls_refs) {
            self.metrics.git_origin_ls_refs.fetch_add(1, Relaxed);
            return forward(headers.clone(), body).await;
        }
        let limit = self
            .spool
            .git_snapshot_limit()
            .min(self.cache.config().max_bytes_per_shard / 2);
        let mut pending = PendingFill {
            cache: self.cache.clone(),
            key: self.key(),
            ticket: None,
        };
        let mut state = None;
        let mut upstream = (headers.clone(), body);
        if let Some(request) = raw
            .as_deref()
            .filter(|_| query.is_none() && anonymous(headers) && valid_repo(self.repo))
            .and_then(protocol::fetch)
        {
            match self.prepare(&mut pending, &request, limit).await {
                Prepared::Hit(response) => return response,
                Prepared::Fill(repo, snapshot) => {
                    // No client credentials, encodings or custom headers on shared fills.
                    upstream = (public_headers(), request);
                    state = Some((repo, snapshot));
                }
                Prepared::Bypass => pending.cancel().await,
                Prepared::Unavailable => {
                    pending.cancel().await;
                    return super::common::text_error(
                        StatusCode::BAD_GATEWAY,
                        "Git visibility check failed",
                    );
                }
            }
        }

        self.metrics.git_origin_fetches.fetch_add(1, Relaxed);
        let response = forward(upstream.0, upstream.1).await;
        let collect = state.is_some()
            && response.status == StatusCode::OK
            && shareable(&response.headers)
            && response
                .headers
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v == protocol::RESULT)
            && response.body.len() as u64 <= limit;
        let mut pack = Vec::new();
        let mut bytes = 0;
        let complete = protocol::pack(&response.body, |chunk| {
            bytes += chunk.len() as u64;
            if collect {
                pack.extend_from_slice(chunk);
            }
        });
        self.metrics.git_origin_pack_bytes.fetch_add(bytes, Relaxed);
        if complete
            && collect
            && let Some((repo, snapshot)) = state
            && (snapshot.len() + 8 + pack.len()) as u64 <= limit
        {
            self.publish(&mut pending, repo, snapshot, pack).await;
        } else {
            pending.cancel().await;
        }
        response
    }

    async fn prepare(&self, pending: &mut PendingFill, request: &[u8], limit: u64) -> Prepared {
        let key = &pending.key;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut delay = Duration::from_millis(40);
        let mut seen = None;
        let mut snapshot = Bytes::new();
        let mut local = None;
        // A second replica can publish between negotiation and reservation.
        // Re-read the generation once we own the ticket, before merging.
        loop {
            let entry = match self.cache.lookup(key).await {
                LookupResult::Hit(e) => Some(e),
                LookupResult::Miss => None,
                LookupResult::Unavailable(_) => return Prepared::Bypass,
            };
            let generation = entry.as_ref().map(|entry| entry.generation);
            if generation != seen {
                seen = generation;
                drop(local.take());
                snapshot = match entry {
                    Some(entry) => match self.cache.open_full(key, &entry).await {
                        OpenResult::Hit(obj) => obj.body,
                        _ => return Prepared::Bypass,
                    },
                    None => Bytes::new(),
                };
                local = Repository::restore(self.spool, limit, snapshot.clone()).await;
                let Some(repo) = &local else {
                    return Prepared::Bypass;
                };
                if let Some(result) = repo.negotiate(request, limit).await {
                    let mut size = 0;
                    if (protocol::pack(&result, |b| size += b.len() as u64) && size >= 32)
                        || protocol::acknowledgments(&result)
                    {
                        drop(local);
                        pending.cancel().await;
                        if let Err(outcome) = self.require_visibility().await {
                            return outcome;
                        }
                        return Prepared::Hit(self.hit(result, size));
                    }
                }
            }
            if pending.ticket.is_some() {
                if local.is_none() {
                    local = Repository::restore(self.spool, limit, snapshot.clone()).await;
                }
                let Some(repo) = local else {
                    return Prepared::Bypass;
                };
                if let Err(outcome) = self.require_visibility().await {
                    return outcome;
                }
                return Prepared::Fill(repo, snapshot);
            }
            // Cover visibility and upload-pack (120s each), indexing and PUT.
            match self.cache.reserve_fill_with_lease(key, limit, 300).await {
                ReserveOutcome::Reserved(t) => pending.ticket = Some(t),
                ReserveOutcome::Skipped(SkipReason::ActiveTicketExists)
                    if Instant::now() < deadline =>
                {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_millis(500));
                }
                _ => return Prepared::Bypass,
            }
        }
    }
}

enum Prepared {
    Hit(ProxyHttpResponse),
    Fill(Repository, Bytes),
    Bypass,
    Unavailable,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_requests_and_non_public_responses() {
        assert!(anonymous(&public_headers()));
        for name in [
            "authorization",
            "cookie",
            "proxy-authorization",
            "private-token",
            "x-api-key",
        ] {
            let mut headers = public_headers();
            headers.insert(name, HeaderValue::from_static("test"));
            assert!(!anonymous(&headers));
        }
        for (name, value) in [
            ("vary", "*"),
            ("cache-control", "no-store"),
            ("cache-control", "private"),
            ("set-cookie", "a=b"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static(value));
            assert!(!shareable(&headers));
        }
        for repo in ["../other", "org//repo", "org/repo?token", "org/%2f"] {
            assert!(!valid_repo(repo));
        }
    }
}
