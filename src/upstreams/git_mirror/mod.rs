//! Shared public Git object mirrors. Negotiation is always per request. The
//! cache holds verified objects, never a prior client's upload-pack response.
mod protocol;
mod repo;

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::Context;
use super::common::DEFAULT_PROXY_USER_AGENT;
use super::crates_io::ProxyHttpResponse;
use super::http_cache::{CacheControl, has_vary_star};
use crate::OmniCacheProxyError;
use crate::cache::CacheKey;
use crate::cache::engine::{FillOutcome, ReserveOutcome, SkipReason};
use crate::cache::ledger::{ObjectEnvelopeMeta, PublicationTicket, ValidatorSummary};
use crate::transport::{ApprovedTarget, RouteClient, TargetPolicy};
use repo::Repository;

pub(super) struct Mirror<'a> {
    pub ctx: &'a Context,
    pub client: RouteClient<'a>,
    pub policy: &'a TargetPolicy,
    pub ecosystem: &'static str,
    pub route_id: &'a str,
    pub base: &'a str,
    pub repo: &'a str,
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
struct PendingFill<'a> {
    ctx: &'a Context,
    key: CacheKey,
    ticket: Option<PublicationTicket>,
}

impl PendingFill<'_> {
    async fn cancel(&mut self) {
        if let Some(ticket) = &self.ticket {
            let _ = self.ctx.cache.cancel_ticket(&self.key, ticket, false).await;
            self.ticket = None;
        }
    }
}

impl Drop for PendingFill<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            let cache = self.ctx.cache.clone();
            let shard = self.key.shard_index(cache.config().shard_count);
            tokio::spawn(async move {
                let _ = cache.cancel_in_shard(shard, &ticket, false).await;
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
                self.ctx.config_revision,
                self.base.trim_end_matches('/')
            ),
        }
    }

    /// Never use the cached info/refs representation as an authorization signal.
    async fn visibility_blocker(&self) -> Option<Prepared> {
        let url = format!(
            "{}/{}/info/refs?service=git-upload-pack",
            self.base.trim_end_matches('/'),
            self.repo
        );
        let Ok(target) = ApprovedTarget::approve(&url, self.policy).await else {
            return Some(Prepared::Bypass);
        };
        // Direct routes retain the existing pass-through behavior. A failed
        // proxy hop must not trigger another upstream request for the fetch.
        let on_failure = |error| {
            if self.client.uses_proxy(&target.url) {
                Prepared::Unavailable(error)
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
        self.ctx.metrics.git_visibility_checks.fetch_add(1, Relaxed);
        let response = match self
            .client
            .send(&target, http::Method::GET, headers, None)
            .await
        {
            Ok(res) => res,
            Err(e) => return Some(on_failure(e)),
        };
        if response.status() != StatusCode::OK
            || !shareable(response.headers())
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v == "application/x-git-upload-pack-advertisement")
        {
            return Some(Prepared::Bypass);
        }
        let body = match response.bytes().await {
            Ok(body) => body,
            Err(e) => return Some(on_failure(e)),
        };
        self.ctx.metrics.record_origin_bytes(body.len() as u64);
        (!protocol::advertisement(&body)).then_some(Prepared::Bypass)
    }

    fn hit(&self, result: Vec<u8>, pack_bytes: u64) -> ProxyHttpResponse {
        self.ctx.metrics.git_mirror_hits.fetch_add(1, Relaxed);
        self.ctx
            .metrics
            .git_mirror_pack_bytes
            .fetch_add(pack_bytes, Relaxed);
        self.ctx.metrics.direct_hits.fetch_add(1, Relaxed);
        self.ctx
            .metrics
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
        pending: &mut PendingFill<'_>,
        repo: Repository,
        snapshot: Bytes,
        pack: Vec<u8>,
    ) {
        let Ok(pack) = repo.verify(pack).await else {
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
            config_revision: self.ctx.config_revision,
        };
        // The commit path settles uncertain writes. Disarm cancellation before its first poll.
        let Some(ticket) = pending.ticket.take() else {
            tracing::error!("Git mirror publication missing reservation");
            return;
        };
        let outcome = self
            .ctx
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

    pub async fn upload(
        &self,
        headers: &HeaderMap,
        body: Bytes,
        query: Option<&str>,
        forward: impl AsyncFnOnce(&HeaderMap, Bytes) -> ProxyHttpResponse,
    ) -> ProxyHttpResponse {
        let raw = match protocol::decode(headers, &body) {
            Ok(decoded) => decoded,
            Err(error) => {
                tracing::debug!(%error, "bypass Git mirror for unrecognized request");
                None
            }
        };
        if raw.as_deref().is_some_and(protocol::is_ls_refs) {
            self.ctx.metrics.git_origin_ls_refs.fetch_add(1, Relaxed);
            return forward(headers, body).await;
        }
        let request = raw
            .as_deref()
            .filter(|_| query.is_none() && anonymous(headers) && valid_repo(self.repo))
            .and_then(protocol::fetch);
        drop(raw);

        let limit = self
            .ctx
            .spool
            .git_snapshot_limit()
            .min(self.ctx.cache.config().max_bytes_per_shard / 2);
        let mut state = None;
        if let Some(request) = request {
            let mut pending = PendingFill {
                ctx: self.ctx,
                key: self.key(),
                ticket: None,
            };
            match self.prepare(&mut pending, &request, limit).await {
                Prepared::Hit(response) => return response,
                Prepared::Fill(repo, snapshot) => state = Some((pending, repo, snapshot, request)),
                Prepared::Bypass => pending.cancel().await,
                Prepared::Unavailable(error) => {
                    tracing::debug!(%error, "Git visibility check failed");
                    pending.cancel().await;
                    return super::common::text_error(
                        StatusCode::BAD_GATEWAY,
                        "Git visibility check failed",
                    );
                }
            }
        }

        self.ctx.metrics.git_origin_fetches.fetch_add(1, Relaxed);
        let (response, state) = match state {
            Some((pending, repo, snapshot, request)) => {
                // No client credentials, encodings or custom headers on shared fills.
                drop(body);
                (
                    forward(&public_headers(), request).await,
                    Some((pending, repo, snapshot)),
                )
            }
            None => (forward(headers, body).await, None),
        };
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
        self.ctx
            .metrics
            .git_origin_pack_bytes
            .fetch_add(bytes, Relaxed);
        if let Some((mut pending, repo, snapshot)) = state {
            if complete && collect && (snapshot.len() + 8 + pack.len()) as u64 <= limit {
                self.publish(&mut pending, repo, snapshot, pack).await;
            } else {
                pending.cancel().await;
            }
        }
        response
    }

    async fn prepare(&self, pending: &mut PendingFill<'_>, request: &[u8], limit: u64) -> Prepared {
        let key = &pending.key;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut delay = Duration::from_millis(40);
        let mut seen = None;
        let mut snapshot = Bytes::new();
        let mut local = None;
        // A second replica can publish between negotiation and reservation.
        // Re-read the generation once we own the ticket, before merging.
        loop {
            let entry = match self.ctx.cache.lookup(key).await {
                Ok(entry) => entry,
                Err(_) => return Prepared::Bypass,
            };
            let generation = entry.as_ref().map(|entry| entry.generation);
            if generation != seen {
                seen = generation;
                drop(local.take());
                snapshot = match entry {
                    Some(entry) => match self.ctx.cache.open_full(key, &entry).await {
                        Ok(Some(obj)) => obj.body,
                        _ => return Prepared::Bypass,
                    },
                    None => Bytes::new(),
                };
                let repo = match Repository::restore(&self.ctx.spool, limit, snapshot.clone()).await
                {
                    Ok(repo) => local.insert(repo),
                    Err(error) => {
                        tracing::debug!(%error, "bypass unavailable Git mirror");
                        return Prepared::Bypass;
                    }
                };
                let result = match repo.negotiate(request, limit).await {
                    Ok(result) => result,
                    Err(error) => {
                        tracing::warn!(%error, "Git mirror negotiation failed");
                        return Prepared::Bypass;
                    }
                };
                if let Some(result) = result {
                    let mut size = 0;
                    if (protocol::pack(&result, |b| size += b.len() as u64) && size >= 32)
                        || protocol::acknowledgments(&result)
                    {
                        drop(local);
                        pending.cancel().await;
                        if let Some(outcome) = self.visibility_blocker().await {
                            return outcome;
                        }
                        return Prepared::Hit(self.hit(result, size));
                    }
                }
            }
            if pending.ticket.is_some() {
                let repo = match local {
                    Some(repo) => repo,
                    None => {
                        match Repository::restore(&self.ctx.spool, limit, snapshot.clone()).await {
                            Ok(repo) => repo,
                            Err(error) => {
                                tracing::debug!(%error, "bypass unavailable Git mirror");
                                return Prepared::Bypass;
                            }
                        }
                    }
                };
                if let Some(outcome) = self.visibility_blocker().await {
                    return outcome;
                }
                return Prepared::Fill(repo, snapshot);
            }
            // Cover visibility and upload-pack (120s each), indexing and PUT.
            match self
                .ctx
                .cache
                .reserve_fill_with_lease(key, limit, 300)
                .await
            {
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
    Unavailable(OmniCacheProxyError),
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
