pub mod inventory;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock, watch};

use crate::cache::CacheKey;
use crate::cache::backend::{ConditionalGetResult, ObjectStore, StoreError};
use crate::cache::clock::Clock;
use crate::cache::ledger::{
    LedgerError, ObjectEnvelopeMeta, PublicationTicket, PublishedEntry, ShardAccounting,
    ShardLedger, ValidatorSummary, decode_object_envelope, encode_object_envelope, object_header,
};
use crate::cache::spool::StagedObject;

enum FillBody<'a> {
    Buffered(&'a [u8]),
    Staged(&'a StagedObject),
}

const MAX_CAS_RETRIES: usize = 8;

#[derive(Debug, Clone)]
pub struct SharedCacheConfig {
    pub storage_epoch: u64,
    pub shard_count: u32,
    pub max_entries_per_shard: u32,
    pub max_bytes_per_shard: u64,
    pub max_single_object_bytes: u64,
    pub ticket_lease_secs: i64,
    /// Conservative wall-clock skew margin (2*epsilon) deducted from TTL checks across replicas.
    pub clock_skew_margin_secs: i64,
}

#[derive(Debug, Clone)]
pub enum LookupResult {
    Hit(PublishedEntry),
    Miss,
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct OpenedObject {
    pub meta: ObjectEnvelopeMeta,
    pub body: Bytes,
}

#[derive(Debug, Clone)]
pub enum OpenResult {
    Hit(OpenedObject),
    Miss,
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    ObjectTooLarge,
    ActiveTicketExists,
    QuotaExceeded,
    EntryLimitReached,
    CasConflictExhausted,
    Superseded,
}

#[derive(Debug, Clone)]
pub enum ReserveOutcome {
    Reserved(PublicationTicket),
    Skipped(SkipReason),
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub enum FillOutcome {
    Published(PublishedEntry),
    Skipped(SkipReason),
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub enum ReviseOutcome<T> {
    Applied(T),
    Superseded,
    Unavailable(String),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ClusterCacheSummary {
    pub storage_epoch: u64,
    pub shard_count: u32,
    pub readable_shards: u32,
    pub unreadable_shards: u32,
    pub degraded: bool,
    pub sampled_at_secs: i64,
    pub accounting: ShardAccounting,
    pub total_capacity_bytes: u64,
    pub cas_conflicts: u64,
    pub quota_rejections: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcShardOutcome {
    pub shard_id: u32,
    pub reclaimed_objects: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcSweepReport {
    pub storage_epoch: u64,
    pub shard_count: u32,
    pub total_reclaimed_objects: usize,
    pub failed_shards: u32,
    pub shards: Vec<GcShardOutcome>,
}

#[derive(Debug, Clone)]
struct CachedLedgerSnapshot {
    etag: String,
    ledger: ShardLedger,
}

type InFlightFetch = watch::Receiver<Option<Result<Option<CachedLedgerSnapshot>, String>>>;

pub struct SharedCache {
    cfg: SharedCacheConfig,
    store: Arc<dyn ObjectStore>,
    clock: Arc<dyn Clock>,
    /// Last validated shard ledger snapshot per shard (used ONLY for conditional `If-None-Match` GETs).
    snapshots: RwLock<HashMap<u32, CachedLedgerSnapshot>>,
    /// In-process read coalescing per shard so concurrent lookups issue a single conditional GET.
    in_flight_reads: Mutex<HashMap<u32, InFlightFetch>>,
    cas_conflicts: AtomicU64,
    quota_rejections: AtomicU64,
}

impl SharedCache {
    pub fn new(
        cfg: SharedCacheConfig,
        store: Arc<dyn ObjectStore>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        assert!(cfg.shard_count >= 1, "shard_count must be >= 1");
        Arc::new(Self {
            cfg,
            store,
            clock,
            snapshots: RwLock::new(HashMap::new()),
            in_flight_reads: Mutex::new(HashMap::new()),
            cas_conflicts: AtomicU64::new(0),
            quota_rejections: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> &SharedCacheConfig {
        &self.cfg
    }

    pub fn cas_conflicts(&self) -> u64 {
        self.cas_conflicts.load(Ordering::Relaxed)
    }

    pub fn quota_rejections(&self) -> u64 {
        self.quota_rejections.load(Ordering::Relaxed)
    }

    pub fn shard_key(shard_id: u32) -> String {
        format!("shards/s{shard_id:04}/ledger.json")
    }

    /// Reads the authoritative shard ledger with conditional `If-None-Match` reuse and
    /// in-process in-flight read coalescing. Refuses to treat corrupt/incompatible ledgers as empty.
    async fn fetch_shard_coalesced(
        &self,
        shard_id: u32,
    ) -> Result<Option<CachedLedgerSnapshot>, String> {
        let existing_rx = {
            let mut guard = self.in_flight_reads.lock().await;
            if let Some(rx) = guard.get(&shard_id) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(shard_id, rx);
                drop(guard);

                let result = self.fetch_shard_direct(shard_id).await;
                let _ = tx.send(Some(result.clone()));
                self.in_flight_reads.lock().await.remove(&shard_id);
                return result;
            }
        };

        let mut rx = existing_rx.expect("in-flight receiver present");
        loop {
            if let Some(res) = rx.borrow().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return self.fetch_shard_direct(shard_id).await;
            }
        }
    }

    async fn fetch_shard_direct(
        &self,
        shard_id: u32,
    ) -> Result<Option<CachedLedgerSnapshot>, String> {
        let key = Self::shard_key(shard_id);
        let cached = self.snapshots.read().await.get(&shard_id).cloned();
        let if_none_match = cached.as_ref().map(|c| c.etag.as_str());

        match self.store.get_conditional(&key, if_none_match).await {
            Ok(ConditionalGetResult::NotModified) => Ok(cached),
            Ok(ConditionalGetResult::NotFound) => {
                self.snapshots.write().await.remove(&shard_id);
                Ok(None)
            }
            Ok(ConditionalGetResult::Found(obj)) => {
                let ledger: ShardLedger = serde_json::from_slice(&obj.bytes)
                    .map_err(|e| format!("corrupt shard ledger {shard_id}: {e}"))?;
                ledger
                    .check_compatible(self.cfg.storage_epoch)
                    .map_err(|e| e.to_string())?;
                let snap = CachedLedgerSnapshot {
                    etag: obj.etag,
                    ledger,
                };
                self.snapshots.write().await.insert(shard_id, snap.clone());
                Ok(Some(snap))
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Runs a bounded CAS read-modify-write loop on a single shard ledger.
    /// Never initializes a corrupt or incompatible ledger as empty.
    async fn mutate_shard<T, F>(
        &self,
        shard_id: u32,
        mut mutator: F,
    ) -> Result<Result<T, LedgerError>, String>
    where
        F: FnMut(&mut ShardLedger) -> Result<T, LedgerError>,
    {
        let key = Self::shard_key(shard_id);

        for _attempt in 0..MAX_CAS_RETRIES {
            let current = self.fetch_shard_direct(shard_id).await?;
            let (mut ledger, prev_etag) = match current {
                Some(snap) => (snap.ledger, Some(snap.etag)),
                None => (
                    ShardLedger::new(
                        shard_id,
                        self.cfg.storage_epoch,
                        self.cfg.max_entries_per_shard,
                        self.cfg.max_bytes_per_shard,
                    ),
                    None,
                ),
            };

            let outcome = match mutator(&mut ledger) {
                Ok(val) => val,
                Err(ledger_err) => return Ok(Err(ledger_err)),
            };

            let body = Bytes::from(
                serde_json::to_vec(&ledger).map_err(|e| format!("ledger serialize failed: {e}"))?,
            );

            let put_res = match prev_etag.as_deref() {
                Some(etag) => self.store.put_if_match(&key, body, etag).await,
                None => self.store.put_if_none_match_star(&key, body).await,
            };

            match put_res {
                Ok(new_etag) => {
                    self.snapshots.write().await.insert(
                        shard_id,
                        CachedLedgerSnapshot {
                            etag: new_etag,
                            ledger,
                        },
                    );
                    return Ok(Ok(outcome));
                }
                Err(StoreError::PreconditionFailed) => {
                    self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                    // Invalidate cached snapshot before next attempt.
                    self.snapshots.write().await.remove(&shard_id);
                    continue;
                }
                Err(e) => {
                    self.snapshots.write().await.remove(&shard_id);
                    return Err(e.to_string());
                }
            }
        }

        Err("CAS conflict retry limit exceeded".to_owned())
    }

    pub async fn lookup(&self, key: &CacheKey) -> LookupResult {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();
        let now = self.clock.now_secs();

        match self.fetch_shard_coalesced(shard_id).await {
            Ok(Some(snap)) => {
                match snap
                    .ledger
                    .lookup(&key_hash, now, self.cfg.clock_skew_margin_secs)
                {
                    Some(entry) => LookupResult::Hit(entry.clone()),
                    None => LookupResult::Miss,
                }
            }
            Ok(None) => LookupResult::Miss,
            Err(e) => LookupResult::Unavailable(e),
        }
    }

    /// Opens a full published generation after re-confirming it is still readable and unexpired.
    /// Verifies the stored SHA-256 digest on read so storage corruption cannot silently pass.
    pub async fn open_full(&self, key: &CacheKey, expected: &PublishedEntry) -> OpenResult {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();
        let now = self.clock.now_secs();

        let confirmed = match self.fetch_shard_coalesced(shard_id).await {
            Ok(Some(snap)) => snap
                .ledger
                .verify_readable_generation(
                    &key_hash,
                    expected.generation,
                    now,
                    self.cfg.clock_skew_margin_secs,
                )
                .cloned(),
            Ok(None) => None,
            Err(e) => return OpenResult::Unavailable(e),
        };

        let Some(entry) = confirmed else {
            return OpenResult::Miss;
        };

        self.read_verified(&entry).await
    }

    async fn read_verified(&self, entry: &PublishedEntry) -> OpenResult {
        let obj = match self.store.get_object(&entry.physical_key).await {
            Ok(o) => o,
            Err(StoreError::NotFound) => return OpenResult::Miss,
            Err(e) => return OpenResult::Unavailable(e.to_string()),
        };

        let (meta, body_slice) = match decode_object_envelope(&obj.bytes) {
            Ok(parts) => parts,
            Err(e) => return OpenResult::Unavailable(e.to_string()),
        };

        if body_slice.len() as u64 != entry.body_size {
            return OpenResult::Unavailable(format!(
                "object size mismatch: expected {}, got {}",
                entry.body_size,
                body_slice.len()
            ));
        }

        let actual_sha = hex::encode(Sha256::digest(body_slice));
        if actual_sha != entry.sha256_hex || actual_sha != meta.sha256_hex {
            return OpenResult::Unavailable("stored object SHA-256 integrity mismatch".into());
        }

        OpenResult::Hit(OpenedObject {
            meta,
            body: Bytes::copy_from_slice(body_slice),
        })
    }

    /// Opens a single byte range `[start..=end_inclusive]` directly from the immutable physical
    /// object in one S3 Range GET after confirming generation readability and TTL.
    pub async fn open_range(
        &self,
        key: &CacheKey,
        expected: &PublishedEntry,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Option<Bytes>, String> {
        if start > end_inclusive || end_inclusive >= expected.body_size {
            return Err("range out of bounds for published object".into());
        }
        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();
        let now = self.clock.now_secs();

        let confirmed = match self.fetch_shard_coalesced(shard_id).await? {
            Some(snap) => snap
                .ledger
                .verify_readable_generation(
                    &key_hash,
                    expected.generation,
                    now,
                    self.cfg.clock_skew_margin_secs,
                )
                .cloned(),
            None => None,
        };
        let Some(entry) = confirmed else {
            return Ok(None);
        };

        let offset = u64::from(entry.body_offset);
        match self
            .store
            .get_range(&entry.physical_key, offset + start, offset + end_inclusive)
            .await
        {
            Ok(slice) => Ok(Some(slice)),
            Err(StoreError::NotFound) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Reserves a publication ticket before writing physical bytes.
    ///
    /// If shard quota is tight, runs one synchronous GC pass to physically reclaim any expired
    /// or evicted objects, then retries reservation once before falling back to `QuotaExceeded`.
    pub async fn reserve_fill(&self, key: &CacheKey, worst_case_bytes: u64) -> ReserveOutcome {
        self.reserve_fill_with_lease(key, worst_case_bytes, self.cfg.ticket_lease_secs)
            .await
    }

    /// Operations that must coalesce before contacting the origin need a
    /// lease covering that transfer as well as the physical store PUT.
    pub(crate) async fn reserve_fill_with_lease(
        &self,
        key: &CacheKey,
        worst_case_bytes: u64,
        lease_ttl: i64,
    ) -> ReserveOutcome {
        if worst_case_bytes > self.cfg.max_single_object_bytes {
            return ReserveOutcome::Skipped(SkipReason::ObjectTooLarge);
        }

        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();

        for pass in 0..2 {
            let now = self.clock.now_secs();
            let epoch = self.cfg.storage_epoch;
            let kh = key_hash.clone();

            match self
                .mutate_shard(shard_id, move |ledger| {
                    ledger.reserve_ticket(kh.clone(), worst_case_bytes, now, lease_ttl, epoch)
                })
                .await
            {
                Ok(Ok(ticket)) => return ReserveOutcome::Reserved(ticket),
                Ok(Err(LedgerError::ActiveTicketExists)) => {
                    return ReserveOutcome::Skipped(SkipReason::ActiveTicketExists);
                }
                Ok(Err(LedgerError::EntryLimitReached { .. })) => {
                    self.quota_rejections.fetch_add(1, Ordering::Relaxed);
                    return ReserveOutcome::Skipped(SkipReason::EntryLimitReached);
                }
                Ok(Err(LedgerError::QuotaExceeded { .. })) => {
                    if pass == 0 {
                        // Eviction in reserve_ticket already marked oldest entries into retiring
                        // if needed — wait: because reserve_ticket returned Err, the CAS wasn't
                        // persisted yet! Explicitly persist eviction + GC reclaimed bytes now.
                        let _ = self
                            .evict_and_gc_for_bytes(shard_id, worst_case_bytes)
                            .await;
                        continue;
                    }
                    self.quota_rejections.fetch_add(1, Ordering::Relaxed);
                    return ReserveOutcome::Skipped(SkipReason::QuotaExceeded);
                }
                Ok(Err(e)) => return ReserveOutcome::Unavailable(e.to_string()),
                Err(e) if e.contains("CAS conflict") => {
                    return ReserveOutcome::Skipped(SkipReason::CasConflictExhausted);
                }
                Err(e) => return ReserveOutcome::Unavailable(e),
            }
        }

        ReserveOutcome::Skipped(SkipReason::QuotaExceeded)
    }

    /// Writes the verified object envelope under `ticket.physical_key` and commits publication.
    ///
    /// - If physical PUT returns `UnknownOutcome`, quarantines the ticket (quota remains charged!).
    /// - If commit fails because the ticket was superseded (`Absent` ABA), moves the uploaded
    ///   physical object to `retiring` so GC deletes it safely.
    pub async fn commit_fill(
        &self,
        key: &CacheKey,
        ticket: &PublicationTicket,
        meta: &ObjectEnvelopeMeta,
        raw_body: &[u8],
        validator: ValidatorSummary,
        retention_ttl_secs: i64,
    ) -> FillOutcome {
        self.commit_body(
            key,
            ticket,
            meta,
            FillBody::Buffered(raw_body),
            validator,
            retention_ttl_secs,
        )
        .await
    }

    /// Reserve only after the origin download and integrity checks finish.
    pub(crate) async fn fill_staged(
        &self,
        key: &CacheKey,
        meta: &ObjectEnvelopeMeta,
        staged: &StagedObject,
        validator: ValidatorSummary,
        retention_ttl_secs: i64,
    ) -> FillOutcome {
        if staged.size() != meta.content_length || staged.sha256_hex() != meta.sha256_hex {
            return FillOutcome::Unavailable("staged file does not match verified metadata".into());
        }
        let size = staged
            .size()
            .saturating_add(object_header(meta).len() as u64);
        let ticket = match self.reserve_fill(key, size).await {
            ReserveOutcome::Reserved(t) => t,
            ReserveOutcome::Skipped(reason) => return FillOutcome::Skipped(reason),
            ReserveOutcome::Unavailable(msg) => return FillOutcome::Unavailable(msg),
        };
        self.commit_body(
            key,
            &ticket,
            meta,
            FillBody::Staged(staged),
            validator,
            retention_ttl_secs,
        )
        .await
    }

    async fn commit_body(
        &self,
        key: &CacheKey,
        ticket: &PublicationTicket,
        meta: &ObjectEnvelopeMeta,
        body: FillBody<'_>,
        validator: ValidatorSummary,
        retention_ttl_secs: i64,
    ) -> FillOutcome {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let (body_offset, body_size, put) = match body {
            FillBody::Buffered(bytes) => {
                let (encoded, offset) = encode_object_envelope(meta, bytes);
                (
                    offset,
                    bytes.len() as u64,
                    self.store
                        .put_if_none_match_star(&ticket.physical_key, encoded),
                )
            }
            FillBody::Staged(file) => {
                let prefix = object_header(meta);
                (
                    prefix.len() as u32,
                    file.size(),
                    self.store
                        .put_staged_if_absent(&ticket.physical_key, prefix, file),
                )
            }
        };
        let stored_bytes = u64::from(body_offset) + body_size;
        if stored_bytes > ticket.reserved_bytes {
            let _ = self.cancel_ticket(key, ticket, false).await;
            return FillOutcome::Skipped(SkipReason::QuotaExceeded);
        }

        // Step 1: Write immutable physical object BEFORE making ledger entry visible.
        match put.await {
            Ok(_) => {}
            Err(StoreError::UnknownOutcome(msg)) => {
                // Critical safety rule: lost reply / timeout -> quarantine quota, never release!
                let tid = ticket.ticket_id.clone();
                let epoch = self.cfg.storage_epoch;
                let _ = self
                    .mutate_shard(shard_id, move |ledger| {
                        ledger.quarantine_ticket(&tid, epoch)
                    })
                    .await;
                return FillOutcome::Unavailable(format!("physical put unknown outcome: {msg}"));
            }
            Err(StoreError::PreconditionFailed) => {
                let tid = ticket.ticket_id.clone();
                let epoch = self.cfg.storage_epoch;
                let _ = self
                    .mutate_shard(shard_id, move |ledger| {
                        ledger.quarantine_ticket(&tid, epoch)
                    })
                    .await;
                return FillOutcome::Unavailable("physical key collision".into());
            }
            Err(e) => {
                let _ = self.cancel_ticket(key, ticket, true).await;
                return FillOutcome::Unavailable(e.to_string());
            }
        }

        // Step 2: Atomically commit publication ticket in shard CAS ledger.
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;
        let tid = ticket.ticket_id.clone();
        let sha = meta.sha256_hex.clone();

        match self
            .mutate_shard(shard_id, move |ledger| {
                ledger.commit_publish(
                    &tid,
                    super::label::Label::from_key(key).map(Box::new),
                    body_offset,
                    body_size,
                    stored_bytes,
                    sha.clone(),
                    validator.clone(),
                    now,
                    retention_ttl_secs,
                    epoch,
                )
            })
            .await
        {
            Ok(Ok(entry)) => FillOutcome::Published(entry),
            Ok(Err(LedgerError::InvalidTicket(_))) => {
                // Superseded while uploading (Absent ABA prevented!): retire uploaded physical object.
                let _ = self.cancel_ticket(key, ticket, true).await;
                FillOutcome::Skipped(SkipReason::Superseded)
            }
            Ok(Err(e)) => {
                let _ = self.cancel_ticket(key, ticket, true).await;
                FillOutcome::Unavailable(e.to_string())
            }
            Err(e) => {
                // Ledger CAS reply itself might be unknown/lost -> conservatively quarantine.
                let tid2 = ticket.ticket_id.clone();
                let _ = self
                    .mutate_shard(shard_id, move |ledger| {
                        ledger.quarantine_ticket(&tid2, epoch)
                    })
                    .await;
                FillOutcome::Unavailable(e)
            }
        }
    }

    /// Convenience helper performing reserve + physical write + publish commit for bounded data.
    pub async fn fill_bytes(
        &self,
        key: &CacheKey,
        meta: &ObjectEnvelopeMeta,
        raw_body: &[u8],
        validator: ValidatorSummary,
        retention_ttl_secs: i64,
    ) -> FillOutcome {
        let (encoded, _) = encode_object_envelope(meta, raw_body);
        let worst_case_bytes = encoded.len() as u64;

        let ticket = match self.reserve_fill(key, worst_case_bytes).await {
            ReserveOutcome::Reserved(t) => t,
            ReserveOutcome::Skipped(reason) => return FillOutcome::Skipped(reason),
            ReserveOutcome::Unavailable(msg) => return FillOutcome::Unavailable(msg),
        };
        self.commit_fill(key, &ticket, meta, raw_body, validator, retention_ttl_secs)
            .await
    }

    pub async fn cancel_ticket(
        &self,
        key: &CacheKey,
        ticket: &PublicationTicket,
        move_to_retiring: bool,
    ) -> Result<(), String> {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let tid = ticket.ticket_id.clone();
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;
        let _ = self
            .mutate_shard(shard_id, move |ledger| {
                ledger.cancel_ticket(&tid, move_to_retiring, now, epoch)
            })
            .await?;
        Ok(())
    }

    /// Updates validator/revalidation timestamp on HTTP 304 for an exact `(generation, meta_rev)`.
    pub async fn revise_revalidated(
        &self,
        key: &CacheKey,
        expected: &PublishedEntry,
        new_validator: ValidatorSummary,
    ) -> ReviseOutcome<PublishedEntry> {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;
        let generation = expected.generation;
        let mrev = expected.meta_rev;

        match self
            .mutate_shard(shard_id, move |ledger| {
                ledger.revise_revalidated(
                    &key_hash,
                    generation,
                    mrev,
                    new_validator.clone(),
                    now,
                    epoch,
                )
            })
            .await
        {
            Ok(Ok(updated)) => ReviseOutcome::Applied(updated),
            Ok(Err(LedgerError::Superseded)) => ReviseOutcome::Superseded,
            Ok(Err(e)) => ReviseOutcome::Unavailable(e.to_string()),
            Err(e) => ReviseOutcome::Unavailable(e),
        }
    }

    /// Explicitly retires a specific generation (never removes a newer generation).
    pub async fn retire_generation(
        &self,
        key: &CacheKey,
        expected_generation: u64,
    ) -> ReviseOutcome<()> {
        let shard_id = key.shard_index(self.cfg.shard_count);
        let key_hash = key.ledger_hash();
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;

        match self
            .mutate_shard(shard_id, move |ledger| {
                ledger.retire_generation(&key_hash, expected_generation, now, epoch)
            })
            .await
        {
            Ok(Ok(())) => ReviseOutcome::Applied(()),
            Ok(Err(LedgerError::Superseded)) => ReviseOutcome::Superseded,
            Ok(Err(e)) => ReviseOutcome::Unavailable(e.to_string()),
            Err(e) => ReviseOutcome::Unavailable(e),
        }
    }

    /// Evicts oldest published entries when needed to free `needed_bytes`, then runs physical GC.
    async fn evict_and_gc_for_bytes(&self, shard_id: u32, needed_bytes: u64) -> Result<(), String> {
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;
        let _ = self
            .mutate_shard(shard_id, move |ledger| {
                ledger.check_compatible(epoch)?;
                ledger.retire_expired(now);
                ledger.quarantine_expired_tickets(now);
                let charged = ledger.accounting().total_charged_bytes();
                let available = ledger.max_bytes.saturating_sub(charged);
                if needed_bytes > available {
                    // Evict enough published bytes so after GC deletes retiring objects, room opens up.
                    let deficit = needed_bytes
                        .saturating_sub(available)
                        .saturating_sub(ledger.accounting().retiring_bytes);
                    if deficit > 0 {
                        let mut by_age: Vec<(i64, u64, String)> = ledger
                            .published
                            .iter()
                            .map(|(k, e)| (e.published_at, e.generation, k.clone()))
                            .collect();
                        by_age.sort();
                        let mut remaining = deficit;
                        for (_, generation, key_hash) in by_age {
                            if remaining == 0 {
                                break;
                            }
                            if let Some(entry) = ledger.published.get(&key_hash).cloned() {
                                remaining = remaining.saturating_sub(entry.stored_bytes);
                                let _ = ledger.retire_generation(&key_hash, generation, now, epoch);
                            }
                        }
                    }
                }
                Ok(())
            })
            .await?;

        let _ = self.gc_shard(shard_id).await?;
        Ok(())
    }

    /// Runs one GC pass on `shard_id`:
    /// 1. Retires TTL-expired entries & quarantines expired tickets.
    /// 2. Physically deletes objects in `retiring` from S3.
    /// 3. CAS-confirms deleted objects to release their charged bytes.
    pub async fn gc_shard(&self, shard_id: u32) -> Result<usize, String> {
        let now = self.clock.now_secs();
        let epoch = self.cfg.storage_epoch;

        // First retire any expired entries and quarantine expired tickets.
        let retiring_keys: Vec<String> = match self
            .mutate_shard(shard_id, move |ledger| {
                ledger.check_compatible(epoch)?;
                ledger.retire_expired(now);
                ledger.quarantine_expired_tickets(now);
                Ok(ledger.retiring.keys().cloned().collect::<Vec<_>>())
            })
            .await?
        {
            Ok(keys) => keys,
            Err(e) => return Err(e.to_string()),
        };

        let mut deleted_keys = Vec::new();
        for pkey in retiring_keys {
            if self.store.delete_object(&pkey).await.is_ok() {
                deleted_keys.push(pkey);
            }
        }

        if deleted_keys.is_empty() {
            return Ok(0);
        }

        let to_confirm = deleted_keys.clone();
        let confirmed_count = match self
            .mutate_shard(shard_id, move |ledger| {
                let mut released = 0usize;
                for pkey in &to_confirm {
                    if ledger.confirm_retired_deleted(pkey, epoch)? {
                        released += 1;
                    }
                }
                Ok(released)
            })
            .await?
        {
            Ok(n) => n,
            Err(e) => return Err(e.to_string()),
        };
        Ok(confirmed_count)
    }

    /// Runs `gc_shard` across all fixed shards, collecting per-shard reclamation counts
    /// without aborting the sweep if an individual shard is transiently degraded.
    pub async fn gc_all_shards(&self) -> GcSweepReport {
        let mut total_reclaimed_objects = 0usize;
        let mut failed_shards = 0u32;
        let mut shards = Vec::with_capacity(self.cfg.shard_count as usize);

        for shard_id in 0..self.cfg.shard_count {
            match self.gc_shard(shard_id).await {
                Ok(reclaimed) => {
                    total_reclaimed_objects += reclaimed;
                    shards.push(GcShardOutcome {
                        shard_id,
                        reclaimed_objects: reclaimed,
                        error: None,
                    });
                }
                Err(err) => {
                    failed_shards += 1;
                    shards.push(GcShardOutcome {
                        shard_id,
                        reclaimed_objects: 0,
                        error: Some(err),
                    });
                }
            }
        }

        GcSweepReport {
            storage_epoch: self.cfg.storage_epoch,
            shard_count: self.cfg.shard_count,
            total_reclaimed_objects,
            failed_shards,
            shards,
        }
    }

    /// Aggregates authoritative capacity accounting across all fixed shards.
    /// Marks degraded when any shard is unreadable rather than faking zero occupancy.
    pub async fn cluster_summary(&self) -> ClusterCacheSummary {
        let mut summary = ClusterCacheSummary {
            storage_epoch: self.cfg.storage_epoch,
            shard_count: self.cfg.shard_count,
            sampled_at_secs: self.clock.now_secs(),
            total_capacity_bytes: self
                .cfg
                .max_bytes_per_shard
                .saturating_mul(u64::from(self.cfg.shard_count)),
            cas_conflicts: self.cas_conflicts(),
            quota_rejections: self.quota_rejections(),
            ..ClusterCacheSummary::default()
        };

        for shard_id in 0..self.cfg.shard_count {
            match self.fetch_shard_coalesced(shard_id).await {
                Ok(Some(snap)) => {
                    summary.readable_shards += 1;
                    let acc = snap.ledger.accounting();
                    summary.accounting.reserved_bytes += acc.reserved_bytes;
                    summary.accounting.published_bytes += acc.published_bytes;
                    summary.accounting.retiring_bytes += acc.retiring_bytes;
                    summary.accounting.quarantined_bytes += acc.quarantined_bytes;
                    summary.accounting.published_entries += acc.published_entries;
                    summary.accounting.active_tickets += acc.active_tickets;
                    summary.accounting.retiring_objects += acc.retiring_objects;
                    summary.accounting.quarantined_tickets += acc.quarantined_tickets;
                }
                Ok(None) => {
                    // Shard ledger not yet initialized (genuinely empty).
                    summary.readable_shards += 1;
                }
                Err(_) => {
                    summary.unreadable_shards += 1;
                    summary.degraded = true;
                }
            }
        }
        summary
    }
}
