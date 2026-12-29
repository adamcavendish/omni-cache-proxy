use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const LEDGER_SCHEMA_VERSION: u32 = 1;
const ENVELOPE_MAGIC: &[u8; 4] = b"OCP1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("unsupported ledger schema version {0}")]
    UnsupportedSchema(u32),
    #[error("storage epoch mismatch: ledger={ledger}, local={local}")]
    StorageEpochMismatch { ledger: u64, local: u64 },
    #[error("shard capacity exhausted: requested {requested}B, available {available}B")]
    QuotaExceeded { requested: u64, available: u64 },
    #[error("shard entry limit reached ({limit})")]
    EntryLimitReached { limit: u32 },
    #[error("active unexpired publication ticket already exists for key")]
    ActiveTicketExists,
    #[error("publication ticket `{0}` is missing, expired, or superseded")]
    InvalidTicket(String),
    #[error("entry generation/revision mismatch (superseded)")]
    Superseded,
    #[error("corrupt object envelope: {0}")]
    CorruptEnvelope(String),
}

/// Allowed representation & revalidation metadata stored inside the immutable object envelope,
/// keeping shard CAS ledger records compact (~150-200 bytes per entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectEnvelopeMeta {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub sha256_hex: String,
    pub content_length: u64,
    pub config_revision: u64,
}

/// Encodes `[magic(4)][meta_len_be(4)][meta_json][raw_body]` so `Range` reads can address
/// `body_offset + start..=body_offset + end` in a single S3 request.
pub fn encode_object_envelope(meta: &ObjectEnvelopeMeta, body: &[u8]) -> (Bytes, u32) {
    let header = object_header(meta);
    let mut out = BytesMut::with_capacity(header.len() + body.len());
    out.put_slice(&header);
    out.put_slice(body);
    (out.freeze(), header.len() as u32)
}

pub(crate) fn object_header(meta: &ObjectEnvelopeMeta) -> Bytes {
    let meta_json = serde_json::to_vec(meta).expect("ObjectEnvelopeMeta serialization infallible");
    let meta_len = u32::try_from(meta_json.len()).expect("metadata must fit in u32");
    let body_offset = 8u32
        .checked_add(meta_len)
        .expect("envelope header offset overflow");

    let mut out = BytesMut::with_capacity(body_offset as usize);
    out.put_slice(ENVELOPE_MAGIC);
    out.put_u32(meta_len);
    out.put_slice(&meta_json);
    out.freeze()
}

pub fn decode_object_envelope(raw: &[u8]) -> Result<(ObjectEnvelopeMeta, &[u8]), LedgerError> {
    if raw.len() < 8 || &raw[..4] != ENVELOPE_MAGIC {
        return Err(LedgerError::CorruptEnvelope(
            "missing magic header".to_owned(),
        ));
    }
    let meta_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let body_start = 8usize
        .checked_add(meta_len)
        .ok_or_else(|| LedgerError::CorruptEnvelope("metadata length overflow".to_owned()))?;
    if raw.len() < body_start {
        return Err(LedgerError::CorruptEnvelope(
            "truncated metadata envelope".to_owned(),
        ));
    }
    let meta: ObjectEnvelopeMeta = serde_json::from_slice(&raw[8..body_start])
        .map_err(|e| LedgerError::CorruptEnvelope(e.to_string()))?;
    Ok((meta, &raw[body_start..]))
}

/// Compact validator summary stored in the shard ledger for fast lookup/revalidation decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSummary {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub upstream_max_age_secs: Option<u64>,
    pub upstream_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<Box<super::label::Label>>,
    pub key_hash: String,
    pub generation: u64,
    pub meta_rev: u64,
    pub physical_key: String,
    pub body_offset: u32,
    pub body_size: u64,
    pub stored_bytes: u64,
    pub sha256_hex: String,
    pub published_at: i64,
    pub revalidated_at: i64,
    pub expires_at: i64,
    pub validator: ValidatorSummary,
}

impl PublishedEntry {
    pub(super) fn readable_at(&self, now_secs: i64, clock_skew_margin_secs: i64) -> bool {
        now_secs
            < self
                .expires_at
                .saturating_sub(clock_skew_margin_secs.max(0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketState {
    Active,
    /// Ticket was superseded by a newer publish or retire before commit.
    Cancelled,
    /// Physical PUT reply was lost or timed out; quota MUST remain charged until reconciled.
    UnknownOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationTicket {
    pub ticket_id: String,
    pub key_hash: String,
    pub generation: u64,
    pub physical_key: String,
    pub reserved_bytes: u64,
    pub storage_epoch: u64,
    pub created_at: i64,
    pub lease_expires_at: i64,
    pub state: TicketState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiringObject {
    pub physical_key: String,
    pub generation: u64,
    pub charged_bytes: u64,
    pub retired_at: i64,
    pub reason: RetireReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetireReason {
    Replaced,
    ExpiredTtl,
    CapacityEvicted,
    ExplicitRetire,
    CancelledTicket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShardAccounting {
    pub reserved_bytes: u64,
    pub published_bytes: u64,
    pub retiring_bytes: u64,
    pub quarantined_bytes: u64,
    pub published_entries: u32,
    pub active_tickets: u32,
    pub retiring_objects: u32,
    pub quarantined_tickets: u32,
}

impl ShardAccounting {
    pub fn total_charged_bytes(&self) -> u64 {
        self.reserved_bytes
            .saturating_add(self.published_bytes)
            .saturating_add(self.retiring_bytes)
            .saturating_add(self.quarantined_bytes)
    }
}

/// Authoritative per-shard CAS ledger stored in RustFS.
///
/// Safety invariants preserved across every transition:
/// 1. `reserved_bytes + published_bytes + retiring_bytes + quarantined_bytes <= max_bytes`
/// 2. `published.len() <= max_entries`
/// 3. Replacing or retiring a key invalidates all active tickets for that key (`Absent` ABA safe).
/// 4. Quota for a ticket or retired object is freed ONLY after confirmed physical termination,
///    never on a single `HEAD 404` for an unknown-outcome PUT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardLedger {
    pub schema_version: u32,
    pub shard_id: u32,
    pub storage_epoch: u64,
    pub ledger_rev: u64,
    pub next_generation: u64,
    pub max_entries: u32,
    pub max_bytes: u64,
    pub published: BTreeMap<String, PublishedEntry>,
    pub tickets: BTreeMap<String, PublicationTicket>,
    pub retiring: BTreeMap<String, RetiringObject>,
}

impl ShardLedger {
    pub fn new(shard_id: u32, storage_epoch: u64, max_entries: u32, max_bytes: u64) -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            shard_id,
            storage_epoch,
            ledger_rev: 1,
            next_generation: 1,
            max_entries,
            max_bytes,
            published: BTreeMap::new(),
            tickets: BTreeMap::new(),
            retiring: BTreeMap::new(),
        }
    }

    pub fn check_compatible(&self, expected_epoch: u64) -> Result<(), LedgerError> {
        if self.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(LedgerError::UnsupportedSchema(self.schema_version));
        }
        if self.storage_epoch != expected_epoch {
            return Err(LedgerError::StorageEpochMismatch {
                ledger: self.storage_epoch,
                local: expected_epoch,
            });
        }
        Ok(())
    }

    /// Computes mutually exclusive quota accounting directly from authoritative state.
    pub fn accounting(&self) -> ShardAccounting {
        let mut acc = ShardAccounting::default();
        for entry in self.published.values() {
            acc.published_bytes = acc.published_bytes.saturating_add(entry.stored_bytes);
            acc.published_entries += 1;
        }
        for ticket in self.tickets.values() {
            match ticket.state {
                TicketState::Active | TicketState::Cancelled => {
                    acc.reserved_bytes = acc.reserved_bytes.saturating_add(ticket.reserved_bytes);
                    acc.active_tickets += 1;
                }
                TicketState::UnknownOutcome => {
                    acc.quarantined_bytes =
                        acc.quarantined_bytes.saturating_add(ticket.reserved_bytes);
                    acc.quarantined_tickets += 1;
                }
            }
        }
        for ret in self.retiring.values() {
            acc.retiring_bytes = acc.retiring_bytes.saturating_add(ret.charged_bytes);
            acc.retiring_objects += 1;
        }
        acc
    }

    /// Looks up a currently published, unexpired entry. Expired entries are invisible immediately.
    pub fn lookup(
        &self,
        key_hash: &str,
        now_secs: i64,
        clock_skew_margin_secs: i64,
    ) -> Option<&PublishedEntry> {
        let entry = self.published.get(key_hash)?;
        entry
            .readable_at(now_secs, clock_skew_margin_secs)
            .then_some(entry)
    }

    /// Verifies that a specific generation is still the currently readable entry (used by `open`).
    pub fn verify_readable_generation(
        &self,
        key_hash: &str,
        generation: u64,
        now_secs: i64,
        clock_skew_margin_secs: i64,
    ) -> Option<&PublishedEntry> {
        let entry = self.lookup(key_hash, now_secs, clock_skew_margin_secs)?;
        (entry.generation == generation).then_some(entry)
    }

    /// Retires all TTL-expired published entries so they exit the readable set and enter GC.
    pub fn retire_expired(&mut self, now_secs: i64) -> usize {
        let expired_keys: Vec<String> = self
            .published
            .iter()
            .filter(|(_, e)| now_secs >= e.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_keys.len();
        for key in expired_keys {
            if let Some(entry) = self.published.remove(&key) {
                self.push_retiring(
                    entry.physical_key,
                    entry.generation,
                    entry.stored_bytes,
                    now_secs,
                    RetireReason::ExpiredTtl,
                );
                self.invalidate_active_tickets_for_key(&key);
            }
        }
        if count > 0 {
            self.ledger_rev += 1;
        }
        count
    }

    /// Reserves a publication ticket before uploading to RustFS.
    ///
    /// - Rejects duplicate fill when an unexpired `Active` ticket already exists for `key_hash`.
    /// - Evicts expired entries first, then oldest-published entries only as far as needed to fit
    ///   within `max_entries` (note: physical bytes are NOT freed until deletion completes!).
    pub fn reserve_ticket(
        &mut self,
        key_hash: String,
        reserved_bytes: u64,
        now_secs: i64,
        lease_ttl_secs: i64,
        expected_epoch: u64,
    ) -> Result<PublicationTicket, LedgerError> {
        self.check_compatible(expected_epoch)?;
        if reserved_bytes == 0 {
            return Err(LedgerError::QuotaExceeded {
                requested: 0,
                available: 0,
            });
        }

        // Reject duplicate concurrent fills for the same key across replicas while lease is live.
        let has_live_ticket = self.tickets.values().any(|t| {
            t.key_hash == key_hash
                && t.state == TicketState::Active
                && now_secs < t.lease_expires_at
        });
        if has_live_ticket {
            return Err(LedgerError::ActiveTicketExists);
        }

        // First retire any TTL-expired entries to free entry slots and queue GC.
        self.retire_expired(now_secs);

        // Enforce entry-slot bound (replacing an existing key does not consume a new slot).
        let needs_new_slot = !self.published.contains_key(&key_hash);
        if needs_new_slot && self.published.len() as u32 >= self.max_entries {
            self.evict_oldest_published(1, now_secs);
            if self.published.len() as u32 >= self.max_entries {
                return Err(LedgerError::EntryLimitReached {
                    limit: self.max_entries,
                });
            }
        }

        // Check hard byte quota across ALL buckets (reserved + published + retiring + quarantined).
        // NOTE: Retiring an entry does NOT immediately free bytes until physical deletion confirms;
        // if quota is currently tight, we retire oldest published entries so GC can reclaim them,
        // and return QuotaExceeded to fall back to proxy-only rather than ever over-committing!
        let charged = self.accounting().total_charged_bytes();
        let available = self.max_bytes.saturating_sub(charged);
        if reserved_bytes > available {
            // Trigger eviction of oldest published entries to make progress for the GC loop.
            let deficit = reserved_bytes.saturating_sub(available);
            self.evict_published_for_bytes(deficit, now_secs);
            return Err(LedgerError::QuotaExceeded {
                requested: reserved_bytes,
                available,
            });
        }

        let generation = self.next_generation;
        self.next_generation += 1;
        let ticket_id = format!(
            "tkt-s{}-e{}-g{}",
            self.shard_id, self.storage_epoch, generation
        );
        let physical_key = format!(
            "objects/s{:04}/e{}/g{:016}-{}",
            self.shard_id,
            self.storage_epoch,
            generation,
            &key_hash[..key_hash.len().min(16)]
        );

        let ticket = PublicationTicket {
            ticket_id: ticket_id.clone(),
            key_hash,
            generation,
            physical_key,
            reserved_bytes,
            storage_epoch: self.storage_epoch,
            created_at: now_secs,
            lease_expires_at: now_secs.saturating_add(lease_ttl_secs.max(1)),
            state: TicketState::Active,
        };
        self.tickets.insert(ticket_id, ticket.clone());
        self.ledger_rev += 1;
        Ok(ticket)
    }

    /// Commits a previously reserved ticket after the physical object has been durably written
    /// and verified. Fails if the ticket was superseded, retired, or expired (prevents Absent ABA).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_publish(
        &mut self,
        ticket_id: &str,
        label: Option<Box<super::label::Label>>,
        body_offset: u32,
        body_size: u64,
        stored_bytes: u64,
        sha256_hex: String,
        validator: ValidatorSummary,
        now_secs: i64,
        retention_ttl_secs: i64,
        expected_epoch: u64,
    ) -> Result<PublishedEntry, LedgerError> {
        self.check_compatible(expected_epoch)?;
        let Some(ticket) = self.tickets.get(ticket_id).cloned() else {
            return Err(LedgerError::InvalidTicket(ticket_id.to_owned()));
        };
        if ticket.state != TicketState::Active || now_secs >= ticket.lease_expires_at {
            return Err(LedgerError::InvalidTicket(ticket_id.to_owned()));
        }
        if stored_bytes > ticket.reserved_bytes {
            return Err(LedgerError::QuotaExceeded {
                requested: stored_bytes,
                available: ticket.reserved_bytes,
            });
        }

        // Remove winning ticket and supersede any older tickets for the same key.
        self.tickets.remove(ticket_id);
        self.invalidate_active_tickets_for_key(&ticket.key_hash);

        // If an older published generation existed, move it to retiring (quota stays charged until deleted).
        if let Some(prev) = self.published.remove(&ticket.key_hash) {
            self.push_retiring(
                prev.physical_key,
                prev.generation,
                prev.stored_bytes,
                now_secs,
                RetireReason::Replaced,
            );
        }

        let entry = PublishedEntry {
            label,
            key_hash: ticket.key_hash.clone(),
            generation: ticket.generation,
            meta_rev: 1,
            physical_key: ticket.physical_key,
            body_offset,
            body_size,
            stored_bytes,
            sha256_hex,
            published_at: now_secs,
            revalidated_at: now_secs,
            expires_at: now_secs.saturating_add(retention_ttl_secs.max(1)),
            validator,
        };
        self.published.insert(ticket.key_hash, entry.clone());
        self.ledger_rev += 1;
        Ok(entry)
    }

    /// Cancels an active ticket when upload never started or provably aborted before S3 write.
    /// If `move_to_retiring` is true (physical write may have landed), transfers charge to `retiring`
    /// so quota is released only after DELETE confirms cleanup.
    pub fn cancel_ticket(
        &mut self,
        ticket_id: &str,
        move_to_retiring: bool,
        now_secs: i64,
        expected_epoch: u64,
    ) -> Result<(), LedgerError> {
        self.check_compatible(expected_epoch)?;
        let Some(ticket) = self.tickets.remove(ticket_id) else {
            return Ok(());
        };
        if move_to_retiring {
            self.push_retiring(
                ticket.physical_key,
                ticket.generation,
                ticket.reserved_bytes,
                now_secs,
                RetireReason::CancelledTicket,
            );
        }
        self.ledger_rev += 1;
        Ok(())
    }

    /// Marks a ticket whose PUT reply was lost/timed out as `UnknownOutcome` (quarantined).
    /// Quota stays charged conservatively until reconciled; ticket can never be committed.
    pub fn quarantine_ticket(
        &mut self,
        ticket_id: &str,
        expected_epoch: u64,
    ) -> Result<(), LedgerError> {
        self.check_compatible(expected_epoch)?;
        if let Some(ticket) = self.tickets.get_mut(ticket_id) {
            ticket.state = TicketState::UnknownOutcome;
            self.ledger_rev += 1;
        }
        Ok(())
    }

    /// Moves any expired `Active` or `Cancelled` tickets into `UnknownOutcome` quarantine
    /// (never frees their quota automatically just because a lease timer elapsed!).
    pub fn quarantine_expired_tickets(&mut self, now_secs: i64) -> usize {
        let mut count = 0;
        for ticket in self.tickets.values_mut() {
            if ticket.state != TicketState::UnknownOutcome && now_secs >= ticket.lease_expires_at {
                ticket.state = TicketState::UnknownOutcome;
                count += 1;
            }
        }
        if count > 0 {
            self.ledger_rev += 1;
        }
        count
    }

    /// Updates validator/revalidation timestamp on HTTP 304 for an exact `(generation, meta_rev)`.
    /// NEVER extends `expires_at` (retention TTL).
    pub fn revise_revalidated(
        &mut self,
        key_hash: &str,
        expected_generation: u64,
        expected_meta_rev: u64,
        new_validator: ValidatorSummary,
        now_secs: i64,
        expected_epoch: u64,
    ) -> Result<PublishedEntry, LedgerError> {
        self.check_compatible(expected_epoch)?;
        let Some(entry) = self.published.get_mut(key_hash) else {
            return Err(LedgerError::Superseded);
        };
        if entry.generation != expected_generation || entry.meta_rev != expected_meta_rev {
            return Err(LedgerError::Superseded);
        }
        if now_secs >= entry.expires_at {
            return Err(LedgerError::Superseded);
        }
        entry.revalidated_at = now_secs;
        entry.validator = new_validator;
        entry.meta_rev += 1;
        let updated = entry.clone();
        self.ledger_rev += 1;
        Ok(updated)
    }

    /// Explicitly retires a specific generation (e.g. upstream revoked/404/yank withdrawal).
    /// Late retires for an older generation return `Superseded` and never delete a newer generation.
    pub fn retire_generation(
        &mut self,
        key_hash: &str,
        expected_generation: u64,
        now_secs: i64,
        expected_epoch: u64,
    ) -> Result<(), LedgerError> {
        self.check_compatible(expected_epoch)?;
        let matches = self
            .published
            .get(key_hash)
            .is_some_and(|e| e.generation == expected_generation);
        if !matches {
            return Err(LedgerError::Superseded);
        }
        if let Some(entry) = self.published.remove(key_hash) {
            self.push_retiring(
                entry.physical_key,
                entry.generation,
                entry.stored_bytes,
                now_secs,
                RetireReason::ExplicitRetire,
            );
            // Critical Absent-ABA guard: invalidate any in-flight tickets for this key!
            self.invalidate_active_tickets_for_key(key_hash);
            self.ledger_rev += 1;
        }
        Ok(())
    }

    /// Releases quota for a retiring object ONLY after physical deletion from S3 has been confirmed.
    pub fn confirm_retired_deleted(
        &mut self,
        physical_key: &str,
        expected_epoch: u64,
    ) -> Result<bool, LedgerError> {
        self.check_compatible(expected_epoch)?;
        if self.retiring.remove(physical_key).is_some() {
            self.ledger_rev += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Operator/reconciler escape hatch: releases a quarantined ticket ONLY after external
    /// proof that no late PUT can land and the physical object has been deleted.
    pub fn reconcile_quarantined_ticket(
        &mut self,
        ticket_id: &str,
        expected_epoch: u64,
    ) -> Result<bool, LedgerError> {
        self.check_compatible(expected_epoch)?;
        if self
            .tickets
            .get(ticket_id)
            .is_some_and(|t| t.state == TicketState::UnknownOutcome)
        {
            self.tickets.remove(ticket_id);
            self.ledger_rev += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn invalidate_active_tickets_for_key(&mut self, key_hash: &str) {
        for ticket in self.tickets.values_mut() {
            if ticket.key_hash == key_hash && ticket.state == TicketState::Active {
                ticket.state = TicketState::Cancelled;
            }
        }
    }

    fn push_retiring(
        &mut self,
        physical_key: String,
        generation: u64,
        charged_bytes: u64,
        retired_at: i64,
        reason: RetireReason,
    ) {
        self.retiring.insert(
            physical_key.clone(),
            RetiringObject {
                physical_key,
                generation,
                charged_bytes,
                retired_at,
                reason,
            },
        );
    }

    fn evict_oldest_published(&mut self, count: usize, now_secs: i64) {
        let mut by_age: Vec<(i64, u64, String)> = self
            .published
            .iter()
            .map(|(k, e)| (e.published_at, e.generation, k.clone()))
            .collect();
        by_age.sort();
        for (_, _, key) in by_age.into_iter().take(count) {
            if let Some(entry) = self.published.remove(&key) {
                self.push_retiring(
                    entry.physical_key,
                    entry.generation,
                    entry.stored_bytes,
                    now_secs,
                    RetireReason::CapacityEvicted,
                );
                self.invalidate_active_tickets_for_key(&key);
                self.ledger_rev += 1;
            }
        }
    }

    fn evict_published_for_bytes(&mut self, mut needed_bytes: u64, now_secs: i64) {
        let mut by_age: Vec<(i64, u64, String)> = self
            .published
            .iter()
            .map(|(k, e)| (e.published_at, e.generation, k.clone()))
            .collect();
        by_age.sort();
        for (_, _, key) in by_age {
            if needed_bytes == 0 {
                break;
            }
            if let Some(entry) = self.published.remove(&key) {
                needed_bytes = needed_bytes.saturating_sub(entry.stored_bytes);
                self.push_retiring(
                    entry.physical_key,
                    entry.generation,
                    entry.stored_bytes,
                    now_secs,
                    RetireReason::CapacityEvicted,
                );
                self.invalidate_active_tickets_for_key(&key);
                self.ledger_rev += 1;
            }
        }
    }
}
