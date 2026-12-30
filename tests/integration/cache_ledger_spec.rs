use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use omni_cache_proxy::OmniCacheProxyError;
use omni_cache_proxy::cache::CacheKey;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::engine::{
    FillOutcome, ReserveOutcome, ReviseOutcome, SharedCache, SharedCacheConfig, SkipReason,
};
use omni_cache_proxy::cache::ledger::{
    ObjectEnvelopeMeta, ValidatorSummary, encode_object_envelope,
};
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{SecretString, StorageCredentials};

pub(super) fn sample_key(resource: &str) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "crates_io".into(),
        route_id: "default".into(),
        surface: "crate_archive".into(),
        share_scope: "public".into(),
        resource_id: resource.into(),
        representation: "raw".into(),
    }
}

pub(super) fn sample_meta(body: &[u8]) -> ObjectEnvelopeMeta {
    ObjectEnvelopeMeta {
        status_code: 200,
        headers: vec![("content-type".into(), "application/octet-stream".into())],
        sha256_hex: hex::encode(Sha256::digest(body)),
        content_length: body.len() as u64,
        config_revision: 1,
    }
}

pub(super) fn make_replica(
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    max_bytes_per_shard: u64,
    storage_epoch: u64,
) -> SharedCache {
    SharedCache::new(
        SharedCacheConfig {
            storage_epoch,
            shard_count: 1,
            max_entries_per_shard: 64,
            max_bytes_per_shard,
            max_single_object_bytes: 64 * 1024 * 1024,
            ticket_lease_secs: 30,
            clock_skew_margin_secs: 0,
        },
        store,
        clock,
    )
}

#[tokio::test]
async fn spec_prevents_absent_aba_and_deduplicates_active_tickets() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1_000));
    let replica_a = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let replica_b = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let key = sample_key("serde/1.0.228");

    // 1. Replica A reserves ticket while key is Absent.
    let ticket_a = match replica_a.reserve_fill(&key, 1024).await {
        ReserveOutcome::Reserved(t) => t,
        other => panic!("expected Reserved, got {other:?}"),
    };

    // 2. While A's ticket is active & unexpired, Replica B deduplicates and skips duplicate fill.
    assert!(matches!(
        replica_b.reserve_fill(&key, 1024).await,
        ReserveOutcome::Skipped(SkipReason::ActiveTicketExists)
    ));

    // 3. A stalls past its lease; Replica B publishes v2, then v2 is explicitly retired -> key is Absent again!
    clock.advance(Duration::from_secs(31));
    let body_v2 = b"version-2-payload";
    let entry_v2 = match replica_b
        .fill_bytes(
            &key,
            &sample_meta(body_v2),
            body_v2,
            ValidatorSummary {
                etag: Some("\"v2\"".into()),
                ..Default::default()
            },
            300,
        )
        .await
    {
        FillOutcome::Published(e) => e,
        other => panic!("expected Published v2, got {other:?}"),
    };
    assert!(matches!(
        replica_b.retire_generation(&key, entry_v2.generation).await,
        ReviseOutcome::Applied(())
    ));
    assert!(matches!(replica_b.lookup(&key).await, Ok(None)));

    // 4. Stalled Replica A wakes up and attempts to publish v1 using its old ticket -> MUST BE REJECTED!
    let body_v1 = b"stale-version-1";
    let commit_a = replica_a
        .commit_fill(
            &key,
            &ticket_a,
            &sample_meta(body_v1),
            body_v1,
            ValidatorSummary::default(),
            300,
        )
        .await;
    assert!(
        matches!(commit_a, FillOutcome::Skipped(SkipReason::Superseded)),
        "stale ticket must not publish after Absent ABA, got {commit_a:?}"
    );
    assert!(matches!(replica_b.lookup(&key).await, Ok(None)));

    // GC cleans up retired v2 and A's superseded upload cleanly.
    let cleaned = replica_b.gc_shard(0).await;
    assert!(cleaned.error.is_none());
    assert!(cleaned.reclaimed_objects >= 1);
    assert_eq!(store.physical_object_count("objects/").await, 0);
}

#[tokio::test]
async fn spec_unknown_outcome_put_quarantines_quota_and_blocks_over_allocation() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(2_000));

    let body = vec![b'x'; 512];
    let meta = sample_meta(&body);
    let (encoded, _) = encode_object_envelope(&meta, &body);
    let single_slot_quota = encoded.len() as u64 + 16; // Fits strictly ONE object!

    let replica_a = make_replica(store.clone(), clock.clone(), single_slot_quota, 1);
    let replica_b = make_replica(store.clone(), clock.clone(), single_slot_quota, 1);

    let k1 = sample_key("slot/one");
    let k2 = sample_key("slot/two");

    let ticket = match replica_a.reserve_fill(&k1, encoded.len() as u64).await {
        ReserveOutcome::Reserved(t) => t,
        other => panic!("expected Reserved, got {other:?}"),
    };

    // Inject lost reply AFTER physical PUT commits inside store!
    store.inject_lost_reply_once(&ticket.physical_key).await;

    let res = replica_a
        .commit_fill(&k1, &ticket, &meta, &body, ValidatorSummary::default(), 600)
        .await;
    assert!(
        matches!(res, FillOutcome::Unavailable(e) if matches!(e.root(),OmniCacheProxyError::WriteOutcomeUnknown{..}))
    );

    // Physical object landed, key is NOT readable, and quota MUST remain quarantined!
    assert_eq!(store.physical_object_count("objects/").await, 1);
    assert!(matches!(replica_b.lookup(&k1).await, Ok(None)));

    // GC MUST NOT free quarantined quota automatically!
    clock.advance(Duration::from_secs(60));
    assert!(replica_b.gc_shard(0).await.error.is_none());
    let summary = replica_b.cluster_summary().await;
    assert_eq!(summary.accounting.quarantined_tickets, 1);
    assert_eq!(summary.accounting.quarantined_bytes, encoded.len() as u64);

    // Replica B cannot over-allocate a second object while k1's unknown PUT holds the budget!
    let res_b = replica_b
        .fill_bytes(&k2, &meta, &body, ValidatorSummary::default(), 600)
        .await;
    assert!(
        matches!(res_b, FillOutcome::Skipped(SkipReason::QuotaExceeded)),
        "must not over-allocate past quarantined PUT, got {res_b:?}"
    );
    assert!(
        store.total_physical_bytes("objects/").await <= single_slot_quota,
        "physical bytes must never exceed shard quota"
    );
}

#[tokio::test]
async fn spec_304_revise_never_extends_ttl_and_stale_operations_return_superseded() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(5_000));
    let replica_a = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let replica_b = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let key = sample_key("index/serde");

    let v1_bytes = b"{\"name\":\"serde\",\"vers\":\"1.0.0\"}\n";
    let e1 = match replica_a
        .fill_bytes(
            &key,
            &sample_meta(v1_bytes),
            v1_bytes,
            ValidatorSummary {
                etag: Some("\"e1\"".into()),
                ..Default::default()
            },
            100,
        )
        .await
    {
        FillOutcome::Published(e) => e,
        other => panic!("expected Published, got {other:?}"),
    };
    assert_eq!(e1.expires_at, 5_100);

    // 304 revalidation at t=5030 updates revalidated_at + meta_rev, NEVER extends expires_at.
    clock.advance(Duration::from_secs(30));
    let e1_rev2 = match replica_b
        .revise_revalidated(
            &key,
            &e1,
            ValidatorSummary {
                etag: Some("\"e1\"".into()),
                upstream_max_age_secs: Some(60),
                ..Default::default()
            },
        )
        .await
    {
        ReviseOutcome::Applied(e) => e,
        other => panic!("expected Applied, got {other:?}"),
    };
    assert_eq!(e1_rev2.meta_rev, 2);
    assert_eq!(e1_rev2.revalidated_at, 5_030);
    assert_eq!(
        e1_rev2.expires_at, 5_100,
        "304 must never extend retention TTL"
    );

    // Stale 304 referencing meta_rev=1 must return Superseded.
    assert!(matches!(
        replica_a
            .revise_revalidated(&key, &e1, ValidatorSummary::default())
            .await,
        ReviseOutcome::Superseded
    ));

    // Replace with v2; late retire for e1.generation must NOT delete v2!
    let v2_bytes = b"{\"name\":\"serde\",\"vers\":\"1.0.1\"}\n";
    let e2 = match replica_b
        .fill_bytes(
            &key,
            &sample_meta(v2_bytes),
            v2_bytes,
            ValidatorSummary {
                etag: Some("\"e2\"".into()),
                ..Default::default()
            },
            200,
        )
        .await
    {
        FillOutcome::Published(e) => e,
        other => panic!("expected Published v2, got {other:?}"),
    };
    assert!(matches!(
        replica_a.retire_generation(&key, e1.generation).await,
        ReviseOutcome::Superseded
    ));
    let looked = match replica_a.lookup(&key).await {
        Ok(Some(e)) => e,
        other => panic!("v2 must remain readable, got {other:?}"),
    };
    assert_eq!(looked.generation, e2.generation);
}

#[tokio::test]
async fn spec_ttl_and_capacity_evict_independently_and_reclaim_physical_objects() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(10_000));
    let body = vec![b'a'; 1024];
    let meta = sample_meta(&body);
    let (encoded, _) = encode_object_envelope(&meta, &body);
    // Budget fits strictly 2 objects.
    let quota = (encoded.len() as u64) * 2 + 32;

    let replica_a = make_replica(store.clone(), clock.clone(), quota, 1);
    let replica_b = make_replica(store.clone(), clock.clone(), quota, 1);

    let k1 = sample_key("pkg/1");
    let k2 = sample_key("pkg/2");
    let k3 = sample_key("pkg/3");

    // Fill k1 (short TTL 50s) and k2 (long TTL 500s).
    assert!(matches!(
        replica_a
            .fill_bytes(&k1, &meta, &body, ValidatorSummary::default(), 50)
            .await,
        FillOutcome::Published(_)
    ));
    clock.advance(Duration::from_secs(10));
    assert!(matches!(
        replica_b
            .fill_bytes(&k2, &meta, &body, ValidatorSummary::default(), 500)
            .await,
        FillOutcome::Published(_)
    ));

    // Advance past k1 TTL (t=10060): k1 exits readable set immediately on Replica B!
    clock.advance(Duration::from_secs(50));
    assert!(matches!(replica_b.lookup(&k1).await, Ok(None)));
    assert!(matches!(replica_b.lookup(&k2).await, Ok(Some(_))));

    // Fill k3: triggers TTL eviction + physical GC of k1 and succeeds within quota.
    assert!(matches!(
        replica_a
            .fill_bytes(&k3, &meta, &body, ValidatorSummary::default(), 500)
            .await,
        FillOutcome::Published(_)
    ));
    assert!(matches!(replica_b.lookup(&k3).await, Ok(Some(_))));

    // Now BOTH k2 and k3 are UNEXPIRED; fill k4 -> must capacity-evict oldest unexpired (k2)!
    let k4 = sample_key("pkg/4");
    clock.advance(Duration::from_secs(10));
    assert!(matches!(
        replica_b
            .fill_bytes(&k4, &meta, &body, ValidatorSummary::default(), 500)
            .await,
        FillOutcome::Published(_)
    ));
    assert!(
        matches!(replica_a.lookup(&k2).await, Ok(None)),
        "capacity eviction must evict oldest unexpired entry k2"
    );
    assert!(matches!(replica_a.lookup(&k3).await, Ok(Some(_))));
    assert!(matches!(replica_a.lookup(&k4).await, Ok(Some(_))));

    let summary = replica_a.cluster_summary().await;
    assert!(summary.accounting.total_charged_bytes() <= quota);
    assert_eq!(store.physical_object_count("objects/").await, 2);
}

#[tokio::test]
async fn spec_corrupt_or_short_reads_are_failures_but_a_missing_object_is_a_miss() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1_000));
    let writer = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let reader = make_replica(store.clone(), clock, 64 * 1024, 1);
    let key = sample_key("read/verified");
    let body = b"artifact";
    let FillOutcome::Published(entry) = writer
        .fill_bytes(
            &key,
            &sample_meta(body),
            body,
            ValidatorSummary::default(),
            300,
        )
        .await
    else {
        panic!("fixture must publish")
    };
    let physical = &entry.physical_key;
    let stored = store.get_object(physical).await.unwrap();
    let mut damaged = stored.bytes.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    let etag = store
        .put_if_match(physical, damaged.into(), &stored.etag)
        .await
        .unwrap();
    assert!(matches!(
        reader.open_full(&key, &entry).await,
        Err(OmniCacheProxyError::Integrity(_))
    ));

    let short = stored.bytes.slice(..stored.bytes.len() - 1);
    store.put_if_match(physical, short, &etag).await.unwrap();
    assert!(matches!(
        reader.open_full(&key, &entry).await,
        Err(OmniCacheProxyError::LengthMismatch {
            expected: 8,
            actual: 7,
            ..
        })
    ));
    assert!(matches!(
        reader.open_range(&key, &entry, 2, 7).await,
        Err(OmniCacheProxyError::LengthMismatch {
            expected: 6,
            actual: 5,
            ..
        })
    ));
    assert_eq!(
        reader.open_range(&key, &entry, 0, u64::MAX).await,
        Err(OmniCacheProxyError::InvalidRange)
    );

    store.delete_object(physical).await.unwrap();
    assert!(matches!(reader.open_full(&key, &entry).await, Ok(None)));
    assert_eq!(reader.open_range(&key, &entry, 2, 7).await, Ok(None));
}

#[tokio::test]
async fn spec_epoch_mismatch_corrupt_ledger_range_and_lookup_coalescing() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(20_000));
    let replica_v1 = make_replica(store.clone(), clock.clone(), 64 * 1024, 1);
    let replica_v2 = make_replica(store.clone(), clock.clone(), 64 * 1024, 2);

    let key = sample_key("range/test");
    let body = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let entry = match replica_v1
        .fill_bytes(
            &key,
            &sample_meta(body),
            body,
            ValidatorSummary::default(),
            300,
        )
        .await
    {
        FillOutcome::Published(e) => e,
        other => panic!("expected Published, got {other:?}"),
    };

    // Range read returns exact byte slice in one request.
    let slice = replica_v1
        .open_range(&key, &entry, 10, 15)
        .await
        .unwrap()
        .expect("range must hit");
    assert_eq!(slice.as_ref(), b"abcdef");

    // Full read verifies SHA-256 and returns exact body.
    match replica_v1.open_full(&key, &entry).await {
        Ok(Some(opened)) => assert_eq!(opened.body.as_ref(), body),
        other => panic!("expected a verified object, got {other:?}"),
    }

    // Incompatible storage_epoch refuses to read or overwrite as empty.
    assert!(matches!(
        replica_v2.lookup(&key).await,
        Err(OmniCacheProxyError::StorageEpochMismatch {
            ledger: 1,
            local: 2
        })
    ));
    assert!(matches!(
        replica_v2
            .fill_bytes(
                &key,
                &sample_meta(body),
                body,
                ValidatorSummary::default(),
                300
            )
            .await,
        FillOutcome::Unavailable(OmniCacheProxyError::StorageEpochMismatch {
            ledger: 1,
            local: 2
        })
    ));

    // Corrupt shard ledger reports degraded + unreadable_shards=1 (never zero occupancy!).
    let bad_store = InMemoryObjectStore::new();
    bad_store
        .put_if_none_match_star(&SharedCache::shard_key(0), Bytes::from_static(b"{not-json"))
        .await
        .unwrap();
    let corrupt_replica = make_replica(bad_store, clock.clone(), 64 * 1024, 1);
    assert!(matches!(
        corrupt_replica.reserve_fill(&key, 512).await,
        ReserveOutcome::Unavailable(OmniCacheProxyError::CorruptLedger { shard_id: 0 })
    ));
    let summary = corrupt_replica.cluster_summary().await;
    assert!(summary.degraded);
    assert_eq!(summary.unreadable_shards, 1);
    assert_eq!(summary.readable_shards, 0);
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn spec_rustfs_two_replica_single_shard_lifecycle() {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bucket = format!("omni-cache-spec-{nanos}");

    let make_client = || {
        S3Client::new(S3Config {
            endpoint: endpoint.clone(),
            region: "us-east-1".into(),
            bucket: bucket.clone(),
            credentials: StorageCredentials {
                access_key_id: SecretString::new(access_key.clone()),
                secret_access_key: SecretString::new(secret_key.clone()),
            },
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
        })
        .unwrap()
    };

    let client_a = make_client();
    let client_b = make_client();
    client_a.ensure_bucket().await.unwrap();

    let clock = Arc::new(MockClock::new(100_000));
    let body = vec![b'r'; 2048];
    let meta = sample_meta(&body);
    let (encoded, _) = encode_object_envelope(&meta, &body);
    let quota = (encoded.len() as u64) * 2 + 64;

    let replica_a = make_replica(RustFsObjectStore::new(client_a), clock.clone(), quota, 1);
    let replica_b = make_replica(RustFsObjectStore::new(client_b), clock.clone(), quota, 1);

    let k1 = sample_key("rustfs/pkg-1");
    let k2 = sample_key("rustfs/pkg-2");
    let k3 = sample_key("rustfs/pkg-3");

    // 1. Replica A fills k1; Replica B reads k1 & Range without any local disk state.
    let e1 = match replica_a
        .fill_bytes(&k1, &meta, &body, ValidatorSummary::default(), 100)
        .await
    {
        FillOutcome::Published(e) => e,
        other => panic!("RustFS fill k1 failed: {other:?}"),
    };
    let hit_b = match replica_b.lookup(&k1).await {
        Ok(Some(e)) => e,
        other => panic!("Replica B lookup k1 failed: {other:?}"),
    };
    assert_eq!(hit_b.generation, e1.generation);
    match replica_b.open_full(&k1, &hit_b).await {
        Ok(Some(opened)) => assert_eq!(opened.body.len(), body.len()),
        other => panic!("Replica B open_full k1 failed: {other:?}"),
    }
    let slice = replica_b
        .open_range(&k1, &hit_b, 100, 199)
        .await
        .unwrap()
        .expect("RustFS range hit");
    assert_eq!(slice.len(), 100);

    // 2. Fill k2, advance clock, fill k3 -> forces capacity eviction + physical DELETE on RustFS!
    clock.advance(Duration::from_secs(10));
    assert!(matches!(
        replica_b
            .fill_bytes(&k2, &meta, &body, ValidatorSummary::default(), 500)
            .await,
        FillOutcome::Published(_)
    ));
    clock.advance(Duration::from_secs(10));
    assert!(matches!(
        replica_a
            .fill_bytes(&k3, &meta, &body, ValidatorSummary::default(), 500)
            .await,
        FillOutcome::Published(_)
    ));

    // k1 must be evicted on Replica B, k2 & k3 remain readable, total charged <= quota!
    assert!(matches!(replica_b.lookup(&k1).await, Ok(None)));
    assert!(matches!(replica_b.lookup(&k2).await, Ok(Some(_))));
    assert!(matches!(replica_b.lookup(&k3).await, Ok(Some(_))));
    let summary = replica_b.cluster_summary().await;
    assert!(!summary.degraded);
    assert!(summary.accounting.total_charged_bytes() <= quota);
    println!("[RustFS dual-replica summary] {summary:?}");
}

#[tokio::test]
async fn inventory_is_shared_paged_filtered_and_ttl_bound() {
    use omni_cache_proxy::cache::engine::inventory::Search;
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1000));
    let a = make_replica(store.clone(), clock.clone(), 65536, 1);
    let b = make_replica(store.clone(), clock.clone(), 65536, 1);
    let body = br#"{"vers":"1.0","url":"sensitive"}"#;
    let mut key = sample_key("se/rd/serde");
    key.surface = "sparse_index".into();
    let FillOutcome::Published(entry) = a
        .fill_bytes(
            &key,
            &sample_meta(body),
            body,
            ValidatorSummary::default(),
            120,
        )
        .await
    else {
        panic!()
    };
    for i in 0..50 {
        let k = sample_key(&format!("tiny/1.0.{i}"));
        assert!(matches!(
            a.fill_bytes(
                &k,
                &sample_meta(body),
                body,
                ValidatorSummary::default(),
                60
            )
            .await,
            FillOutcome::Published(_)
        ));
    }
    let page = serde_json::to_value(b.inventory(Search::default()).await.unwrap()).unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 50);
    let next = serde_json::to_value(
        b.inventory(Search {
            cursor: Some(page["next"].as_str().unwrap().into()),
            ..Default::default()
        })
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(next["items"].as_array().unwrap().len(), 1);
    assert_eq!(next["items"][0]["label"]["resource"], "se/rd/serde");
    assert!(!next.to_string().contains("physical_key"));
    assert_eq!(
        b.index_versions(0, entry.generation)
            .await
            .unwrap()
            .unwrap(),
        ["1.0"]
    );
    let filtered = serde_json::to_value(
        b.inventory(Search {
            q: "Serde".into(),
            ..Default::default()
        })
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(filtered, next);
    clock.advance(Duration::from_secs(120));
    assert!(
        b.index_versions(0, entry.generation)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(b.inventory(Search::default()).await.unwrap()).unwrap()["items"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn lost_publication_reply_does_not_delete_the_winning_generation() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1_000));
    let a = make_replica(store.clone(), clock.clone(), 65536, 1);
    let b = make_replica(store.clone(), clock, 65536, 1);
    let key = sample_key("publication");
    let body = b"published";
    let ReserveOutcome::Reserved(ticket) = a.reserve_fill(&key, 1024).await else {
        panic!("reservation failed")
    };
    store
        .inject_lost_reply_once(SharedCache::shard_key(0))
        .await;
    let result = a
        .commit_fill(
            &key,
            &ticket,
            &sample_meta(body),
            body,
            ValidatorSummary::default(),
            300,
        )
        .await;
    assert!(
        matches!(result,FillOutcome::Unavailable(e) if matches!(e.root(),OmniCacheProxyError::WriteOutcomeUnknown{..}))
    );
    assert_eq!(b.gc_all_shards().await.total_reclaimed_objects, 0);
    let physical = store.total_physical_bytes("objects/").await;
    assert!(physical > 0);
    for replica in [&a, &b] {
        let Ok(Some(entry)) = replica.lookup(&key).await else {
            panic!("lost publication")
        };
        assert_eq!(entry.generation, ticket.generation);
        assert!(
            matches!(replica.open_full(&key, &entry).await, Ok(Some(object)) if object.body.as_ref() == body)
        );
        let accounting = replica.cluster_summary().await.accounting;
        assert_eq!(accounting.total_charged_bytes(), physical);
        assert_eq!(accounting.published_bytes, physical);
    }
}

#[tokio::test]
async fn immutable_collision_preserves_the_existing_object_and_quota() {
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1_000));
    let a = make_replica(store.clone(), clock.clone(), 65536, 1);
    let b = make_replica(store.clone(), clock, 65536, 1);
    let key = sample_key("collision");
    let ReserveOutcome::Reserved(ticket) = a.reserve_fill(&key, 1024).await else {
        panic!("reservation failed")
    };
    let existing = Bytes::from_static(b"existing");
    store
        .put_if_none_match_star(&ticket.physical_key, existing.clone())
        .await
        .unwrap();
    let result = a
        .commit_fill(
            &key,
            &ticket,
            &sample_meta(b"new"),
            b"new",
            ValidatorSummary::default(),
            300,
        )
        .await;
    assert!(
        matches!(result,FillOutcome::Unavailable(e) if matches!(e.root(),OmniCacheProxyError::PreconditionFailed))
    );
    assert_eq!(b.gc_all_shards().await.total_reclaimed_objects, 0);
    assert_eq!(
        store.get_object(&ticket.physical_key).await.unwrap().bytes,
        existing
    );
    for replica in [&a, &b] {
        assert!(matches!(replica.lookup(&key).await, Ok(None)));
        assert_eq!(
            replica.cluster_summary().await.accounting.quarantined_bytes,
            1024
        );
    }
}
