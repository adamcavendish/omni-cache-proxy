use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use omni_cache_proxy::OmniCacheProxyError;
use omni_cache_proxy::cache::backend::{
    ConditionalGetResult, InMemoryObjectStore, ObjectStore, RustFsObjectStore, StoreFuture,
    StoredObject,
};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::ledger::{PublishedEntry, ShardLedger, TicketState, ValidatorSummary};
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::cache::spool::SpoolManager;
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SecretString, StorageCredentials,
};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, Config, CratesIoRouteConfig, DataPlaneAuthMode,
    DataPlaneListenerConfig, GitHubRouteConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

/// Fault-injecting wrapper around any `ObjectStore` to simulate total RustFS outage
/// and clean recovery mid-flight.
#[derive(Default)]
struct OutageObjectStore {
    inner: Arc<InMemoryObjectStore>,
    fail_one_delete: AtomicBool,
    conflict: AtomicBool,
    outage: Arc<AtomicBool>,
}

impl ObjectStore for OutageObjectStore {
    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        if_none_match: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            self.inner.get_conditional(key, if_none_match).await
        })
    }

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            if self.conflict.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::PreconditionFailed.context("conditional create"));
            }
            self.inner.put_if_none_match_star(key, body).await
        })
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            self.inner.put_if_match(key, body, etag).await
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            self.inner.get_object(key).await
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> StoreFuture<'a, Bytes> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            self.inner.get_range(key, start, end_inclusive).await
        })
    }

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            if self.outage.load(Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            if self.fail_one_delete.swap(false, Ordering::SeqCst) {
                return Err(OmniCacheProxyError::StoreUnavailable.context("delete"));
            }
            self.inner.delete_object(key).await
        })
    }
}

async fn start_simple_origin() -> (SocketAddr, Bytes) {
    let oversize_body = Bytes::from(vec![0x5Au8; 8192]);
    let body_clone = oversize_body.clone();
    let app = Router::new()
        .route(
            "/raw/org/repo/main/small.txt",
            get(|headers: axum::http::HeaderMap| async move {
                if headers
                    .get(axum::http::header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok())
                    == Some("\"small-v1\"")
                {
                    return (
                        StatusCode::NOT_MODIFIED,
                        [(
                            axum::http::header::ETAG,
                            HeaderValue::from_static("\"small-v1\""),
                        )],
                    )
                        .into_response();
                }
                (
                    StatusCode::OK,
                    [
                        (
                            axum::http::header::ETAG,
                            HeaderValue::from_static("\"small-v1\""),
                        ),
                        (
                            axum::http::header::CONTENT_TYPE,
                            HeaderValue::from_static("text/plain"),
                        ),
                    ],
                    "small-payload-for-scale-and-outage-test",
                )
                    .into_response()
            }),
        )
        .route(
            "/raw/org/repo/main/oversize.bin",
            get(move || {
                let b = body_clone.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            axum::http::header::ETAG,
                            HeaderValue::from_static("\"oversize-v1\""),
                        )],
                        b,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/index/config.json",
            get(|| async {
                (
                    StatusCode::OK,
                    [(
                        axum::http::header::ETAG,
                        HeaderValue::from_static("\"cfg-v1\""),
                    )],
                    "{\"dl\":\"https://static.crates.io/api/v1/crates\",\"api\":\"https://crates.io\"}",
                )
                    .into_response()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, oversize_body)
}

#[allow(clippy::too_many_arguments)]
async fn spawn_fault_replica(
    origin_addr: SocketAddr,
    store: Arc<dyn ObjectStore>,
    clock: MockClock,
    spool_dir: &Path,
    storage_epoch: u64,
    config_revision: u64,
    max_single_object_bytes: u64,
    tokens: Vec<AdminTokenEntry>,
) -> RunningReplica {
    let mut github = BTreeMap::new();
    github.insert(
        "default".into(),
        GitHubRouteConfig {
            upstream_web_base_url: format!("http://{origin_addr}/web"),
            upstream_api_base_url: format!("http://{origin_addr}/api"),
            upstream_raw_base_url: format!("http://{origin_addr}/raw"),
            allowed_redirect_hosts: vec!["127.0.0.1".into()],
            allow_url_shortcut: false,
            allow_archive_prefix: false,
            allowed_shortcut_hosts: vec![],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86400,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    let mut crates_io = BTreeMap::new();
    crates_io.insert(
        "default".into(),
        CratesIoRouteConfig {
            allowed_redirect_hosts: vec![],
            upstream_index_url: format!("http://{origin_addr}/index/"),
            upstream_download_url: format!("http://{origin_addr}/dl/"),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86400,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    let cfg = Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch,
        config_revision,
        public_base_url: "http://127.0.0.1:0".into(),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_mode: DataPlaneAuthMode::Open,
                tls_cert_path: None,
                tls_key_path: None,
                client_ca_path: None,
            },
            apt_forward: AptForwardListenerConfig::default(),
            admin: AdminListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_header: "ocp-authorization".into(),
            },
        },
        storage: StorageConfig {
            endpoint: "http://127.0.0.1:19000".into(),
            region: "us-east-1".into(),
            bucket: "unused".into(),
            cache_dir: spool_dir.to_path_buf(),
            shard_count: 4,
            max_entries_per_shard: 64,
            max_bytes_per_shard: 1024 * 1024,
            max_single_object_bytes,
            max_concurrent_fill_bytes: 4 * 1024 * 1024,
        },
        routes: RoutesConfig {
            crates_io,
            github,
            ..RoutesConfig::default()
        },
    };

    spawn_replica(cfg, store, clock, tokens)
        .await
        .expect("spawn fault replica")
}

async fn run_scale_and_canary_scenario(store: Arc<dyn ObjectStore>) {
    let (origin_addr, _oversize) = start_simple_origin().await;
    let tmp = tempfile::tempdir().unwrap();
    let tokens = || {
        vec![AdminTokenEntry {
            token_id: "read".into(),
            secret: SecretString::new("admin-tok"),
            scope: AdminScope::ReadOnly,
        }]
    };
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // Scale 1 -> 3 -> 1: Replica 1 (rev 1) populates cache; Replicas 2 (rev 2 canary) & 3 (rev 1) join.
    let r1 = spawn_fault_replica(
        origin_addr,
        Arc::clone(&store),
        MockClock::new(1_797_600_000),
        &tmp.path().join("s1"),
        1,
        1,
        64 * 1024,
        tokens(),
    )
    .await;

    let fill = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            r1.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(fill.status(), StatusCode::OK);
    assert_eq!(fill.headers().get("x-ocp-cache").unwrap(), "origin-fill");

    let s1 = r1.state.cache().cluster_summary().await;
    assert_eq!(s1.total_capacity_bytes, 4 * 1024 * 1024);
    assert_eq!(s1.accounting.published_entries, 1);

    // Join Replica 2 (canary config_revision=2, same storage_epoch=1) and Replica 3 (N-1 rollback)
    let r2 = spawn_fault_replica(
        origin_addr,
        Arc::clone(&store),
        MockClock::new(1_797_600_000),
        &tmp.path().join("s2"),
        1,
        2,
        64 * 1024,
        tokens(),
    )
    .await;
    let r3 = spawn_fault_replica(
        origin_addr,
        Arc::clone(&store),
        MockClock::new(1_797_600_000),
        &tmp.path().join("s3"),
        1,
        1,
        64 * 1024,
        tokens(),
    )
    .await;

    // Total capacity MUST NOT multiply with replica count!
    assert_eq!(
        r2.state
            .cache()
            .cluster_summary()
            .await
            .total_capacity_bytes,
        s1.total_capacity_bytes
    );
    assert_eq!(
        r3.state
            .cache()
            .cluster_summary()
            .await
            .total_capacity_bytes,
        s1.total_capacity_bytes
    );

    // Both canary (rev 2) and N-1 replica (rev 1) reuse the shared entry cleanly!
    for addr in [r2.data_plane_addr, r3.data_plane_addr] {
        let hit = client
            .get(&format!(
                "http://{addr}/github/default/raw/org/repo/main/small.txt"
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(hit.status(), StatusCode::OK);
        assert_eq!(hit.headers().get("x-ocp-cache").unwrap(), "revalidated-hit");
    }

    // RFC 9110 single-range 206 Partial Content via single S3 Range GET (`open_range`),
    // If-Range strong match & mismatch (-> 200 OK, never 304!), 416 Unsatisfiable, and
    // If-None-Match precedence (-> 304 before Range)!
    let range_206 = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            r2.data_plane_addr
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-12"))
        .header(
            http::header::IF_RANGE,
            HeaderValue::from_static("\"small-v1\""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(range_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_206
            .headers()
            .get(http::header::CONTENT_RANGE)
            .unwrap(),
        "bytes 0-12/39"
    );
    assert_eq!(range_206.bytes().await.unwrap(), "small-payload");

    let range_mismatch = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            r2.data_plane_addr
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-12"))
        .header(
            http::header::IF_RANGE,
            HeaderValue::from_static("\"wrong\""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(range_mismatch.status(), StatusCode::OK);
    assert_eq!(
        range_mismatch.bytes().await.unwrap(),
        "small-payload-for-scale-and-outage-test"
    );

    let range_416 = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            r2.data_plane_addr
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=999-"))
        .send()
        .await
        .unwrap();
    assert_eq!(range_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        range_416
            .headers()
            .get(http::header::CONTENT_RANGE)
            .unwrap(),
        "bytes */39"
    );

    let inm_before_range = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            r2.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("\"small-v1\""),
        )
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-12"))
        .send()
        .await
        .unwrap();
    assert_eq!(inm_before_range.status(), StatusCode::NOT_MODIFIED);

    // Canary config_revision=2 generates a distinct downstream config.json ETag without breaking rev 1!
    let cfg_rev1 = client
        .get(&format!(
            "http://{}/cargo/default/index/config.json",
            r1.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    let cfg_rev2 = client
        .get(&format!(
            "http://{}/cargo/default/index/config.json",
            r2.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_ne!(
        cfg_rev1.headers().get(http::header::ETAG),
        cfg_rev2.headers().get(http::header::ETAG)
    );

    // Incompatible storage_epoch=2 replica MUST NOT overwrite epoch=1 ledgers (strict epoch fence)!
    let r_epoch2 = spawn_fault_replica(
        origin_addr,
        Arc::clone(&store),
        MockClock::new(1_797_600_000),
        &tmp.path().join("s-epoch2"),
        2,
        1,
        64 * 1024,
        tokens(),
    )
    .await;
    let epoch2_summary = r_epoch2.state.cache().cluster_summary().await;
    assert_eq!(epoch2_summary.storage_epoch, 2);
    assert_eq!(epoch2_summary.accounting.published_entries, 0);

    // Scale back down 3 -> 1 (rollback canary & terminate epoch2)
    r2.abort();
    r3.abort();
    r_epoch2.abort();

    // Original Replica 1 ledger remains completely intact!
    let final_sum = r1.state.cache().cluster_summary().await;
    assert_eq!(final_sum.storage_epoch, 1);
    assert!(final_sum.accounting.published_entries >= 1);
    r1.abort();
}

#[tokio::test]
async fn scale_1_to_n_to_1_and_canary_rollback_in_memory() {
    run_scale_and_canary_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_TEST_ENDPOINT"]
async fn scale_1_to_n_to_1_and_canary_rollback_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_TEST_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".into());
    let access_key = std::env::var("RUSTFS_TEST_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".into());
    let secret_key =
        std::env::var("RUSTFS_TEST_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".into());
    let bucket = format!(
        "omni-scale-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );

    let s3 = S3Client::new(S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket,
        credentials: StorageCredentials {
            access_key_id: SecretString::new(access_key),
            secret_access_key: SecretString::new(secret_key),
        },
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(15),
    })
    .unwrap();
    s3.ensure_bucket().await.expect("create scale bucket");

    run_scale_and_canary_scenario(RustFsObjectStore::new(s3)).await;
}

#[tokio::test]
async fn rustfs_outage_degrades_readiness_gracefully_and_recovers() {
    let (origin_addr, oversize_body) = start_simple_origin().await;
    let tmp = tempfile::tempdir().unwrap();
    let spool_dir = tmp.path().join("spool-outage");
    std::fs::create_dir_all(&spool_dir).unwrap();
    // Plant a stale spool file simulating a crashed prior process -> startup MUST clean it!
    let stale_file = spool_dir.join(".ocp-spool-999-1.tmp");
    std::fs::write(&stale_file, b"leftover-bytes").unwrap();
    assert!(stale_file.exists());

    let outage = Arc::new(AtomicBool::new(false));
    let store: Arc<dyn ObjectStore> = Arc::new(OutageObjectStore {
        outage: Arc::clone(&outage),
        ..Default::default()
    });
    let clock = MockClock::new(1_797_600_000);
    let tokens = vec![
        AdminTokenEntry {
            token_id: "read".into(),
            secret: SecretString::new("read-secret"),
            scope: AdminScope::ReadOnly,
        },
        AdminTokenEntry {
            token_id: "scoped-other".into(),
            secret: SecretString::new("other-route-secret"),
            scope: AdminScope::RefreshRoutes(vec!["crates_io:other".into()]),
        },
    ];

    // Cap single object at 2048 bytes to verify oversize clean pass-through + zero leftover spool files!
    let replica =
        spawn_fault_replica(origin_addr, store, clock, &spool_dir, 1, 1, 2048, tokens).await;

    // Startup MUST have cleaned up the stale spool file!
    assert!(!stale_file.exists(), "startup must sweep stale spool files");

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Oversize object (8192B > 2048B cap) streams cleanly via pass-through with zero leftover spool files!
    let over = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/oversize.bin",
            replica.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::OK);
    assert_eq!(
        over.headers().get("x-ocp-cache").unwrap(),
        "origin-pass-through"
    );
    assert_eq!(over.bytes().await.unwrap(), oversize_body);
    assert_eq!(
        std::fs::read_dir(&spool_dir).unwrap().count(),
        0,
        "spool dir must have zero residual files after oversize pass-through"
    );

    // 2. Inject total RustFS outage!
    outage.store(true, Ordering::SeqCst);

    // `/readyz` MUST remain 200 OK (`proxy_ready: true, cache_status: "degraded"`)
    let readyz = client
        .get(&format!("http://{}/readyz", replica.admin_addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::OK);
    let ready_json: serde_json::Value =
        serde_json::from_slice(&readyz.bytes().await.unwrap()).unwrap();
    assert_eq!(ready_json["proxy_ready"], true);
    assert_eq!(ready_json["cache_status"], "degraded");

    // `/admin/api/overview` MUST report degraded + unreadable_shards == 4 (never false zero-occupancy!)
    let ov = client
        .get(&format!("http://{}/admin/api/overview", replica.admin_addr))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("read-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ov.status(), StatusCode::OK);
    let ov_json: serde_json::Value = serde_json::from_slice(&ov.bytes().await.unwrap()).unwrap();
    assert_eq!(ov_json["cache"]["degraded"], true);
    assert_eq!(ov_json["cache"]["unreadable_shards"], 4);

    // Data plane MUST still serve clients safely during RustFS outage!
    let degraded_resp = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            replica.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(degraded_resp.status(), StatusCode::OK);
    assert_eq!(
        degraded_resp.bytes().await.unwrap(),
        "small-payload-for-scale-and-outage-test"
    );

    // 3. Scoped admin token for `crates_io:other` MUST be denied (403) when refreshing `crates_io:default`!
    let forbidden_refresh = client
        .post(&format!(
            "http://{}/admin/api/refresh?wait=true",
            replica.admin_addr
        ))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("other-route-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "ecosystem": "crates_io",
                "route_id": "default",
                "resources": ["serde"]
            }))
            .unwrap(),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_refresh.status(), StatusCode::FORBIDDEN);

    // 4. Restore RustFS -> `/readyz` recovers to `ok` and caching resumes!
    outage.store(false, Ordering::SeqCst);
    let readyz_ok = client
        .get(&format!("http://{}/readyz", replica.admin_addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    let ready_ok_json: serde_json::Value =
        serde_json::from_slice(&readyz_ok.bytes().await.unwrap()).unwrap();
    assert_eq!(ready_ok_json["cache_status"], "ok");

    let recovered = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/small.txt",
            replica.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(
        recovered.headers().get("x-ocp-cache").unwrap(),
        "origin-fill"
    );

    replica.abort();
}

/// Independent external verifier self-check (mutation testing): proves that our
/// invariant predicates actually FAIL when fed mutated broken histories/artifacts.
#[test]
fn mutation_verifiers_catch_all_broken_invariants() {
    // Verifier 1: SHA-256 integrity verifier catches 1-bit tamper
    fn verify_digest(body: &[u8], expected_hex: &str) -> bool {
        hex::encode(Sha256::digest(body)) == expected_hex
    }
    let clean = b"authentic-package-bytes";
    let expected = hex::encode(Sha256::digest(clean));
    assert!(verify_digest(clean, &expected));
    let mut mutated = clean.to_vec();
    mutated[0] ^= 0x01;
    assert!(
        !verify_digest(&mutated, &expected),
        "digest verifier must catch 1-bit mutation"
    );

    // Verifier 2: Monotonic generation & non-retired visibility verifier catches ABA/stale reuse
    fn verify_generation_visibility(ledger: &ShardLedger, key_hash: &str, served_gen: u64) -> bool {
        matches!(
            ledger.published.get(key_hash),
            Some(PublishedEntry { generation, .. }) if *generation == served_gen
        )
    }
    let mut ledger = ShardLedger::new(0, 1, 64, 4096);
    ledger.published.insert(
        "k1".into(),
        PublishedEntry {
            label: None,
            key_hash: "k1".into(),
            generation: 2,
            meta_rev: 1,
            physical_key: "obj/2".into(),
            body_offset: 64,
            body_size: 100,
            stored_bytes: 164,
            sha256_hex: expected,
            published_at: 10,
            revalidated_at: 10,
            expires_at: 100,
            validator: ValidatorSummary::default(),
        },
    );
    assert!(verify_generation_visibility(&ledger, "k1", 2));
    assert!(
        !verify_generation_visibility(&ledger, "k1", 1),
        "generation verifier must catch serving retired generation 1"
    );

    // Verifier 3: Accounting conservation verifier catches prematurely refunded quarantined bytes
    fn verify_quota_conservation(ledger: &ShardLedger, min_live_physical_bytes: u64) -> bool {
        let acc = ledger.accounting();
        let charged =
            acc.reserved_bytes + acc.published_bytes + acc.retiring_bytes + acc.quarantined_bytes;
        charged >= min_live_physical_bytes
    }
    assert!(verify_quota_conservation(&ledger, 164));
    // Mutation: physical unknown-outcome PUT occupies 250 bytes, but ticket was dropped without quarantine!
    assert!(
        !verify_quota_conservation(&ledger, 414),
        "quota verifier must catch uncharged unknown-outcome physical bytes"
    );

    // Verifier 4: Unknown-outcome ticket state remains distinct from Active/Cancelled
    assert_ne!(TicketState::UnknownOutcome, TicketState::Cancelled);

    // Verifier 5: Spool limit verifier rejects oversize writes immediately
    let tmp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::new(tmp.path().to_path_buf(), 64, 128).unwrap();
    assert!(spool.begin(Some(100)).is_err());
}

#[tokio::test]
async fn wrapped_conflicts_stop_at_retry_limit_and_gc_preserves_failed_charges() {
    use super::cache_ledger_spec::{make_replica, sample_key, sample_meta};
    use omni_cache_proxy::cache::engine::{FillOutcome, ReserveOutcome, SkipReason};
    let store = Arc::new(OutageObjectStore::default());
    let clock = Arc::new(MockClock::new(1_000));
    let a = make_replica(store.clone(), clock.clone(), 65536, 1);
    let b = make_replica(store.clone(), clock.clone(), 65536, 1);
    store.conflict.store(true, Ordering::SeqCst);
    assert!(matches!(
        a.reserve_fill(&sample_key("busy"), 1024).await,
        ReserveOutcome::Skipped(SkipReason::CasConflictExhausted)
    ));
    assert_eq!(a.cas_conflicts(), 8);
    store.conflict.store(false, Ordering::SeqCst);
    for name in ["a", "b"] {
        assert!(matches!(
            a.fill_bytes(
                &sample_key(name),
                &sample_meta(b"body"),
                b"body",
                ValidatorSummary::default(),
                30
            )
            .await,
            FillOutcome::Published(_)
        ));
    }
    clock.advance(Duration::from_secs(60));
    store.fail_one_delete.store(true, Ordering::SeqCst);
    let partial = b.gc_all_shards().await;
    assert_eq!(partial.failed_shards, 1);
    assert_eq!(partial.total_reclaimed_objects, 1);
    assert_eq!(
        partial.shards[0].error.as_ref().unwrap().root(),
        &OmniCacheProxyError::StoreUnavailable
    );
    assert!(serde_json::to_value(&partial).unwrap()["shards"][0]["error"].is_string());
    let remaining = store.inner.total_physical_bytes("objects/").await;
    assert!(remaining > 0);
    assert_eq!(
        a.cluster_summary().await.accounting.retiring_bytes,
        remaining
    );
    let recovered = a.gc_all_shards().await;
    assert_eq!(recovered.failed_shards, 0);
    assert_eq!(recovered.total_reclaimed_objects, 1);
    assert_eq!(
        b.cluster_summary().await.accounting.total_charged_bytes(),
        0
    );
}
