use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use flate2::Compression;
use flate2::write::GzEncoder;
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::types::Password;
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::{
    RefreshJobRecord, RefreshJobStatus, ResourceRefreshOutcome,
};
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SecretString, StorageCredentials,
};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, AptRouteConfig, Config, CratesIoRouteConfig,
    DataPlaneAuthMode, DataPlaneListenerConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

fn generate_signing_key() -> (SignedSecretKey, String) {
    let mut rng = StdRng::seed_from_u64(77);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("CI Concurrency APT <ci@example.test>".into());
    let sk = params.build().unwrap().generate(&mut rng).unwrap();
    let pub_armored = sk
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    (sk, pub_armored)
}

fn clearsign(key: &SignedSecretKey, body: &str) -> Bytes {
    let mut rng = StdRng::seed_from_u64(88);
    let msg =
        CleartextSignedMessage::sign(&mut rng, body, &key.primary_key, &Password::empty()).unwrap();
    Bytes::from(msg.to_armored_string(ArmorOptions::default()).unwrap())
}

#[derive(Clone)]
struct MockCiOrigin {
    addr: SocketAddr,
    cargo_index_state: Arc<RwLock<(String, Bytes)>>,
    crate_bytes: Bytes,
    apt_inrelease_state: Arc<RwLock<(String, Bytes)>>,
    packages_gz: Bytes,
    packages_sha256: String,
    deb_bytes: Bytes,
    cargo_index_hits: Arc<AtomicUsize>,
    cargo_crate_hits: Arc<AtomicUsize>,
    apt_inrelease_hits: Arc<AtomicUsize>,
    apt_by_hash_hits: Arc<AtomicUsize>,
    apt_deb_hits: Arc<AtomicUsize>,
}

impl MockCiOrigin {
    async fn start(signing_key: &SignedSecretKey) -> Self {
        let crate_bytes = Bytes::from([0x11, 0x22, 0x33, 0x44].repeat(512));
        let crate_cksum = hex::encode(Sha256::digest(&crate_bytes));
        let cargo_v1 = Bytes::from(format!(
            "{{\"name\":\"serde\",\"vers\":\"1.0.200\",\"deps\":[],\"cksum\":\"{crate_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        ));

        let deb_bytes = Bytes::from([0xAA, 0xBB, 0xCC, 0xDD].repeat(512));
        let deb_sha = hex::encode(Sha256::digest(&deb_bytes));
        let pkg_text = format!(
            "Package: hello\nVersion: 2.10-3\nArchitecture: amd64\nFilename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSize: {}\nSHA256: {deb_sha}\n\n",
            deb_bytes.len()
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(pkg_text.as_bytes()).unwrap();
        let packages_gz = Bytes::from(gz.finish().unwrap());
        let packages_sha256 = hex::encode(Sha256::digest(&packages_gz));

        let release_v1 = format!(
            "Origin: Debian\nSuite: bookworm\nDate: Fri, 18 Dec 2026 12:00:00 UTC\nValid-Until: Fri, 25 Dec 2026 12:00:00 UTC\nAcquire-By-Hash: yes\nSHA256:\n {packages_sha256} {} main/binary-amd64/Packages.gz\n",
            packages_gz.len()
        );
        let inrelease_v1 = clearsign(signing_key, &release_v1);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            cargo_index_state: Arc::new(RwLock::new(("\"cargo-v1\"".into(), cargo_v1))),
            crate_bytes,
            apt_inrelease_state: Arc::new(RwLock::new(("\"apt-v1\"".into(), inrelease_v1))),
            packages_gz,
            packages_sha256,
            deb_bytes,
            cargo_index_hits: Arc::new(AtomicUsize::new(0)),
            cargo_crate_hits: Arc::new(AtomicUsize::new(0)),
            apt_inrelease_hits: Arc::new(AtomicUsize::new(0)),
            apt_by_hash_hits: Arc::new(AtomicUsize::new(0)),
            apt_deb_hits: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/index/se/rd/serde", get(origin_cargo_index))
            .route(
                "/dl/serde/1.0.200/download",
                get(|State(st): State<MockCiOrigin>| async move {
                    st.cargo_crate_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, st.crate_bytes.clone()).into_response()
                }),
            )
            .route(
                "/debian/dists/bookworm/InRelease",
                get(origin_apt_inrelease),
            )
            .route(
                "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{digest}",
                get(|State(st): State<MockCiOrigin>| async move {
                    st.apt_by_hash_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, st.packages_gz.clone()).into_response()
                }),
            )
            .route(
                "/debian/pool/main/h/hello/hello_2.10-3_amd64.deb",
                get(|State(st): State<MockCiOrigin>| async move {
                    st.apt_deb_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, st.deb_bytes.clone()).into_response()
                }),
            )
            .with_state(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }
}

async fn origin_cargo_index(State(st): State<MockCiOrigin>, headers: HeaderMap) -> Response {
    // Artificial 40ms origin latency so concurrent workers genuinely overlap in-flight!
    tokio::time::sleep(Duration::from_millis(40)).await;
    st.cargo_index_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.cargo_index_state.read().await.clone();
    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(
                axum::http::header::ETAG,
                HeaderValue::from_str(&etag).unwrap(),
            )],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (
                axum::http::header::ETAG,
                HeaderValue::from_str(&etag).unwrap(),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn origin_apt_inrelease(State(st): State<MockCiOrigin>, headers: HeaderMap) -> Response {
    tokio::time::sleep(Duration::from_millis(40)).await;
    st.apt_inrelease_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.apt_inrelease_state.read().await.clone();
    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(
                axum::http::header::ETAG,
                HeaderValue::from_str(&etag).unwrap(),
            )],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (
                axum::http::header::ETAG,
                HeaderValue::from_str(&etag).unwrap(),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn spawn_ci_replica(
    origin_addr: SocketAddr,
    keyring_path: &Path,
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    spool_dir: &Path,
) -> RunningReplica {
    let mut crates_io = BTreeMap::new();
    crates_io.insert(
        "default".into(),
        CratesIoRouteConfig {
            allowed_redirect_hosts: vec![],
            upstream_index_url: format!("http://{origin_addr}/index/"),
            upstream_download_url: format!("http://{origin_addr}/dl"),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86400,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    let mut apt = BTreeMap::new();
    apt.insert(
        "debian".into(),
        AptRouteConfig {
            upstream_base_url: format!("http://{origin_addr}/debian/"),
            keyring_path: keyring_path.to_path_buf(),
            is_security_source: false,
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86400,
            max_packages_decompressed_bytes: 1024 * 1024,
            max_packages_entries: 10_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    let cfg = Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch: 1,
        config_revision: 1,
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
            max_entries_per_shard: 256,
            max_bytes_per_shard: 16 * 1024 * 1024,
            max_single_object_bytes: 4 * 1024 * 1024,
            max_concurrent_fill_bytes: 16 * 1024 * 1024,
        },
        routes: RoutesConfig {
            crates_io,
            apt,
            ..RoutesConfig::default()
        },
    };

    let tokens = vec![AdminTokenEntry {
        token_id: "ci-runner".into(),
        secret: SecretString::new("ci-refresh-secret"),
        scope: AdminScope::RefreshRoutes(vec!["*".into()]),
    }];

    spawn_replica(cfg, store, clock, tokens)
        .await
        .expect("spawn CI replica")
}

async fn run_ci_concurrency_scenario(store: Arc<dyn ObjectStore>) {
    let (signing_key, pub_armored) = generate_signing_key();
    let origin = MockCiOrigin::start(&signing_key).await;
    let tmp = tempfile::tempdir().unwrap();
    let keyring_path = tmp.path().join("ci-debian.asc");
    std::fs::write(&keyring_path, &pub_armored).unwrap();

    let clock = Arc::new(MockClock::new(1_797_600_000));
    let replica_a = spawn_ci_replica(
        origin.addr,
        &keyring_path,
        Arc::clone(&store),
        Arc::clone(&clock),
        &tmp.path().join("spool-a"),
    )
    .await;
    let replica_b = spawn_ci_replica(
        origin.addr,
        &keyring_path,
        Arc::clone(&store),
        Arc::clone(&clock),
        &tmp.path().join("spool-b"),
    )
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(15)).unwrap();

    // Step 1: Warm Replica A with Cargo index + .crate and APT InRelease + by-hash + .deb.
    let c_idx = client
        .get(&format!(
            "http://{}/cargo/default/index/se/rd/serde",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(c_idx.status(), StatusCode::OK);
    let c_pkg = client
        .get(&format!(
            "http://{}/cargo/default/crates/serde/1.0.200/download",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(c_pkg.status(), StatusCode::OK);
    assert_eq!(c_pkg.bytes().await.unwrap(), origin.crate_bytes);

    let a_inrel = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/InRelease",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(a_inrel.status(), StatusCode::OK);
    let a_byhash = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            replica_a.data_plane_addr, origin.packages_sha256
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(a_byhash.status(), StatusCode::OK);
    let a_deb = client
        .get(&format!(
            "http://{}/apt/debian/pool/main/h/hello/hello_2.10-3_amd64.deb",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(a_deb.status(), StatusCode::OK);
    assert_eq!(a_deb.bytes().await.unwrap(), origin.deb_bytes);

    assert_eq!(origin.cargo_index_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.cargo_crate_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.apt_inrelease_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.apt_by_hash_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.apt_deb_hits.load(Ordering::SeqCst), 1);

    // Step 2: 16 concurrent CI workers fan out across Replica A & Replica B INSIDE the 60s window!
    // Expect ZERO origin requests across Cargo index, .crate, APT InRelease, by-hash, and .deb!
    let mut handles = Vec::new();
    for worker in 0..16usize {
        let addr = if worker % 2 == 0 {
            replica_a.data_plane_addr
        } else {
            replica_b.data_plane_addr
        };
        let cli =
            build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(15)).unwrap();
        let pkg_sha = origin.packages_sha256.clone();
        let expected_crate = origin.crate_bytes.clone();
        let expected_deb = origin.deb_bytes.clone();
        handles.push(tokio::spawn(async move {
            let r1 = cli
                .get(&format!("http://{addr}/cargo/default/index/se/rd/serde"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            let r2 = cli
                .get(&format!(
                    "http://{addr}/cargo/default/crates/serde/1.0.200/download"
                ))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            assert_eq!(r2.bytes().await.unwrap(), expected_crate);

            // Controlled CI APT worker passes Acquire::http::Max-Age=300 (Cache-Control: max-age=300)
            let r3 = cli
                .get(&format!("http://{addr}/apt/debian/dists/bookworm/InRelease"))
                .unwrap()
                .header(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static("max-age=300"),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(r3.status(), StatusCode::OK);
            let r4 = cli
                .get(&format!(
                    "http://{addr}/apt/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{pkg_sha}"
                ))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r4.status(), StatusCode::OK);
            let r5 = cli
                .get(&format!(
                    "http://{addr}/apt/debian/pool/main/h/hello/hello_2.10-3_amd64.deb"
                ))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r5.status(), StatusCode::OK);
            assert_eq!(r5.bytes().await.unwrap(), expected_deb);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        origin.cargo_index_hits.load(Ordering::SeqCst),
        1,
        "warm-window Cargo burst must cause 0 origin index fetches"
    );
    assert_eq!(
        origin.cargo_crate_hits.load(Ordering::SeqCst),
        1,
        "warm-window Cargo burst must cause 0 origin .crate fetches"
    );
    assert_eq!(
        origin.apt_inrelease_hits.load(Ordering::SeqCst),
        1,
        "warm-window APT burst must cause 0 origin InRelease fetches"
    );
    assert_eq!(
        origin.apt_by_hash_hits.load(Ordering::SeqCst),
        1,
        "warm-window APT burst must cause 0 origin by-hash fetches"
    );
    assert_eq!(
        origin.apt_deb_hits.load(Ordering::SeqCst),
        1,
        "warm-window APT burst must cause 0 origin .deb fetches"
    );

    // Step 3: Synchronized window expiry stampede! Advance clock +61s and fire 16 concurrent
    // workers across A & B simultaneously against expired Cargo index AND APT InRelease.
    // Singleflight coalescing MUST bound origin calls to <= 2 (at most 1 per replica, NEVER 16)!
    let crate_cksum = hex::encode(Sha256::digest(&origin.crate_bytes));
    *origin.cargo_index_state.write().await = (
        "\"cargo-v2\"".into(),
        Bytes::from(format!(
            "{{\"name\":\"serde\",\"vers\":\"1.0.200\",\"deps\":[],\"cksum\":\"{crate_cksum}\",\"features\":{{}},\"yanked\":false}}\n\
             {{\"name\":\"serde\",\"vers\":\"1.0.201\",\"deps\":[],\"cksum\":\"{crate_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )),
    );
    clock.advance(Duration::from_secs(61));

    let mut stampede = Vec::new();
    for worker in 0..16usize {
        let addr = if worker % 2 == 0 {
            replica_a.data_plane_addr
        } else {
            replica_b.data_plane_addr
        };
        let cli =
            build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(15)).unwrap();
        stampede.push(tokio::spawn(async move {
            let r_cargo = cli
                .get(&format!("http://{addr}/cargo/default/index/se/rd/serde"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r_cargo.status(), StatusCode::OK);
            let txt = String::from_utf8(r_cargo.bytes().await.unwrap().to_vec()).unwrap();
            assert!(txt.contains("1.0.201"), "stampede workers must observe v2");

            let r_apt = cli
                .get(&format!(
                    "http://{addr}/apt/debian/dists/bookworm/InRelease"
                ))
                .unwrap()
                .header(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static("max-age=300"),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(r_apt.status(), StatusCode::OK);
        }));
    }
    for h in stampede {
        h.await.unwrap();
    }

    let cargo_stampede_origin_hits = origin.cargo_index_hits.load(Ordering::SeqCst) - 1;
    let apt_stampede_origin_hits = origin.apt_inrelease_hits.load(Ordering::SeqCst) - 1;
    assert!(
        cargo_stampede_origin_hits <= 2,
        "singleflight must bound 16-worker Cargo stampede to <=2 origin calls, got {cargo_stampede_origin_hits}"
    );
    assert!(
        apt_stampede_origin_hits <= 2,
        "singleflight must bound 16-worker APT stampede to <=2 origin calls, got {apt_stampede_origin_hits}"
    );

    // Step 4: Pre-fan-out CI manual refresh with Idempotency-Key (`v2 -> v3` inside warm window!)
    *origin.cargo_index_state.write().await = (
        "\"cargo-v3\"".into(),
        Bytes::from(format!(
            "{{\"name\":\"serde\",\"vers\":\"1.0.202\",\"deps\":[],\"cksum\":\"{crate_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )),
    );
    let hits_before_refresh = origin.cargo_index_hits.load(Ordering::SeqCst);

    let ref_body = serde_json::to_vec(&serde_json::json!({
        "ecosystem": "crates_io",
        "route_id": "default",
        "resources": ["serde"]
    }))
    .unwrap();
    let ref1 = client
        .post(&format!(
            "http://{}/admin/api/refresh?wait=true&timeout_secs=15",
            replica_a.admin_addr
        ))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ci-refresh-secret"),
        )
        .header(
            http::header::HeaderName::from_static("idempotency-key"),
            HeaderValue::from_static("ci-pipeline-42"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from(ref_body.clone()))
        .send()
        .await
        .unwrap();
    assert_eq!(ref1.status(), StatusCode::OK);
    let job1: RefreshJobRecord = serde_json::from_slice(&ref1.bytes().await.unwrap()).unwrap();
    assert_eq!(job1.status, RefreshJobStatus::Completed);
    assert_eq!(job1.results[0].outcome, ResourceRefreshOutcome::Updated);
    let hits_after_first_refresh = origin.cargo_index_hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_first_refresh, hits_before_refresh + 1);

    // Anonymous readers see the refreshed index, never the operator's job record.
    let api = format!("http://{}/admin/api", replica_a.admin_addr);
    let guest = client
        .get(&format!("{api}/overview"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let overview: serde_json::Value =
        serde_json::from_slice(&guest.bytes().await.unwrap()).unwrap();
    assert_eq!(overview["jobs"], serde_json::json!([]));
    let job = client
        .get(&format!("{api}/refresh/{}", job1.refresh_id))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(job.status(), StatusCode::UNAUTHORIZED);
    let inventory = client
        .get(&format!("{api}/cache?ecosystem=crates_io&q=serde"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let page: serde_json::Value =
        serde_json::from_slice(&inventory.bytes().await.unwrap()).unwrap();
    let index = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["versions_available"] == true)
        .unwrap();
    let versions = client
        .get(&format!(
            "{api}/cache/{}/{}/versions",
            index["shard"], index["generation"]
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    let versions: Vec<String> = serde_json::from_slice(&versions.bytes().await.unwrap()).unwrap();
    assert_eq!(versions, ["1.0.202"]);

    // Duplicate Idempotency-Key MUST return the exact same refresh_id with 0 extra origin calls!
    let ref_dup = client
        .post(&format!(
            "http://{}/admin/api/refresh?wait=true&timeout_secs=15",
            replica_a.admin_addr
        ))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ci-refresh-secret"),
        )
        .header(
            http::header::HeaderName::from_static("idempotency-key"),
            HeaderValue::from_static("ci-pipeline-42"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from(ref_body))
        .send()
        .await
        .unwrap();
    let job_dup: RefreshJobRecord =
        serde_json::from_slice(&ref_dup.bytes().await.unwrap()).unwrap();
    assert_eq!(job_dup.refresh_id, job1.refresh_id);
    assert_eq!(
        origin.cargo_index_hits.load(Ordering::SeqCst),
        hits_after_first_refresh,
        "Idempotency-Key replay must not re-fetch origin"
    );

    // Immediately after `Updated`, 8 concurrent CI workers on Replica B ALL observe v3 with 0 origin hits!
    let mut post_refresh = Vec::new();
    for _ in 0..8 {
        let addr_b = replica_b.data_plane_addr;
        let cli =
            build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(15)).unwrap();
        post_refresh.push(tokio::spawn(async move {
            let r = cli
                .get(&format!("http://{addr_b}/cargo/default/index/se/rd/serde"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let body = String::from_utf8(r.bytes().await.unwrap().to_vec()).unwrap();
            assert!(
                body.contains("1.0.202"),
                "Replica B must serve newly published v3 immediately after refresh Updated"
            );
        }));
    }
    for h in post_refresh {
        h.await.unwrap();
    }
    assert_eq!(
        origin.cargo_index_hits.load(Ordering::SeqCst),
        hits_after_first_refresh,
        "post-refresh fan-out on Replica B must hit shared cache with 0 origin calls"
    );

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn ci_concurrency_and_idempotent_refresh_in_memory() {
    run_ci_concurrency_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_TEST_ENDPOINT"]
async fn ci_concurrency_and_idempotent_refresh_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_TEST_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".into());
    let access_key = std::env::var("RUSTFS_TEST_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".into());
    let secret_key =
        std::env::var("RUSTFS_TEST_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".into());
    let bucket = format!(
        "omni-ci-conc-{}",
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
    s3.ensure_bucket().await.expect("create CI test bucket");

    run_ci_concurrency_scenario(RustFsObjectStore::new(s3)).await;
}
