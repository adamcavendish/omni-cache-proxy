use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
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
    AdminListenerConfig, AptForwardListenerConfig, Config, CratesIoRouteConfig, DataPlaneAuthMode,
    DataPlaneListenerConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

/// Builds a minimal valid `.crate` (gzipped POSIX ustar tar archive) with zero external tar crate.
fn build_minimal_crate_tar_gz(name: &str, version: &str) -> Bytes {
    let mut tar = Vec::new();
    let cargo_toml =
        format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n");
    let lib_rs = format!("pub fn version() -> &'static str {{ \"{version}\" }}\n");

    append_tar_file(
        &mut tar,
        &format!("{name}-{version}/Cargo.toml"),
        cargo_toml.as_bytes(),
    );
    append_tar_file(
        &mut tar,
        &format!("{name}-{version}/src/lib.rs"),
        lib_rs.as_bytes(),
    );
    // Two 512-byte zero blocks terminate a tar archive.
    tar.resize(tar.len() + 1024, 0);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar).unwrap();
    Bytes::from(gz.finish().unwrap())
}

fn append_tar_file(tar: &mut Vec<u8>, path: &str, content: &[u8]) {
    let mut header = [0u8; 512];
    let path_bytes = path.as_bytes();
    header[..path_bytes.len()].copy_from_slice(path_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", content.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    // Checksum field filled with spaces before computing sum
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    tar.extend_from_slice(&header);
    tar.extend_from_slice(content);
    let pad = (512 - (content.len() % 512)) % 512;
    tar.resize(tar.len() + pad, 0);
}

#[derive(Clone)]
struct MockCratesOrigin {
    addr: SocketAddr,
    index_body: Arc<RwLock<(String, Bytes)>>,
    crates: Arc<RwLock<BTreeMap<(String, String), Bytes>>>,
    corrupt_v020: Arc<AtomicBool>,
    config_hits: Arc<AtomicUsize>,
    index_hits: Arc<AtomicUsize>,
    index_304_hits: Arc<AtomicUsize>,
    crate_downloads: Arc<AtomicUsize>,
    crate_bytes_served: Arc<AtomicUsize>,
}

impl MockCratesOrigin {
    async fn start(v1_crate: Bytes, v2_crate: Bytes) -> Self {
        let v1_cksum = hex::encode(Sha256::digest(&v1_crate));
        let v1_index = format!(
            "{{\"name\":\"tinycrate\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{v1_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        );
        let mut crates_map = BTreeMap::new();
        crates_map.insert(("tinycrate".into(), "0.1.0".into()), v1_crate);
        crates_map.insert(("tinycrate".into(), "0.2.0".into()), v2_crate);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            index_body: Arc::new(RwLock::new(("\"idx-v1\"".into(), Bytes::from(v1_index)))),
            crates: Arc::new(RwLock::new(crates_map)),
            corrupt_v020: Arc::new(AtomicBool::new(false)),
            config_hits: Arc::new(AtomicUsize::new(0)),
            index_hits: Arc::new(AtomicUsize::new(0)),
            index_304_hits: Arc::new(AtomicUsize::new(0)),
            crate_downloads: Arc::new(AtomicUsize::new(0)),
            crate_bytes_served: Arc::new(AtomicUsize::new(0)),
        };

        let router_state = state.clone();
        let app = Router::new()
            .route("/index/config.json", get(origin_config))
            .route("/index/ti/ny/tinycrate", get(origin_index))
            .route("/crates/{name}/{version}/download", get(origin_download))
            .with_state(router_state)
            .layer(axum::middleware::from_fn(
                crate::common::require_proxy_agent,
            ));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }

    async fn publish_v2_index(&self, v1_cksum: &str, v2_cksum: &str) {
        let v2_index = format!(
            "{{\"name\":\"tinycrate\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{v1_cksum}\",\"features\":{{}},\"yanked\":false}}\n\
             {{\"name\":\"tinycrate\",\"vers\":\"0.2.0\",\"deps\":[],\"cksum\":\"{v2_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        );
        *self.index_body.write().await = ("\"idx-v2\"".into(), Bytes::from(v2_index));
    }
}

async fn origin_config(State(st): State<MockCratesOrigin>) -> Response {
    st.config_hits.fetch_add(1, Ordering::SeqCst);
    let body = format!(
        "{{\"dl\":\"http://{}/crates/{{crate}}/{{version}}/download\",\"api\":\"http://{}\"}}",
        st.addr, st.addr
    );
    (
        StatusCode::OK,
        [
            (http::header::CONTENT_TYPE, "application/json"),
            (http::header::ETAG, "\"cfg-v1\""),
        ],
        body,
    )
        .into_response()
}

async fn origin_index(State(st): State<MockCratesOrigin>, headers: HeaderMap) -> Response {
    st.index_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.index_body.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        st.index_304_hits.fetch_add(1, Ordering::SeqCst);
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, resp_hdrs).into_response();
    }
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    resp_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, resp_hdrs, body).into_response()
}

async fn origin_download(
    method: http::Method,
    State(st): State<MockCratesOrigin>,
    AxumPath((name, version)): AxumPath<(String, String)>,
) -> Response {
    if method == http::Method::HEAD {
        let map = st.crates.read().await;
        return match map.get(&(name, version)) {
            Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    st.crate_downloads.fetch_add(1, Ordering::SeqCst);
    if version == "0.2.0" && st.corrupt_v020.load(Ordering::SeqCst) {
        let bad = Bytes::from_static(b"corrupted-crate-bytes-not-matching-cksum");
        st.crate_bytes_served.fetch_add(bad.len(), Ordering::SeqCst);
        return (StatusCode::OK, bad).into_response();
    }
    let map = st.crates.read().await;
    if let Some(bytes) = map.get(&(name, version)) {
        st.crate_bytes_served
            .fetch_add(bytes.len(), Ordering::SeqCst);
        (StatusCode::OK, bytes.clone()).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn make_replica_config(
    origin_addr: SocketAddr,
    public_base_url: String,
    cache_dir: &Path,
    revalidate_after_secs: u64,
) -> Config {
    let mut crates_routes = BTreeMap::new();
    crates_routes.insert(
        "default".to_owned(),
        CratesIoRouteConfig {
            allowed_redirect_hosts: vec![],
            upstream_index_url: format!("http://{origin_addr}/index/"),
            upstream_download_url: format!("http://{origin_addr}/crates"),
            revalidate_after_secs,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch: 1,
        config_revision: 1,
        public_base_url,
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
            bucket: "omni-e2e".into(),
            cache_dir: cache_dir.to_path_buf(),
            shard_count: 1,
            max_entries_per_shard: 1024,
            max_bytes_per_shard: 64 * 1024 * 1024,
            max_single_object_bytes: 16 * 1024 * 1024,
            max_concurrent_fill_bytes: 64 * 1024 * 1024,
        },
        routes: RoutesConfig {
            crates_io: crates_routes,
            ..RoutesConfig::default()
        },
    }
}

fn admin_tokens() -> Vec<AdminTokenEntry> {
    vec![
        AdminTokenEntry {
            token_id: "readonly".into(),
            secret: SecretString::new("read-secret"),
            scope: AdminScope::ReadOnly,
        },
        AdminTokenEntry {
            token_id: "ci-refresh".into(),
            secret: SecretString::new("refresh-secret"),
            scope: AdminScope::RefreshRoutes(vec!["crates_io:default".into()]),
        },
    ]
}

async fn spawn_bound_replica(
    origin_addr: SocketAddr,
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    cache_dir: &Path,
    revalidate_after_secs: u64,
) -> RunningReplica {
    // Reserve an ephemeral port first so public_base_url matches the exact listening address.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dp_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = make_replica_config(
        origin_addr,
        format!("http://{dp_addr}"),
        cache_dir,
        revalidate_after_secs,
    );
    cfg.listeners.data_plane.bind = dp_addr;
    spawn_replica(&cfg, store, clock, admin_tokens())
        .await
        .expect("spawn_replica must succeed")
}

fn run_native_cargo_fetch(
    proxy_addr: SocketAddr,
    crate_version: &str,
    expected_cksum: &str,
) -> std::process::Output {
    let work = tempfile::tempdir().unwrap();
    let cargo_home = work.path().join("cargo-home");
    let project = work.path().join("app");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(&cargo_home).unwrap();

    // Isolated .cargo/config.toml pointing crates-io strictly at our proxy replica!
    std::fs::write(
        cargo_home.join("config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"omni\"\n\n[source.omni]\nregistry = \"sparse+http://{proxy_addr}/cargo/default/index/\"\n\n[net]\nretry = 0\n"
        ),
    )
    .unwrap();

    std::fs::write(
        project.join("Cargo.toml"),
        format!(
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ntinycrate = \"={crate_version}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        project.join("Cargo.lock"),
        format!(
            "version = 3\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\ndependencies = [\n \"tinycrate\",\n]\n\n[[package]]\nname = \"tinycrate\"\nversion = \"{crate_version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{expected_cksum}\"\n"
        ),
    )
    .unwrap();

    Command::new("cargo")
        .arg("fetch")
        .arg("--locked")
        .current_dir(&project)
        .env("CARGO_HOME", &cargo_home)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .output()
        .expect("failed to spawn native cargo")
}

async fn run_dual_replica_cargo_scenario(store: Arc<dyn ObjectStore>) {
    let v1_crate = build_minimal_crate_tar_gz("tinycrate", "0.1.0");
    let v2_crate = build_minimal_crate_tar_gz("tinycrate", "0.2.0");
    let v1_cksum = hex::encode(Sha256::digest(&v1_crate));
    let v2_cksum = hex::encode(Sha256::digest(&v2_crate));

    let origin = MockCratesOrigin::start(v1_crate.clone(), v2_crate.clone()).await;
    let clock = Arc::new(MockClock::new(50_000));
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let replica_a = spawn_bound_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        spool_a.path(),
        60,
    )
    .await;
    let replica_b = spawn_bound_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        spool_b.path(),
        60,
    )
    .await;

    // 1. Native `cargo fetch --locked` through Replica A fills config, index, and `.crate`.
    let out_a = tokio::task::spawn_blocking({
        let addr = replica_a.data_plane_addr;
        let cksum = v1_cksum.clone();
        move || run_native_cargo_fetch(addr, "0.1.0", &cksum)
    })
    .await
    .unwrap();
    assert!(
        out_a.status.success(),
        "Replica A cargo fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(origin.crate_downloads.load(Ordering::SeqCst), 1);
    assert_eq!(origin.index_hits.load(Ordering::SeqCst), 1);
    let bytes_after_a = origin.crate_bytes_served.load(Ordering::SeqCst);
    assert_eq!(bytes_after_a, v1_crate.len());
    // Spool directory on Replica A must have 0 leftover files!
    assert_eq!(std::fs::read_dir(spool_a.path()).unwrap().count(), 0);

    // 2. Native `cargo fetch --locked` through Replica B with a brand-new CARGO_HOME:
    //    MUST reuse both sparse index (hot window) AND `.crate` from shared storage with ZERO origin bytes!
    let out_b = tokio::task::spawn_blocking({
        let addr = replica_b.data_plane_addr;
        let cksum = v1_cksum.clone();
        move || run_native_cargo_fetch(addr, "0.1.0", &cksum)
    })
    .await
    .unwrap();
    assert!(
        out_b.status.success(),
        "Replica B cargo fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        origin.crate_downloads.load(Ordering::SeqCst),
        1,
        "Replica B must serve `.crate` from shared cache with 0 origin archive requests"
    );
    assert_eq!(
        origin.crate_bytes_served.load(Ordering::SeqCst),
        bytes_after_a,
        "Replica B must serve 0 origin archive bytes"
    );
    assert_eq!(
        origin.index_hits.load(Ordering::SeqCst),
        1,
        "Replica B must serve sparse index directly inside 60s hot window"
    );
    assert_eq!(
        replica_b
            .state
            .metrics()
            .cargo_crate_requests
            .load(Ordering::Relaxed),
        1,
        "Replica B's rewritten config.json must direct Cargo to Replica B (never leak Replica A's URL)"
    );
    assert_eq!(
        replica_b
            .state
            .metrics()
            .direct_hits
            .load(Ordering::Relaxed),
        3,
        "Replica B must serve config.json, sparse index, and `.crate` directly from shared cache"
    );

    // 3. Simultaneous window expiry: 10 concurrent index reads on Replica B coalesce into 1 origin 304!
    clock.advance(Duration::from_secs(61));
    let http_client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let idx_url_b = format!(
        "http://{}/cargo/default/index/ti/ny/tinycrate",
        replica_b.data_plane_addr
    );
    let mut handles = Vec::new();
    for _ in 0..10 {
        let c = http_client.clone();
        let u = idx_url_b.clone();
        handles.push(tokio::spawn(async move {
            let resp = c.get(&u).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.bytes().await.unwrap()
        }));
    }
    for h in handles {
        let body = h.await.unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains("\"0.1.0\""));
    }
    assert_eq!(
        origin.index_hits.load(Ordering::SeqCst),
        2,
        "10 concurrent expired reads on Replica B must coalesce into 1 upstream 304"
    );
    assert_eq!(origin.index_304_hits.load(Ordering::SeqCst), 1);

    // 4. Admin auth scope & Manual Refresh API (`v1` -> `v2` inside active 60s hot window!):
    let refresh_url_a = format!(
        "http://{}/admin/api/refresh?wait=true",
        replica_a.admin_addr
    );
    let payload = serde_json::json!({
        "ecosystem": "crates_io",
        "route_id": "default",
        "resources": ["tinycrate"]
    });
    let payload_bytes = Bytes::from(serde_json::to_vec(&payload).unwrap());

    // 4a. Read-only token must get 403 Forbidden on refresh!
    let forbidden = http_client
        .post(&refresh_url_a)
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("read-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(payload_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 4b. Origin publishes v2 while still inside hot window; manual refresh updates shared ledger!
    origin.publish_v2_index(&v1_cksum, &v2_cksum).await;
    let refresh_resp = http_client
        .post(&refresh_url_a)
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("refresh-secret"),
        )
        .header(
            http::header::HeaderName::from_static("idempotency-key"),
            HeaderValue::from_static("ci-batch-1"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(payload_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let job: RefreshJobRecord =
        serde_json::from_slice(&refresh_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(job.status, RefreshJobStatus::Completed);
    assert_eq!(job.results.len(), 1);
    assert_eq!(job.results[0].outcome, ResourceRefreshOutcome::Updated);

    // Replica B must IMMEDIATELY observe v2 (0.2.0) even inside the hot window!
    let b_after_refresh = http_client
        .get(&idx_url_b)
        .unwrap()
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(
        std::str::from_utf8(&b_after_refresh)
            .unwrap()
            .contains("\"0.2.0\""),
        "Replica B must observe v2 immediately after manual refresh reported Updated"
    );

    // 5. Corrupted `.crate` checksum must fail cleanly and NEVER publish a bad entry!
    origin.corrupt_v020.store(true, Ordering::SeqCst);
    let bad_resp = http_client
        .get(&format!(
            "http://{}/cargo/default/crates/tinycrate/0.2.0/download",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad_resp.status(),
        StatusCode::BAD_GATEWAY,
        "corrupted `.crate` must return 502 and never complete as 200"
    );
    assert_eq!(std::fs::read_dir(spool_a.path()).unwrap().count(), 0);
    assert!(
        replica_a
            .state
            .metrics()
            .integrity_failures
            .load(Ordering::Relaxed)
            >= 1
    );

    // Turn corruption off: Replica B must NOT hit any cached corrupted 0.2.0 and fetches valid 0.2.0!
    origin.corrupt_v020.store(false, Ordering::SeqCst);
    let out_v2 = tokio::task::spawn_blocking({
        let addr = replica_b.data_plane_addr;
        let cksum = v2_cksum.clone();
        move || run_native_cargo_fetch(addr, "0.2.0", &cksum)
    })
    .await
    .unwrap();
    assert!(
        out_v2.status.success(),
        "Replica B cargo fetch for valid 0.2.0 failed:\nstderr: {}",
        String::from_utf8_lossy(&out_v2.stderr)
    );

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn e2e_cargo_fetch_locked_dual_replica_in_memory_store() {
    let store = InMemoryObjectStore::new();
    run_dual_replica_cargo_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn e2e_cargo_fetch_locked_dual_replica_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bucket = format!("omni-cargo-e2e-{nanos}");

    let s3 = S3Client::new(S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket,
        credentials: StorageCredentials {
            access_key_id: SecretString::new(access_key),
            secret_access_key: SecretString::new(secret_key),
        },
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(30),
    })
    .unwrap();
    s3.ensure_bucket().await.unwrap();

    run_dual_replica_cargo_scenario(RustFsObjectStore::new(s3)).await;
}

#[tokio::test]
async fn crate_download_requires_each_redirect_host_and_reuses_verified_bytes() {
    let archive = build_minimal_crate_tar_gz("tinycrate", "0.1.0");
    let origin = MockCratesOrigin::start(archive.clone(), Bytes::new()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Distinct URL hosts on a single port. Linux routes 127/8 to loopback,
    // macOS resolves the absolute localhost name without changing /etc/hosts.
    let final_host = if cfg!(target_os = "linux") {
        "127.0.0.2"
    } else {
        "localhost."
    };
    let hosts = ["localhost", final_host];
    let app = Router::new()
        .route(
            "/tinycrate/0.1.0/download",
            get(move || async move {
                axum::response::Redirect::temporary(&format!("http://localhost:{port}/mirror"))
            }),
        )
        .route(
            "/mirror",
            get(move || async move {
                axum::response::Redirect::permanent(&format!(
                    "http://{final_host}:{port}/crates/tinycrate/0.1.0/download"
                ))
            }),
        )
        .route("/crates/{name}/{version}/download", get(origin_download))
        .with_state(origin.clone())
        .layer(axum::middleware::from_fn(
            crate::common::require_proxy_agent,
        ));
    let mut listeners = vec![listener];
    for host in hosts {
        let addr = tokio::net::lookup_host((host, port))
            .await
            .unwrap()
            .next()
            .unwrap();
        assert!(addr.ip().is_loopback());
        if !listeners.iter().any(|l| l.local_addr().unwrap() == addr) {
            listeners.push(TcpListener::bind(addr).await.unwrap());
        }
    }
    for l in listeners {
        let app = app.clone();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    }
    let store = InMemoryObjectStore::new();
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let key = ("tinycrate".to_string(), "0.1.0".to_string());
    for (allowed, expected) in [
        (&hosts[..0], "rejected"),
        (&hosts[..1], "rejected"),
        (&hosts[1..], "rejected"),
        (&hosts[..], "corrupt"),
        (&hosts[..], "origin-fill"),
        (&hosts[..], "direct-hit"),
    ] {
        let spool = tempfile::tempdir().unwrap();
        let mut cfg = make_replica_config(origin.addr, "http://localhost".into(), spool.path(), 60);
        let route = format!(
            r#"
            upstream_index_url = "http://{}/index/"
            upstream_download_url = "http://127.0.0.1:{port}"
            allowed_redirect_hosts = {allowed:?}
            allow_private_upstream = true
            metadata_retention_ttl_secs = 3600
            artifact_retention_ttl_secs = 86400
        "#,
            origin.addr
        );
        cfg.routes
            .crates_io
            .insert("default".into(), toml::from_str(&route).unwrap());
        let replica = spawn_replica(
            &cfg,
            store.clone(),
            Arc::new(MockClock::new(50_000)),
            vec![],
        )
        .await
        .unwrap();
        let bytes = if expected == "corrupt" {
            Bytes::from_static(b"bad")
        } else {
            archive.clone()
        };
        origin.crates.write().await.insert(key.clone(), bytes);
        let url = format!(
            "http://{}/cargo/default/crates/tinycrate/0.1.0/download",
            replica.data_plane_addr
        );
        if matches!(expected, "origin-fill" | "direct-hit") {
            let before = origin.crate_downloads.load(Ordering::SeqCst);
            let head = client.head(&url).unwrap().send().await.unwrap();
            assert_eq!(head.status(), StatusCode::OK);
            assert_eq!(head.headers()["content-length"], archive.len().to_string());
            assert_eq!(origin.crate_downloads.load(Ordering::SeqCst), before);
        }
        let resp = client.get(&url).unwrap().send().await.unwrap();
        match expected {
            "rejected" => {
                assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
                assert_eq!(origin.crate_downloads.load(Ordering::SeqCst), 0);
            }
            "corrupt" => {
                assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
                assert_eq!(replica.state.metrics().snapshot().integrity_failures, 1);
            }
            label => {
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(resp.headers()["x-ocp-cache"], label);
                assert_eq!(resp.bytes().await.unwrap(), archive);
                assert_eq!(origin.crate_downloads.load(Ordering::SeqCst), 2);
            }
        }
        replica.abort();
    }
}

#[tokio::test]
async fn sparse_metadata_allows_only_bounded_same_origin_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .fallback(move |uri: http::Uri| async move {
            use axum::response::Redirect;
            match uri.path() {
                "/index/config.json" => Redirect::temporary("config").into_response(),
                "/index/ho/st/host" => {
                    Redirect::temporary(&format!("http://localhost:{}/new", addr.port()))
                        .into_response()
                }
                "/index/config" => r#"{"dl":"https://example.org/"}"#.into_response(),
                "/index/ti/ny/tinycrate" => Redirect::permanent("/new").into_response(),
                "/new" => r#"{"name":"tinycrate","vers":"1.0.0"}"#.into_response(),
                "/index/lo/op/loop" => Redirect::temporary("/index/lo/op/loop").into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        })
        .layer(axum::middleware::from_fn(
            crate::common::require_proxy_agent,
        ));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tmp = tempfile::tempdir().unwrap();
    let replica = spawn_bound_replica(
        addr,
        InMemoryObjectStore::new(),
        Arc::new(MockClock::new(50_000)),
        tmp.path(),
        60,
    )
    .await;
    let client =
        build_upstream_client(true, Duration::from_secs(3), Duration::from_secs(5)).unwrap();
    for (path, status) in [
        ("config.json", 200),
        ("ti/ny/tinycrate", 200),
        ("lo/op/loop", 502),
        ("ho/st/host", 502),
    ] {
        let url = format!(
            "http://{}/cargo/default/index/{path}",
            replica.data_plane_addr
        );
        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), status, "{path}");
        if path == "config.json" {
            let config: serde_json::Value =
                serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
            assert!(
                config["dl"]
                    .as_str()
                    .unwrap()
                    .contains("/cargo/default/crates/")
            );
        }
    }
    replica.abort();
}
