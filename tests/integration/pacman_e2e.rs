use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, PacmanRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};

fn build_pacman_db_gz(entries: &[(&str, &str, &Bytes, &Bytes)]) -> Bytes {
    let mut tar = Vec::new();
    for (dir_name, filename, pkg_bytes, sig_bytes) in entries {
        let sha = hex::encode(Sha256::digest(pkg_bytes));
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig_bytes);
        let desc = format!(
            "%FILENAME%\n{filename}\n\n%NAME%\ntiny\n\n%CSIZE%\n{}\n\n%SHA256SUM%\n{sha}\n\n%PGPSIG%\n{sig_b64}\n\n",
            pkg_bytes.len()
        );
        let path = format!("{dir_name}/desc");
        let content = desc.as_bytes();
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", content.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(content);
        let pad = (512 - (content.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar.resize(tar.len() + 1024, 0);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar).unwrap();
    Bytes::from(gz.finish().unwrap())
}

#[derive(Clone)]
struct MockPacmanOrigin {
    addr: SocketAddr,
    db_state: Arc<RwLock<(String, Bytes)>>,
    v1_pkg: Bytes,
    v1_sig: Bytes,
    v2_pkg: Bytes,
    v2_sig: Bytes,
    bad_pkg_tampered: Bytes,
    bad_sig_tampered: Bytes,
    db_hits: Arc<AtomicUsize>,
    db_304s: Arc<AtomicUsize>,
    pkg_hits: Arc<AtomicUsize>,
    sig_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockPacmanOrigin {
    async fn start() -> Self {
        let v1_pkg = Bytes::from_static(b"\x28\xb5\x2f\xfd-arch-pkg-v1-payload-0123456789");
        let v1_sig = Bytes::from_static(b"arch-detached-sig-v1-bytes");
        let v2_pkg = Bytes::from_static(b"\x28\xb5\x2f\xfd-arch-pkg-v2-payload-abcdefghij");
        let v2_sig = Bytes::from_static(b"arch-detached-sig-v2-bytes");
        let bad_valid = Bytes::from_static(b"\x28\xb5\x2f\xfd-arch-pkg-bad-valid-payload");
        let bad_tampered = Bytes::from_static(b"\x28\xb5\x2f\xfd-arch-pkg-bad-TAMPERED-data");
        let bad_sig_valid = Bytes::from_static(b"arch-detached-sig-bad-valid");
        let bad_sig_tampered = Bytes::from_static(b"arch-detached-sig-FORGED!!!");

        let db_v1 = build_pacman_db_gz(&[
            (
                "tiny-1.0-1",
                "tiny-1.0-1-x86_64.pkg.tar.zst",
                &v1_pkg,
                &v1_sig,
            ),
            (
                "bad-1.0-1",
                "bad-1.0-1-x86_64.pkg.tar.zst",
                &bad_valid,
                &bad_sig_valid,
            ),
        ]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            db_state: Arc::new(RwLock::new(("\"core-db-v1\"".into(), db_v1))),
            v1_pkg,
            v1_sig,
            v2_pkg,
            v2_sig,
            bad_pkg_tampered: bad_tampered,
            bad_sig_tampered,
            db_hits: Arc::new(AtomicUsize::new(0)),
            db_304s: Arc::new(AtomicUsize::new(0)),
            pkg_hits: Arc::new(AtomicUsize::new(0)),
            sig_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/core/os/x86_64/core.db", get(origin_db))
            .route(
                "/core/os/x86_64/tiny-1.0-1-x86_64.pkg.tar.zst",
                get(origin_v1_pkg),
            )
            .route(
                "/core/os/x86_64/tiny-1.0-1-x86_64.pkg.tar.zst.sig",
                get(origin_v1_sig),
            )
            .route(
                "/core/os/x86_64/tiny-2.0-1-x86_64.pkg.tar.zst",
                get(origin_v2_pkg),
            )
            .route(
                "/core/os/x86_64/bad-1.0-1-x86_64.pkg.tar.zst",
                get(origin_bad_pkg),
            )
            .route(
                "/core/os/x86_64/bad-1.0-1-x86_64.pkg.tar.zst.sig",
                get(origin_bad_sig),
            )
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }

    async fn publish_v2(&self) {
        let db_v2 = build_pacman_db_gz(&[
            (
                "tiny-1.0-1",
                "tiny-1.0-1-x86_64.pkg.tar.zst",
                &self.v1_pkg,
                &self.v1_sig,
            ),
            (
                "tiny-2.0-1",
                "tiny-2.0-1-x86_64.pkg.tar.zst",
                &self.v2_pkg,
                &self.v2_sig,
            ),
        ]);
        *self.db_state.write().await = ("\"core-db-v2\"".into(), db_v2);
    }
}

async fn origin_db(State(st): State<MockPacmanOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(http::header::CACHE_CONTROL, "private, no-store")],
            Bytes::from_static(b"private-pacman-db"),
        )
            .into_response();
    }
    st.db_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.db_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.db_304s.fetch_add(1, Ordering::SeqCst);
        let mut h = HeaderMap::new();
        h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    let mut h = HeaderMap::new();
    h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, h, body).into_response()
}

async fn origin_v1_pkg(State(st): State<MockPacmanOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v1_pkg.clone()).into_response()
}

async fn origin_v1_sig(State(st): State<MockPacmanOrigin>) -> Response {
    st.sig_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v1_sig.clone()).into_response()
}

async fn origin_v2_pkg(State(st): State<MockPacmanOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v2_pkg.clone()).into_response()
}

async fn origin_bad_pkg(State(st): State<MockPacmanOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.bad_pkg_tampered.clone()).into_response()
}

async fn origin_bad_sig(State(st): State<MockPacmanOrigin>) -> Response {
    st.sig_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.bad_sig_tampered.clone()).into_response()
}

fn make_pacman_replica_config(
    origin_addr: SocketAddr,
    spool_dir: &Path,
    public_base: &str,
) -> Config {
    let mut pacman_routes = BTreeMap::new();
    pacman_routes.insert(
        "archlinux".to_owned(),
        PacmanRouteConfig {
            upstream_base_url: format!("http://{origin_addr}"),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            max_db_decompressed_bytes: 16 * 1024 * 1024,
            max_db_entries: 100_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            pacman: pacman_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_pacman_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let origin = MockPacmanOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_pacman_replica_config(origin.addr, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b = make_pacman_replica_config(origin.addr, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    let base_a = format!(
        "http://{}/pacman/archlinux/core/os/x86_64",
        replica_a.data_plane_addr
    );
    let base_b = format!(
        "http://{}/pacman/archlinux/core/os/x86_64",
        replica_b.data_plane_addr
    );
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Replica A fetches core.db, tiny-1.0 pkg, and tiny-1.0 .sig (verified against %CSIZE%/%SHA256SUM%/%PGPSIG%).
    let db_a = client
        .get(&format!("{base_a}/core.db"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(db_a.status(), StatusCode::OK);
    assert_eq!(db_a.bytes().await.unwrap(), origin.db_state.read().await.1);

    let pkg_a = client
        .get(&format!("{base_a}/tiny-1.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_a.status(), StatusCode::OK);
    assert_eq!(pkg_a.bytes().await.unwrap(), origin.v1_pkg);

    let sig_a = client
        .get(&format!("{base_a}/tiny-1.0-1-x86_64.pkg.tar.zst.sig"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sig_a.status(), StatusCode::OK);
    assert_eq!(sig_a.bytes().await.unwrap(), origin.v1_sig);

    assert_eq!(origin.db_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.pkg_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.sig_hits.load(Ordering::SeqCst), 1);

    // 2. Cold Replica B (zero RAM!) serves package, .sig, core.db, and Range 206/416 with 0 origin hits!
    let pkg_b = client
        .get(&format!("{base_b}/tiny-1.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_b.status(), StatusCode::OK);
    assert_eq!(pkg_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(pkg_b.bytes().await.unwrap(), origin.v1_pkg);

    let sig_b = client
        .get(&format!("{base_b}/tiny-1.0-1-x86_64.pkg.tar.zst.sig"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sig_b.status(), StatusCode::OK);
    assert_eq!(sig_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(sig_b.bytes().await.unwrap(), origin.v1_sig);

    let r206 = client
        .get(&format!("{base_b}/tiny-1.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r206.bytes().await.unwrap()[..], &origin.v1_pkg[..16]);

    let r416 = client
        .get(&format!("{base_b}/tiny-1.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .header(
            http::header::RANGE,
            HeaderValue::from_static("bytes=999999-"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    assert_eq!(origin.db_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.pkg_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.sig_hits.load(Ordering::SeqCst), 1);
    assert_eq!(replica_b.state.metrics().snapshot().origin_body_bytes, 0);

    // 3. Tampered package AND forged .sig are both rejected with 502 and increment integrity_failures.
    let bad_pkg = client
        .get(&format!("{base_a}/bad-1.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pkg.status(), StatusCode::BAD_GATEWAY);

    let bad_sig = client
        .get(&format!("{base_a}/bad-1.0-1-x86_64.pkg.tar.zst.sig"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.state.metrics().snapshot().integrity_failures, 2);

    // 4. Revalidate window expiry -> 304 Not Modified on core.db.
    clock.advance(Duration::from_secs(65));
    let db_reval = client
        .get(&format!("{base_b}/core.db"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(db_reval.status(), StatusCode::OK);
    assert_eq!(
        db_reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(origin.db_304s.load(Ordering::SeqCst), 1);

    // 5. Upstream publishes tiny-2.0 -> scoped force_refresh_db picks up v2 immediately!
    origin.publish_v2().await;
    let refresh_res = replica_a
        .state
        .pacman()
        .force_refresh_db("archlinux", "core/os/x86_64/core.db")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let v2_resp = client
        .get(&format!("{base_b}/tiny-2.0-1-x86_64.pkg.tar.zst"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v2_resp.status(), StatusCode::OK);
    assert_eq!(v2_resp.bytes().await.unwrap(), origin.v2_pkg);

    // 6. Private authenticated request bypasses shared cache completely.
    let priv_resp = client
        .get(&format!("{base_a}/core.db"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer arch-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    assert_eq!(
        priv_resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(origin.private_hits.load(Ordering::SeqCst), 1);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn pacman_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_pacman_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn pacman_e2e_dual_replica_live_rustfs() {
    run_pacman_dual_replica_suite(live_rustfs_store("ocp-pacman-e2e").await).await;
}
