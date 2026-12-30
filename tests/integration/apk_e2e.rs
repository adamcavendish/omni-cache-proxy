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
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{ApkRouteConfig, Config, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;
use omni_cache_proxy::upstreams::sha1_util::sha1_digest;

use crate::common::{base_test_config, live_rustfs_store};

fn tar_member_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (path, content) in entries {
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
    tar
}

fn gzip_slice(data: &[u8]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

/// Builds a 3-stream signed Alpine `.apk` and returns `(full_apk_bytes, q1_checksum)`.
fn build_signed_apk(name: &str, version: &str) -> (Bytes, String) {
    let sign = gzip_slice(&tar_member_bytes(&[(
        ".SIGN.RSA.alpine-devel@lists.alpinelinux.org-test.rsa.pub",
        b"synthetic-rsa-signature-bytes",
    )]));
    let pkginfo = format!("pkgname = {name}\npkgver = {version}\narch = aarch64\n");
    let control = gzip_slice(&tar_member_bytes(&[(".PKGINFO", pkginfo.as_bytes())]));
    let payload = format!("binary-payload-for-{name}-{version}\n");
    let data = gzip_slice(&tar_member_bytes(&[("usr/bin/demo", payload.as_bytes())]));

    let mut out = Vec::new();
    out.extend_from_slice(&sign);
    out.extend_from_slice(&control);
    out.extend_from_slice(&data);

    let q1 = format!(
        "Q1{}",
        base64::engine::general_purpose::STANDARD.encode(sha1_digest(&control))
    );
    (Bytes::from(out), q1)
}

fn build_signed_apkindex(entries: &[(&str, &str, usize, &str)]) -> Bytes {
    let sign = gzip_slice(&tar_member_bytes(&[(
        ".SIGN.RSA.alpine-devel@lists.alpinelinux.org-test.rsa.pub",
        b"synthetic-index-rsa-signature",
    )]));
    let mut idx_text = String::new();
    for (p, v, size, c) in entries {
        idx_text.push_str(&format!("C:{c}\nP:{p}\nV:{v}\nS:{size}\n\n"));
    }
    let body = gzip_slice(&tar_member_bytes(&[
        ("DESCRIPTION", b"v3.21-mock"),
        ("APKINDEX", idx_text.as_bytes()),
    ]));
    let mut out = Vec::new();
    out.extend_from_slice(&sign);
    out.extend_from_slice(&body);
    Bytes::from(out)
}

#[derive(Clone)]
struct MockApkOrigin {
    addr: SocketAddr,
    index_state: Arc<RwLock<(String, Bytes)>>,
    v1_apk: Bytes,
    v2_apk: Bytes,
    bad_apk_tampered: Bytes,
    index_hits: Arc<AtomicUsize>,
    index_304s: Arc<AtomicUsize>,
    pkg_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockApkOrigin {
    async fn start() -> Self {
        let (v1_apk, v1_q1) = build_signed_apk("tiny-apk", "1.0-r0");
        let (v2_apk, v2_q1) = build_signed_apk("tiny-apk", "2.0-r0");
        let (bad_valid, bad_q1) = build_signed_apk("bad-apk", "1.0-r0");

        // Flip a byte inside the control stream while keeping total byte size identical!
        let mut tampered_vec = bad_valid.to_vec();
        let len = tampered_vec.len();
        tampered_vec[len / 2] ^= 0xAA;
        let bad_apk_tampered = Bytes::from(tampered_vec);

        let v1_index = build_signed_apkindex(&[
            ("tiny-apk", "1.0-r0", v1_apk.len(), &v1_q1),
            ("bad-apk", "1.0-r0", bad_valid.len(), &bad_q1),
        ]);
        let _ = v2_q1;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            index_state: Arc::new(RwLock::new(("\"apkidx-v1\"".into(), v1_index))),
            v1_apk,
            v2_apk,
            bad_apk_tampered,
            index_hits: Arc::new(AtomicUsize::new(0)),
            index_304s: Arc::new(AtomicUsize::new(0)),
            pkg_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/v3.21/main/aarch64/APKINDEX.tar.gz", get(origin_index))
            .route("/v3.21/main/aarch64/tiny-apk-1.0-r0.apk", get(origin_v1))
            .route("/v3.21/main/aarch64/tiny-apk-2.0-r0.apk", get(origin_v2))
            .route("/v3.21/main/aarch64/bad-apk-1.0-r0.apk", get(origin_bad))
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }

    async fn publish_v2(&self) {
        let (v1_apk, v1_q1) = build_signed_apk("tiny-apk", "1.0-r0");
        let (v2_apk, v2_q1) = build_signed_apk("tiny-apk", "2.0-r0");
        let v2_index = build_signed_apkindex(&[
            ("tiny-apk", "1.0-r0", v1_apk.len(), &v1_q1),
            ("tiny-apk", "2.0-r0", v2_apk.len(), &v2_q1),
        ]);
        *self.index_state.write().await = ("\"apkidx-v2\"".into(), v2_index);
    }
}

async fn origin_index(State(st): State<MockApkOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(http::header::CACHE_CONTROL, "private, no-store")],
            Bytes::from_static(b"private-apkindex-payload"),
        )
            .into_response();
    }
    st.index_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.index_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.index_304s.fetch_add(1, Ordering::SeqCst);
        let mut h = HeaderMap::new();
        h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    let mut h = HeaderMap::new();
    h.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, h, body).into_response()
}

async fn origin_v1(State(st): State<MockApkOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v1_apk.clone()).into_response()
}

async fn origin_v2(State(st): State<MockApkOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v2_apk.clone()).into_response()
}

async fn origin_bad(State(st): State<MockApkOrigin>) -> Response {
    st.pkg_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.bad_apk_tampered.clone()).into_response()
}

fn make_apk_replica_config(origin_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut apk_routes = BTreeMap::new();
    apk_routes.insert(
        "alpine".to_owned(),
        ApkRouteConfig {
            upstream_base_url: format!("http://{origin_addr}"),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            max_index_decompressed_bytes: 16 * 1024 * 1024,
            max_index_entries: 100_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            apk: apk_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_apk_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let origin = MockApkOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_apk_replica_config(origin.addr, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b = make_apk_replica_config(origin.addr, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    let base_a = format!(
        "http://{}/apk/alpine/v3.21/main/aarch64",
        replica_a.data_plane_addr
    );
    let base_b = format!(
        "http://{}/apk/alpine/v3.21/main/aarch64",
        replica_b.data_plane_addr
    );

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Replica A fetches signed APKINDEX.tar.gz and tiny-apk-1.0-r0.apk from origin.
    let idx_a = client
        .get(&format!("{base_a}/APKINDEX.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_a.status(), StatusCode::OK);
    let idx_bytes_a = idx_a.bytes().await.unwrap();
    assert_eq!(idx_bytes_a, origin.index_state.read().await.1);

    let pkg_a = client
        .get(&format!("{base_a}/tiny-apk-1.0-r0.apk"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_a.status(), StatusCode::OK);
    assert_eq!(pkg_a.bytes().await.unwrap(), origin.v1_apk);
    assert_eq!(origin.index_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.pkg_hits.load(Ordering::SeqCst), 1);

    // 2. Replica B serves APKINDEX.tar.gz, tiny-apk-1.0-r0.apk, AND Range 206/416 with 0 origin hits!
    let idx_b = client
        .get(&format!("{base_b}/APKINDEX.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_b.status(), StatusCode::OK);
    assert_eq!(idx_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(idx_b.bytes().await.unwrap(), idx_bytes_a);

    let pkg_b = client
        .get(&format!("{base_b}/tiny-apk-1.0-r0.apk"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_b.status(), StatusCode::OK);
    assert_eq!(pkg_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(pkg_b.bytes().await.unwrap(), origin.v1_apk);

    let r206 = client
        .get(&format!("{base_b}/tiny-apk-1.0-r0.apk"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-23"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r206.bytes().await.unwrap()[..], &origin.v1_apk[..24]);

    let r416 = client
        .get(&format!("{base_b}/tiny-apk-1.0-r0.apk"))
        .unwrap()
        .header(
            http::header::RANGE,
            HeaderValue::from_static("bytes=999999-"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    assert_eq!(origin.index_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.pkg_hits.load(Ordering::SeqCst), 1);
    assert_eq!(replica_b.state.metrics().snapshot().origin_body_bytes, 0);
    assert!(replica_b.state.metrics().snapshot().direct_hits >= 4);

    // 3. Revalidate window expiry -> 304 Not Modified on APKINDEX.tar.gz.
    clock.advance(Duration::from_secs(65));
    let idx_reval = client
        .get(&format!("{base_b}/APKINDEX.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_reval.status(), StatusCode::OK);
    assert_eq!(
        idx_reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(origin.index_304s.load(Ordering::SeqCst), 1);

    // 4. Tampered .apk fails Q1 SHA-1 verification with 502 and increments integrity_failures.
    let bad_resp = client
        .get(&format!("{base_a}/bad-apk-1.0-r0.apk"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.state.metrics().snapshot().integrity_failures, 1);

    // 5. Upstream publishes tiny-apk-2.0-r0.apk -> scoped force_refresh_repo picks it up immediately!
    origin.publish_v2().await;
    let refresh_res = replica_a
        .state
        .apk()
        .force_refresh_repo("alpine", "v3.21/main/aarch64")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let v2_resp = client
        .get(&format!("{base_b}/tiny-apk-2.0-r0.apk"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v2_resp.status(), StatusCode::OK);
    assert_eq!(v2_resp.bytes().await.unwrap(), origin.v2_apk);

    // 6. Private authenticated request bypasses shared cache completely.
    let priv_resp = client
        .get(&format!("{base_a}/APKINDEX.tar.gz"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer alpine-secret"),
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
async fn apk_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_apk_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn apk_e2e_dual_replica_live_rustfs() {
    run_apk_dual_replica_suite(live_rustfs_store("ocp-apk-e2e").await).await;
}
