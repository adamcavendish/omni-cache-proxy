use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, GoProxyRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};

/// Computes IEEE 802.3 CRC-32 for building a standards-compliant Go module ZIP archive.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Builds a minimal stored (uncompressed) ZIP archive matching Go's `module@version/...` layout.
fn build_go_module_zip(module: &str, version: &str) -> Bytes {
    let prefix = format!("{module}@{version}");
    let go_mod = format!("module {module}\n\ngo 1.22\n");
    let go_src = format!("package tinygo\n\nconst Version = \"{version}\"\n");
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{prefix}/go.mod"), go_mod.into_bytes()),
        (format!("{prefix}/tinygo.go"), go_src.into_bytes()),
    ];

    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in &files {
        let local_offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let len = data.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: store
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method: store
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&len.to_le_bytes());
        central_dir.extend_from_slice(&len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = files.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Bytes::from(out)
}

#[derive(Clone)]
struct MockGoOrigin {
    addr: SocketAddr,
    list_state: Arc<RwLock<(String, Bytes)>>,
    latest_state: Arc<RwLock<(String, Bytes)>>,
    v1_zip: Bytes,
    v2_zip: Bytes,
    corrupt_bad_zip: Arc<AtomicBool>,
    list_hits: Arc<AtomicUsize>,
    list_304s: Arc<AtomicUsize>,
    artifact_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockGoOrigin {
    async fn start() -> Self {
        let v1_zip = build_go_module_zip("example.com/tinygo", "v0.1.0");
        let v2_zip = build_go_module_zip("example.com/tinygo", "v0.2.0");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            list_state: Arc::new(RwLock::new((
                "\"list-v1\"".into(),
                Bytes::from_static(b"v0.1.0\n"),
            ))),
            latest_state: Arc::new(RwLock::new((
                "\"latest-v1\"".into(),
                Bytes::from_static(b"{\"Version\":\"v0.1.0\",\"Time\":\"2026-01-01T00:00:00Z\"}"),
            ))),
            v1_zip,
            v2_zip,
            corrupt_bad_zip: Arc::new(AtomicBool::new(true)),
            list_hits: Arc::new(AtomicUsize::new(0)),
            list_304s: Arc::new(AtomicUsize::new(0)),
            artifact_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/example.com/tinygo/@v/list", get(origin_list))
            .route("/example.com/tinygo/@latest", get(origin_latest))
            .route("/example.com/tinygo/@v/v0.1.0.info", get(origin_v1_info))
            .route("/example.com/tinygo/@v/v0.1.0.mod", get(origin_v1_mod))
            .route("/example.com/tinygo/@v/v0.1.0.zip", get(origin_v1_zip))
            .route("/example.com/tinygo/@v/v0.2.0.info", get(origin_v2_info))
            .route("/example.com/tinygo/@v/v0.2.0.mod", get(origin_v2_mod))
            .route("/example.com/tinygo/@v/v0.2.0.zip", get(origin_v2_zip))
            .route("/example.com/badzip/@v/v0.1.0.zip", get(origin_bad_zip))
            .route("/example.com/badinfo/@v/v0.1.0.info", get(origin_bad_info))
            .with_state(st)
            .layer(axum::middleware::from_fn(
                crate::common::require_proxy_agent,
            ));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }

    async fn publish_v2(&self) {
        *self.list_state.write().await = (
            "\"list-v2\"".into(),
            Bytes::from_static(b"v0.1.0\nv0.2.0\n"),
        );
        *self.latest_state.write().await = (
            "\"latest-v2\"".into(),
            Bytes::from_static(b"{\"Version\":\"v0.2.0\",\"Time\":\"2026-02-01T00:00:00Z\"}"),
        );
    }
}

async fn origin_list(State(st): State<MockGoOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (http::header::CACHE_CONTROL, "private, no-store"),
            ],
            "v0.1.0-private\n",
        )
            .into_response();
    }
    st.list_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.list_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.list_304s.fetch_add(1, Ordering::SeqCst);
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, resp_hdrs).into_response();
    }
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, resp_hdrs, body).into_response()
}

async fn origin_latest(State(st): State<MockGoOrigin>, headers: HeaderMap) -> Response {
    let (etag, body) = st.latest_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, resp_hdrs).into_response();
    }
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, resp_hdrs, body).into_response()
}

async fn origin_v1_info(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        "{\"Version\":\"v0.1.0\",\"Time\":\"2026-01-01T00:00:00Z\"}",
    )
        .into_response()
}

async fn origin_v1_mod(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "module example.com/tinygo\n\ngo 1.22\n",
    )
        .into_response()
}

async fn origin_v1_zip(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/zip")],
        st.v1_zip.clone(),
    )
        .into_response()
}

async fn origin_v2_info(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        "{\"Version\":\"v0.2.0\",\"Time\":\"2026-02-01T00:00:00Z\"}",
    )
        .into_response()
}

async fn origin_v2_mod(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "module example.com/tinygo\n\ngo 1.22\n",
    )
        .into_response()
}

async fn origin_v2_zip(State(st): State<MockGoOrigin>) -> Response {
    st.artifact_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/zip")],
        st.v2_zip.clone(),
    )
        .into_response()
}

async fn origin_bad_zip(State(st): State<MockGoOrigin>) -> Response {
    if st.corrupt_bad_zip.load(Ordering::SeqCst) {
        (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/zip")],
            Bytes::from_static(b"THIS-IS-NOT-A-VALID-ZIP-ARCHIVE"),
        )
            .into_response()
    } else {
        (StatusCode::NOT_FOUND, "gone").into_response()
    }
}

async fn origin_bad_info() -> Response {
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        "{\"NotVersion\":\"oops\"}",
    )
        .into_response()
}

fn make_go_replica_config(origin_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut go_routes = BTreeMap::new();
    go_routes.insert(
        "default".to_owned(),
        GoProxyRouteConfig {
            upstream_base_url: format!("http://{origin_addr}"),
            allowed_redirect_hosts: vec![],
            allow_sumdb_passthrough: false,
            allowed_sumdb_hosts: vec!["sum.golang.org".into()],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            go_proxy: go_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_native_go_download(goproxy_url: &str, module_spec: &str, mod_cache: &Path) -> String {
    let goproxy = goproxy_url.to_owned();
    let spec = module_spec.to_owned();
    let cache_dir = mod_cache.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let out = Command::new("go")
            .args(["mod", "download", "-json", &spec])
            .env("GOPROXY", &goproxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", &cache_dir)
            .env("GOPATH", &cache_dir)
            .output()
            .expect("native `go` binary must be installed");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            out.status.success(),
            "go mod download {spec} failed (status {:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
        stdout
    })
    .await
    .unwrap()
}

async fn run_go_proxy_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let origin = MockGoOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_go_replica_config(origin.addr, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b = make_go_replica_config(origin.addr, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    let proxy_a = format!("http://{}/go/default", replica_a.data_plane_addr);
    let proxy_b = format!("http://{}/go/default", replica_b.data_plane_addr);

    // 1. Native `go mod download` via Replica A populates .info, .mod, .zip from origin.
    let cache_a = tempfile::tempdir().unwrap();
    let json_a =
        run_native_go_download(&proxy_a, "example.com/tinygo@v0.1.0", cache_a.path()).await;
    assert!(json_a.contains("\"Version\": \"v0.1.0\""));
    let artifacts_after_a = origin.artifact_hits.load(Ordering::SeqCst);
    assert_eq!(artifacts_after_a, 3, "v0.1.0 .info/.mod/.zip fetched once");

    // 2. Native `go mod download` via Replica B with an empty GOMODCACHE hits shared cache (0 origin fetches!).
    let cache_b = tempfile::tempdir().unwrap();
    let json_b =
        run_native_go_download(&proxy_b, "example.com/tinygo@v0.1.0", cache_b.path()).await;
    assert!(json_b.contains("\"Version\": \"v0.1.0\""));
    assert_eq!(
        origin.artifact_hits.load(Ordering::SeqCst),
        artifacts_after_a,
        "Replica B must serve v0.1.0 strictly from shared cache with zero origin fetches"
    );
    assert!(replica_b.state.metrics().snapshot().direct_hits >= 3);
    assert_eq!(replica_b.state.metrics().snapshot().origin_body_bytes, 0);

    // 3. RFC 9110 single-range 206 + 416 on cached .zip from Replica B (0 origin hits).
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let zip_url_b = format!("{proxy_b}/example.com/tinygo/@v/v0.1.0.zip");
    let r206 = client
        .get(&zip_url_b)
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    let expected_cr = format!("bytes 0-15/{}", origin.v1_zip.len());
    assert_eq!(
        r206.headers()
            .get(http::header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
        expected_cr
    );
    let partial_bytes = r206.bytes().await.unwrap();
    assert_eq!(&partial_bytes[..], &origin.v1_zip[..16]);

    let r416 = client
        .get(&zip_url_b)
        .unwrap()
        .header(
            http::header::RANGE,
            HeaderValue::from_static("bytes=999999-"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        origin.artifact_hits.load(Ordering::SeqCst),
        artifacts_after_a,
        "206/416 range probes must not hit origin"
    );

    // 4. Mutable /@v/list: fill on A -> direct-hit on B within 60s -> 304 after window -> force refresh picks up v0.2.0.
    let list_url_a = format!("{proxy_a}/example.com/tinygo/@v/list");
    let list_url_b = format!("{proxy_b}/example.com/tinygo/@v/list");
    let l1 = client.get(&list_url_a).unwrap().send().await.unwrap();
    assert_eq!(l1.status(), StatusCode::OK);
    assert_eq!(l1.bytes().await.unwrap(), Bytes::from_static(b"v0.1.0\n"));
    assert_eq!(origin.list_hits.load(Ordering::SeqCst), 1);

    let l2 = client.get(&list_url_b).unwrap().send().await.unwrap();
    assert_eq!(l2.status(), StatusCode::OK);
    assert_eq!(l2.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(origin.list_hits.load(Ordering::SeqCst), 1);

    // Advance past 60s revalidate window -> conditional 304 revalidation.
    clock.advance(Duration::from_secs(65));
    let l3 = client.get(&list_url_b).unwrap().send().await.unwrap();
    assert_eq!(l3.status(), StatusCode::OK);
    assert_eq!(l3.headers().get("x-ocp-cache").unwrap(), "revalidated-hit");
    assert_eq!(origin.list_304s.load(Ordering::SeqCst), 1);

    // Publish v0.2.0 upstream and run scoped manual refresh immediately (within fresh window).
    origin.publish_v2().await;
    let refresh_res = replica_a
        .state
        .go_proxy()
        .force_refresh_module("default", "example.com/tinygo")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let l4 = client.get(&list_url_b).unwrap().send().await.unwrap();
    assert_eq!(
        l4.bytes().await.unwrap(),
        Bytes::from_static(b"v0.1.0\nv0.2.0\n")
    );

    // 5. Integrity checks: corrupt .zip and corrupt .info return 502 and never publish to shared cache.
    let bad_zip = client
        .get(&format!("{proxy_a}/example.com/badzip/@v/v0.1.0.zip"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_zip.status(), StatusCode::BAD_GATEWAY);

    let bad_info = client
        .get(&format!("{proxy_a}/example.com/badinfo/@v/v0.1.0.info"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_info.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.state.metrics().snapshot().integrity_failures, 2);

    // 6. Private authenticated request bypasses shared cache completely.
    let priv_resp = client
        .get(&list_url_a)
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-token"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    assert_eq!(
        priv_resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(
        priv_resp.bytes().await.unwrap(),
        Bytes::from_static(b"v0.1.0-private\n")
    );
    assert_eq!(origin.private_hits.load(Ordering::SeqCst), 1);

    // Unauthenticated client still receives public cached list (never polluted by private response).
    let pub_after_priv = client.get(&list_url_b).unwrap().send().await.unwrap();
    assert_eq!(
        pub_after_priv.bytes().await.unwrap(),
        Bytes::from_static(b"v0.1.0\nv0.2.0\n")
    );

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn go_proxy_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_go_proxy_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn go_proxy_e2e_dual_replica_live_rustfs() {
    run_go_proxy_dual_replica_suite(live_rustfs_store("ocp-go-e2e").await).await;
}
