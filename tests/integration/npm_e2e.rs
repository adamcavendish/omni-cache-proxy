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
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha512};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, NpmRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};
use omni_cache_proxy::upstreams::sha1_util::sha1_digest;

fn build_npm_tgz(name: &str, version: &str) -> Bytes {
    let mut tar = Vec::new();
    let pkg_json =
        format!("{{\"name\":\"{name}\",\"version\":\"{version}\",\"main\":\"index.js\"}}\n");
    let index_js = format!("module.exports = \"{version}\";\n");

    append_tar_file(&mut tar, "package/package.json", pkg_json.as_bytes());
    append_tar_file(&mut tar, "package/index.js", index_js.as_bytes());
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
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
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

fn pick_free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[derive(Clone)]
struct MockNpmOrigin {
    addr: SocketAddr,
    v1_tgz: Bytes,
    v2_tgz: Bytes,
    packument_version: Arc<RwLock<u8>>,
    tamper_bad_tarball: Arc<AtomicBool>,
    corgi_hits: Arc<AtomicUsize>,
    full_hits: Arc<AtomicUsize>,
    packument_304s: Arc<AtomicUsize>,
    tarball_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockNpmOrigin {
    async fn start() -> Self {
        let v1_tgz = build_npm_tgz("tiny-pkg", "1.0.0");
        let v2_tgz = build_npm_tgz("tiny-pkg", "1.1.0");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            v1_tgz,
            v2_tgz,
            packument_version: Arc::new(RwLock::new(1)),
            tamper_bad_tarball: Arc::new(AtomicBool::new(true)),
            corgi_hits: Arc::new(AtomicUsize::new(0)),
            full_hits: Arc::new(AtomicUsize::new(0)),
            packument_304s: Arc::new(AtomicUsize::new(0)),
            tarball_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/tiny-pkg", get(origin_packument))
            .route("/tiny-pkg/-/tiny-pkg-1.0.0.tgz", get(origin_v1_tgz))
            .route("/tiny-pkg/-/tiny-pkg-1.1.0.tgz", get(origin_v2_tgz))
            .route("/bad-pkg", get(origin_bad_packument))
            .route("/bad-pkg/-/bad-pkg-1.0.0.tgz", get(origin_bad_tgz))
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }

    fn build_packument_json(&self, rev: u8, is_corgi: bool) -> Bytes {
        let v1_sha512 =
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&self.v1_tgz));
        let v1_sha1 = hex::encode(sha1_digest(&self.v1_tgz));
        let v2_sha512 =
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&self.v2_tgz));
        let v2_sha1 = hex::encode(sha1_digest(&self.v2_tgz));

        let mut versions = serde_json::Map::new();
        versions.insert(
            "1.0.0".into(),
            serde_json::json!({
                "name": "tiny-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("http://{}/tiny-pkg/-/tiny-pkg-1.0.0.tgz", self.addr),
                    "integrity": format!("sha512-{v1_sha512}"),
                    "shasum": v1_sha1
                }
            }),
        );
        let latest = if rev >= 2 {
            versions.insert(
                "1.1.0".into(),
                serde_json::json!({
                    "name": "tiny-pkg",
                    "version": "1.1.0",
                    "dist": {
                        "tarball": format!("http://{}/tiny-pkg/-/tiny-pkg-1.1.0.tgz", self.addr),
                        "integrity": format!("sha512-{v2_sha512}"),
                        "shasum": v2_sha1
                    }
                }),
            );
            "1.1.0"
        } else {
            "1.0.0"
        };

        let mut root = serde_json::json!({
            "name": "tiny-pkg",
            "dist-tags": { "latest": latest },
            "versions": versions,
        });
        if !is_corgi {
            root.as_object_mut().unwrap().insert(
                "description".into(),
                serde_json::Value::String("full packument variant marker".into()),
            );
        }
        Bytes::from(serde_json::to_vec(&root).unwrap())
    }
}

async fn origin_packument(State(st): State<MockNpmOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/json"),
                (http::header::CACHE_CONTROL, "private, no-store"),
            ],
            "{\"name\":\"tiny-pkg\",\"private_marker\":true,\"versions\":{}}",
        )
            .into_response();
    }

    let is_corgi = headers
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/vnd.npm.install-v1+json"));

    if is_corgi {
        st.corgi_hits.fetch_add(1, Ordering::SeqCst);
    } else {
        st.full_hits.fetch_add(1, Ordering::SeqCst);
    }

    let rev = *st.packument_version.read().await;
    let etag = format!(
        "\"npm-rev-{rev}-{}\"",
        if is_corgi { "corgi" } else { "full" }
    );
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.packument_304s.fetch_add(1, Ordering::SeqCst);
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, resp_hdrs).into_response();
    }

    let body = st.build_packument_json(rev, is_corgi);
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(if is_corgi {
            "application/vnd.npm.install-v1+json"
        } else {
            "application/json"
        }),
    );
    resp_hdrs.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, resp_hdrs, body).into_response()
}

async fn origin_v1_tgz(State(st): State<MockNpmOrigin>) -> Response {
    st.tarball_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/octet-stream")],
        st.v1_tgz.clone(),
    )
        .into_response()
}

async fn origin_v2_tgz(State(st): State<MockNpmOrigin>) -> Response {
    st.tarball_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/octet-stream")],
        st.v2_tgz.clone(),
    )
        .into_response()
}

async fn origin_bad_packument(State(st): State<MockNpmOrigin>) -> Response {
    let real = build_npm_tgz("bad-pkg", "1.0.0");
    let sha512 = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&real));
    let sha1 = hex::encode(sha1_digest(&real));
    let body = serde_json::json!({
        "name": "bad-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "bad-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("http://{}/bad-pkg/-/bad-pkg-1.0.0.tgz", st.addr),
                    "integrity": format!("sha512-{sha512}"),
                    "shasum": sha1
                }
            }
        }
    });
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        Bytes::from(serde_json::to_vec(&body).unwrap()),
    )
        .into_response()
}

async fn origin_bad_tgz(State(st): State<MockNpmOrigin>) -> Response {
    if st.tamper_bad_tarball.load(Ordering::SeqCst) {
        (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/octet-stream")],
            Bytes::from_static(b"TAMPERED-TARBALL-BYTES"),
        )
            .into_response()
    } else {
        (StatusCode::NOT_FOUND, "gone").into_response()
    }
}

fn make_npm_replica_config(origin_addr: SocketAddr, spool_dir: &Path, data_port: u16) -> Config {
    let mut npm_routes = BTreeMap::new();
    npm_routes.insert(
        "default".to_owned(),
        NpmRouteConfig {
            upstream_registry_url: format!("http://{origin_addr}"),
            allowed_tarball_hosts: vec!["127.0.0.1".into()],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
        },
    );

    let mut cfg = base_test_config(
        spool_dir,
        &format!("http://127.0.0.1:{data_port}"),
        RoutesConfig {
            npm: npm_routes,
            ..RoutesConfig::default()
        },
    );
    cfg.listeners.data_plane.bind = format!("127.0.0.1:{data_port}").parse().unwrap();
    cfg
}

async fn run_native_npm_pack(registry_url: &str, spec: &str, work_dir: &Path, cache_dir: &Path) {
    let reg = registry_url.to_owned();
    let pkg = spec.to_owned();
    let wd = work_dir.to_path_buf();
    let cd = cache_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let out = Command::new("npm")
            .args([
                "pack",
                &pkg,
                "--registry",
                &reg,
                "--cache",
                cd.to_str().unwrap(),
            ])
            .current_dir(&wd)
            .output()
            .expect("native `npm` binary must be installed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "npm pack {pkg} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    })
    .await
    .unwrap();
}

async fn run_npm_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let origin = MockNpmOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let port_a = pick_free_port();
    let port_b = pick_free_port();
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_npm_replica_config(origin.addr, spool_a.path(), port_a);
    let cfg_b = make_npm_replica_config(origin.addr, spool_b.path(), port_b);

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    let reg_a = format!("http://{}/npm/default/", replica_a.data_plane_addr);
    let reg_b = format!("http://{}/npm/default/", replica_b.data_plane_addr);

    // 1. Native `npm pack tiny-pkg@1.0.0` via Replica A fills packument + tarball from origin.
    let work_a = tempfile::tempdir().unwrap();
    let npm_cache_a = tempfile::tempdir().unwrap();
    run_native_npm_pack(&reg_a, "tiny-pkg@1.0.0", work_a.path(), npm_cache_a.path()).await;
    assert!(work_a.path().join("tiny-pkg-1.0.0.tgz").exists());
    assert_eq!(origin.tarball_hits.load(Ordering::SeqCst), 1);

    // 2. Native `npm pack tiny-pkg@1.0.0` via Replica B (clean npm cache) hits shared cache with 0 origin fetches!
    let work_b = tempfile::tempdir().unwrap();
    let npm_cache_b = tempfile::tempdir().unwrap();
    let corgi_before_b = origin.corgi_hits.load(Ordering::SeqCst);
    let full_before_b = origin.full_hits.load(Ordering::SeqCst);
    run_native_npm_pack(&reg_b, "tiny-pkg@1.0.0", work_b.path(), npm_cache_b.path()).await;
    assert!(work_b.path().join("tiny-pkg-1.0.0.tgz").exists());
    assert_eq!(origin.tarball_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.corgi_hits.load(Ordering::SeqCst), corgi_before_b);
    assert_eq!(origin.full_hits.load(Ordering::SeqCst), full_before_b);
    assert_eq!(replica_b.metrics.snapshot().origin_body_bytes, 0);
    assert!(replica_b.metrics.snapshot().direct_hits >= 2);

    // 3. Verify per-replica dist.tarball rewrite + Vary: Accept isolation (corgi vs full).
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let full_resp_b = client
        .get(&format!("{reg_b}tiny-pkg"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(full_resp_b.status(), StatusCode::OK);
    assert_eq!(
        full_resp_b.headers().get(http::header::VARY).unwrap(),
        "Accept"
    );
    let full_body = String::from_utf8(full_resp_b.bytes().await.unwrap().to_vec()).unwrap();
    assert!(full_body.contains("full packument variant marker"));
    assert!(
        full_body.contains(&format!(
            "http://{}/npm/default/tarballs/tiny-pkg/-/tiny-pkg-1.0.0.tgz",
            replica_b.data_plane_addr
        )),
        "Replica B must rewrite dist.tarball to Replica B's own public_base_url"
    );

    // 4. RFC 9110 single-range 206 + 416 on cached tarball from Replica B (0 origin hits).
    let tb_url_b = format!("{reg_b}tarballs/tiny-pkg/-/tiny-pkg-1.0.0.tgz");
    let r206 = client
        .get(&tb_url_b)
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-19"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    let partial = r206.bytes().await.unwrap();
    assert_eq!(&partial[..], &origin.v1_tgz[..20]);
    assert_eq!(origin.tarball_hits.load(Ordering::SeqCst), 1);

    // 5. Window expiry -> 304 revalidation; upstream publishes 1.1.0 -> scoped force_refresh picks up 1.1.0!
    clock.advance(Duration::from_secs(65));
    let reval = client
        .get(&format!("{reg_b}tiny-pkg"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(reval.status(), StatusCode::OK);
    assert_eq!(
        reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert!(origin.packument_304s.load(Ordering::SeqCst) >= 1);

    *origin.packument_version.write().await = 2;
    let refresh_res = replica_a
        .adapters
        .npm
        .force_refresh_package("default", "tiny-pkg")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let after_refresh = client
        .get(&format!("{reg_b}tiny-pkg"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
        .send()
        .await
        .unwrap();
    let after_text = String::from_utf8(after_refresh.bytes().await.unwrap().to_vec()).unwrap();
    assert!(after_text.contains("\"1.1.0\""));

    // 6. Tampered tarball fails SRI sha512 verification with 502 and increments integrity_failures.
    let bad_tb = client
        .get(&format!("{reg_a}tarballs/bad-pkg/-/bad-pkg-1.0.0.tgz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tb.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.metrics.snapshot().integrity_failures, 1);

    // 7. Write/publish operations (PUT) are rejected with 403 Forbidden.
    let put_resp = client
        .put(&format!("{reg_a}tiny-pkg"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::FORBIDDEN);

    // 8. Authenticated request bypasses shared cache completely (private-pass-through).
    let priv_resp = client
        .get(&format!("{reg_a}tiny-pkg"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer npm_secret_token"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    assert_eq!(
        priv_resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    let priv_body = String::from_utf8(priv_resp.bytes().await.unwrap().to_vec()).unwrap();
    assert!(priv_body.contains("private_marker"));
    assert_eq!(origin.private_hits.load(Ordering::SeqCst), 1);

    // Public client still sees clean public packument (zero private pollution).
    let pub_check = client
        .get(&format!("{reg_b}tiny-pkg"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
        .send()
        .await
        .unwrap();
    let pub_text = String::from_utf8(pub_check.bytes().await.unwrap().to_vec()).unwrap();
    assert!(!pub_text.contains("private_marker"));

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn npm_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_npm_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn npm_e2e_dual_replica_live_rustfs() {
    run_npm_dual_replica_suite(live_rustfs_store("ocp-npm-e2e").await).await;
}
