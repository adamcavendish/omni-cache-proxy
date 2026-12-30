use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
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
use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, CranRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::upstreams::md5_util::md5_hex;

use crate::common::{base_test_config, live_rustfs_store};

fn gzip_bytes(raw: &[u8]) -> Bytes {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    Bytes::from(enc.finish().unwrap())
}

#[derive(Clone)]
struct MockCranUpstream {
    src_packages_gz_v1: Bytes,
    src_packages_gz_v2: Bytes,
    src_packages_rds: Bytes,
    mac_packages_gz: Bytes,
    good_src_tar: Bytes,
    good_mac_tgz: Bytes,
    archive_tar: Bytes,
    evil_tampered_tar: Bytes,
    private_tar: Bytes,
    version_two: Arc<AtomicBool>,
    index_fetches: Arc<AtomicUsize>,
    pkg_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_cran(
    State(st): State<MockCranUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer posit-private-token"
            && path == "/src/contrib/corpR_0.1.0.tar.gz"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/x-gzip")],
                st.private_tar.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/src/contrib/PACKAGES.gz" => {
            st.index_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"cran-v2\"", st.src_packages_gz_v2.clone())
            } else {
                ("\"cran-v1\"", st.src_packages_gz_v1.clone())
            };
            if headers
                .get(http::header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some(etag)
            {
                return (StatusCode::NOT_MODIFIED, [(http::header::ETAG, etag)]).into_response();
            }
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/x-gzip"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/src/contrib/PACKAGES.rds" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/octet-stream")],
            st.src_packages_rds.clone(),
        )
            .into_response(),
        "/bin/macosx/big-sur-arm64/contrib/4.4/PACKAGES.gz" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/x-gzip")],
            st.mac_packages_gz.clone(),
        )
            .into_response(),
        "/src/contrib/tinyR_1.0.0.tar.gz" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/x-gzip")],
                st.good_src_tar.clone(),
            )
                .into_response()
        }
        "/bin/macosx/big-sur-arm64/contrib/4.4/tinyR_1.0.0.tgz" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/x-gzip")],
                st.good_mac_tgz.clone(),
            )
                .into_response()
        }
        "/src/contrib/Archive/tinyR/tinyR_0.9.0.tar.gz" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/x-gzip")],
                st.archive_tar.clone(),
            )
                .into_response()
        }
        "/src/contrib/evilR_0.1.0.tar.gz" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/x-gzip")],
                st.evil_tampered_tar.clone(),
            )
                .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (SocketAddr, MockCranUpstream, tokio::task::JoinHandle<()>) {
    let good_src_tar = Bytes::from_static(b"\x1f\x8b\x08\x00fake-cran-tinyR-1.0.0-source-tarball");
    let good_mac_tgz = Bytes::from_static(b"\x1f\x8b\x08\x00fake-cran-tinyR-1.0.0-macos-binary");
    let archive_tar = Bytes::from_static(b"\x1f\x8b\x08\x00fake-cran-tinyR-0.9.0-archive");
    let evil_tampered_tar = Bytes::from_static(b"TAMPERED-CRAN-TARBALL");

    let src_md5 = md5_hex(&good_src_tar);
    let mac_md5 = md5_hex(&good_mac_tgz);
    let evil_expected_md5 = md5_hex(b"authentic-evilR-bytes");

    let src_v1_txt = format!(
        "Package: tinyR\nVersion: 1.0.0\nMD5sum: {src_md5}\n\n\
         Package: evilR\nVersion: 0.1.0\nMD5sum: {evil_expected_md5}\n"
    );
    let src_v2_txt = format!(
        "Package: tinyR\nVersion: 1.1.0\nMD5sum: {src_md5}\n\n\
         Package: evilR\nVersion: 0.1.0\nMD5sum: {evil_expected_md5}\n"
    );
    let mac_txt = format!("Package: tinyR\nVersion: 1.0.0\nMD5sum: {mac_md5}\n");

    let st = MockCranUpstream {
        src_packages_gz_v1: gzip_bytes(src_v1_txt.as_bytes()),
        src_packages_gz_v2: gzip_bytes(src_v2_txt.as_bytes()),
        src_packages_rds: Bytes::from_static(b"\x1f\x8b\x08\x00mock-rds"),
        mac_packages_gz: gzip_bytes(mac_txt.as_bytes()),
        good_src_tar,
        good_mac_tgz,
        archive_tar,
        evil_tampered_tar,
        private_tar: Bytes::from_static(b"private-posit-r-package"),
        version_two: Arc::new(AtomicBool::new(false)),
        index_fetches: Arc::new(AtomicUsize::new(0)),
        pkg_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_cran))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path) -> Config {
    let mut cran = BTreeMap::new();
    cran.insert(
        "tuna".to_owned(),
        CranRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            allowed_redirect_hosts: vec![],
            require_md5: true,
            max_packages_decompressed_bytes: 16 * 1024 * 1024,
            max_packages_entries: 100_000,
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 86400,
            artifact_retention_ttl_secs: 2_592_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    base_test_config(
        spool_dir,
        "http://127.0.0.1:0",
        RoutesConfig {
            cran,
            ..RoutesConfig::default()
        },
    )
}

async fn run_cran_scenario(store: Arc<dyn ObjectStore>) {
    let (upstream_addr, upstream, upstream_task) = start_mock_upstream().await;
    let clock = Arc::new(MockClock::new(1_750_000_000));
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_config(upstream_addr, spool_a.path());
    let cfg_b = make_config(upstream_addr, spool_b.path());
    let replica_a: RunningReplica = spawn_replica(&cfg_a, store.clone(), clock.clone(), vec![])
        .await
        .unwrap();
    let replica_b: RunningReplica = spawn_replica(&cfg_b, store.clone(), clock.clone(), vec![])
        .await
        .unwrap();

    let client = aioduct::TokioClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let base_a = format!("http://{}/cran/tuna", replica_a.data_plane_addr);
    let base_b = format!("http://{}/cran/tuna", replica_b.data_plane_addr);

    // 1. Source tarball verified via src/contrib/PACKAGES.gz MD5sum, then cold Replica B direct-hit + Range.
    let pkg_a = client
        .get(&format!("{base_a}/src/contrib/tinyR_1.0.0.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_a.status(), StatusCode::OK);
    assert_eq!(pkg_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(pkg_a.bytes().await.unwrap(), upstream.good_src_tar);
    assert_eq!(upstream.pkg_fetches.load(Ordering::Relaxed), 1);

    let pkg_b = client
        .get(&format!("{base_b}/src/contrib/tinyR_1.0.0.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_b.status(), StatusCode::OK);
    assert_eq!(pkg_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(pkg_b.bytes().await.unwrap(), upstream.good_src_tar);

    let range_b = client
        .get(&format!("{base_b}/src/contrib/tinyR_1.0.0.tar.gz"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-3"))
        .send()
        .await
        .unwrap();
    assert_eq!(range_b.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_b.bytes().await.unwrap(),
        Bytes::from_static(b"\x1f\x8b\x08\x00")
    );
    assert_eq!(upstream.pkg_fetches.load(Ordering::Relaxed), 1);

    // 2. macOS binary package verified via bin/macosx/big-sur-arm64/contrib/4.4/PACKAGES.gz + PACKAGES.rds + Archive.
    let mac_resp = client
        .get(&format!(
            "{base_a}/bin/macosx/big-sur-arm64/contrib/4.4/tinyR_1.0.0.tgz"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(mac_resp.status(), StatusCode::OK);
    assert_eq!(mac_resp.bytes().await.unwrap(), upstream.good_mac_tgz);

    let rds_resp = client
        .get(&format!("{base_a}/src/contrib/PACKAGES.rds"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(rds_resp.status(), StatusCode::OK);

    let arch_resp = client
        .get(&format!(
            "{base_a}/src/contrib/Archive/tinyR/tinyR_0.9.0.tar.gz"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), StatusCode::OK);
    assert_eq!(arch_resp.bytes().await.unwrap(), upstream.archive_tar);

    // 3. Tampered package rejected 502 Bad Gateway, never cached.
    let evil_resp = client
        .get(&format!("{base_a}/src/contrib/evilR_0.1.0.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(evil_resp.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 4. Conditional 304 revalidation + scoped refresh picks up v2 PACKAGES.gz.
    clock.advance(Duration::from_secs(120));
    let reval = client
        .get(&format!("{base_b}/src/contrib/PACKAGES.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(reval.status(), StatusCode::OK);
    assert_eq!(
        reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );

    upstream.version_two.store(true, Ordering::Relaxed);
    let refresh = replica_a
        .state
        .cran()
        .force_refresh_contrib("tuna", "src/contrib")
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let v2 = client
        .get(&format!("{base_b}/src/contrib/PACKAGES.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v2.bytes().await.unwrap(), upstream.src_packages_gz_v2);

    // 5. Private repository credentials strictly pass-through (never cached).
    let priv_resp = client
        .get(&format!("{base_a}/src/contrib/corpR_0.1.0.tar.gz"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer posit-private-token"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    assert_eq!(
        priv_resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(upstream.private_fetches.load(Ordering::Relaxed), 1);

    let priv_unauth = client
        .get(&format!("{base_b}/src/contrib/corpR_0.1.0.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_ne!(priv_unauth.status(), StatusCode::OK);

    // 6. Write/upload blocked 403 Forbidden.
    let put = client
        .put(&format!("{base_a}/src/contrib/tinyR_1.0.0.tar.gz"))
        .unwrap()
        .body(Bytes::from_static(b"upload"))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::FORBIDDEN);

    replica_a.abort();
    replica_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn cran_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_cran_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn cran_e2e_dual_replica_live_rustfs() {
    run_cran_scenario(live_rustfs_store("ocp-cran-e2e").await).await;
}
