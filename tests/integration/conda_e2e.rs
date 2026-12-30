use std::collections::BTreeMap;
use std::net::SocketAddr;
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

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::{Clock, MockClock};
use omni_cache_proxy::config::{CondaRouteConfig, Config, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

#[derive(Clone)]
struct MockCondaUpstream {
    repodata_v1_zst: Bytes,
    repodata_v2_zst: Bytes,
    repodata_v1_json: Bytes,
    channeldata_json: Bytes,
    conda_pkg_bytes: Bytes,
    tarbz2_pkg_bytes: Bytes,
    tampered_pkg_bytes: Bytes,
    private_pkg_bytes: Bytes,
    version_two: Arc<AtomicBool>,
    repodata_fetches: Arc<AtomicUsize>,
    pkg_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_conda(
    State(st): State<MockCondaUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer conda-secret"
            && path == "/pkgs/main/noarch/private-1.0-0.conda"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.private_pkg_bytes.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/pkgs/main/channeldata.json" => {
            let etag = "\"cd-v1\"";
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
                    (http::header::CONTENT_TYPE, "application/json"),
                    (http::header::ETAG, etag),
                ],
                st.channeldata_json.clone(),
            )
                .into_response()
        }
        "/pkgs/main/noarch/repodata.json.zst" => {
            st.repodata_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"repodata-v2\"", st.repodata_v2_zst.clone())
            } else {
                ("\"repodata-v1\"", st.repodata_v1_zst.clone())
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
                    (http::header::CONTENT_TYPE, "application/zstd"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/pkgs/main/noarch/repodata.json" => {
            st.repodata_fetches.fetch_add(1, Ordering::Relaxed);
            let etag = "\"repodata-json-v1\"";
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
                    (http::header::CONTENT_TYPE, "application/json"),
                    (http::header::ETAG, etag),
                ],
                st.repodata_v1_json.clone(),
            )
                .into_response()
        }
        "/pkgs/main/noarch/demo-1.0-py_0.conda" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/octet-stream"),
                    (http::header::ETAG, "\"demo-conda\""),
                ],
                st.conda_pkg_bytes.clone(),
            )
                .into_response()
        }
        "/pkgs/main/noarch/legacy-1.0-0.tar.bz2" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/x-bzip2"),
                    (http::header::ETAG, "\"legacy-tbz2\""),
                ],
                st.tarbz2_pkg_bytes.clone(),
            )
                .into_response()
        }
        "/pkgs/main/noarch/bad-1.0-py_0.conda" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.tampered_pkg_bytes.clone(),
            )
                .into_response()
        }
        "/pkgs/main/noarch/ghost-1.0-py_0.conda" => {
            st.pkg_fetches.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, Bytes::from_static(b"ghost-bytes")).into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (SocketAddr, MockCondaUpstream, tokio::task::JoinHandle<()>) {
    let conda_pkg_bytes = Bytes::from(
        vec![0x50u8, 0x4b, 0x03, 0x04]
            .into_iter()
            .chain(
                b"demo-conda-archive-payload-0123456789abcdef"
                    .iter()
                    .copied(),
            )
            .collect::<Vec<u8>>(),
    );
    let tarbz2_pkg_bytes = Bytes::from_static(b"BZh91AY&SY-legacy-tar-bz2-payload-9876543210");
    let tampered_pkg_bytes = Bytes::from_static(b"CORRUPTED-CONDA-ARCHIVE-BYTES");
    let private_pkg_bytes = Bytes::from_static(b"PRIVATE-CONDA-TOKEN-ARTIFACT");

    let expected_bad_sha = sha256_hex(b"expected-clean-bytes-not-corrupted");
    let v1_json = format!(
        r#"{{
  "info": {{"subdir": "noarch"}},
  "packages": {{
    "legacy-1.0-0.tar.bz2": {{
      "sha256": "{}",
      "size": {}
    }}
  }},
  "packages.conda": {{
    "demo-1.0-py_0.conda": {{
      "sha256": "{}",
      "size": {}
    }},
    "bad-1.0-py_0.conda": {{
      "sha256": "{expected_bad_sha}",
      "size": {}
    }}
  }}
}}"#,
        sha256_hex(&tarbz2_pkg_bytes),
        tarbz2_pkg_bytes.len(),
        sha256_hex(&conda_pkg_bytes),
        conda_pkg_bytes.len(),
        tampered_pkg_bytes.len()
    );
    let v2_json = v1_json.replace(
        "\"subdir\": \"noarch\"",
        "\"subdir\": \"noarch\", \"rev\": 2",
    );

    let repodata_v1_zst = Bytes::from(zstd::stream::encode_all(v1_json.as_bytes(), 3).unwrap());
    let repodata_v2_zst = Bytes::from(zstd::stream::encode_all(v2_json.as_bytes(), 3).unwrap());
    let repodata_v1_json = Bytes::from(v1_json);
    let channeldata_json =
        Bytes::from_static(br#"{"channeldata_version": 1, "subdirs": ["noarch"]}"#);

    let st = MockCondaUpstream {
        repodata_v1_zst,
        repodata_v2_zst,
        repodata_v1_json,
        channeldata_json,
        conda_pkg_bytes,
        tarbz2_pkg_bytes,
        tampered_pkg_bytes,
        private_pkg_bytes,
        version_two: Arc::new(AtomicBool::new(false)),
        repodata_fetches: Arc::new(AtomicUsize::new(0)),
        pkg_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_conda))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &std::path::Path) -> Config {
    let mut conda = BTreeMap::new();
    conda.insert(
        "anaconda".to_owned(),
        CondaRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 300,
            metadata_retention_ttl_secs: 86400,
            artifact_retention_ttl_secs: 2_592_000,
            max_repodata_decompressed_bytes: 16 * 1024 * 1024,
            max_repodata_entries: 100_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        "http://127.0.0.1:0",
        RoutesConfig {
            conda,
            ..RoutesConfig::default()
        },
    )
}

async fn run_conda_scenario(store: Arc<dyn ObjectStore>) {
    let (upstream_addr, upstream, upstream_task) = start_mock_upstream().await;
    let clock: Arc<dyn Clock> = Arc::new(MockClock::new(1_750_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();
    let cfg_a = make_config(upstream_addr, spool_a.path());
    let cfg_b = make_config(upstream_addr, spool_b.path());

    let rep_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), Arc::clone(&clock), vec![])
            .await
            .unwrap();
    let rep_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), Arc::clone(&clock), vec![])
            .await
            .unwrap();

    let client = aioduct::TokioClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    let base_a = format!("http://{}", rep_a.data_plane_addr);
    let base_b = format!("http://{}", rep_b.data_plane_addr);

    // 1. Replica A warms channeldata.json, repodata.json.zst, .conda, and .tar.bz2.
    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/channeldata.json"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.channeldata_json);

    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/demo-1.0-py_0.conda"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.conda_pkg_bytes);

    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/legacy-1.0-0.tar.bz2"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.tarbz2_pkg_bytes);

    assert_eq!(upstream.repodata_fetches.load(Ordering::Relaxed), 1);
    assert_eq!(upstream.pkg_fetches.load(Ordering::Relaxed), 2);

    // 2. Cold Replica B reuses channeldata.json, repodata.json.zst, .conda, .tar.bz2, and 206 Range with ZERO origin traffic.
    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/channeldata.json"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.channeldata_json);

    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/repodata.json.zst"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.repodata_v1_zst);

    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/demo-1.0-py_0.conda"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.conda_pkg_bytes);

    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/demo-1.0-py_0.conda"
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(
        resp.bytes().await.unwrap(),
        upstream.conda_pkg_bytes.slice(0..16)
    );

    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/legacy-1.0-0.tar.bz2"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.tarbz2_pkg_bytes);

    // Conditional 304 on Replica B.
    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/repodata.json.zst"
        ))
        .unwrap()
        .header(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("\"repodata-v1\""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

    let b_snap = rep_b.state.metrics().snapshot();
    assert_eq!(b_snap.origin_full_fetches, 0);
    assert_eq!(b_snap.origin_body_bytes, 0);
    assert_eq!(b_snap.direct_hits, 6);

    // 3. Tampered package rejected 502 and never cached.
    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/bad-1.0-py_0.conda"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(rep_a.state.metrics().snapshot().integrity_failures, 1);

    // 4. Unlisted package rejected 404 without fetching upstream package bytes.
    let pkg_fetches_before_ghost = upstream.pkg_fetches.load(Ordering::Relaxed);
    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/ghost-1.0-py_0.conda"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        upstream.pkg_fetches.load(Ordering::Relaxed),
        pkg_fetches_before_ghost
    );

    // 5. Private authenticated request passes through without caching.
    let resp = client
        .get(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/private-1.0-0.conda"
        ))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer conda-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(
        resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    assert_eq!(resp.bytes().await.unwrap(), upstream.private_pkg_bytes);
    assert_eq!(upstream.private_fetches.load(Ordering::Relaxed), 1);

    // 6. Write method rejected 405.
    let resp = client
        .put(&format!(
            "{base_a}/conda/anaconda/pkgs/main/noarch/demo-1.0-py_0.conda"
        ))
        .unwrap()
        .body(Bytes::from_static(b"nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 7. Scoped subdir refresh: unchanged on 304, then updated after upstream rotates repodata.
    let unchanged = rep_a
        .state
        .conda()
        .force_refresh_subdir("anaconda", "pkgs/main/noarch")
        .await;
    assert_eq!(unchanged.outcome, ResourceRefreshOutcome::Unchanged);

    upstream.version_two.store(true, Ordering::Relaxed);
    let updated = rep_a
        .state
        .conda()
        .force_refresh_subdir("anaconda", "pkgs/main/noarch")
        .await;
    assert_eq!(updated.outcome, ResourceRefreshOutcome::Updated);

    let resp = client
        .get(&format!(
            "{base_b}/conda/anaconda/pkgs/main/noarch/repodata.json.zst"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), upstream.repodata_v2_zst);

    rep_a.abort();
    rep_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn conda_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_conda_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn conda_e2e_dual_replica_live_rustfs() {
    run_conda_scenario(live_rustfs_store("ocp-conda-e2e").await).await;
}
