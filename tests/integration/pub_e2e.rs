use std::collections::BTreeMap;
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
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, PubRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

#[derive(Clone)]
struct MockPubUpstream {
    meta_v1: Bytes,
    meta_v2: Bytes,
    advisories: Bytes,
    good_tar: Bytes,
    evil_meta: Bytes,
    evil_tampered_tar: Bytes,
    private_meta: Bytes,
    version_two: Arc<AtomicBool>,
    meta_fetches: Arc<AtomicUsize>,
    archive_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_pub(
    State(st): State<MockPubUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer private-pub-token"
            && path == "/api/packages/corp_internal"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/vnd.pub.v2+json")],
                st.private_meta.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/api/packages/path" => {
            st.meta_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"path-v2\"", st.meta_v2.clone())
            } else {
                ("\"path-v1\"", st.meta_v1.clone())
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
                    (http::header::CONTENT_TYPE, "application/vnd.pub.v2+json"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/api/packages/path/advisories" => {
            axum::response::Redirect::temporary("/v2/advisories").into_response()
        }
        "/v2/advisories"
            if headers
                .get("accept")
                .is_some_and(|v| v == "application/vnd.pub.v2+json") =>
        {
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/vnd.pub.v2+json")],
                st.advisories.clone(),
            )
                .into_response()
        }
        "/api/archives/path-1.9.1.tar.gz" => {
            st.archive_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/gzip")],
                st.good_tar.clone(),
            )
                .into_response()
        }
        "/api/packages/evil_pkg" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/vnd.pub.v2+json")],
            st.evil_meta.clone(),
        )
            .into_response(),
        "/api/archives/evil_pkg-0.1.0.tar.gz" => {
            st.archive_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/gzip")],
                st.evil_tampered_tar.clone(),
            )
                .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (SocketAddr, MockPubUpstream, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let good_tar = Bytes::from_static(b"\x1f\x8b\x08\x00fake-dart-pub-path-1.9.1-archive");
    let good_sha = sha256_hex(&good_tar);
    let evil_expected_sha = sha256_hex(b"authentic-evil-pkg-bytes");
    let evil_tampered_tar = Bytes::from_static(b"TAMPERED-dart-pub-archive");

    let meta_v1 = Bytes::from(
        serde_json::json!({
            "name": "path",
            "latest": {
                "version": "1.9.1",
                "archive_url": format!("http://{addr}/api/archives/path-1.9.1.tar.gz"),
                "archive_sha256": good_sha,
            },
            "versions": [
                {
                    "version": "1.9.1",
                    "archive_url": format!("http://{addr}/api/archives/path-1.9.1.tar.gz"),
                    "archive_sha256": good_sha,
                }
            ]
        })
        .to_string(),
    );
    let meta_v2 = Bytes::from(
        serde_json::json!({
            "name": "path",
            "latest": {
                "version": "1.9.2",
                "archive_url": format!("http://{addr}/api/archives/path-1.9.2.tar.gz"),
                "archive_sha256": good_sha,
            },
            "versions": [
                {
                    "version": "1.9.1",
                    "archive_url": format!("http://{addr}/api/archives/path-1.9.1.tar.gz"),
                    "archive_sha256": good_sha,
                },
                {
                    "version": "1.9.2",
                    "archive_url": format!("http://{addr}/api/archives/path-1.9.2.tar.gz"),
                    "archive_sha256": good_sha,
                }
            ]
        })
        .to_string(),
    );
    let evil_meta = Bytes::from(
        serde_json::json!({
            "name": "evil_pkg",
            "latest": {
                "version": "0.1.0",
                "archive_url": format!("http://{addr}/api/archives/evil_pkg-0.1.0.tar.gz"),
                "archive_sha256": evil_expected_sha,
            },
            "versions": [
                {
                    "version": "0.1.0",
                    "archive_url": format!("http://{addr}/api/archives/evil_pkg-0.1.0.tar.gz"),
                    "archive_sha256": evil_expected_sha,
                }
            ]
        })
        .to_string(),
    );

    let st = MockPubUpstream {
        meta_v1,
        meta_v2,
        advisories: Bytes::from_static(
            br#"{"advisories":[],"advisoriesUpdated":"2026-12-22T00:00:00Z"}"#,
        ),
        good_tar,
        evil_meta,
        evil_tampered_tar,
        private_meta: Bytes::from_static(br#"{"name":"corp_internal","versions":[]}"#),
        version_two: Arc::new(AtomicBool::new(false)),
        meta_fetches: Arc::new(AtomicUsize::new(0)),
        archive_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_pub))
        .with_state(st.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut pub_dart = BTreeMap::new();
    pub_dart.insert(
        "pubdev".to_owned(),
        PubRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            allowed_archive_hosts: vec![],
            require_sha256: true,
            max_metadata_bytes: 1024 * 1024,
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 86400,
            artifact_retention_ttl_secs: 2_592_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            pub_dart,
            ..RoutesConfig::default()
        },
    )
}

async fn run_pub_scenario(store: Arc<dyn ObjectStore>) {
    let (upstream_addr, upstream, upstream_task) = start_mock_upstream().await;
    let clock = Arc::new(MockClock::new(1_750_000_000));
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_config(
        upstream_addr,
        spool_a.path(),
        "https://cache-a.example.test",
    );
    let cfg_b = make_config(
        upstream_addr,
        spool_b.path(),
        "https://cache-b.example.test",
    );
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

    let base_a = format!("http://{}/pub/pubdev", replica_a.data_plane_addr);
    let base_b = format!("http://{}/pub/pubdev", replica_b.data_plane_addr);

    // 1. Metadata rewritten per-replica with archive_url pointing to proxy, preserving archive_sha256.
    let meta_a = client
        .get(&format!("{base_a}/api/packages/path"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(meta_a.status(), StatusCode::OK);
    let json_a: serde_json::Value = serde_json::from_slice(&meta_a.bytes().await.unwrap()).unwrap();
    assert_eq!(
        json_a["latest"]["archive_url"],
        "https://cache-a.example.test/pub/pubdev/packages/path/versions/1.9.1.tar.gz"
    );
    assert_eq!(upstream.meta_fetches.load(Ordering::Relaxed), 1);

    let meta_b = client
        .get(&format!("{base_b}/api/packages/path"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(meta_b.status(), StatusCode::OK);
    assert_eq!(meta_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    let json_b: serde_json::Value = serde_json::from_slice(&meta_b.bytes().await.unwrap()).unwrap();
    assert_eq!(
        json_b["latest"]["archive_url"],
        "https://cache-b.example.test/pub/pubdev/packages/path/versions/1.9.1.tar.gz"
    );
    assert_eq!(upstream.meta_fetches.load(Ordering::Relaxed), 1);

    // 1b. Security advisories surface cached cleanly.
    let adv = client
        .get(&format!("{base_a}/api/packages/path/advisories"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(adv.status(), StatusCode::OK);

    // 2. Archive verified against archive_sha256 on Replica A, direct-hit + Range on cold Replica B.
    let tar_a = client
        .get(&format!("{base_a}/packages/path/versions/1.9.1.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(tar_a.status(), StatusCode::OK);
    assert_eq!(tar_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(tar_a.bytes().await.unwrap(), upstream.good_tar);
    assert_eq!(upstream.archive_fetches.load(Ordering::Relaxed), 1);

    let tar_b = client
        .get(&format!("{base_b}/packages/path/versions/1.9.1.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(tar_b.status(), StatusCode::OK);
    assert_eq!(tar_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(tar_b.bytes().await.unwrap(), upstream.good_tar);

    let tar_range = client
        .get(&format!("{base_b}/api/archives/path-1.9.1.tar.gz"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-3"))
        .send()
        .await
        .unwrap();
    assert_eq!(tar_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        tar_range.bytes().await.unwrap(),
        Bytes::from_static(b"\x1f\x8b\x08\x00")
    );
    assert_eq!(upstream.archive_fetches.load(Ordering::Relaxed), 1);

    // 3. Tampered archive rejected 502 Bad Gateway and never cached.
    let evil_resp = client
        .get(&format!("{base_a}/packages/evil_pkg/versions/0.1.0.tar.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(evil_resp.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 4. Conditional 304 revalidation + scoped refresh picks up v2.
    clock.advance(Duration::from_secs(120));
    let reval = client
        .get(&format!("{base_b}/api/packages/path"))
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
        .pub_dart()
        .force_refresh_package("pubdev", "path")
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let v2_resp = client
        .get(&format!("{base_b}/api/packages/path"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let v2_json: serde_json::Value =
        serde_json::from_slice(&v2_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(v2_json["latest"]["version"], "1.9.2");

    // 5. Private Hosted Pub credentials strictly pass-through (never cached).
    let priv_resp = client
        .get(&format!("{base_a}/api/packages/corp_internal"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer private-pub-token"),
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
        .get(&format!("{base_b}/api/packages/corp_internal"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_ne!(priv_unauth.status(), StatusCode::OK);

    // 6. Write / dart pub publish blocked 403 Forbidden.
    let publish = client
        .post(&format!("{base_a}/api/packages/versions/new"))
        .unwrap()
        .body(Bytes::from_static(b"publish"))
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::FORBIDDEN);

    replica_a.abort();
    replica_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn pub_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_pub_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn pub_e2e_dual_replica_live_rustfs() {
    run_pub_scenario(live_rustfs_store("ocp-pub-e2e").await).await;
}
