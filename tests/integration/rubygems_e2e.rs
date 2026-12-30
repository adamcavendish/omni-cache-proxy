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
use omni_cache_proxy::config::{Config, RoutesConfig, RubyGemsRouteConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

#[derive(Clone)]
struct MockRubyGemsUpstream {
    names_body: Bytes,
    versions_body: Bytes,
    info_tiny_v1: Bytes,
    info_tiny_v2: Bytes,
    info_aws: Bytes,
    info_evil: Bytes,
    specs_gz: Bytes,
    quick_spec: Bytes,
    tiny_gem: Bytes,
    aws_platform_gem: Bytes,
    evil_tampered_gem: Bytes,
    private_gem: Bytes,
    version_two: Arc<AtomicBool>,
    info_fetches: Arc<AtomicUsize>,
    gem_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_rubygems(
    State(st): State<MockRubyGemsUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer private-gem-token"
            && path == "/gems/corp-secret-0.1.0.gem"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.private_gem.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/names" => (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (http::header::ETAG, "\"names-v1\""),
            ],
            st.names_body.clone(),
        )
            .into_response(),
        "/versions" => (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (http::header::ETAG, "\"versions-v1\""),
            ],
            st.versions_body.clone(),
        )
            .into_response(),
        "/info/tiny-gem" => {
            st.info_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"tiny-v2\"", st.info_tiny_v2.clone())
            } else {
                ("\"tiny-v1\"", st.info_tiny_v1.clone())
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
                    (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/info/aws-sdk-core" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            st.info_aws.clone(),
        )
            .into_response(),
        "/info/evil-gem" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            st.info_evil.clone(),
        )
            .into_response(),
        "/specs.4.8.gz" => (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/x-gzip"),
                (http::header::ETAG, "\"specs-v1\""),
            ],
            st.specs_gz.clone(),
        )
            .into_response(),
        "/quick/Marshal.4.8/tiny-gem-1.0.0.gemspec.rz" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/octet-stream")],
            st.quick_spec.clone(),
        )
            .into_response(),
        "/gems/tiny-gem-1.0.0.gem" => {
            st.gem_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.tiny_gem.clone(),
            )
                .into_response()
        }
        "/gems/aws-sdk-core-3.190.0-x86_64-linux.gem" => {
            st.gem_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.aws_platform_gem.clone(),
            )
                .into_response()
        }
        "/gems/evil-gem-1.0.0.gem" => {
            st.gem_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                st.evil_tampered_gem.clone(),
            )
                .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (
    SocketAddr,
    MockRubyGemsUpstream,
    tokio::task::JoinHandle<()>,
) {
    let tiny_gem = Bytes::from_static(b"fake-tiny-gem-tarball-payload-1.0.0");
    let aws_platform_gem = Bytes::from_static(b"fake-aws-sdk-core-linux-gem-3.190.0");
    let evil_expected_gem = Bytes::from_static(b"authentic-evil-gem-bytes");
    let evil_tampered_gem = Bytes::from_static(b"TAMPERED-evil-gem-bytes");

    let tiny_sha = sha256_hex(&tiny_gem);
    let aws_sha = sha256_hex(&aws_platform_gem);
    let evil_sha = sha256_hex(&evil_expected_gem);

    let info_tiny_v1 = Bytes::from(format!("---\n1.0.0 |checksum:{tiny_sha},ruby:>= 3.0\n"));
    let info_tiny_v2 = Bytes::from(format!(
        "---\n1.0.0 |checksum:{tiny_sha},ruby:>= 3.0\n1.1.0 |checksum:{tiny_sha},ruby:>= 3.0\n"
    ));
    let info_aws = Bytes::from(format!(
        "---\n3.190.0-x86_64-linux |checksum:{aws_sha},ruby:>= 3.0\n"
    ));
    let info_evil = Bytes::from(format!("---\n1.0.0 |checksum:{evil_sha}\n"));

    let st = MockRubyGemsUpstream {
        names_body: Bytes::from_static(b"---\naws-sdk-core\nevil-gem\ntiny-gem\n"),
        versions_body: Bytes::from_static(
            b"created_at: 2026-12-22T00:00:00Z\n---\ntiny-gem 1.0.0 abcdef\n",
        ),
        info_tiny_v1,
        info_tiny_v2,
        info_aws,
        info_evil,
        specs_gz: Bytes::from_static(b"\x1f\x8b\x08\x00mock-specs-gz"),
        quick_spec: Bytes::from_static(b"x\x9cmock-gemspec-rz"),
        tiny_gem,
        aws_platform_gem,
        evil_tampered_gem,
        private_gem: Bytes::from_static(b"private-corp-gem-bytes"),
        version_two: Arc::new(AtomicBool::new(false)),
        info_fetches: Arc::new(AtomicUsize::new(0)),
        gem_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_rubygems))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path) -> Config {
    let mut rubygems = BTreeMap::new();
    rubygems.insert(
        "default".to_owned(),
        RubyGemsRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            compact_index_base_url: None,
            allowed_redirect_hosts: vec![],
            require_checksum: true,
            max_info_bytes: 1024 * 1024,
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
            rubygems,
            ..RoutesConfig::default()
        },
    )
}

async fn run_rubygems_scenario(store: Arc<dyn ObjectStore>) {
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

    let base_a = format!("http://{}/rubygems/default", replica_a.data_plane_addr);
    let base_b = format!("http://{}/rubygems/default", replica_b.data_plane_addr);

    // 1. Compact Index /versions + Range slice (Bundler incremental fetch) + legacy specs.4.8.gz.
    let ver_a = client
        .get(&format!("{base_a}/versions"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ver_a.status(), StatusCode::OK);
    let ver_bytes = ver_a.bytes().await.unwrap();
    assert!(ver_bytes.starts_with(b"created_at:"));

    let range_b = client
        .get(&format!("{base_b}/versions"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-10"))
        .send()
        .await
        .unwrap();
    assert_eq!(range_b.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_b.bytes().await.unwrap(),
        Bytes::from_static(b"created_at:")
    );

    let specs_a = client
        .get(&format!("{base_a}/specs.4.8.gz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(specs_a.status(), StatusCode::OK);
    assert_eq!(specs_a.bytes().await.unwrap(), upstream.specs_gz);

    let quick_a = client
        .get(&format!(
            "{base_a}/quick/Marshal.4.8/tiny-gem-1.0.0.gemspec.rz"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(quick_a.status(), StatusCode::OK);
    assert_eq!(quick_a.bytes().await.unwrap(), upstream.quick_spec);

    // 2. Gem download verified against Compact Index /info/tiny-gem, then cold Replica B direct-hit.
    let gem_a = client
        .get(&format!("{base_a}/gems/tiny-gem-1.0.0.gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(gem_a.status(), StatusCode::OK);
    assert_eq!(gem_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(gem_a.bytes().await.unwrap(), upstream.tiny_gem);
    assert_eq!(upstream.gem_fetches.load(Ordering::Relaxed), 1);

    let gem_b = client
        .get(&format!("{base_b}/gems/tiny-gem-1.0.0.gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(gem_b.status(), StatusCode::OK);
    assert_eq!(gem_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(gem_b.bytes().await.unwrap(), upstream.tiny_gem);
    assert_eq!(
        upstream.gem_fetches.load(Ordering::Relaxed),
        1,
        "cold Replica B must serve cached .gem with 0 additional origin fetches"
    );

    // 3. Multi-hyphen + platform-suffixed gem name resolution & SHA-256 verification.
    let aws_resp = client
        .get(&format!(
            "{base_a}/gems/aws-sdk-core-3.190.0-x86_64-linux.gem"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(aws_resp.status(), StatusCode::OK);
    assert_eq!(aws_resp.bytes().await.unwrap(), upstream.aws_platform_gem);

    // 4. Tampered .gem rejected 502 Bad Gateway, integrity_failures incremented, never cached.
    let evil_resp = client
        .get(&format!("{base_a}/gems/evil-gem-1.0.0.gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(evil_resp.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 5. Revalidation (304 Not Modified) after revalidate_after_secs, then scoped refresh picks up v2.
    let fetches_before_reval = upstream.info_fetches.load(Ordering::Relaxed);
    clock.advance(Duration::from_secs(120));
    let info_reval = client
        .get(&format!("{base_b}/info/tiny-gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(info_reval.status(), StatusCode::OK);
    assert_eq!(
        info_reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(
        upstream.info_fetches.load(Ordering::Relaxed),
        fetches_before_reval + 1
    );

    upstream.version_two.store(true, Ordering::Relaxed);
    let refresh = replica_a
        .state
        .rubygems()
        .force_refresh_resource("default", "tiny-gem")
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let info_v2 = client
        .get(&format!("{base_b}/info/tiny-gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(info_v2.status(), StatusCode::OK);
    assert_eq!(info_v2.bytes().await.unwrap(), upstream.info_tiny_v2);

    // 6. Private gem credentials strictly pass-through (never cached).
    let priv_1 = client
        .get(&format!("{base_a}/gems/corp-secret-0.1.0.gem"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer private-gem-token"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_1.status(), StatusCode::OK);
    assert_eq!(
        priv_1.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(priv_1.bytes().await.unwrap(), upstream.private_gem);

    let priv_unauth = client
        .get(&format!("{base_b}/gems/corp-secret-0.1.0.gem"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_ne!(
        priv_unauth.status(),
        StatusCode::OK,
        "private gem must never leak to unauthenticated clients"
    );
    assert_eq!(upstream.private_fetches.load(Ordering::Relaxed), 1);

    // 7. Write/push methods blocked 403 Forbidden.
    let push = client
        .post(&format!("{base_a}/api/v1/gems"))
        .unwrap()
        .body(Bytes::from_static(b"push-payload"))
        .send()
        .await
        .unwrap();
    assert_eq!(push.status(), StatusCode::FORBIDDEN);

    replica_a.abort();
    replica_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn rubygems_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_rubygems_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn rubygems_e2e_dual_replica_live_rustfs() {
    run_rubygems_scenario(live_rustfs_store("ocp-rubygems-e2e").await).await;
}
