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
use omni_cache_proxy::config::{Config, HelmRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

#[derive(Clone)]
struct MockHelmUpstream {
    index_v1: Bytes,
    index_v2: Bytes,
    rel_chart_tgz: Bytes,
    rel_chart_prov: Bytes,
    ext_chart_tgz: Bytes,
    evil_tampered_tgz: Bytes,
    private_index: Bytes,
    version_two: Arc<AtomicBool>,
    index_fetches: Arc<AtomicUsize>,
    chart_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_helm(
    State(st): State<MockHelmUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer private-helm-token" && path == "/index.yaml" {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "text/yaml; charset=utf-8")],
                st.private_index.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/index.yaml" => {
            st.index_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"helm-v2\"", st.index_v2.clone())
            } else {
                ("\"helm-v1\"", st.index_v1.clone())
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
                    (http::header::CONTENT_TYPE, "text/yaml; charset=utf-8"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/charts/demo-1.0.0.tgz" => {
            st.chart_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/gzip")],
                st.rel_chart_tgz.clone(),
            )
                .into_response()
        }
        "/charts/demo-1.0.0.tgz.prov" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            st.rel_chart_prov.clone(),
        )
            .into_response(),
        "/cdn-releases/ext-2.0.0.tgz.prov" if uri.query() == Some("mirror=1") => {
            "external-signature".into_response()
        }
        "/cdn-releases/ext-2.0.0.tgz" => {
            st.chart_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/gzip")],
                st.ext_chart_tgz.clone(),
            )
                .into_response()
        }
        "/charts/evil-0.1.0.tgz" => {
            st.chart_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/gzip")],
                st.evil_tampered_tgz.clone(),
            )
                .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (SocketAddr, MockHelmUpstream, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let rel_chart_tgz = Bytes::from_static(b"\x1f\x8b\x08\x00fake-helm-demo-1.0.0-chart-tgz");
    let ext_chart_tgz = Bytes::from_static(b"\x1f\x8b\x08\x00fake-helm-ext-2.0.0-chart-tgz");
    let evil_tampered_tgz = Bytes::from_static(b"TAMPERED-HELM-CHART");

    let rel_sha = sha256_hex(&rel_chart_tgz);
    let ext_sha = sha256_hex(&ext_chart_tgz);
    let evil_expected_sha = sha256_hex(b"authentic-evil-helm-chart");

    let index_v1 = Bytes::from(format!(
        "apiVersion: v1\n\
         entries:\n\
         \x20\x20demo:\n\
         \x20\x20- apiVersion: v2\n\
         \x20\x20\x20\x20digest: {rel_sha}\n\
         \x20\x20\x20\x20name: demo\n\
         \x20\x20\x20\x20urls:\n\
         \x20\x20\x20\x20- charts/demo-1.0.0.tgz\n\
         \x20\x20\x20\x20version: 1.0.0\n\
         \x20\x20ext:\n\
         \x20\x20- apiVersion: v2\n\
         \x20\x20\x20\x20digest: {ext_sha}\n\
         \x20\x20\x20\x20name: ext\n\
         \x20\x20\x20\x20urls:\n\
         \x20\x20\x20\x20- http://{addr}/cdn-releases/ext-2.0.0.tgz?mirror=1\n\
         \x20\x20\x20\x20version: 2.0.0\n\
         \x20\x20evil:\n\
         \x20\x20- apiVersion: v2\n\
         \x20\x20\x20\x20digest: {evil_expected_sha}\n\
         \x20\x20\x20\x20name: evil\n\
         \x20\x20\x20\x20urls:\n\
         \x20\x20\x20\x20- charts/evil-0.1.0.tgz\n\
         \x20\x20\x20\x20version: 0.1.0\n\
         generated: \"2026-12-22T00:00:00Z\"\n"
    ));

    let index_v2 = Bytes::from(format!(
        "apiVersion: v1\n\
         entries:\n\
         \x20\x20demo:\n\
         \x20\x20- apiVersion: v2\n\
         \x20\x20\x20\x20digest: {rel_sha}\n\
         \x20\x20\x20\x20name: demo\n\
         \x20\x20\x20\x20urls:\n\
         \x20\x20\x20\x20- charts/demo-1.1.0.tgz\n\
         \x20\x20\x20\x20version: 1.1.0\n\
         generated: \"2026-12-22T01:00:00Z\"\n"
    ));

    let st = MockHelmUpstream {
        index_v1,
        index_v2,
        rel_chart_tgz,
        rel_chart_prov: Bytes::from_static(b"-----BEGIN PGP SIGNED MESSAGE-----\nmock-prov\n"),
        ext_chart_tgz,
        evil_tampered_tgz,
        private_index: Bytes::from_static(b"apiVersion: v1\nentries:\n  secret: []\n"),
        version_two: Arc::new(AtomicBool::new(false)),
        index_fetches: Arc::new(AtomicUsize::new(0)),
        chart_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_helm))
        .with_state(st.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut helm = BTreeMap::new();
    helm.insert(
        "jetstack".to_owned(),
        HelmRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            allowed_chart_hosts: vec![],
            require_digest: true,
            max_index_bytes: 16 * 1024 * 1024,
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
            helm,
            ..RoutesConfig::default()
        },
    )
}

async fn run_helm_scenario(store: Arc<dyn ObjectStore>) {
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

    let base_a = format!("http://{}/helm/jetstack", replica_a.data_plane_addr);
    let base_b = format!("http://{}/helm/jetstack", replica_b.data_plane_addr);

    // 1. index.yaml rewrites external absolute URLs per replica while keeping relative URLs intact.
    let idx_a = client
        .get(&format!("{base_a}/index.yaml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_a.status(), StatusCode::OK);
    let idx_txt_a = String::from_utf8(idx_a.bytes().await.unwrap().to_vec()).unwrap();
    assert!(idx_txt_a.contains("- charts/demo-1.0.0.tgz"));
    assert!(
        idx_txt_a.contains("- https://cache-a.example.test/helm/jetstack/charts/ext-2.0.0.tgz")
    );

    let idx_b = client
        .get(&format!("{base_b}/index.yaml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    let idx_txt_b = String::from_utf8(idx_b.bytes().await.unwrap().to_vec()).unwrap();
    assert!(
        idx_txt_b.contains("- https://cache-b.example.test/helm/jetstack/charts/ext-2.0.0.tgz")
    );
    assert_eq!(upstream.index_fetches.load(Ordering::Relaxed), 1);

    // 2. Relative chart + external-URL chart verified against index.yaml SHA-256, then cold Replica B hit + Range.
    let rel_a = client
        .get(&format!("{base_a}/charts/demo-1.0.0.tgz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(rel_a.status(), StatusCode::OK);
    assert_eq!(rel_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(rel_a.bytes().await.unwrap(), upstream.rel_chart_tgz);

    let ext_a = client
        .get(&format!("{base_a}/charts/ext-2.0.0.tgz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ext_a.status(), StatusCode::OK);
    assert_eq!(ext_a.bytes().await.unwrap(), upstream.ext_chart_tgz);
    assert_eq!(upstream.chart_fetches.load(Ordering::Relaxed), 2);

    let rel_b = client
        .get(&format!("{base_b}/charts/demo-1.0.0.tgz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(rel_b.status(), StatusCode::OK);
    assert_eq!(rel_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(rel_b.bytes().await.unwrap(), upstream.rel_chart_tgz);

    let range_b = client
        .get(&format!("{base_b}/charts/demo-1.0.0.tgz"))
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
    assert_eq!(upstream.chart_fetches.load(Ordering::Relaxed), 2);

    for (base, marker) in [(&base_a, "origin-fill"), (&base_b, "direct-hit")] {
        let prov = client
            .get(&format!("{base}/charts/ext-2.0.0.tgz.prov"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(prov.status(), StatusCode::OK);
        assert_eq!(prov.headers()["x-ocp-cache"], marker);
        assert_eq!(prov.bytes().await.unwrap(), "external-signature");
    }

    let prov = client
        .get(&format!("{base_a}/charts/demo-1.0.0.tgz.prov"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(prov.status(), StatusCode::OK);
    assert_eq!(prov.bytes().await.unwrap(), upstream.rel_chart_prov);

    // 3. Tampered chart rejected 502 Bad Gateway.
    let evil = client
        .get(&format!("{base_a}/charts/evil-0.1.0.tgz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(evil.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 4. 304 revalidation + scoped refresh picks up v2 index.yaml.
    clock.advance(Duration::from_secs(120));
    let reval = client
        .get(&format!("{base_b}/index.yaml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(
        reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );

    upstream.version_two.store(true, Ordering::Relaxed);
    let refresh = replica_a
        .state
        .helm()
        .force_refresh_index("jetstack", "index.yaml")
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let v2 = client
        .get(&format!("{base_b}/index.yaml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let v2_txt = String::from_utf8(v2.bytes().await.unwrap().to_vec()).unwrap();
    assert!(v2_txt.contains("version: 1.1.0"));

    // 5. Private Helm credentials strictly pass-through.
    let priv_resp = client
        .get(&format!("{base_a}/index.yaml"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer private-helm-token"),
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

    // 6. ChartMuseum write/push blocked 403 Forbidden.
    let push = client
        .post(&format!("{base_a}/api/charts"))
        .unwrap()
        .body(Bytes::from_static(b"push"))
        .send()
        .await
        .unwrap();
    assert_eq!(push.status(), StatusCode::FORBIDDEN);

    replica_a.abort();
    replica_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn helm_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_helm_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn helm_e2e_dual_replica_live_rustfs() {
    run_helm_scenario(live_rustfs_store("ocp-helm-e2e").await).await;
}
