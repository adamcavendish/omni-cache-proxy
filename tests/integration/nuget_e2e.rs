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
use base64::Engine as _;
use bytes::Bytes;
use sha2::{Digest, Sha512};
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, NuGetRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::upstreams::md5_util::md5_digest;

use crate::common::{base_test_config, live_rustfs_store};

#[derive(Clone)]
struct MockNuGetUpstream {
    service_index: Bytes,
    versions_v1: Bytes,
    versions_v2: Bytes,
    registration_json: Bytes,
    good_nupkg: Bytes,
    good_sha512_b64: String,
    good_md5_b64: String,
    good_nuspec: Bytes,
    tampered_nupkg: Bytes,
    private_versions: Bytes,
    version_two: Arc<AtomicBool>,
    versions_fetches: Arc<AtomicUsize>,
    nupkg_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_nuget(
    State(st): State<MockNuGetUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer nuget-private-pat"
            && path == "/v3/flatcontainer/corp.lib/index.json"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/json")],
                st.private_versions.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/v3/index.json" => (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/json"),
                (http::header::ETAG, "\"svc-v1\""),
            ],
            st.service_index.clone(),
        )
            .into_response(),
        "/v3-flatcontainer/newtonsoft.json/index.json" => {
            st.versions_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"ver-v2\"", st.versions_v2.clone())
            } else {
                ("\"ver-v1\"", st.versions_v1.clone())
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
                    (http::header::CONTENT_TYPE, "application/json"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg" => {
            st.nupkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/octet-stream"),
                    (
                        http::header::HeaderName::from_static("x-ms-meta-sha512"),
                        st.good_sha512_b64.as_str(),
                    ),
                    (
                        http::header::HeaderName::from_static("content-md5"),
                        st.good_md5_b64.as_str(),
                    ),
                ],
                st.good_nupkg.clone(),
            )
                .into_response()
        }
        "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/xml; charset=utf-8")],
            st.good_nuspec.clone(),
        )
            .into_response(),
        "/v3-flatcontainer/evil.pkg/1.0.0/evil.pkg.1.0.0.nupkg" => {
            st.nupkg_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/octet-stream"),
                    (
                        http::header::HeaderName::from_static("x-ms-meta-sha512"),
                        st.good_sha512_b64.as_str(),
                    ),
                ],
                st.tampered_nupkg.clone(),
            )
                .into_response()
        }
        "/v3/registration5-semver2/newtonsoft.json/index.json" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/json")],
            st.registration_json.clone(),
        )
            .into_response(),
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (SocketAddr, MockNuGetUpstream, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let good_nupkg = Bytes::from_static(b"PK\x03\x04fake-newtonsoft-json-13.0.3-nupkg-payload");
    let good_sha512_b64 =
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&good_nupkg));
    let good_md5_b64 = base64::engine::general_purpose::STANDARD.encode(md5_digest(&good_nupkg));

    let service_index = Bytes::from(
        serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {
                    "@id": format!("http://{addr}/v3-flatcontainer/"),
                    "@type": "PackageBaseAddress/3.0.0"
                },
                {
                    "@id": format!("http://{addr}/v3/registration5-semver2/"),
                    "@type": "RegistrationsBaseUrl/3.6.0"
                }
            ]
        })
        .to_string(),
    );

    let registration_json = Bytes::from(
        serde_json::json!({
            "@id": format!("http://{addr}/v3/registration5-semver2/newtonsoft.json/index.json"),
            "count": 1,
            "items": [{
                "@id": format!("http://{addr}/v3/registration5-semver2/newtonsoft.json/page/13.0.3.json"),
                "items": [{
                    "packageContent": format!("http://{addr}/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")
                }]
            }]
        })
        .to_string(),
    );

    let st = MockNuGetUpstream {
        service_index,
        versions_v1: Bytes::from_static(br#"{"versions":["13.0.3"]}"#),
        versions_v2: Bytes::from_static(br#"{"versions":["13.0.3","13.0.4"]}"#),
        registration_json,
        good_nupkg,
        good_sha512_b64,
        good_md5_b64,
        good_nuspec: Bytes::from_static(
            b"<package><metadata><id>Newtonsoft.Json</id></metadata></package>",
        ),
        tampered_nupkg: Bytes::from_static(b"PK\x03\x04TAMPERED-NUPKG-BYTES"),
        private_versions: Bytes::from_static(br#"{"versions":["0.1.0-private"]}"#),
        version_two: Arc::new(AtomicBool::new(false)),
        versions_fetches: Arc::new(AtomicUsize::new(0)),
        nupkg_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_nuget))
        .with_state(st.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut nuget = BTreeMap::new();
    nuget.insert(
        "default".to_owned(),
        NuGetRouteConfig {
            service_index_url: format!("http://{upstream_addr}/v3/index.json"),
            allowed_resource_hosts: vec![],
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
            nuget,
            ..RoutesConfig::default()
        },
    )
}

async fn run_nuget_scenario(store: Arc<dyn ObjectStore>) {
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

    let base_a = format!("http://{}/nuget/default", replica_a.data_plane_addr);
    let base_b = format!("http://{}/nuget/default", replica_b.data_plane_addr);

    // 1. Service Index rewritten per-replica.
    let idx_a = client
        .get(&format!("{base_a}/v3/index.json"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_a.status(), StatusCode::OK);
    let idx_json_a: serde_json::Value =
        serde_json::from_slice(&idx_a.bytes().await.unwrap()).unwrap();
    assert_eq!(
        idx_json_a["resources"][0]["@id"],
        "https://cache-a.example.test/nuget/default/flatcontainer/"
    );

    let idx_b = client
        .get(&format!("{base_b}/v3/index.json"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(idx_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    let idx_json_b: serde_json::Value =
        serde_json::from_slice(&idx_b.bytes().await.unwrap()).unwrap();
    assert_eq!(
        idx_json_b["resources"][0]["@id"],
        "https://cache-b.example.test/nuget/default/flatcontainer/"
    );

    // 2. Registration JSON rewrites packageContent & @id through proxy.
    let reg_a = client
        .get(&format!("{base_a}/registration/Newtonsoft.Json/index.json"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(reg_a.status(), StatusCode::OK);
    let reg_json: serde_json::Value =
        serde_json::from_slice(&reg_a.bytes().await.unwrap()).unwrap();
    assert_eq!(
        reg_json["items"][0]["items"][0]["packageContent"],
        "https://cache-a.example.test/nuget/default/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
    );

    // 3. FlatContainer .nupkg verified via ZIP magic + SHA-512 + MD5, then cold Replica B hit + Range.
    let pkg_a = client
        .get(&format!(
            "{base_a}/flatcontainer/Newtonsoft.Json/13.0.3/Newtonsoft.Json.13.0.3.nupkg"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_a.status(), StatusCode::OK);
    assert_eq!(pkg_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(pkg_a.bytes().await.unwrap(), upstream.good_nupkg);
    assert_eq!(upstream.nupkg_fetches.load(Ordering::Relaxed), 1);

    let pkg_b = client
        .get(&format!(
            "{base_b}/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_b.status(), StatusCode::OK);
    assert_eq!(pkg_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(pkg_b.bytes().await.unwrap(), upstream.good_nupkg);

    let range_b = client
        .get(&format!(
            "{base_b}/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-3"))
        .send()
        .await
        .unwrap();
    assert_eq!(range_b.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_b.bytes().await.unwrap(),
        Bytes::from_static(b"PK\x03\x04")
    );
    assert_eq!(upstream.nupkg_fetches.load(Ordering::Relaxed), 1);

    let nuspec_a = client
        .get(&format!(
            "{base_a}/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(nuspec_a.status(), StatusCode::OK);
    assert_eq!(nuspec_a.bytes().await.unwrap(), upstream.good_nuspec);

    // 4. Tampered .nupkg (SHA-512 mismatch) rejected 502 Bad Gateway.
    let evil = client
        .get(&format!(
            "{base_a}/flatcontainer/evil.pkg/1.0.0/evil.pkg.1.0.0.nupkg"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(evil.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 5. FlatContainer versions index 304 revalidation + scoped refresh picks up v2.
    let ver1 = client
        .get(&format!(
            "{base_a}/flatcontainer/newtonsoft.json/index.json"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ver1.bytes().await.unwrap(), upstream.versions_v1);

    clock.advance(Duration::from_secs(120));
    let reval = client
        .get(&format!(
            "{base_b}/flatcontainer/newtonsoft.json/index.json"
        ))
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
        .nuget()
        .force_refresh_resource("default", "Newtonsoft.Json")
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let ver2 = client
        .get(&format!(
            "{base_b}/flatcontainer/newtonsoft.json/index.json"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ver2.bytes().await.unwrap(), upstream.versions_v2);

    // 6. Private NuGet credentials strictly pass-through.
    let priv_resp = client
        .get(&format!("{base_a}/flatcontainer/corp.lib/index.json"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer nuget-private-pat"),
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

    // 7. Write / dotnet nuget push blocked 403 Forbidden.
    let push = client
        .put(&format!("{base_a}/v3/package"))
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
async fn nuget_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_nuget_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn nuget_e2e_dual_replica_live_rustfs() {
    run_nuget_scenario(live_rustfs_store("ocp-nuget-e2e").await).await;
}
