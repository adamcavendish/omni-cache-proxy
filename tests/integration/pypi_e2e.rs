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
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::{
    RefreshJobRecord, RefreshJobStatus, ResourceRefreshOutcome,
};
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SecretString, SigningKeyRing, StorageCredentials,
};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, Config, DataPlaneAuthMode,
    DataPlaneListenerConfig, ListenersConfig, PypiRouteConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica_with_keys};
use omni_cache_proxy::transport::build_upstream_client;

/// Generates a minimal valid Python wheel (`.whl` ZIP archive) using Python's stdlib `zipfile`.
fn build_minimal_wheel(name: &str, version: &str) -> (Bytes, Bytes) {
    let dir = tempfile::tempdir().unwrap();
    let wheel_path = dir
        .path()
        .join(format!("{name}-{version}-py3-none-any.whl"));
    let metadata = format!(
        "Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: Omni Cache Proxy test wheel\n"
    );
    let script = format!(
        r#"
import zipfile, sys
meta = {meta:?}
wheel_info = "Wheel-Version: 1.0\nGenerator: omni-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
with zipfile.ZipFile(sys.argv[1], "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("{name}/__init__.py", "VERSION = '{version}'\n")
    zf.writestr("{name}-{version}.dist-info/METADATA", meta)
    zf.writestr("{name}-{version}.dist-info/WHEEL", wheel_info)
    zf.writestr("{name}-{version}.dist-info/RECORD", "")
"#,
        meta = metadata,
        name = name,
        version = version
    );
    let out = Command::new("python3")
        .arg("-c")
        .arg(&script)
        .arg(&wheel_path)
        .output()
        .expect("python3 must be available for PyPI E2E fixture");
    assert!(
        out.status.success(),
        "wheel build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wheel_bytes = Bytes::from(std::fs::read(&wheel_path).unwrap());
    (wheel_bytes, Bytes::from(metadata))
}

#[derive(Clone)]
struct MockPypiOrigin {
    addr: SocketAddr,
    wheel_filename: String,
    wheel_bytes: Bytes,
    wheel_sha256: String,
    metadata_bytes: Bytes,
    metadata_sha256: String,
    corrupt_wheel: Arc<AtomicBool>,
    corrupt_metadata: Arc<AtomicBool>,
    index_hits: Arc<AtomicUsize>,
    file_hits: Arc<AtomicUsize>,
    metadata_hits: Arc<AtomicUsize>,
    file_bytes_served: Arc<AtomicUsize>,
}

impl MockPypiOrigin {
    async fn start(wheel_bytes: Bytes, metadata_bytes: Bytes) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Self {
            addr,
            wheel_filename: "demo_pkg-1.0.0-py3-none-any.whl".into(),
            wheel_sha256: hex::encode(Sha256::digest(&wheel_bytes)),
            wheel_bytes,
            metadata_sha256: hex::encode(Sha256::digest(&metadata_bytes)),
            metadata_bytes,
            corrupt_wheel: Arc::new(AtomicBool::new(false)),
            corrupt_metadata: Arc::new(AtomicBool::new(false)),
            index_hits: Arc::new(AtomicUsize::new(0)),
            file_hits: Arc::new(AtomicUsize::new(0)),
            metadata_hits: Arc::new(AtomicUsize::new(0)),
            file_bytes_served: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/simple/demo-pkg/", get(origin_simple_project))
            .route(
                "/packages/demo_pkg-1.0.0-py3-none-any.whl",
                get(origin_wheel),
            )
            .route(
                "/packages/demo_pkg-1.0.0-py3-none-any.whl.metadata",
                get(origin_metadata),
            )
            .with_state(state.clone())
            .layer(axum::middleware::from_fn(
                crate::common::require_proxy_agent,
            ));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }
}

async fn origin_simple_project(State(st): State<MockPypiOrigin>, headers: HeaderMap) -> Response {
    st.index_hits.fetch_add(1, Ordering::SeqCst);
    let wants_json = headers
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/vnd.pypi.simple.v1+json"));

    let etag = if wants_json {
        "\"pypi-json-v1\""
    } else {
        "\"pypi-html-v1\""
    };
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag)
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(http::header::ETAG, etag), (http::header::VARY, "Accept")],
        )
            .into_response();
    }

    let file_url = format!("http://{}/packages/{}", st.addr, st.wheel_filename);
    if wants_json {
        let doc = serde_json::json!({
            "meta": { "api-version": "1.1" },
            "name": "demo-pkg",
            "files": [
                {
                    "filename": st.wheel_filename,
                    "url": file_url,
                    "hashes": { "sha256": st.wheel_sha256 },
                    "requires-python": ">=3.8",
                    "core-metadata": { "sha256": st.metadata_sha256 },
                    "yanked": false
                }
            ]
        });
        (
            StatusCode::OK,
            [
                (
                    http::header::CONTENT_TYPE,
                    "application/vnd.pypi.simple.v1+json",
                ),
                (http::header::ETAG, etag),
                (http::header::VARY, "Accept"),
            ],
            serde_json::to_vec(&doc).unwrap(),
        )
            .into_response()
    } else {
        let html = format!(
            "<!DOCTYPE html><html><body>\
             <a href=\"{file_url}#sha256={}\" data-requires-python=\"&gt;=3.8\" \
             data-core-metadata=\"sha256={}\">{}</a>\
             </body></html>",
            st.wheel_sha256, st.metadata_sha256, st.wheel_filename
        );
        (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (http::header::ETAG, etag),
                (http::header::VARY, "Accept"),
            ],
            html,
        )
            .into_response()
    }
}

async fn origin_wheel(State(st): State<MockPypiOrigin>) -> Response {
    st.file_hits.fetch_add(1, Ordering::SeqCst);
    let body = if st.corrupt_wheel.load(Ordering::SeqCst) {
        Bytes::from_static(b"corrupted-wheel-payload")
    } else {
        st.wheel_bytes.clone()
    };
    st.file_bytes_served.fetch_add(body.len(), Ordering::SeqCst);
    (StatusCode::OK, body).into_response()
}

async fn origin_metadata(State(st): State<MockPypiOrigin>) -> Response {
    st.metadata_hits.fetch_add(1, Ordering::SeqCst);
    let body = if st.corrupt_metadata.load(Ordering::SeqCst) {
        Bytes::from_static(b"corrupted-metadata")
    } else {
        st.metadata_bytes.clone()
    };
    (StatusCode::OK, body).into_response()
}

async fn spawn_pypi_replica(
    origin_addr: SocketAddr,
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    cache_dir: &Path,
    signing_keys: Arc<SigningKeyRing>,
) -> RunningReplica {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dp_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut pypi_routes = BTreeMap::new();
    pypi_routes.insert(
        "default".to_owned(),
        PypiRouteConfig {
            upstream_simple_url: format!("http://{origin_addr}/simple/"),
            allowed_file_hosts: vec!["127.0.0.1".into()],
            revalidate_after_secs: 300,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
        },
    );

    let cfg = Config {
        schema_version: 1,
        storage_epoch: 1,
        config_revision: 1,
        public_base_url: format!("http://{dp_addr}"),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: dp_addr,
                auth_mode: DataPlaneAuthMode::Open,
                tls_cert_path: None,
                tls_key_path: None,
                client_ca_path: None,
            },
            apt_forward: AptForwardListenerConfig::default(),
            admin: AdminListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_header: "ocp-authorization".into(),
            },
        },
        storage: StorageConfig {
            endpoint: "http://127.0.0.1:19000".into(),
            region: "us-east-1".into(),
            bucket: "omni-pypi-e2e".into(),
            cache_dir: cache_dir.to_path_buf(),
            shard_count: 2,
            max_entries_per_shard: 512,
            max_bytes_per_shard: 32 * 1024 * 1024,
            max_single_object_bytes: 16 * 1024 * 1024,
            max_concurrent_fill_bytes: 64 * 1024 * 1024,
        },
        routes: RoutesConfig {
            pypi: pypi_routes,
            ..RoutesConfig::default()
        },
    };

    let tokens = vec![AdminTokenEntry {
        token_id: "pypi-refresh".into(),
        secret: SecretString::new("refresh-secret"),
        scope: AdminScope::RefreshRoutes(vec!["pypi:default".into()]),
    }];

    spawn_replica_with_keys(&cfg, store, clock, tokens, signing_keys)
        .await
        .expect("spawn PyPI replica")
}

async fn run_pypi_dual_replica_scenario(store: Arc<dyn ObjectStore>) {
    let (wheel_bytes, metadata_bytes) = build_minimal_wheel("demo_pkg", "1.0.0");
    let origin = MockPypiOrigin::start(wheel_bytes.clone(), metadata_bytes.clone()).await;
    let clock = Arc::new(MockClock::new(200_000));
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    // Replica A signs with `k1`; Replica B has rotated to active `k2` while retaining `k1`!
    let mut keys = BTreeMap::new();
    keys.insert("k1".into(), b"pypi-shared-key-v1".to_vec());
    keys.insert("k2".into(), b"pypi-shared-key-v2".to_vec());
    let ring_a = Arc::new(SigningKeyRing {
        active_kid: "k1".into(),
        keys: keys.clone(),
    });
    let ring_b = Arc::new(SigningKeyRing {
        active_kid: "k2".into(),
        keys,
    });

    let replica_a = spawn_pypi_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        spool_a.path(),
        ring_a,
    )
    .await;
    let replica_b = spawn_pypi_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        spool_b.path(),
        ring_b,
    )
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. HTML vs PEP 691 JSON representation isolation
    let json_resp = client
        .get(&format!(
            "http://{}/pypi/default/simple/demo-pkg/",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.pypi.simple.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    assert_eq!(
        json_resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/vnd.pypi.simple.v1+json")
    );
    let json_doc: serde_json::Value =
        serde_json::from_slice(&json_resp.bytes().await.unwrap()).unwrap();
    let sealed_url_from_a = json_doc["files"][0]["url"].as_str().unwrap().to_owned();
    assert!(
        sealed_url_from_a.starts_with(&format!(
            "http://{}/pypi/default/files/k1.",
            replica_a.data_plane_addr
        )),
        "expected k1 path-segment sealed URL from Replica A, got {sealed_url_from_a}"
    );
    assert!(!sealed_url_from_a.contains('?'));

    let html_resp = client
        .get(&format!(
            "http://{}/pypi/default/simple/demo-pkg/",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .header(http::header::ACCEPT, HeaderValue::from_static("text/html"))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html_text = String::from_utf8(html_resp.bytes().await.unwrap().to_vec()).unwrap();
    assert!(html_text.contains("data-core-metadata=\"sha256="));
    assert!(html_text.contains("/pypi/default/files/k1."));

    // 2. Cross-replica sealed token verification (A signed with k1, B serves with active k2!)
    //    AND PEP 658/714 `.metadata` sidecar isolation!
    let sealed_path = sealed_url_from_a
        .strip_prefix(&format!("http://{}", replica_a.data_plane_addr))
        .unwrap();
    let meta_url_on_b = format!("http://{}{sealed_path}.metadata", replica_b.data_plane_addr);
    let meta_resp = client.get(&meta_url_on_b).unwrap().send().await.unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);
    assert_eq!(meta_resp.bytes().await.unwrap(), metadata_bytes);
    assert_eq!(origin.metadata_hits.load(Ordering::SeqCst), 1);

    // Second metadata fetch on Replica A must hit RustFS cache (0 extra origin hits)!
    let meta_url_on_a = format!("http://{}{sealed_path}.metadata", replica_a.data_plane_addr);
    let meta_hit = client.get(&meta_url_on_a).unwrap().send().await.unwrap();
    assert_eq!(meta_hit.status(), StatusCode::OK);
    assert_eq!(meta_hit.bytes().await.unwrap(), metadata_bytes);
    assert_eq!(origin.metadata_hits.load(Ordering::SeqCst), 1);

    // 3. Real native `pip3 --no-cache-dir download` through Replica A, then through Replica B!
    let dl_a = tempfile::tempdir().unwrap();
    let out_a = tokio::task::spawn_blocking({
        let addr = replica_a.data_plane_addr;
        let dest = dl_a.path().to_path_buf();
        move || {
            Command::new("pip3")
                .args([
                    "--no-cache-dir",
                    "download",
                    "--no-deps",
                    "--index-url",
                    &format!("http://{addr}/pypi/default/simple/"),
                    "--trusted-host",
                    "127.0.0.1",
                    "--dest",
                    dest.to_str().unwrap(),
                    "demo-pkg==1.0.0",
                ])
                .env_remove("HTTP_PROXY")
                .env_remove("HTTPS_PROXY")
                .output()
                .expect("pip3 must run")
        }
    })
    .await
    .unwrap();
    assert!(
        out_a.status.success(),
        "Replica A pip3 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(origin.file_hits.load(Ordering::SeqCst), 1);
    let file_bytes_after_a = origin.file_bytes_served.load(Ordering::SeqCst);
    assert_eq!(file_bytes_after_a, wheel_bytes.len());
    assert_eq!(std::fs::read_dir(spool_a.path()).unwrap().count(), 0);

    // Replica B serves native `pip3` with ZERO origin wheel downloads!
    let dl_b = tempfile::tempdir().unwrap();
    let out_b = tokio::task::spawn_blocking({
        let addr = replica_b.data_plane_addr;
        let dest = dl_b.path().to_path_buf();
        move || {
            Command::new("pip3")
                .args([
                    "--no-cache-dir",
                    "download",
                    "--no-deps",
                    "--index-url",
                    &format!("http://{addr}/pypi/default/simple/"),
                    "--trusted-host",
                    "127.0.0.1",
                    "--dest",
                    dest.to_str().unwrap(),
                    "demo-pkg==1.0.0",
                ])
                .env_remove("HTTP_PROXY")
                .env_remove("HTTPS_PROXY")
                .output()
                .expect("pip3 must run")
        }
    })
    .await
    .unwrap();
    assert!(
        out_b.status.success(),
        "Replica B pip3 failed:\nstderr: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        origin.file_hits.load(Ordering::SeqCst),
        1,
        "Replica B must serve wheel from shared cache with 0 origin hits"
    );
    assert_eq!(
        origin.file_bytes_served.load(Ordering::SeqCst),
        file_bytes_after_a
    );
    assert_eq!(
        replica_b.metrics.pypi_file_requests.load(Ordering::Relaxed),
        1,
        "Replica B's rewritten Simple index must direct pip to Replica B itself"
    );

    // 4. Scoped PyPI manual refresh API
    let refresh_resp = client
        .post(&format!(
            "http://{}/admin/api/refresh?wait=true",
            replica_a.admin_addr
        ))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("refresh-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "ecosystem": "pypi",
                "route_id": "default",
                "resources": ["Demo_Pkg"]
            }))
            .unwrap(),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let job: RefreshJobRecord =
        serde_json::from_slice(&refresh_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(job.status, RefreshJobStatus::Completed);
    assert_eq!(job.results[0].resource, "demo-pkg");
    assert_eq!(job.results[0].outcome, ResourceRefreshOutcome::Unchanged);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn e2e_pypi_pip_dual_replica_in_memory_store() {
    run_pypi_dual_replica_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn e2e_pypi_pip_dual_replica_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bucket = format!("omni-pypi-e2e-{nanos}");

    let s3 = S3Client::new(S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket,
        credentials: StorageCredentials {
            access_key_id: SecretString::new(access_key),
            secret_access_key: SecretString::new(secret_key),
        },
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(30),
    })
    .unwrap();
    s3.ensure_bucket().await.unwrap();

    run_pypi_dual_replica_scenario(RustFsObjectStore::new(s3)).await;
}

#[tokio::test]
async fn simple_redirects_resolve_relative_files_and_preserve_sidecar_queries_on_hits() {
    use axum::response::Redirect;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Mirrors may serve files on a different port from the Simple index.
    let files = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let file_addr = files.local_addr().unwrap();
    let file_app = Router::new()
        .route("/files/metadata", get(|| async { "metadata" }))
        .layer(axum::middleware::from_fn(
            crate::common::require_proxy_agent,
        ));
    tokio::spawn(async move { axum::serve(files, file_app).await.unwrap() });

    let app = Router::new()
        .fallback(move |uri: http::Uri, headers: HeaderMap| async move {
            let wants_json = headers
                .get(http::header::ACCEPT)
                .is_some_and(|h| h == "application/vnd.pypi.simple.v1+json");
            match uri.path() {
                "/simple/" if wants_json => StatusCode::TEMPORARY_REDIRECT.into_response(),
                "/simple/" => Redirect::temporary("/root/").into_response(),
                "/root/" => "root".into_response(),
                "/simple/demo/" => Redirect::temporary("/mirror/demo/").into_response(),
                "/mirror/demo/" if wants_json => axum::Json(serde_json::json!({"files": [{
                    "url": "pkg.whl?mirror=1%2B2",
                    "filename": "pkg.whl",
                    "core-metadata": true
                }]}))
                .into_response(),
                "/mirror/demo/pkg.whl.metadata" if uri.query() == Some("mirror=1%2B2") => {
                    Redirect::temporary(&format!("http://{file_addr}/files/metadata"))
                        .into_response()
                }
                "/mirror/demo/pkg.whl" if uri.query() == Some("mirror=1%2B2") => {
                    "wheel".into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        })
        .layer(axum::middleware::from_fn(
            crate::common::require_proxy_agent,
        ));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let keys = Arc::new(SigningKeyRing {
        active_kid: "k1".into(),
        keys: BTreeMap::from([("k1".into(), vec![1; 32])]),
    });
    let store = InMemoryObjectStore::new();
    let client =
        build_upstream_client(true, Duration::from_secs(3), Duration::from_secs(5)).unwrap();
    for marker in ["origin-fill", "direct-hit"] {
        let tmp = tempfile::tempdir().unwrap();
        let rep = spawn_pypi_replica(
            addr,
            store.clone(),
            Arc::new(MockClock::new(50_000)),
            tmp.path(),
            keys.clone(),
        )
        .await;
        let index = format!("http://{}/pypi/default/simple/", rep.data_plane_addr);
        let root = client.get(&index).unwrap().send().await.unwrap();
        assert_eq!(root.bytes().await.unwrap(), "root");
        let broken = client
            .get(&index)
            .unwrap()
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/vnd.pypi.simple.v1+json"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(broken.status(), StatusCode::BAD_GATEWAY);
        let r = client
            .get(&format!("{index}demo/"))
            .unwrap()
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/vnd.pypi.simple.v1+json"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.headers()["x-ocp-cache"], marker);
        let doc: serde_json::Value = serde_json::from_slice(&r.bytes().await.unwrap()).unwrap();
        let file = doc["files"][0]["url"].as_str().unwrap();
        for (suffix, expected) in [(".metadata", "metadata"), ("", "wheel")] {
            let r = client
                .get(&format!("{file}{suffix}"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.bytes().await.unwrap(), expected);
        }
        rep.abort();
    }
}
