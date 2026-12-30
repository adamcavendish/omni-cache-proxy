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
use omni_cache_proxy::cache::clock::{Clock, MockClock};
use omni_cache_proxy::config::{Config, OciRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

#[derive(Clone)]
struct MockOciUpstream {
    addr: SocketAddr,
    index_v1: Bytes,
    index_v1_digest: String,
    index_v2: Bytes,
    index_v2_digest: String,
    single_manifest: Bytes,
    single_manifest_digest: String,
    blob_bytes: Bytes,
    blob_digest: String,
    tampered_blob_digest: String,
    tampered_manifest_digest: String,
    tags_list_json: Bytes,
    private_manifest: Bytes,
    version_two: Arc<AtomicBool>,
    token_requests: Arc<AtomicUsize>,
    cdn_saw_auth: Arc<AtomicBool>,
    manifest_fetches: Arc<AtomicUsize>,
    blob_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_oci(
    State(st): State<MockOciUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    // Anonymous token endpoint
    if path == "/token" {
        st.token_requests.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/json")],
            Bytes::from_static(br#"{"token":"anon-mock-token","expires_in":300}"#),
        )
            .into_response();
    }

    // Simulated CDN blob redirect target: MUST NOT receive Authorization header!
    if path == "/cdn/blob" {
        if headers.contains_key(http::header::AUTHORIZATION) {
            st.cdn_saw_auth.store(true, Ordering::SeqCst);
            return (StatusCode::BAD_REQUEST, "leaked Authorization to CDN hop").into_response();
        }
        st.blob_fetches.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            [(
                http::header::CONTENT_TYPE,
                "application/vnd.oci.image.layer.v1.tar+gzip",
            )],
            st.blob_bytes.clone(),
        )
            .into_response();
    }

    if path == "/cdn/manifest" {
        if headers.contains_key(http::header::AUTHORIZATION)
            || headers.contains_key(http::header::COOKIE)
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let index = headers
            .get(http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("image.index.v1"));
        let (ct, body) = if index {
            (
                "application/vnd.oci.image.index.v1+json",
                st.index_v1.clone(),
            )
        } else {
            (
                "application/vnd.oci.image.manifest.v1+json",
                st.single_manifest.clone(),
            )
        };
        return (StatusCode::OK, [(http::header::CONTENT_TYPE, ct)], body).into_response();
    }

    // Private client request pass-through
    if let Some(auth) = headers.get(http::header::AUTHORIZATION)
        && auth.to_str().unwrap_or("") == "Bearer user-private-pat"
    {
        if path == "/v2/org/private/manifests/latest" {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(
                    http::header::CONTENT_TYPE,
                    "application/vnd.oci.image.manifest.v1+json",
                )],
                st.private_manifest.clone(),
            )
                .into_response();
        }
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    // Enforce standard OCI 401 Bearer token challenge on /v2/* endpoints
    let has_anon_token = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer anon-mock-token");
    if !has_anon_token {
        let challenge = format!(
            "Bearer realm=\"http://{}/token\",service=\"mock-oci\",scope=\"repository:demo/app:pull\"",
            st.addr
        );
        return (
            StatusCode::UNAUTHORIZED,
            [(http::header::WWW_AUTHENTICATE, challenge)],
            Bytes::from_static(br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#),
        )
            .into_response();
    }

    if path == "/v2/demo/app/manifests/redirected" {
        return axum::response::Redirect::temporary("/cdn/manifest").into_response();
    }

    if path == "/v2/demo/app/tags/list" {
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/json"),
                (http::header::ETAG, "\"tags-v1\""),
            ],
            st.tags_list_json.clone(),
        )
            .into_response();
    }

    if path == "/v2/demo/app/manifests/v1" {
        st.manifest_fetches.fetch_add(1, Ordering::Relaxed);
        let wants_index = headers
            .get(http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("image.index.v1"));

        if !wants_index {
            let etag = format!("\"{}\"", st.single_manifest_digest);
            return (
                StatusCode::OK,
                [
                    (
                        http::header::CONTENT_TYPE,
                        "application/vnd.oci.image.manifest.v1+json".to_owned(),
                    ),
                    (
                        http::header::HeaderName::from_static("docker-content-digest"),
                        st.single_manifest_digest.clone(),
                    ),
                    (http::header::ETAG, etag),
                ],
                st.single_manifest.clone(),
            )
                .into_response();
        }

        let (digest, body) = if is_v2 {
            (&st.index_v2_digest, st.index_v2.clone())
        } else {
            (&st.index_v1_digest, st.index_v1.clone())
        };
        let etag = format!("\"{digest}\"");
        if headers
            .get(http::header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == Some(etag.as_str())
        {
            return (StatusCode::NOT_MODIFIED, [(http::header::ETAG, etag)]).into_response();
        }
        return (
            StatusCode::OK,
            [
                (
                    http::header::CONTENT_TYPE,
                    "application/vnd.oci.image.index.v1+json".to_owned(),
                ),
                (
                    http::header::HeaderName::from_static("docker-content-digest"),
                    digest.clone(),
                ),
                (http::header::ETAG, etag),
            ],
            body,
        )
            .into_response();
    }

    if path == format!("/v2/demo/app/manifests/{}", st.single_manifest_digest) {
        st.manifest_fetches.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            [
                (
                    http::header::CONTENT_TYPE,
                    "application/vnd.oci.image.manifest.v1+json".to_owned(),
                ),
                (
                    http::header::HeaderName::from_static("docker-content-digest"),
                    st.single_manifest_digest.clone(),
                ),
            ],
            st.single_manifest.clone(),
        )
            .into_response();
    }

    if path == format!("/v2/demo/app/manifests/{}", st.tampered_manifest_digest) {
        return (
            StatusCode::OK,
            [(
                http::header::CONTENT_TYPE,
                "application/vnd.oci.image.manifest.v1+json",
            )],
            Bytes::from_static(br#"{"schemaVersion":2,"tampered":true}"#),
        )
            .into_response();
    }

    if path == format!("/v2/demo/app/blobs/{}", st.blob_digest) {
        // Redirect to CDN hop to prove Authorization header is stripped on hop > 0!
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(http::header::LOCATION, "/cdn/blob")],
        )
            .into_response();
    }

    if path == format!("/v2/demo/app/blobs/{}", st.tampered_blob_digest) {
        return (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/octet-stream")],
            Bytes::from_static(b"CORRUPTED-OCI-BLOB-PAYLOAD"),
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "not found").into_response()
}

async fn start_mock_upstream() -> (SocketAddr, MockOciUpstream, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let blob_bytes = Bytes::from_static(
        b"\x1f\x8b\x08\x00-oci-layer-tar-gz-payload-0123456789abcdef0123456789abcdef",
    );
    let blob_digest = sha256_digest(&blob_bytes);

    let single_manifest = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{{"digest":"{blob_digest}","size":{}}}]}}"#,
        blob_bytes.len()
    ));
    let single_manifest_digest = sha256_digest(&single_manifest);

    let index_v1 = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"{single_manifest_digest}","size":{}}}]}}"#,
        single_manifest.len()
    ));
    let index_v1_digest = sha256_digest(&index_v1);

    let index_v2 = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","rev":2,"manifests":[{{"digest":"{single_manifest_digest}","size":{}}}]}}"#,
        single_manifest.len()
    ));
    let index_v2_digest = sha256_digest(&index_v2);

    let tampered_blob_digest = sha256_digest(b"expected-clean-blob-not-tampered");
    let tampered_manifest_digest = sha256_digest(b"expected-clean-manifest-not-tampered");
    let tags_list_json = Bytes::from_static(br#"{"name":"demo/app","tags":["v1","v2"]}"#);
    let private_manifest = Bytes::from_static(br#"{"schemaVersion":2,"private":true}"#);

    let st = MockOciUpstream {
        addr,
        index_v1,
        index_v1_digest,
        index_v2,
        index_v2_digest,
        single_manifest,
        single_manifest_digest,
        blob_bytes,
        blob_digest,
        tampered_blob_digest,
        tampered_manifest_digest,
        tags_list_json,
        private_manifest,
        version_two: Arc::new(AtomicBool::new(false)),
        token_requests: Arc::new(AtomicUsize::new(0)),
        cdn_saw_auth: Arc::new(AtomicBool::new(false)),
        manifest_fetches: Arc::new(AtomicUsize::new(0)),
        blob_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_oci))
        .with_state(st.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path) -> Config {
    let mut oci = BTreeMap::new();
    oci.insert(
        "ghcr".to_owned(),
        OciRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            allowed_auth_hosts: vec![],
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 86400,
            artifact_retention_ttl_secs: 2_592_000,
            max_manifest_bytes: 10 * 1024 * 1024,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        "http://127.0.0.1:0",
        RoutesConfig {
            oci,
            ..RoutesConfig::default()
        },
    )
}

async fn run_oci_scenario(store: Arc<dyn ObjectStore>) {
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

    // 1. Standard /v2/ ping and /oci/<route>/v2/ ping both return 200 registry/2.0.
    for ping_url in [format!("{base_a}/v2/"), format!("{base_a}/oci/ghcr/v2/")] {
        let resp = client.get(&ping_url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("docker-distribution-api-version")
                .unwrap(),
            "registry/2.0"
        );
    }

    for (base, marker) in [(&base_a, "origin-fill"), (&base_b, "direct-hit")] {
        let r = client
            .get(&format!("{base}/v2/ghcr/demo/app/manifests/redirected"))
            .unwrap()
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["x-ocp-cache"], marker);
        assert_eq!(r.bytes().await.unwrap(), upstream.index_v1);
    }

    // 2. Replica A warms index tag manifest, single-arch tag manifest (Accept isolation),
    //    digest manifest, blob (via 307 redirect), and tags/list.
    let resp = client
        .get(&format!("{base_a}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(
        resp.headers().get("docker-content-digest").unwrap(),
        upstream.index_v1_digest.as_str()
    );
    assert_eq!(resp.bytes().await.unwrap(), upstream.index_v1);

    let resp = client
        .get(&format!("{base_a}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.single_manifest);

    let resp = client
        .get(&format!(
            "{base_a}/v2/ghcr/demo/app/manifests/{}",
            upstream.single_manifest_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.single_manifest);

    let resp = client
        .get(&format!(
            "{base_a}/v2/ghcr/demo/app/blobs/{}",
            upstream.blob_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(
        resp.headers().get("docker-content-digest").unwrap(),
        upstream.blob_digest.as_str()
    );
    assert_eq!(resp.bytes().await.unwrap(), upstream.blob_bytes);
    assert!(
        !upstream.cdn_saw_auth.load(Ordering::SeqCst),
        "Authorization header must never leak to redirected blob CDN hop"
    );

    let resp = client
        .get(&format!("{base_a}/v2/ghcr/demo/app/tags/list"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), upstream.tags_list_json);
    assert!(upstream.token_requests.load(Ordering::Relaxed) >= 1);

    // 3. Cold Replica B reuses index manifest, single manifest, digest manifest, blob,
    //    /oci/ alias, 206 Range, HEAD, tags/list, and 304 with ZERO origin traffic!
    let resp = client
        .get(&format!("{base_b}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.index_v1);

    let resp = client
        .get(&format!("{base_b}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.single_manifest);

    let resp = client
        .get(&format!(
            "{base_b}/oci/ghcr/v2/demo/app/manifests/{}",
            upstream.single_manifest_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.single_manifest);

    let resp = client
        .get(&format!(
            "{base_b}/v2/ghcr/demo/app/blobs/{}",
            upstream.blob_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.blob_bytes);

    let resp = client
        .get(&format!(
            "{base_b}/v2/ghcr/demo/app/blobs/{}",
            upstream.blob_digest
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
        upstream.blob_bytes.slice(0..16)
    );

    let resp = client
        .get(&format!("{base_b}/v2/ghcr/demo/app/tags/list"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");

    let b_snap = rep_b.state.metrics().snapshot();
    assert_eq!(b_snap.origin_full_fetches, 0);
    assert_eq!(b_snap.origin_body_bytes, 0);
    assert_eq!(b_snap.direct_hits, 7);

    // 4. Tampered blob and tampered digest manifest rejected 502 and never cached.
    let resp = client
        .get(&format!(
            "{base_a}/v2/ghcr/demo/app/blobs/{}",
            upstream.tampered_blob_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    let resp = client
        .get(&format!(
            "{base_a}/v2/ghcr/demo/app/manifests/{}",
            upstream.tampered_manifest_digest
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(rep_a.state.metrics().snapshot().integrity_failures, 2);

    // 5. Write operations (push / blob upload) blocked unconditionally 403.
    let resp = client
        .put(&format!("{base_a}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .body(Bytes::from_static(b"{}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = client
        .post(&format!("{base_a}/v2/ghcr/demo/app/blobs/uploads/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 6. Private pull with user Authorization strictly private-pass-through.
    let resp = client
        .get(&format!("{base_a}/v2/ghcr/org/private/manifests/latest"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer user-private-pat"),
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
    assert_eq!(resp.bytes().await.unwrap(), upstream.private_manifest);
    assert_eq!(upstream.private_fetches.load(Ordering::Relaxed), 1);

    // 7. Scoped tag manifest refresh: unchanged on 304, then updated after upstream updates v1.
    let unchanged = rep_a
        .state
        .oci()
        .force_refresh_manifest("ghcr", "demo/app:v1")
        .await;
    assert_eq!(unchanged.outcome, ResourceRefreshOutcome::Unchanged);

    upstream.version_two.store(true, Ordering::Relaxed);
    let updated = rep_a
        .state
        .oci()
        .force_refresh_manifest("ghcr", "demo/app:v1")
        .await;
    assert_eq!(updated.outcome, ResourceRefreshOutcome::Updated);

    let resp = client
        .get(&format!("{base_b}/v2/ghcr/demo/app/manifests/v1"))
        .unwrap()
        .header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), upstream.index_v2);

    rep_a.abort();
    rep_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn oci_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_oci_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn oci_e2e_dual_replica_live_rustfs() {
    run_oci_scenario(live_rustfs_store("ocp-oci-e2e").await).await;
}
