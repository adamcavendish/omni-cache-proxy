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
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, NixRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::upstreams::nix::nixbase32_encode;

use crate::common::{base_test_config, live_rustfs_store};

const VALID_STORE_HASH: &str = "0000a7qwwma4vxdm85w0q3c855fmyndn";
const BADSIG_STORE_HASH: &str = "1111a7qwwma4vxdm85w0q3c855fmyndn";
const PRIVATE_STORE_HASH: &str = "2222a7qwwma4vxdm85w0q3c855fmyndn";

#[allow(clippy::too_many_arguments)]
fn sign_narinfo(
    kp: &Ed25519KeyPair,
    key_name: &str,
    store_path: &str,
    nar_url: &str,
    file_hash_b32: &str,
    file_size: usize,
    nar_hash_b32: &str,
    nar_size: usize,
    refs: &[&str],
) -> Bytes {
    let mut full_refs: Vec<String> = refs.iter().map(|r| format!("/nix/store/{r}")).collect();
    full_refs.sort();
    let fp = format!(
        "1;{store_path};sha256:{nar_hash_b32};{nar_size};{}",
        full_refs.join(",")
    );
    let sig = kp.sign(fp.as_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
    let refs_line = if refs.is_empty() {
        String::new()
    } else {
        format!("References: {}\n", refs.join(" "))
    };
    Bytes::from(format!(
        "StorePath: {store_path}\n\
         URL: {nar_url}\n\
         Compression: xz\n\
         FileHash: sha256:{file_hash_b32}\n\
         FileSize: {file_size}\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: {nar_size}\n\
         {refs_line}\
         Sig: {key_name}:{sig_b64}\n"
    ))
}

#[derive(Clone)]
struct MockNixUpstream {
    cache_info: Bytes,
    narinfo_v1: Bytes,
    narinfo_v2: Bytes,
    bad_sig_narinfo: Bytes,
    valid_nar_path: String,
    valid_nar_bytes: Bytes,
    tampered_nar_path: String,
    tampered_nar_bytes: Bytes,
    private_narinfo: Bytes,
    version_two: Arc<AtomicBool>,
    narinfo_fetches: Arc<AtomicUsize>,
    nar_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_nix(
    State(st): State<MockNixUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer nix-private-token"
            && path == format!("/{PRIVATE_STORE_HASH}.narinfo")
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "text/x-nix-narinfo")],
                st.private_narinfo.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    if path == "/nix-cache-info" {
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/x-nix-cache-info"),
                (http::header::ETAG, "\"info-v1\""),
            ],
            st.cache_info.clone(),
        )
            .into_response();
    }

    if path == format!("/{VALID_STORE_HASH}.narinfo") {
        st.narinfo_fetches.fetch_add(1, Ordering::Relaxed);
        let (etag, body) = if is_v2 {
            ("\"narinfo-v2\"", st.narinfo_v2.clone())
        } else {
            ("\"narinfo-v1\"", st.narinfo_v1.clone())
        };
        if headers
            .get(http::header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == Some(etag)
        {
            return (StatusCode::NOT_MODIFIED, [(http::header::ETAG, etag)]).into_response();
        }
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "text/x-nix-narinfo"),
                (http::header::ETAG, etag),
            ],
            body,
        )
            .into_response();
    }

    if path == format!("/{BADSIG_STORE_HASH}.narinfo") {
        return (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/x-nix-narinfo")],
            st.bad_sig_narinfo.clone(),
        )
            .into_response();
    }

    if path == format!("/{}", st.valid_nar_path) {
        st.nar_fetches.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/x-nix-nar")],
            st.valid_nar_bytes.clone(),
        )
            .into_response();
    }

    if path == format!("/{}", st.tampered_nar_path) {
        st.nar_fetches.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/x-nix-nar")],
            st.tampered_nar_bytes.clone(),
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "not found").into_response()
}

async fn start_mock_upstream() -> (
    SocketAddr,
    MockNixUpstream,
    String,
    tokio::task::JoinHandle<()>,
) {
    let seed = [0x42u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
    let trusted_key = format!("mock-nix-1:{pub_b64}");

    let valid_nar_bytes = Bytes::from_static(b"fake-compressed-nix-nar-archive-payload-v1");
    let valid_sha = Sha256::digest(&valid_nar_bytes);
    let valid_b32 = nixbase32_encode(&valid_sha);
    let valid_nar_path = format!("nar/{valid_b32}.nar.xz");

    let expected_tampered_sha = Sha256::digest(b"authentic-nar-bytes-before-tamper");
    let tampered_b32 = nixbase32_encode(&expected_tampered_sha);
    let tampered_nar_path = format!("nar/{tampered_b32}.nar.xz");
    let tampered_nar_bytes = Bytes::from_static(b"CORRUPTED-NAR-BYTES");

    let nar_hash_b32 = nixbase32_encode(&Sha256::digest(b"uncompressed-nar-v1"));
    let narinfo_v1 = sign_narinfo(
        &kp,
        "mock-nix-1",
        &format!("/nix/store/{VALID_STORE_HASH}-hello-1.0"),
        &valid_nar_path,
        &valid_b32,
        valid_nar_bytes.len(),
        &nar_hash_b32,
        1024,
        &["2fpq75vnj08csabjfji8pqspkc5jlcd6-glibc-2.40"],
    );
    let narinfo_v2 = sign_narinfo(
        &kp,
        "mock-nix-1",
        &format!("/nix/store/{VALID_STORE_HASH}-hello-1.0"),
        &valid_nar_path,
        &valid_b32,
        valid_nar_bytes.len(),
        &nar_hash_b32,
        2048,
        &["2fpq75vnj08csabjfji8pqspkc5jlcd6-glibc-2.40"],
    );

    // Tamper signature on bad_sig_narinfo.
    let bad_sig_narinfo = Bytes::from(format!(
        "StorePath: /nix/store/{BADSIG_STORE_HASH}-bad-1.0\n\
         URL: {valid_nar_path}\n\
         Compression: xz\n\
         FileHash: sha256:{valid_b32}\n\
         FileSize: 42\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: 999\n\
         Sig: mock-nix-1:{}\n",
        base64::engine::general_purpose::STANDARD.encode([0u8; 64])
    ));

    let private_narinfo = sign_narinfo(
        &kp,
        "mock-nix-1",
        &format!("/nix/store/{PRIVATE_STORE_HASH}-corp-secret-1.0"),
        &valid_nar_path,
        &valid_b32,
        valid_nar_bytes.len(),
        &nar_hash_b32,
        512,
        &[],
    );

    let st = MockNixUpstream {
        cache_info: Bytes::from_static(b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n"),
        narinfo_v1,
        narinfo_v2,
        bad_sig_narinfo,
        valid_nar_path,
        valid_nar_bytes,
        tampered_nar_path,
        tampered_nar_bytes,
        private_narinfo,
        version_two: Arc::new(AtomicBool::new(false)),
        narinfo_fetches: Arc::new(AtomicUsize::new(0)),
        nar_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_nix))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, trusted_key, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path, trusted_key: &str) -> Config {
    let mut nix = BTreeMap::new();
    nix.insert(
        "nixos".to_owned(),
        NixRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            trusted_public_keys: vec![trusted_key.to_owned()],
            allowed_redirect_hosts: vec![],
            max_narinfo_bytes: 1024 * 1024,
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
            nix,
            ..RoutesConfig::default()
        },
    )
}

async fn run_nix_scenario(store: Arc<dyn ObjectStore>) {
    let (upstream_addr, upstream, trusted_key, upstream_task) = start_mock_upstream().await;
    let clock = Arc::new(MockClock::new(1_750_000_000));
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_config(upstream_addr, spool_a.path(), &trusted_key);
    let cfg_b = make_config(upstream_addr, spool_b.path(), &trusted_key);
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

    let base_a = format!("http://{}/nix/nixos", replica_a.data_plane_addr);
    let base_b = format!("http://{}/nix/nixos", replica_b.data_plane_addr);

    // 1. /nix-cache-info cached and reused across replicas.
    let info_a = client
        .get(&format!("{base_a}/nix-cache-info"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(info_a.status(), StatusCode::OK);
    assert_eq!(info_a.bytes().await.unwrap(), upstream.cache_info);

    let info_b = client
        .get(&format!("{base_b}/nix-cache-info"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(info_b.status(), StatusCode::OK);
    assert_eq!(info_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");

    // 2. Ed25519-signed .narinfo verified on Replica A and reused on cold Replica B.
    let ni_a = client
        .get(&format!("{base_a}/{VALID_STORE_HASH}.narinfo"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ni_a.status(), StatusCode::OK);
    assert_eq!(ni_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(ni_a.bytes().await.unwrap(), upstream.narinfo_v1);
    assert_eq!(upstream.narinfo_fetches.load(Ordering::Relaxed), 1);

    let ni_b = client
        .get(&format!("{base_b}/{VALID_STORE_HASH}.narinfo"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ni_b.status(), StatusCode::OK);
    assert_eq!(ni_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(upstream.narinfo_fetches.load(Ordering::Relaxed), 1);

    // 3. Invalid Ed25519 signature rejected 502 Bad Gateway.
    let bad_ni = client
        .get(&format!("{base_a}/{BADSIG_STORE_HASH}.narinfo"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ni.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures >= 1);

    // 4. Content-addressed NAR verified via Nix base32 SHA-256, cached on Replica A,
    //    served directly + Range-sliced on cold Replica B with 0 additional origin fetches.
    let nar_a = client
        .get(&format!("{base_a}/{}", upstream.valid_nar_path))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(nar_a.status(), StatusCode::OK);
    assert_eq!(nar_a.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(nar_a.bytes().await.unwrap(), upstream.valid_nar_bytes);
    assert_eq!(upstream.nar_fetches.load(Ordering::Relaxed), 1);

    let nar_b = client
        .get(&format!("{base_b}/{}", upstream.valid_nar_path))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(nar_b.status(), StatusCode::OK);
    assert_eq!(nar_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(nar_b.bytes().await.unwrap(), upstream.valid_nar_bytes);

    let nar_range = client
        .get(&format!("{base_b}/{}", upstream.valid_nar_path))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-14"))
        .send()
        .await
        .unwrap();
    assert_eq!(nar_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        nar_range.bytes().await.unwrap(),
        Bytes::from_static(b"fake-compressed")
    );
    assert_eq!(upstream.nar_fetches.load(Ordering::Relaxed), 1);

    // 5. Tampered NAR rejected 502 Bad Gateway, never cached.
    let prev_fail = replica_a.state.metrics().snapshot().integrity_failures;
    let bad_nar = client
        .get(&format!("{base_a}/{}", upstream.tampered_nar_path))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_nar.status(), StatusCode::BAD_GATEWAY);
    assert!(replica_a.state.metrics().snapshot().integrity_failures > prev_fail);

    // 6. Conditional 304 revalidation after revalidate_after_secs + scoped refresh picks up v2.
    clock.advance(Duration::from_secs(120));
    let reval = client
        .get(&format!("{base_b}/{VALID_STORE_HASH}.narinfo"))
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
        .nix()
        .force_refresh_resource("nixos", VALID_STORE_HASH)
        .await;
    assert_eq!(refresh.outcome, ResourceRefreshOutcome::Updated);

    let ni_v2 = client
        .get(&format!("{base_b}/{VALID_STORE_HASH}.narinfo"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ni_v2.status(), StatusCode::OK);
    assert_eq!(ni_v2.bytes().await.unwrap(), upstream.narinfo_v2);

    // 7. Private Authorization strictly pass-through (never cached).
    let priv_resp = client
        .get(&format!("{base_a}/{PRIVATE_STORE_HASH}.narinfo"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer nix-private-token"),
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
        .get(&format!("{base_b}/{PRIVATE_STORE_HASH}.narinfo"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_ne!(priv_unauth.status(), StatusCode::OK);

    // 8. Write/upload blocked 403 Forbidden.
    let put = client
        .put(&format!("{base_a}/{VALID_STORE_HASH}.narinfo"))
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
async fn nix_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_nix_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn nix_e2e_dual_replica_live_rustfs() {
    run_nix_scenario(live_rustfs_store("ocp-nix-e2e").await).await;
}
