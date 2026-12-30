use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::Password;
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, ReleaseManifestMode, ReleasesRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};

fn generate_release_signing_key() -> (SignedSecretKey, String) {
    let mut rng = StdRng::seed_from_u64(55);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Omni Releases Fixture <rel@example.test>".into());
    let secret_key = params.build().unwrap().generate(&mut rng).unwrap();
    let pub_armored = secret_key
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    (secret_key, pub_armored)
}

fn sign_detached_asc(key: &SignedSecretKey, payload: &[u8]) -> Bytes {
    let mut rng = StdRng::seed_from_u64(56);
    let sig = DetachedSignature::sign_binary_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        payload,
    )
    .unwrap();
    Bytes::from(sig.to_armored_string(ArmorOptions::default()).unwrap())
}

#[derive(Clone)]
struct MockReleasesOrigin {
    addr: SocketAddr,
    node_tar: Bytes,
    bad_tar_tampered: Bytes,
    shasums_state: Arc<RwLock<(String, Bytes, Bytes)>>,
    rustup_toml_v1: Bytes,
    rustup_toml_v2: Bytes,
    rustup_sha_state: Arc<RwLock<(String, Bytes)>>,
    shasums_hits: Arc<AtomicUsize>,
    node_tar_hits: Arc<AtomicUsize>,
    rustup_sha_hits: Arc<AtomicUsize>,
    rustup_sha_304s: Arc<AtomicUsize>,
    rustup_toml_hits: Arc<AtomicUsize>,
    unlisted_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockReleasesOrigin {
    async fn start() -> (Self, String) {
        let (key, pub_armored) = generate_release_signing_key();
        let node_tar = Bytes::from_static(b"synthetic-node-v22.14.0-tarball-bytes-0123456789");
        let bad_valid = Bytes::from_static(b"synthetic-bad-tarball-expected-bytes");
        let bad_tampered = Bytes::from_static(b"synthetic-bad-tarball-TAMPERED-bytes");

        let shasums = Bytes::from(format!(
            "{}  node-v22.14.0.tar.xz\n{}  bad-v22.14.0.tar.xz\n",
            hex::encode(Sha256::digest(&node_tar)),
            hex::encode(Sha256::digest(&bad_valid))
        ));
        let shasums_asc = sign_detached_asc(&key, &shasums);

        let rustup_toml_v1 =
            Bytes::from_static(b"manifest-version = \"2\"\nversion = \"1.85.0\"\n");
        let rustup_toml_v2 =
            Bytes::from_static(b"manifest-version = \"2\"\nversion = \"1.86.0\"\n");
        let rustup_sha_v1 = Bytes::from(format!(
            "{}  channel-rust-stable.toml\n",
            hex::encode(Sha256::digest(&rustup_toml_v1))
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            node_tar,
            bad_tar_tampered: bad_tampered,
            shasums_state: Arc::new(RwLock::new(("\"shasums-v1\"".into(), shasums, shasums_asc))),
            rustup_toml_v1,
            rustup_toml_v2,
            rustup_sha_state: Arc::new(RwLock::new(("\"rustup-v1\"".into(), rustup_sha_v1))),
            shasums_hits: Arc::new(AtomicUsize::new(0)),
            node_tar_hits: Arc::new(AtomicUsize::new(0)),
            rustup_sha_hits: Arc::new(AtomicUsize::new(0)),
            rustup_sha_304s: Arc::new(AtomicUsize::new(0)),
            rustup_toml_hits: Arc::new(AtomicUsize::new(0)),
            unlisted_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/nodejs/v22.14.0/SHASUMS256.txt", get(origin_shasums))
            .route(
                "/nodejs/v22.14.0/SHASUMS256.txt.asc",
                get(origin_shasums_asc),
            )
            .route(
                "/nodejs/v22.14.0/node-v22.14.0.tar.xz",
                get(origin_node_tar),
            )
            .route("/nodejs/v22.14.0/bad-v22.14.0.tar.xz", get(origin_bad_tar))
            .route("/nodejs/v22.14.0/README.txt", get(origin_unlisted))
            .route(
                "/rustup/dist/channel-rust-stable.toml.sha256",
                get(origin_rustup_sha),
            )
            .route(
                "/rustup/dist/channel-rust-stable.toml",
                get(origin_rustup_toml),
            )
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, pub_armored)
    }

    async fn publish_rustup_v2(&self) {
        let sha_v2 = Bytes::from(format!(
            "{}  channel-rust-stable.toml\n",
            hex::encode(Sha256::digest(&self.rustup_toml_v2))
        ));
        *self.rustup_sha_state.write().await = ("\"rustup-v2\"".into(), sha_v2);
    }
}

async fn origin_shasums(State(st): State<MockReleasesOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(http::header::CACHE_CONTROL, "private, no-store")],
            Bytes::from_static(b"private-shasums"),
        )
            .into_response();
    }
    st.shasums_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body, _) = st.shasums_state.read().await.clone();
    let mut h = HeaderMap::new();
    h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, h, body).into_response()
}

async fn origin_shasums_asc(State(st): State<MockReleasesOrigin>) -> Response {
    let (_, _, asc) = st.shasums_state.read().await.clone();
    (StatusCode::OK, asc).into_response()
}

async fn origin_node_tar(State(st): State<MockReleasesOrigin>) -> Response {
    st.node_tar_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.node_tar.clone()).into_response()
}

async fn origin_bad_tar(State(st): State<MockReleasesOrigin>) -> Response {
    (StatusCode::OK, st.bad_tar_tampered.clone()).into_response()
}

async fn origin_unlisted(State(st): State<MockReleasesOrigin>) -> Response {
    st.unlisted_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, "unlisted readme content\n").into_response()
}

async fn origin_rustup_sha(State(st): State<MockReleasesOrigin>, headers: HeaderMap) -> Response {
    st.rustup_sha_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.rustup_sha_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.rustup_sha_304s.fetch_add(1, Ordering::SeqCst);
        let mut h = HeaderMap::new();
        h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    let mut h = HeaderMap::new();
    h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, h, body).into_response()
}

async fn origin_rustup_toml(State(st): State<MockReleasesOrigin>) -> Response {
    st.rustup_toml_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, _) = st.rustup_sha_state.read().await.clone();
    let body = if etag.contains("v2") {
        st.rustup_toml_v2.clone()
    } else {
        st.rustup_toml_v1.clone()
    };
    (StatusCode::OK, body).into_response()
}

fn make_releases_replica_config(
    origin_addr: SocketAddr,
    keyring_path: &Path,
    spool_dir: &Path,
    public_base: &str,
) -> Config {
    let mut releases_routes = BTreeMap::new();
    releases_routes.insert(
        "nodejs".to_owned(),
        ReleasesRouteConfig {
            upstream_base_url: format!("http://{origin_addr}/nodejs"),
            manifest_mode: ReleaseManifestMode::ChecksumFile,
            manifest_filenames: vec!["SHASUMS256.txt".into()],
            keyring_path: Some(keyring_path.to_path_buf()),
            require_manifest_match: false,
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    releases_routes.insert(
        "rustup".to_owned(),
        ReleasesRouteConfig {
            upstream_base_url: format!("http://{origin_addr}/rustup"),
            manifest_mode: ReleaseManifestMode::SidecarSha256,
            manifest_filenames: vec![],
            keyring_path: None,
            require_manifest_match: true,
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            releases: releases_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_releases_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let (origin, pub_armored) = MockReleasesOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let kr_dir = tempfile::tempdir().unwrap();
    let kr_path = kr_dir.path().join("releases-keyring.asc");
    std::fs::write(&kr_path, pub_armored).unwrap();

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a =
        make_releases_replica_config(origin.addr, &kr_path, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b =
        make_releases_replica_config(origin.addr, &kr_path, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    assert!(replica_a.state.releases().has_loaded_keyring("nodejs"));

    let base_a = format!("http://{}/releases", replica_a.data_plane_addr);
    let base_b = format!("http://{}/releases", replica_b.data_plane_addr);
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. ChecksumFile mode (OpenPGP-signed SHASUMS256.txt): Replica A fills -> Cold Replica B hits with 0 origin bytes!
    let tar_a = client
        .get(&format!("{base_a}/nodejs/v22.14.0/node-v22.14.0.tar.xz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(tar_a.status(), StatusCode::OK);
    assert_eq!(tar_a.bytes().await.unwrap(), origin.node_tar);
    assert_eq!(origin.shasums_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.node_tar_hits.load(Ordering::SeqCst), 1);

    let tar_b = client
        .get(&format!("{base_b}/nodejs/v22.14.0/node-v22.14.0.tar.xz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(tar_b.status(), StatusCode::OK);
    assert_eq!(tar_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(tar_b.bytes().await.unwrap(), origin.node_tar);

    let r206 = client
        .get(&format!("{base_b}/nodejs/v22.14.0/node-v22.14.0.tar.xz"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r206.bytes().await.unwrap()[..], &origin.node_tar[..16]);
    assert_eq!(origin.shasums_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.node_tar_hits.load(Ordering::SeqCst), 1);

    // 2. Tampered artifact rejected with 502; unlisted file passes through without caching.
    let bad = client
        .get(&format!("{base_a}/nodejs/v22.14.0/bad-v22.14.0.tar.xz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.state.metrics().snapshot().integrity_failures, 1);

    let unlisted = client
        .get(&format!("{base_a}/nodejs/v22.14.0/README.txt"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), StatusCode::OK);
    assert_eq!(
        unlisted.headers().get("x-ocp-cache").unwrap(),
        "unverified-pass-through"
    );
    assert_eq!(origin.unlisted_hits.load(Ordering::SeqCst), 1);

    // 3. SidecarSha256 mode (rustup): Replica A fills -> Cold Replica B hits with 0 origin bytes!
    let toml_a = client
        .get(&format!("{base_a}/rustup/dist/channel-rust-stable.toml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(toml_a.status(), StatusCode::OK);
    assert_eq!(toml_a.bytes().await.unwrap(), origin.rustup_toml_v1);
    assert_eq!(origin.rustup_sha_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.rustup_toml_hits.load(Ordering::SeqCst), 1);

    let toml_b = client
        .get(&format!("{base_b}/rustup/dist/channel-rust-stable.toml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(toml_b.status(), StatusCode::OK);
    assert_eq!(toml_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(toml_b.bytes().await.unwrap(), origin.rustup_toml_v1);
    assert_eq!(replica_b.state.metrics().snapshot().origin_body_bytes, 0);

    // Unlisted file with require_manifest_match = true returns 403 Forbidden.
    let forbidden = client
        .get(&format!("{base_a}/rustup/dist/no-sidecar.bin"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 4. Revalidate window expiry -> 304 on sidecar; publish v2 + force_refresh_manifest picks up v2!
    clock.advance(Duration::from_secs(65));
    let sha_reval = client
        .get(&format!(
            "{base_b}/rustup/dist/channel-rust-stable.toml.sha256"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sha_reval.status(), StatusCode::OK);
    assert_eq!(
        sha_reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(origin.rustup_sha_304s.load(Ordering::SeqCst), 1);

    origin.publish_rustup_v2().await;
    let refresh_res = replica_a
        .state
        .releases()
        .force_refresh_manifest("rustup", "dist/channel-rust-stable.toml")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let toml_v2 = client
        .get(&format!("{base_b}/rustup/dist/channel-rust-stable.toml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(toml_v2.status(), StatusCode::OK);
    assert_eq!(toml_v2.bytes().await.unwrap(), origin.rustup_toml_v2);

    // 5. Private authenticated request strictly bypasses shared cache.
    let priv_resp = client
        .get(&format!("{base_a}/nodejs/v22.14.0/SHASUMS256.txt"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer rel-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::OK);
    assert_eq!(
        priv_resp.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(origin.private_hits.load(Ordering::SeqCst), 1);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn releases_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_releases_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn releases_e2e_dual_replica_live_rustfs() {
    run_releases_dual_replica_suite(live_rustfs_store("ocp-releases-e2e").await).await;
}
