use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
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
use omni_cache_proxy::config::{Config, RoutesConfig, RpmRouteConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};

fn generate_rpm_signing_key() -> (SignedSecretKey, String) {
    let mut rng = StdRng::seed_from_u64(77);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Omni RPM Fixture <rpm@example.test>".into());
    let secret_params = params.build().expect("secret key params");
    let secret_key = secret_params
        .generate(&mut rng)
        .expect("generate OpenPGP key");
    let pub_armored = secret_key
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .expect("armor public key");
    (secret_key, pub_armored)
}

fn sign_detached_asc(key: &SignedSecretKey, payload: &[u8]) -> Bytes {
    let mut rng = StdRng::seed_from_u64(123);
    let sig = DetachedSignature::sign_binary_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        payload,
    )
    .expect("sign detached");
    Bytes::from(
        sig.to_armored_string(ArmorOptions::default())
            .expect("armor asc"),
    )
}

fn gzip_bytes(data: &[u8]) -> Bytes {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(data).unwrap();
    Bytes::from(gz.finish().unwrap())
}

fn build_repo_snapshot(
    key: &SignedSecretKey,
    packages: &[(&str, &Bytes)],
) -> (Bytes, Bytes, String, Bytes) {
    let mut primary_xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata xmlns=\"http://linux.duke.edu/metadata/common\">\n",
    );
    for (href, bytes) in packages {
        let sha = hex::encode(Sha256::digest(bytes));
        primary_xml.push_str(&format!(
            "  <package type=\"rpm\">\n    <name>pkg</name>\n    <checksum type=\"sha256\" pkgid=\"YES\">{sha}</checksum>\n    <size package=\"{}\" installed=\"100\" archive=\"200\"/>\n    <location href=\"{href}\"/>\n  </package>\n",
            bytes.len()
        ));
    }
    primary_xml.push_str("</metadata>\n");
    let primary_gz = gzip_bytes(primary_xml.as_bytes());
    let primary_sha = hex::encode(Sha256::digest(&primary_gz));
    let primary_file = format!("{primary_sha}-primary.xml.gz");

    let repomd_xml = Bytes::from(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\">\n  <data type=\"primary\">\n    <checksum type=\"sha256\">{primary_sha}</checksum>\n    <location href=\"repodata/{primary_file}\"/>\n    <size>{}</size>\n  </data>\n</repomd>\n",
        primary_gz.len()
    ));
    let repomd_asc = sign_detached_asc(key, &repomd_xml);
    (repomd_xml, repomd_asc, primary_file, primary_gz)
}

#[derive(Clone)]
struct MockRpmOrigin {
    addr: SocketAddr,
    signing_key: Arc<SignedSecretKey>,
    repomd_state: Arc<RwLock<(String, Bytes, Bytes)>>,
    repodata_files: Arc<RwLock<BTreeMap<String, Bytes>>>,
    v1_rpm: Bytes,
    v2_rpm: Bytes,
    bad_rpm_tampered: Bytes,
    repomd_hits: Arc<AtomicUsize>,
    repomd_304s: Arc<AtomicUsize>,
    repodata_hits: Arc<AtomicUsize>,
    rpm_hits: Arc<AtomicUsize>,
    private_hits: Arc<AtomicUsize>,
}

impl MockRpmOrigin {
    async fn start() -> (Self, String) {
        let (key, pub_armored) = generate_rpm_signing_key();
        let v1_rpm = Bytes::from_static(b"\xed\xab\xee\xdb-synthetic-rpm-payload-v1-0123456789");
        let v2_rpm = Bytes::from_static(b"\xed\xab\xee\xdb-synthetic-rpm-payload-v2-abcdefghij");
        let bad_valid = Bytes::from_static(b"\xed\xab\xee\xdb-synthetic-rpm-payload-bad-valid");
        let bad_tampered = Bytes::from_static(b"\xed\xab\xee\xdb-synthetic-rpm-payload-TAMPERED!");

        let (repomd_xml, repomd_asc, primary_file, primary_gz) = build_repo_snapshot(
            &key,
            &[
                ("RPMS/tiny-1.0-1.el9.x86_64.rpm", &v1_rpm),
                ("RPMS/bad-1.0-1.el9.x86_64.rpm", &bad_valid),
            ],
        );

        let mut repodata_files = BTreeMap::new();
        repodata_files.insert(primary_file, primary_gz);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            signing_key: Arc::new(key),
            repomd_state: Arc::new(RwLock::new((
                "\"repomd-v1\"".into(),
                repomd_xml,
                repomd_asc,
            ))),
            repodata_files: Arc::new(RwLock::new(repodata_files)),
            v1_rpm,
            v2_rpm,
            bad_rpm_tampered: bad_tampered,
            repomd_hits: Arc::new(AtomicUsize::new(0)),
            repomd_304s: Arc::new(AtomicUsize::new(0)),
            repodata_hits: Arc::new(AtomicUsize::new(0)),
            rpm_hits: Arc::new(AtomicUsize::new(0)),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/elrepo/el9/x86_64/repodata/repomd.xml", get(origin_repomd))
            .route(
                "/elrepo/el9/x86_64/repodata/repomd.xml.asc",
                get(origin_repomd_asc),
            )
            .route(
                "/elrepo/el9/x86_64/repodata/{file}",
                get(origin_repodata_file),
            )
            .route(
                "/elrepo/el9/x86_64/RPMS/tiny-1.0-1.el9.x86_64.rpm",
                get(origin_v1_rpm),
            )
            .route(
                "/elrepo/el9/x86_64/RPMS/tiny-2.0-1.el9.x86_64.rpm",
                get(origin_v2_rpm),
            )
            .route(
                "/elrepo/el9/x86_64/RPMS/bad-1.0-1.el9.x86_64.rpm",
                get(origin_bad_rpm),
            )
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, pub_armored)
    }

    async fn publish_v2(&self) {
        let (repomd_xml, repomd_asc, primary_file, primary_gz) = build_repo_snapshot(
            &self.signing_key,
            &[
                ("RPMS/tiny-1.0-1.el9.x86_64.rpm", &self.v1_rpm),
                ("RPMS/tiny-2.0-1.el9.x86_64.rpm", &self.v2_rpm),
            ],
        );
        self.repodata_files
            .write()
            .await
            .insert(primary_file, primary_gz);
        *self.repomd_state.write().await = ("\"repomd-v2\"".into(), repomd_xml, repomd_asc);
    }
}

async fn origin_repomd(State(st): State<MockRpmOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(http::header::CACHE_CONTROL, "private, no-store")],
            Bytes::from_static(b"<repomd>private</repomd>"),
        )
            .into_response();
    }
    st.repomd_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, xml, _) = st.repomd_state.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.repomd_304s.fetch_add(1, Ordering::SeqCst);
        let mut h = HeaderMap::new();
        h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    let mut h = HeaderMap::new();
    h.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml"),
    );
    h.insert(http::header::ETAG, HeaderValue::from_str(&etag).unwrap());
    (StatusCode::OK, h, xml).into_response()
}

async fn origin_repomd_asc(State(st): State<MockRpmOrigin>) -> Response {
    let (_, _, asc) = st.repomd_state.read().await.clone();
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        asc,
    )
        .into_response()
}

async fn origin_repodata_file(
    State(st): State<MockRpmOrigin>,
    AxumPath(file): AxumPath<String>,
) -> Response {
    st.repodata_hits.fetch_add(1, Ordering::SeqCst);
    match st.repodata_files.read().await.get(&file).cloned() {
        Some(b) => (StatusCode::OK, b).into_response(),
        None => (StatusCode::NOT_FOUND, "missing").into_response(),
    }
}

async fn origin_v1_rpm(State(st): State<MockRpmOrigin>) -> Response {
    st.rpm_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v1_rpm.clone()).into_response()
}

async fn origin_v2_rpm(State(st): State<MockRpmOrigin>) -> Response {
    st.rpm_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.v2_rpm.clone()).into_response()
}

async fn origin_bad_rpm(State(st): State<MockRpmOrigin>) -> Response {
    st.rpm_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.bad_rpm_tampered.clone()).into_response()
}

fn make_rpm_replica_config(
    origin_addr: SocketAddr,
    keyring_path: &Path,
    spool_dir: &Path,
    public_base: &str,
) -> Config {
    let mut rpm_routes = BTreeMap::new();
    rpm_routes.insert(
        "elrepo".to_owned(),
        RpmRouteConfig {
            upstream_base_url: format!("http://{origin_addr}"),
            keyring_path: Some(keyring_path.to_path_buf()),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            max_primary_decompressed_bytes: 16 * 1024 * 1024,
            max_primary_entries: 100_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            rpm: rpm_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_rpm_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let (origin, pub_armored) = MockRpmOrigin::start().await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let kr_dir = tempfile::tempdir().unwrap();
    let kr_path = kr_dir.path().join("rpm-keyring.asc");
    std::fs::write(&kr_path, pub_armored).unwrap();

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a =
        make_rpm_replica_config(origin.addr, &kr_path, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b =
        make_rpm_replica_config(origin.addr, &kr_path, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();

    assert!(replica_a.state.rpm().has_loaded_keyring("elrepo"));
    assert!(replica_b.state.rpm().has_loaded_keyring("elrepo"));

    let base_a = format!(
        "http://{}/rpm/elrepo/elrepo/el9/x86_64",
        replica_a.data_plane_addr
    );
    let base_b = format!(
        "http://{}/rpm/elrepo/elrepo/el9/x86_64",
        replica_b.data_plane_addr
    );
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Replica A fetches OpenPGP-verified repomd.xml and verified tiny-1.0 RPM.
    let md_a = client
        .get(&format!("{base_a}/repodata/repomd.xml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(md_a.status(), StatusCode::OK);
    let md_bytes_a = md_a.bytes().await.unwrap();
    assert_eq!(md_bytes_a, origin.repomd_state.read().await.1);

    let rpm_a = client
        .get(&format!("{base_a}/RPMS/tiny-1.0-1.el9.x86_64.rpm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(rpm_a.status(), StatusCode::OK);
    assert_eq!(rpm_a.bytes().await.unwrap(), origin.v1_rpm);
    assert_eq!(origin.repomd_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.repodata_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.rpm_hits.load(Ordering::SeqCst), 1);

    // 2. Cold Replica B (zero local RAM!) serves RPM, repomd.xml, AND Range 206/416 with 0 origin hits!
    let rpm_b = client
        .get(&format!("{base_b}/RPMS/tiny-1.0-1.el9.x86_64.rpm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(rpm_b.status(), StatusCode::OK);
    assert_eq!(rpm_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(rpm_b.bytes().await.unwrap(), origin.v1_rpm);

    let md_b = client
        .get(&format!("{base_b}/repodata/repomd.xml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(md_b.status(), StatusCode::OK);
    assert_eq!(md_b.headers().get("x-ocp-cache").unwrap(), "direct-hit");

    let r206 = client
        .get(&format!("{base_b}/RPMS/tiny-1.0-1.el9.x86_64.rpm"))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r206.bytes().await.unwrap()[..], &origin.v1_rpm[..16]);

    let r416 = client
        .get(&format!("{base_b}/RPMS/tiny-1.0-1.el9.x86_64.rpm"))
        .unwrap()
        .header(
            http::header::RANGE,
            HeaderValue::from_static("bytes=999999-"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    assert_eq!(origin.repomd_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.repodata_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.rpm_hits.load(Ordering::SeqCst), 1);
    assert_eq!(replica_b.state.metrics().snapshot().origin_body_bytes, 0);

    // 3. Tampered RPM fails primary.xml SHA-256 verification with 502 and increments integrity_failures.
    let bad_resp = client
        .get(&format!("{base_a}/RPMS/bad-1.0-1.el9.x86_64.rpm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(replica_a.state.metrics().snapshot().integrity_failures, 1);

    // 4. Revalidate window expiry -> 304 Not Modified on repomd.xml.
    clock.advance(Duration::from_secs(65));
    let md_reval = client
        .get(&format!("{base_b}/repodata/repomd.xml"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(md_reval.status(), StatusCode::OK);
    assert_eq!(
        md_reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(origin.repomd_304s.load(Ordering::SeqCst), 1);

    // 5. Upstream publishes signed v2 repomd + tiny-2.0 -> scoped force_refresh picks up v2 immediately!
    origin.publish_v2().await;
    let refresh_res = replica_a
        .state
        .rpm()
        .force_refresh_repo("elrepo", "elrepo/el9/x86_64")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Updated);

    let v2_resp = client
        .get(&format!("{base_b}/RPMS/tiny-2.0-1.el9.x86_64.rpm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v2_resp.status(), StatusCode::OK);
    assert_eq!(v2_resp.bytes().await.unwrap(), origin.v2_rpm);

    // 6. Private authenticated request bypasses shared cache completely.
    let priv_resp = client
        .get(&format!("{base_a}/repodata/repomd.xml"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer rpm-secret"),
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
async fn rpm_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_rpm_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn rpm_e2e_dual_replica_live_rustfs() {
    run_rpm_dual_replica_suite(live_rustfs_store("ocp-rpm-e2e").await).await;
}
