use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    ArmorOptions, CleartextSignedMessage, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::types::Password;
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

use omni_cache_proxy::admin::refresh::{
    RefreshJobRecord, RefreshJobStatus, ResourceRefreshOutcome,
};
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SecretString, StorageCredentials,
};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, AptRouteConfig, Config, DataPlaneAuthMode,
    DataPlaneListenerConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;
use omni_cache_proxy::upstreams::common::DEFAULT_PROXY_USER_AGENT;

fn generate_signing_key() -> (SignedSecretKey, String) {
    let mut rng = StdRng::seed_from_u64(42);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Omni APT Fixture <apt@example.test>".into());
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

fn clearsign_inrelease(key: &SignedSecretKey, release_text: &str) -> Bytes {
    let mut rng = StdRng::seed_from_u64(99);
    let msg =
        CleartextSignedMessage::sign(&mut rng, release_text, &key.primary_key, &Password::empty())
            .expect("cleartext sign InRelease");
    Bytes::from(
        msg.to_armored_string(ArmorOptions::default())
            .expect("armor InRelease"),
    )
}

fn build_packages_gz(deb_path: &str, deb_bytes: &[u8]) -> Bytes {
    let sha = hex::encode(Sha256::digest(deb_bytes));
    let text = format!(
        "Package: hello\nVersion: 2.10-3\nArchitecture: amd64\nFilename: {deb_path}\nSize: {}\nSHA256: {sha}\n\n",
        deb_bytes.len()
    );
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(text.as_bytes()).unwrap();
    Bytes::from(gz.finish().unwrap())
}

#[derive(Clone)]
struct MockAptOrigin {
    addr: SocketAddr,
    inrelease_bytes: Arc<RwLock<(String, Bytes)>>,
    packages_gz: Bytes,
    packages_sha256: String,
    deb_bytes: Bytes,
    corrupt_deb: Arc<AtomicBool>,
    corrupt_by_hash: Arc<AtomicBool>,
    inrelease_hits: Arc<AtomicUsize>,
    by_hash_hits: Arc<AtomicUsize>,
    deb_hits: Arc<AtomicUsize>,
    deb_bytes_served: Arc<AtomicUsize>,
    detached_hits: Arc<AtomicUsize>,
    saw_proxy_auth: Arc<AtomicUsize>,
}

impl MockAptOrigin {
    async fn start(signing_key: &SignedSecretKey) -> Self {
        let deb_bytes = Bytes::from([0xDE, 0xAD, 0xBE, 0xEF].repeat(1024));
        let deb_path = "pool/main/h/hello/hello_2.10-3_amd64.deb";
        let packages_gz = build_packages_gz(deb_path, &deb_bytes);
        let packages_sha256 = hex::encode(Sha256::digest(&packages_gz));

        // Valid window covering mock clock timestamp 1_797_600_000 (2026-12-18 13:20:00 UTC)
        let release_body = format!(
            "Origin: Debian\nSuite: bookworm\nDate: Fri, 18 Dec 2026 12:00:00 UTC\nValid-Until: Fri, 25 Dec 2026 12:00:00 UTC\nAcquire-By-Hash: yes\nSHA256:\n {packages_sha256} {} main/binary-amd64/Packages.gz\n",
            packages_gz.len()
        );
        let inrelease = clearsign_inrelease(signing_key, &release_body);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            inrelease_bytes: Arc::new(RwLock::new(("\"apt-rel-v1\"".into(), inrelease))),
            packages_gz,
            packages_sha256,
            deb_bytes,
            corrupt_deb: Arc::new(AtomicBool::new(false)),
            corrupt_by_hash: Arc::new(AtomicBool::new(false)),
            inrelease_hits: Arc::new(AtomicUsize::new(0)),
            by_hash_hits: Arc::new(AtomicUsize::new(0)),
            deb_hits: Arc::new(AtomicUsize::new(0)),
            deb_bytes_served: Arc::new(AtomicUsize::new(0)),
            detached_hits: Arc::new(AtomicUsize::new(0)),
            saw_proxy_auth: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/debian/dists/bookworm/InRelease", get(origin_inrelease))
            .route("/debian/dists/bookworm/Release.gpg", get(origin_detached))
            .route(
                "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{digest}",
                get(origin_by_hash),
            )
            .route(
                "/debian/pool/main/h/hello/hello_2.10-3_amd64.deb",
                get(origin_deb),
            )
            .with_state(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }
}

async fn origin_inrelease(State(st): State<MockAptOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::PROXY_AUTHORIZATION) {
        st.saw_proxy_auth.fetch_add(1, Ordering::SeqCst);
    }
    st.inrelease_hits.fetch_add(1, Ordering::SeqCst);
    let (etag, body) = st.inrelease_bytes.read().await.clone();
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        return (StatusCode::NOT_MODIFIED, [(http::header::ETAG, etag)]).into_response();
    }
    (
        StatusCode::OK,
        [
            (http::header::ETAG, etag),
            (
                http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8".into(),
            ),
        ],
        body,
    )
        .into_response()
}

async fn origin_detached(State(st): State<MockAptOrigin>) -> Response {
    st.detached_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, Bytes::from_static(b"detached-sig")).into_response()
}

async fn origin_by_hash(
    State(st): State<MockAptOrigin>,
    AxumPath(digest): AxumPath<String>,
) -> Response {
    st.by_hash_hits.fetch_add(1, Ordering::SeqCst);
    if st.corrupt_by_hash.load(Ordering::SeqCst) {
        return (
            StatusCode::OK,
            Bytes::from_static(b"forged-by-hash-content"),
        )
            .into_response();
    }
    if digest == st.packages_sha256 {
        (StatusCode::OK, st.packages_gz.clone()).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn origin_deb(State(st): State<MockAptOrigin>) -> Response {
    st.deb_hits.fetch_add(1, Ordering::SeqCst);
    let body = if st.corrupt_deb.load(Ordering::SeqCst) {
        Bytes::from_static(b"tampered-deb-bytes")
    } else {
        st.deb_bytes.clone()
    };
    st.deb_bytes_served.fetch_add(body.len(), Ordering::SeqCst);
    (
        StatusCode::OK,
        [(http::header::ETAG, "\"deb-strong-v1\"")],
        body,
    )
        .into_response()
}

async fn spawn_apt_replica(
    origin_addr: SocketAddr,
    keyring_path: &Path,
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    cache_dir: &Path,
    enable_forward_proxy: bool,
) -> RunningReplica {
    let mut apt_routes = BTreeMap::new();
    apt_routes.insert(
        "debian".to_owned(),
        AptRouteConfig {
            upstream_base_url: format!("http://{origin_addr}/debian/"),
            keyring_path: keyring_path.to_path_buf(),
            is_security_source: false,
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86_400,
            max_packages_decompressed_bytes: 16 * 1024 * 1024,
            max_packages_entries: 10_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    let mut child = apt_routes["debian"].clone();
    child.upstream_base_url.push_str("nested/");
    apt_routes.insert("nested".to_owned(), child);

    let cfg = Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch: 1,
        config_revision: 1,
        public_base_url: "http://127.0.0.1:8080".into(),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_mode: DataPlaneAuthMode::Open,
                tls_cert_path: None,
                tls_key_path: None,
                client_ca_path: None,
            },
            apt_forward: AptForwardListenerConfig {
                enabled: enable_forward_proxy,
                bind: enable_forward_proxy.then(|| "127.0.0.1:0".parse().unwrap()),
                proxy_auth_required: false,
            },
            admin: AdminListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_header: "ocp-authorization".into(),
            },
        },
        storage: StorageConfig {
            endpoint: "http://127.0.0.1:19000".into(),
            region: "us-east-1".into(),
            bucket: "omni-apt-e2e".into(),
            cache_dir: cache_dir.to_path_buf(),
            shard_count: 2,
            max_entries_per_shard: 512,
            max_bytes_per_shard: 32 * 1024 * 1024,
            max_single_object_bytes: 16 * 1024 * 1024,
            max_concurrent_fill_bytes: 64 * 1024 * 1024,
        },
        routes: RoutesConfig {
            apt: apt_routes,
            ..RoutesConfig::default()
        },
    };

    let tokens = vec![AdminTokenEntry {
        token_id: "apt-refresh".into(),
        secret: SecretString::new("refresh-secret"),
        scope: AdminScope::RefreshRoutes(vec!["apt:debian".into()]),
    }];

    spawn_replica(&cfg, store, clock, tokens)
        .await
        .expect("spawn APT replica")
}

#[tokio::test]
async fn apt_identifies_the_proxy_on_index_package_and_redirect_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(|uri: http::Uri, headers: HeaderMap| async move {
        // Some mirrors reject unidentified downloads. Never send the client's identity.
        let mut agents = headers.get_all(http::header::USER_AGENT).iter();
        if agents.next().map(HeaderValue::as_bytes) != Some(DEFAULT_PROXY_USER_AGENT.as_bytes())
            || agents.next().is_some()
            || headers.contains_key("x-client-only")
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        match uri.path() {
            "/debian/dists/trixie/InRelease"
                if uri.query() == Some("snapshot=1%2B2&suite=stable") =>
            {
                "snapshot".into_response()
            }
            "/debian/dists/trixie/InRelease" => "index".into_response(),
            "/debian/pool/main/t/test/test.deb" => {
                axum::response::Redirect::temporary("/mirror/test.deb").into_response()
            }
            "/mirror/test.deb" => "package".into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let tmp = tempfile::tempdir().unwrap();
    let keyring = tmp.path().join("fixture.asc");
    std::fs::write(&keyring, generate_signing_key().1).unwrap();
    let replica = spawn_apt_replica(
        addr,
        &keyring,
        InMemoryObjectStore::new(),
        Arc::new(MockClock::new(1_797_600_000)),
        tmp.path(),
        true,
    )
    .await;
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let nested = format!("http://{addr}/debian/nested/dists/trixie/InRelease");
    assert_eq!(
        replica.state.apt().match_forward_absolute_uri(&nested),
        Some(("nested".into(), "dists/trixie/InRelease".into()))
    );
    let snapshot = "dists/trixie/InRelease?snapshot=1%2B2&suite=stable";
    for (path, expected) in [
        (snapshot, "snapshot"),
        ("dists/trixie/InRelease", "index"),
        ("pool/main/t/test/test.deb", "package"),
    ] {
        let url = format!("http://{}/apt/debian/{path}", replica.data_plane_addr);
        let response = client
            .get(&url)
            .unwrap()
            .header(
                http::header::USER_AGENT,
                HeaderValue::from_static("Debian APT-HTTP/1.3 (3.0.4)"),
            )
            .header(
                http::HeaderName::from_static("x-client-only"),
                HeaderValue::from_static("private"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.bytes().await.unwrap(), expected);
    }
    let mut socket = TcpStream::connect(replica.apt_forward_addr.unwrap())
        .await
        .unwrap();
    let request = format!(
        "GET http://{addr}/debian/{snapshot} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    socket.read_to_end(&mut buf).await.unwrap();
    let response = String::from_utf8(buf).unwrap();
    assert!(response.contains("x-ocp-cache: pass-through"));
    assert!(response.ends_with("snapshot"));
    assert_eq!(replica.state.metrics().snapshot().apt_inrelease_requests, 1);
    replica.abort();
}

async fn run_apt_dual_replica_scenario(store: Arc<dyn ObjectStore>) {
    let (signing_key, pub_armored) = generate_signing_key();
    let origin = MockAptOrigin::start(&signing_key).await;
    let tmp = tempfile::tempdir().unwrap();
    let keyring_path = tmp.path().join("debian-fixture.asc");
    std::fs::write(&keyring_path, &pub_armored).unwrap();

    // 2026-12-18 13:20:00 UTC (inside Date..Valid-Until of the signed fixture)
    let clock = Arc::new(MockClock::new(1_797_600_000));
    let spool_a = tmp.path().join("spool-a");
    let spool_b = tmp.path().join("spool-b");

    let replica_a = spawn_apt_replica(
        origin.addr,
        &keyring_path,
        Arc::clone(&store),
        Arc::clone(&clock),
        &spool_a,
        true,
    )
    .await;
    let replica_b = spawn_apt_replica(
        origin.addr,
        &keyring_path,
        Arc::clone(&store),
        Arc::clone(&clock),
        &spool_b,
        true,
    )
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Replica A (Rewrite URL): InRelease -> OpenPGP verified & published;
    //    by-hash Packages.gz -> SHA-256 verified, parsed to package digest map, published;
    //    hello.deb -> verified against Packages map & published!
    let r_inrel = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/InRelease",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_inrel.status(), StatusCode::OK);
    assert_eq!(origin.inrelease_hits.load(Ordering::SeqCst), 1);

    let r_byhash = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            replica_a.data_plane_addr, origin.packages_sha256
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_byhash.status(), StatusCode::OK);
    assert_eq!(origin.by_hash_hits.load(Ordering::SeqCst), 1);

    let r_deb_a = client
        .get(&format!(
            "http://{}/apt/debian/pool/main/h/hello/hello_2.10-3_amd64.deb",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_deb_a.status(), StatusCode::OK);
    assert_eq!(
        r_deb_a
            .headers()
            .get("x-ocp-cache")
            .and_then(|v| v.to_str().ok()),
        Some("origin-fill-verified")
    );
    assert_eq!(r_deb_a.bytes().await.unwrap(), origin.deb_bytes);
    assert_eq!(origin.deb_hits.load(Ordering::SeqCst), 1);

    // 2. Replica B (Rewrite URL): inside 60s CI window -> InRelease, by-hash, AND verified .deb
    //    all hit shared cache with ZERO origin requests & ZERO origin .deb bytes!
    let r_inrel_b = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/InRelease",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_inrel_b.status(), StatusCode::OK);
    assert_eq!(origin.inrelease_hits.load(Ordering::SeqCst), 1);

    let r_byhash_b = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            replica_b.data_plane_addr, origin.packages_sha256
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_byhash_b.status(), StatusCode::OK);
    assert_eq!(origin.by_hash_hits.load(Ordering::SeqCst), 1);

    let r_deb_b = client
        .get(&format!(
            "http://{}/apt/debian/pool/main/h/hello/hello_2.10-3_amd64.deb",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_deb_b.status(), StatusCode::OK);
    assert_eq!(
        r_deb_b
            .headers()
            .get("x-ocp-cache")
            .and_then(|v| v.to_str().ok()),
        Some("direct-hit-verified")
    );
    assert_eq!(r_deb_b.bytes().await.unwrap(), origin.deb_bytes);
    assert_eq!(
        origin.deb_hits.load(Ordering::SeqCst),
        1,
        "Replica B must serve verified .deb with ZERO origin requests"
    );

    // 3. Independent APT Forward Proxy listener: HTTP absolute-form reuses the SAME shared cache
    //    AND strips Proxy-Authorization before upstream; unconfigured host returns 403!
    let fwd_addr = replica_b.apt_forward_addr.expect("apt_forward enabled");
    let mut fwd_sock = TcpStream::connect(fwd_addr).await.unwrap();
    let abs_req = format!(
        "GET http://{}/debian/dists/bookworm/InRelease HTTP/1.1\r\n\
         Host: {}\r\n\
         Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\
         Connection: close\r\n\r\n",
        origin.addr, origin.addr
    );
    fwd_sock.write_all(abs_req.as_bytes()).await.unwrap();
    let mut fwd_resp = Vec::new();
    fwd_sock.read_to_end(&mut fwd_resp).await.unwrap();
    let fwd_text = String::from_utf8(fwd_resp).unwrap();
    assert!(fwd_text.starts_with("HTTP/1.1 200"));
    assert!(fwd_text.contains("x-ocp-cache: direct-hit"));
    assert_eq!(origin.saw_proxy_auth.load(Ordering::SeqCst), 0);

    // A configured /debian/ route cannot serve a sibling /debian-security/ repository.
    for (host, repo) in [
        ("evil.example".to_owned(), "debian"),
        (origin.addr.to_string(), "debian-security"),
    ] {
        let mut socket = TcpStream::connect(fwd_addr).await.unwrap();
        let req = format!(
            "GET http://{host}/{repo}/dists/bookworm/InRelease HTTP/1.1\r\n\
             Host: {host}\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(req.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 403"), "{host}/{repo}");
    }

    // 4. Forward Proxy CONNECT tunnel -> allowed host opens raw tunnel (zero cache I/O)
    let mut conn_sock = TcpStream::connect(fwd_addr).await.unwrap();
    let conn_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin.addr.port(),
        origin.addr.port()
    );
    conn_sock.write_all(conn_req.as_bytes()).await.unwrap();
    let mut conn_buf = [0u8; 256];
    let n = conn_sock.read(&mut conn_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&conn_buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(
        replica_b
            .state
            .metrics()
            .apt_connect_tunnels
            .load(Ordering::Relaxed),
        1
    );
    drop(conn_sock);

    // 5. Detached Release.gpg is strictly pass-through (every call hits origin, never cached)
    for expected in 1..=2 {
        let r = client
            .get(&format!(
                "http://{}/apt/debian/dists/bookworm/Release.gpg",
                replica_a.data_plane_addr
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(origin.detached_hits.load(Ordering::SeqCst), expected);
    }

    // 6. Forged by-hash returns 502 Bad Gateway and never caches!
    origin.corrupt_by_hash.store(true, Ordering::SeqCst);
    let fake_digest = "f".repeat(64);
    let bad_hash = client
        .get(&format!(
            "http://{}/apt/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{fake_digest}",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hash.status(), StatusCode::BAD_GATEWAY);
    origin.corrupt_by_hash.store(false, Ordering::SeqCst);

    // 7. Scoped APT manual refresh API (`ecosystem: "apt"`, `resources: ["bookworm"]`)
    let refresh = client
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
                "ecosystem": "apt",
                "route_id": "debian",
                "resources": ["bookworm"]
            }))
            .unwrap(),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status(), StatusCode::OK);
    let job: RefreshJobRecord = serde_json::from_slice(&refresh.bytes().await.unwrap()).unwrap();
    assert_eq!(job.status, RefreshJobStatus::Completed);
    assert_eq!(job.results[0].outcome, ResourceRefreshOutcome::Unchanged);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn e2e_apt_dual_mode_openpgp_and_packages_in_memory() {
    run_apt_dual_replica_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn e2e_apt_dual_mode_openpgp_and_packages_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bucket = format!("omni-apt-e2e-{nanos}");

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

    run_apt_dual_replica_scenario(RustFsObjectStore::new(s3)).await;
}
