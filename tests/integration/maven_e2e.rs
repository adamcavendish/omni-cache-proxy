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
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::Password;
use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::{Clock, MockClock};
use omni_cache_proxy::config::{Config, MavenRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::upstreams::sha1_util::sha1_digest;

use crate::common::{base_test_config, live_rustfs_store, sha256_hex};

fn sha1_hex(bytes: &[u8]) -> String {
    hex::encode(sha1_digest(bytes))
}

fn generate_signing_key() -> (SignedSecretKey, String) {
    let mut rng = StdRng::seed_from_u64(77);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Omni Maven Fixture <maven@example.test>".into());
    let secret_key = params.build().unwrap().generate(&mut rng).unwrap();
    let pub_armored = secret_key
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    (secret_key, pub_armored)
}

fn sign_detached_asc(key: &SignedSecretKey, payload: &[u8]) -> Bytes {
    let mut rng = StdRng::seed_from_u64(78);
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
struct MockMavenUpstream {
    metadata_v1: Bytes,
    metadata_v2: Bytes,
    jar_bytes: Bytes,
    jar_sha1: Bytes,
    signed_jar_bytes: Bytes,
    signed_jar_sha256: Bytes,
    signed_jar_asc: Bytes,
    bad_sig_asc: Bytes,
    tampered_jar_bytes: Bytes,
    tampered_jar_sha1: Bytes,
    private_jar_bytes: Bytes,
    version_two: Arc<AtomicBool>,
    metadata_fetches: Arc<AtomicUsize>,
    artifact_fetches: Arc<AtomicUsize>,
    private_fetches: Arc<AtomicUsize>,
}

async fn serve_mock_maven(
    State(st): State<MockMavenUpstream>,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let is_v2 = st.version_two.load(Ordering::Relaxed);

    if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
        if auth.to_str().unwrap_or("") == "Bearer maven-secret"
            && path == "/com/private/lib/1.0/lib-1.0.jar"
        {
            st.private_fetches.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/java-archive")],
                st.private_jar_bytes.clone(),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "bad auth").into_response();
    }

    match path {
        "/org/slf4j/slf4j-api/maven-metadata.xml" => {
            st.metadata_fetches.fetch_add(1, Ordering::Relaxed);
            let (etag, body) = if is_v2 {
                ("\"meta-v2\"", st.metadata_v2.clone())
            } else {
                ("\"meta-v1\"", st.metadata_v1.clone())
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
                    (http::header::CONTENT_TYPE, "text/xml"),
                    (http::header::ETAG, etag),
                ],
                body,
            )
                .into_response()
        }
        // SHA-1 fallback release artifact (matches Maven Central & Clojars: .sha256 -> 404, .sha1 -> 200)
        "/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha1" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain")],
            st.jar_sha1.clone(),
        )
            .into_response(),
        "/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar" => {
            st.artifact_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, "application/java-archive"),
                    (http::header::ETAG, "\"slf4j-jar\""),
                ],
                st.jar_bytes.clone(),
            )
                .into_response()
        }
        // SHA-256 + OpenPGP .asc signed release artifact
        "/org/example/signed/1.0/signed-1.0.jar.sha256" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain")],
            st.signed_jar_sha256.clone(),
        )
            .into_response(),
        "/org/example/signed/1.0/signed-1.0.jar.asc" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/pgp-signature")],
            st.signed_jar_asc.clone(),
        )
            .into_response(),
        "/org/example/signed/1.0/signed-1.0.jar" => {
            st.artifact_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/java-archive")],
                st.signed_jar_bytes.clone(),
            )
                .into_response()
        }
        // Bad OpenPGP signature test
        "/org/example/badsig/1.0/badsig-1.0.jar.sha256" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain")],
            st.signed_jar_sha256.clone(),
        )
            .into_response(),
        "/org/example/badsig/1.0/badsig-1.0.jar.asc" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/pgp-signature")],
            st.bad_sig_asc.clone(),
        )
            .into_response(),
        "/org/example/badsig/1.0/badsig-1.0.jar" => {
            st.artifact_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/java-archive")],
                st.signed_jar_bytes.clone(),
            )
                .into_response()
        }
        // Tampered JAR whose SHA-1 does not match sidecar
        "/org/example/tampered/1.0/tampered-1.0.jar.sha1" => (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/plain")],
            st.tampered_jar_sha1.clone(),
        )
            .into_response(),
        "/org/example/tampered/1.0/tampered-1.0.jar" => {
            st.artifact_fetches.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/java-archive")],
                st.tampered_jar_bytes.clone(),
            )
                .into_response()
        }
        // Missing both .sha256 and .sha1 sidecars
        "/org/example/nochecksum/1.0/nochecksum-1.0.jar" => {
            st.artifact_fetches.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, Bytes::from_static(b"unanchored-jar")).into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn start_mock_upstream() -> (
    SocketAddr,
    MockMavenUpstream,
    String,
    tokio::task::JoinHandle<()>,
) {
    let (sk, pub_armored) = generate_signing_key();
    let jar_bytes = Bytes::from(
        b"PK\x03\x04-slf4j-api-2.0.16-jar-payload-0123456789abcdef0123456789abcdef".to_vec(),
    );
    let jar_sha1 = Bytes::from(sha1_hex(&jar_bytes));

    let signed_jar_bytes = Bytes::from_static(b"PK\x03\x04-signed-release-jar-payload-abcdef");
    let signed_jar_sha256 = Bytes::from(sha256_hex(&signed_jar_bytes));
    let signed_jar_asc = sign_detached_asc(&sk, &signed_jar_bytes);
    let bad_sig_asc = sign_detached_asc(&sk, b"some-other-payload");

    let tampered_jar_bytes = Bytes::from_static(b"CORRUPTED-JAR-BYTES");
    let tampered_jar_sha1 = Bytes::from(sha1_hex(b"expected-clean-jar-bytes"));
    let private_jar_bytes = Bytes::from_static(b"PRIVATE-MAVEN-ARTIFACT");

    let metadata_v1 = Bytes::from_static(
        b"<metadata><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><versioning><latest>2.0.16</latest></versioning></metadata>",
    );
    let metadata_v2 = Bytes::from_static(
        b"<metadata><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><versioning><latest>2.0.17</latest></versioning></metadata>",
    );

    let st = MockMavenUpstream {
        metadata_v1,
        metadata_v2,
        jar_bytes,
        jar_sha1,
        signed_jar_bytes,
        signed_jar_sha256,
        signed_jar_asc,
        bad_sig_asc,
        tampered_jar_bytes,
        tampered_jar_sha1,
        private_jar_bytes,
        version_two: Arc::new(AtomicBool::new(false)),
        metadata_fetches: Arc::new(AtomicUsize::new(0)),
        artifact_fetches: Arc::new(AtomicUsize::new(0)),
        private_fetches: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .fallback(get(serve_mock_maven))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, pub_armored, handle)
}

fn make_config(upstream_addr: SocketAddr, spool_dir: &Path, keyring_path: &Path) -> Config {
    let mut maven = BTreeMap::new();
    maven.insert(
        "central".to_owned(),
        MavenRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            require_checksum: true,
            keyring_path: None,
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 300,
            metadata_retention_ttl_secs: 86400,
            artifact_retention_ttl_secs: 2_592_000,
            allow_private_upstream: true,
            proxy: None,
        },
    );
    maven.insert(
        "signed".to_owned(),
        MavenRouteConfig {
            upstream_base_url: format!("http://{upstream_addr}"),
            require_checksum: true,
            keyring_path: Some(keyring_path.to_path_buf()),
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 300,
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
            maven,
            ..RoutesConfig::default()
        },
    )
}

async fn run_maven_scenario(store: Arc<dyn ObjectStore>) {
    let (upstream_addr, upstream, pub_armored, upstream_task) = start_mock_upstream().await;
    let clock: Arc<dyn Clock> = Arc::new(MockClock::new(1_750_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();
    let keyring_file = spool_a.path().join("maven-keyring.asc");
    std::fs::write(&keyring_file, pub_armored).unwrap();

    let cfg_a = make_config(upstream_addr, spool_a.path(), &keyring_file);
    let cfg_b = make_config(upstream_addr, spool_b.path(), &keyring_file);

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

    // 1. Replica A warms maven-metadata.xml, SHA-1 fallback JAR, and SHA-256 + OpenPGP .asc JAR.
    let resp = client
        .get(&format!(
            "{base_a}/maven/central/org/slf4j/slf4j-api/maven-metadata.xml"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.metadata_v1);

    let resp = client
        .get(&format!(
            "{base_a}/maven/central/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.jar_bytes);

    let resp = client
        .get(&format!(
            "{base_a}/maven/signed/org/example/signed/1.0/signed-1.0.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(resp.bytes().await.unwrap(), upstream.signed_jar_bytes);

    // 2. Cold Replica B reuses metadata, JAR, sidecar .sha1, signed JAR, 206 Range, and 304 with ZERO origin traffic.
    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/maven-metadata.xml"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.metadata_v1);

    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.jar_bytes);

    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha1"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.jar_sha1);

    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar"
        ))
        .unwrap()
        .header(http::header::RANGE, HeaderValue::from_static("bytes=0-15"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.jar_bytes.slice(0..16));

    let resp = client
        .get(&format!(
            "{base_b}/maven/signed/org/example/signed/1.0/signed-1.0.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-ocp-cache").unwrap(), "direct-hit");
    assert_eq!(resp.bytes().await.unwrap(), upstream.signed_jar_bytes);

    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/maven-metadata.xml"
        ))
        .unwrap()
        .header(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("\"meta-v1\""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

    let b_snap = rep_b.state.metrics().snapshot();
    assert_eq!(b_snap.origin_full_fetches, 0);
    assert_eq!(b_snap.origin_body_bytes, 0);
    assert_eq!(b_snap.direct_hits, 6);

    // 3. Tampered JAR rejected 502 and never cached.
    let resp = client
        .get(&format!(
            "{base_a}/maven/central/org/example/tampered/1.0/tampered-1.0.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    // 4. Invalid OpenPGP .asc signature rejected 502.
    let resp = client
        .get(&format!(
            "{base_a}/maven/signed/org/example/badsig/1.0/badsig-1.0.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    // 5. Missing checksum sidecar rejected 502 when require_checksum = true.
    let resp = client
        .get(&format!(
            "{base_a}/maven/central/org/example/nochecksum/1.0/nochecksum-1.0.jar"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(rep_a.state.metrics().snapshot().integrity_failures, 3);

    // 6. Write method (mvn deploy / PUT) blocked unconditionally 403.
    let resp = client
        .put(&format!(
            "{base_a}/maven/central/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar"
        ))
        .unwrap()
        .body(Bytes::from_static(b"upload"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 7. Authenticated request strictly private-pass-through.
    let resp = client
        .get(&format!(
            "{base_a}/maven/central/com/private/lib/1.0/lib-1.0.jar"
        ))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer maven-secret"),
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
    assert_eq!(resp.bytes().await.unwrap(), upstream.private_jar_bytes);
    assert_eq!(upstream.private_fetches.load(Ordering::Relaxed), 1);

    // 8. Scoped refresh: unchanged on 304, updated after upstream rotates metadata.
    let unchanged = rep_a
        .state
        .maven()
        .force_refresh_metadata("central", "org/slf4j/slf4j-api")
        .await;
    assert_eq!(unchanged.outcome, ResourceRefreshOutcome::Unchanged);

    upstream.version_two.store(true, Ordering::Relaxed);
    let updated = rep_a
        .state
        .maven()
        .force_refresh_metadata("central", "org/slf4j/slf4j-api")
        .await;
    assert_eq!(updated.outcome, ResourceRefreshOutcome::Updated);

    let resp = client
        .get(&format!(
            "{base_b}/maven/central/org/slf4j/slf4j-api/maven-metadata.xml"
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), upstream.metadata_v2);

    rep_a.abort();
    rep_b.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn maven_e2e_dual_replica_in_memory() {
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    run_maven_scenario(store).await;
}

#[tokio::test]
#[ignore = "requires live local RustFS on 127.0.0.1:19000"]
async fn maven_e2e_dual_replica_live_rustfs() {
    run_maven_scenario(live_rustfs_store("ocp-maven-e2e").await).await;
}
