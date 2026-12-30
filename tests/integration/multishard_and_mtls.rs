use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, routing::get};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use omni_cache_proxy::cache::CacheKey;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::engine::{FillOutcome, LookupResult, SharedCache, SharedCacheConfig};
use omni_cache_proxy::cache::ledger::{
    ObjectEnvelopeMeta, ValidatorSummary, encode_object_envelope,
};
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{SecretString, StorageCredentials};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, Config, CratesIoRouteConfig, DataPlaneAuthMode,
    DataPlaneListenerConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::spawn_replica;

fn sample_key(i: usize) -> CacheKey {
    CacheKey {
        contract_version: 1,
        ecosystem: "crates_io".into(),
        route_id: "default".into(),
        surface: "crate_archive".into(),
        share_scope: "public".into(),
        resource_id: format!("pkg-{i}/1.0.0/sha256:{i:064x}"),
        representation: "raw".into(),
    }
}

fn sample_meta(body: &[u8]) -> ObjectEnvelopeMeta {
    ObjectEnvelopeMeta {
        status_code: 200,
        headers: vec![("content-type".into(), "application/octet-stream".into())],
        sha256_hex: hex::encode(Sha256::digest(body)),
        content_length: body.len() as u64,
        config_revision: 1,
    }
}

async fn run_multishard_quota_scenario(store: Arc<dyn ObjectStore>) {
    let clock = Arc::new(MockClock::new(100_000));
    let body = vec![b'm'; 512];
    let meta = sample_meta(&body);
    let (encoded, _) = encode_object_envelope(&meta, &body);
    let per_shard_budget = (encoded.len() as u64) * 2 + 16; // Strictly 2 objects per shard
    let shard_count = 4u32;

    let make_cache = |s: Arc<dyn ObjectStore>| {
        SharedCache::new(
            SharedCacheConfig {
                storage_epoch: 1,
                shard_count,
                max_entries_per_shard: 64,
                max_bytes_per_shard: per_shard_budget,
                max_single_object_bytes: 1024 * 1024,
                ticket_lease_secs: 30,
                clock_skew_margin_secs: 0,
            },
            s,
            clock.clone(),
        )
    };

    let replica_a = make_cache(Arc::clone(&store));
    let replica_b = make_cache(Arc::clone(&store));

    let mut shard_hits = [0usize; 4];
    for i in 0..24 {
        let key = sample_key(i);
        let shard = key.shard_index(shard_count) as usize;
        shard_hits[shard] += 1;
        clock.advance(Duration::from_secs(1));
        let target = if i % 2 == 0 { &replica_a } else { &replica_b };
        assert!(
            matches!(
                target
                    .fill_bytes(&key, &meta, &body, ValidatorSummary::default(), 3600)
                    .await,
                FillOutcome::Published(_)
            ),
            "fill {i} on shard {shard} should publish (evicting oldest in that shard if full)"
        );
    }

    // All 4 shards should have received keys and remained independently bounded.
    assert!(
        shard_hits.iter().all(|&c| c > 0),
        "expected all 4 shards to receive traffic, got {shard_hits:?}"
    );

    let summary_a = replica_a.cluster_summary().await;
    let summary_b = replica_b.cluster_summary().await;
    assert_eq!(summary_a.shard_count, 4);
    assert_eq!(summary_a.readable_shards, 4);
    assert_eq!(summary_a.unreadable_shards, 0);
    assert!(!summary_a.degraded);
    assert_eq!(summary_a.total_capacity_bytes, per_shard_budget * 4);
    assert!(
        summary_a.accounting.total_charged_bytes() <= summary_a.total_capacity_bytes,
        "global charged bytes must never exceed sum of shard budgets"
    );
    assert!(
        summary_a.accounting.published_entries <= 8,
        "each of 4 shards holds at most 2 objects (max 8 total), got {}",
        summary_a.accounting.published_entries
    );
    assert_eq!(
        summary_a.accounting.published_bytes,
        summary_b.accounting.published_bytes
    );

    // Most recently written key must be readable from the opposite replica.
    let last_key = sample_key(23);
    assert!(matches!(
        replica_a.lookup(&last_key).await,
        LookupResult::Hit(_)
    ));
}

#[tokio::test]
async fn multishard_quota_and_cross_replica_accounting_in_memory() {
    run_multishard_quota_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn multishard_quota_and_cross_replica_accounting_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bucket = format!("omni-multishard-{nanos}");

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

    run_multishard_quota_scenario(RustFsObjectStore::new(s3)).await;
}

#[tokio::test]
#[allow(deprecated)]
async fn data_plane_mtls_enforces_client_cert_and_allows_valid_client() {
    // 1. Start minimal mock upstream serving config.json
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_app = Router::new().route(
        "/index/config.json",
        get(|| async { r#"{"dl":"http://origin.invalid/crates"}"# }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(origin_listener, origin_app).await;
    });

    // 2. Generate trusted CA, server cert, valid client cert, and rogue CA + untrusted client cert.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let client_params = CertificateParams::new(vec!["ci-worker-1".to_owned()]).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    // Rogue CA for untrusted client cert
    let mut rogue_ca_params = CertificateParams::default();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().unwrap();
    let rogue_ca_issuer = Issuer::from_params(&rogue_ca_params, &rogue_ca_key);
    let rogue_client_params = CertificateParams::new(vec!["rogue".to_owned()]).unwrap();
    let rogue_client_key = KeyPair::generate().unwrap();
    let rogue_client_cert = rogue_client_params
        .signed_by(&rogue_client_key, &rogue_ca_issuer)
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    let ca_path = tmp.path().join("client-ca.crt");
    std::fs::write(&cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&key_path, srv_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut crates_routes = BTreeMap::new();
    crates_routes.insert(
        "default".to_owned(),
        CratesIoRouteConfig {
            allowed_redirect_hosts: vec![],
            upstream_index_url: format!("http://{origin_addr}/index/"),
            upstream_download_url: format!("http://{origin_addr}/crates"),
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 3600,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    let cfg = Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch: 1,
        config_revision: 1,
        public_base_url: "https://localhost".into(),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                auth_mode: DataPlaneAuthMode::Mtls,
                tls_cert_path: Some(cert_path),
                tls_key_path: Some(key_path),
                client_ca_path: Some(ca_path),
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
            bucket: "mtls-test".into(),
            cache_dir: tmp.path().join("spool"),
            shard_count: 2,
            max_entries_per_shard: 64,
            max_bytes_per_shard: 10 * 1024 * 1024,
            max_single_object_bytes: 1024 * 1024,
            max_concurrent_fill_bytes: 4 * 1024 * 1024,
        },
        routes: RoutesConfig {
            crates_io: crates_routes,
            ..RoutesConfig::default()
        },
    };

    let replica = spawn_replica(
        &cfg,
        InMemoryObjectStore::new(),
        Arc::new(MockClock::new(1_000)),
        vec![],
    )
    .await
    .expect("mTLS replica must start");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    // Helper: connect with optional client cert and send GET /cargo/default/index/config.json
    let attempt = |client_auth: Option<(
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>| {
        let roots = roots.clone();
        let provider = Arc::clone(&provider);
        let addr = replica.data_plane_addr;
        async move {
            let builder = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots);
            let client_cfg = match client_auth {
                Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
                None => builder.with_no_client_auth(),
            };
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let tcp = TcpStream::connect(addr).await?;
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await?;
            tls.write_all(
                b"GET /cargo/default/index/config.json HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer upstream-token\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await?;
            Ok::<Vec<u8>, std::io::Error>(resp)
        }
    };

    // (a) No client cert -> rejected at TLS layer
    let no_cert_res = attempt(None).await;
    assert!(
        no_cert_res.is_err() || no_cert_res.as_ref().is_ok_and(|b| b.is_empty()),
        "mTLS listener must reject clients without certificate, got {no_cert_res:?}"
    );

    // (b) Untrusted client cert -> rejected at TLS layer
    let rogue_res = attempt(Some((
        rogue_client_cert.der().clone(),
        rustls::pki_types::PrivateKeyDer::Pkcs8(rogue_client_key.serialize_der().into()),
    )))
    .await;
    assert!(
        rogue_res.is_err() || rogue_res.as_ref().is_ok_and(|b| b.is_empty()),
        "mTLS listener must reject untrusted client certificate, got {rogue_res:?}"
    );

    // (c) Valid CA-signed client cert -> 200 OK with rewritten config.json (Authorization untouched!)
    let valid_resp = attempt(Some((
        client_cert.der().clone(),
        rustls::pki_types::PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
    )))
    .await
    .expect("valid mTLS client must succeed");
    let resp_text = String::from_utf8(valid_resp).unwrap();
    assert!(
        resp_text.starts_with("HTTP/1.1 200")
            && resp_text.contains("https://localhost/cargo/default/crates/"),
        "expected rewritten 200 config.json over mTLS, got:\n{resp_text}"
    );

    replica.abort();
}
