use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use omni_cache_proxy::cache::backend::{ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{SecretString, StorageCredentials};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, Config, DataPlaneAuthMode,
    DataPlaneListenerConfig, ListenersConfig, RoutesConfig, StorageConfig,
};

static BUCKET_SEQ: AtomicU64 = AtomicU64::new(0);

/// Builds a standard single-shard open-mode test `Config` for integration tests.
pub fn base_test_config(spool_dir: &Path, public_base_url: &str, routes: RoutesConfig) -> Config {
    Config {
        schema_version: 1,
        proxies: Default::default(),
        transport: Default::default(),
        storage_epoch: 1,
        config_revision: 1,
        public_base_url: public_base_url.to_owned(),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                auth_mode: DataPlaneAuthMode::Open,
                tls_cert_path: None,
                tls_key_path: None,
                client_ca_path: None,
            },
            apt_forward: AptForwardListenerConfig::default(),
            admin: AdminListenerConfig {
                bind: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                auth_header: "ocp-authorization".to_owned(),
            },
        },
        storage: StorageConfig {
            endpoint: "http://127.0.0.1:19000".to_owned(),
            region: "us-east-1".to_owned(),
            bucket: "test-bucket".to_owned(),
            cache_dir: spool_dir.to_path_buf(),
            shard_count: 1,
            max_entries_per_shard: 1024,
            max_bytes_per_shard: 64 * 1024 * 1024,
            max_single_object_bytes: 16 * 1024 * 1024,
            max_concurrent_fill_bytes: 64 * 1024 * 1024,
        },
        routes,
    }
}

/// Connects to the configured live RustFS test endpoint, ensures a unique bucket, and returns an `ObjectStore`.
pub async fn live_rustfs_store(bucket_prefix: &str) -> Arc<dyn ObjectStore> {
    let endpoint = std::env::var("OCP_TEST_RUSTFS_ENDPOINT")
        .or_else(|_| std::env::var("RUSTFS_ENDPOINT"))
        .or_else(|_| std::env::var("RUSTFS_TEST_ENDPOINT"))
        .unwrap_or_else(|_| "http://127.0.0.1:19000".to_owned());
    let access_key = std::env::var("RUSTFS_ACCESS_KEY")
        .or_else(|_| std::env::var("RUSTFS_TEST_ACCESS_KEY"))
        .unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key = std::env::var("RUSTFS_SECRET_KEY")
        .or_else(|_| std::env::var("RUSTFS_TEST_SECRET_KEY"))
        .unwrap_or_else(|_| "omniadminsecret".to_owned());

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let seq = BUCKET_SEQ.fetch_add(1, Ordering::Relaxed);
    let bucket = format!("{bucket_prefix}-{ts}-{seq}");

    let s3 = S3Client::new(S3Config {
        endpoint,
        region: "us-east-1".to_owned(),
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
    RustFsObjectStore::new(s3)
}

/// Lowercase hex-encoded SHA-256 digest helper for test fixtures.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

// Model a mirror that requires the proxy's own identity on every hop.
pub async fn require_proxy_agent(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use omni_cache_proxy::upstreams::common::DEFAULT_PROXY_USER_AGENT;
    let mut agents = req.headers().get_all(http::header::USER_AGENT).iter();
    if agents.next().map(http::HeaderValue::as_bytes) != Some(DEFAULT_PROXY_USER_AGENT.as_bytes())
        || agents.next().is_some()
    {
        return http::StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}
