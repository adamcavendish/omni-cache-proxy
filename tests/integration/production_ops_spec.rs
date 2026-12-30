use std::sync::Arc;
use std::time::Duration;

use http::header::HeaderName;
use http::{HeaderValue, StatusCode};
use tokio::process::Command;

use omni_cache_proxy::cache::CacheKey;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::engine::FillOutcome;
use omni_cache_proxy::cache::ledger::{ObjectEnvelopeMeta, ValidatorSummary};
use omni_cache_proxy::config::RoutesConfig;
use omni_cache_proxy::config::secrets::{AdminScope, AdminTokenEntry, SecretString};
use omni_cache_proxy::server::spawn_replica;

use crate::common::{base_test_config, live_rustfs_store};

#[tokio::test]
async fn production_ops_drain_readiness_and_graceful_shutdown() {
    // On macOS even a just-closed std::net::TcpListener can accept a connection
    // while another thread spawns a child. Keep the immediate refusal assertion
    // in a process where no other test launches a CLI during shutdown.
    #[cfg(target_os = "macos")]
    if std::env::var_os("OCP_TEST_ISOLATED_DRAIN").is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "production_ops_spec::production_ops_drain_readiness_and_graceful_shutdown",
            ])
            .env("OCP_TEST_ISOLATED_DRAIN", "1")
            .output()
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let spool = tempfile::tempdir().unwrap();
    let cfg = base_test_config(
        spool.path(),
        "http://127.0.0.1:8080",
        RoutesConfig::default(),
    );
    let tokens = vec![AdminTokenEntry {
        token_id: "ro".into(),
        secret: SecretString::new("ro-secret"),
        scope: AdminScope::ReadOnly,
    }];
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    let clock = MockClock::new(1_750_000_000);
    let replica = spawn_replica(cfg, store, clock, tokens).await.unwrap();

    let client = aioduct::TokioClient::builder()
        .connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let admin_base = format!("http://{}", replica.admin_addr);

    // 1. Healthy & ready before drain.
    let health = client
        .get(&format!("{admin_base}/healthz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let ready = client
        .get(&format!("{admin_base}/readyz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    let ready_json: serde_json::Value =
        serde_json::from_slice(&ready.bytes().await.unwrap()).unwrap();
    assert_eq!(ready_json["proxy_ready"], true);
    assert_eq!(ready_json["draining"], false);

    // 2. Flip into drain mode: /readyz returns 503 while /healthz stays 200 and overview reports draining=true.
    replica.begin_drain();

    let health_draining = client
        .get(&format!("{admin_base}/healthz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(health_draining.status(), StatusCode::OK);

    let ready_draining = client
        .get(&format!("{admin_base}/readyz"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ready_draining.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ready_draining_json: serde_json::Value =
        serde_json::from_slice(&ready_draining.bytes().await.unwrap()).unwrap();
    assert_eq!(ready_draining_json["proxy_ready"], false);
    assert_eq!(ready_draining_json["draining"], true);

    let ov = client
        .get(&format!("{admin_base}/admin/api/overview"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ro-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ov.status(), StatusCode::OK);
    let ov_json: serde_json::Value = serde_json::from_slice(&ov.bytes().await.unwrap()).unwrap();
    assert_eq!(ov_json["draining"], true);

    // 3. Graceful shutdown stops listeners cleanly.
    let admin_addr = replica.admin_addr;
    let state = Arc::downgrade(&replica.state);
    replica.shutdown(Duration::from_secs(5)).await;
    assert!(
        state.upgrade().is_none(),
        "idle routers retained the replica"
    );
    assert!(
        tokio::net::TcpStream::connect(admin_addr).await.is_err(),
        "admin listener should be closed after graceful shutdown"
    );
}

#[tokio::test]
async fn production_ops_healthcheck_cli_probe() {
    let spool = tempfile::tempdir().unwrap();
    let cfg = base_test_config(
        spool.path(),
        "http://127.0.0.1:8080",
        RoutesConfig::default(),
    );
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    let clock = MockClock::new(1_750_000_000);
    let replica = spawn_replica(cfg, store, clock, Vec::new()).await.unwrap();

    let bin = env!("CARGO_BIN_EXE_omni-cache-proxy");
    let health_url = format!("http://{}/healthz", replica.admin_addr);
    let ready_url = format!("http://{}/readyz", replica.admin_addr);

    let out_h = Command::new(bin)
        .args(["healthcheck", "--url", &health_url, "--timeout-secs", "3"])
        .output()
        .await
        .unwrap();
    assert!(
        out_h.status.success(),
        "healthcheck /healthz failed: stderr={}",
        String::from_utf8_lossy(&out_h.stderr)
    );

    let out_r = Command::new(bin)
        .args(["healthcheck", "--url", &ready_url, "--timeout-secs", "3"])
        .output()
        .await
        .unwrap();
    assert!(
        out_r.status.success(),
        "healthcheck /readyz failed: stderr={}",
        String::from_utf8_lossy(&out_r.stderr)
    );

    // Once draining, /readyz returns 503 -> healthcheck CLI must exit non-zero.
    replica.begin_drain();
    let out_draining = Command::new(bin)
        .args(["healthcheck", "--url", &ready_url, "--timeout-secs", "3"])
        .output()
        .await
        .unwrap();
    assert!(
        !out_draining.status.success(),
        "healthcheck /readyz must fail when replica is draining"
    );

    replica.shutdown(Duration::from_secs(5)).await;
}

async fn run_admin_gc_scenario(store: Arc<dyn ObjectStore>) {
    let spool = tempfile::tempdir().unwrap();
    let cfg = base_test_config(
        spool.path(),
        "http://127.0.0.1:8080",
        RoutesConfig::default(),
    );
    let tokens = vec![
        AdminTokenEntry {
            token_id: "ro".into(),
            secret: SecretString::new("ro-tok"),
            scope: AdminScope::ReadOnly,
        },
        AdminTokenEntry {
            token_id: "ci-crates".into(),
            secret: SecretString::new("ci-tok"),
            scope: AdminScope::RefreshRoutes(vec!["crates_io:default".into()]),
        },
        AdminTokenEntry {
            token_id: "ops-gc".into(),
            secret: SecretString::new("gc-tok"),
            scope: AdminScope::RefreshRoutes(vec!["gc:*".into()]),
        },
    ];

    let mock_clock = Arc::new(MockClock::new(1_750_000_000));
    let clock = mock_clock.clone();
    let replica = spawn_replica(cfg, store, clock, tokens).await.unwrap();

    // Populate one cached entry with a 60s retention TTL.
    let payload = b"production-gc-payload-bytes";
    let key = CacheKey {
        contract_version: 1,
        ecosystem: "test".into(),
        route_id: "default".into(),
        surface: "artifact".into(),
        share_scope: "public".into(),
        resource_id: "sample.bin".into(),
        representation: "raw".into(),
    };
    let meta = ObjectEnvelopeMeta {
        status_code: 200,
        headers: vec![("content-type".into(), "application/octet-stream".into())],
        sha256_hex: crate::common::sha256_hex(payload),
        content_length: payload.len() as u64,
        config_revision: 1,
    };
    let fill = replica
        .state
        .cache()
        .fill_bytes(&key, &meta, payload, ValidatorSummary::default(), 60)
        .await;
    assert!(matches!(fill, FillOutcome::Published(_)));

    let client = aioduct::TokioClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let admin_base = format!("http://{}", replica.admin_addr);

    // Advance clock past TTL so the entry is eligible for reclamation.
    mock_clock.advance(Duration::from_secs(120));

    // Unauthenticated -> 401
    let unauth = client
        .post(&format!("{admin_base}/admin/api/gc"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // ReadOnly -> 403
    let ro = client
        .post(&format!("{admin_base}/admin/api/gc"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ro-tok"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ro.status(), StatusCode::FORBIDDEN);

    // Route-scoped token without gc:* -> 403
    let ci = client
        .post(&format!("{admin_base}/admin/api/gc"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ci-tok"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ci.status(), StatusCode::FORBIDDEN);

    // gc:* token -> 200 OK and reclaims the expired object!
    let gc_resp = client
        .post(&format!("{admin_base}/admin/api/gc"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("gc-tok"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(gc_resp.status(), StatusCode::OK);
    let gc_json: serde_json::Value =
        serde_json::from_slice(&gc_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(gc_json["total_reclaimed_objects"], 1);
    assert_eq!(gc_json["failed_shards"], 0);
    assert_eq!(gc_json["shard_count"], 1);

    // Overview now shows zero published/retiring bytes.
    let ov = client
        .get(&format!("{admin_base}/admin/api/overview"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("ro-tok"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ov.status(), StatusCode::OK);
    let ov_json: serde_json::Value = serde_json::from_slice(&ov.bytes().await.unwrap()).unwrap();
    assert_eq!(ov_json["cache"]["accounting"]["published_entries"], 0);
    assert_eq!(ov_json["cache"]["accounting"]["published_bytes"], 0);
    assert_eq!(ov_json["cache"]["accounting"]["retiring_objects"], 0);

    replica.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn production_ops_admin_gc_scopes_and_reclamation_in_memory() {
    run_admin_gc_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires local RustFS server"]
async fn production_ops_admin_gc_scopes_and_reclamation_live_rustfs() {
    let store = live_rustfs_store("ocp-prod-ops-gc").await;
    run_admin_gc_scenario(store).await;
}
