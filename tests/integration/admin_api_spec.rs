use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderValue, StatusCode};

use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::Config;
use omni_cache_proxy::config::secrets::{AdminScope, AdminTokenEntry, SecretString};
use omni_cache_proxy::server::spawn_replica;

fn admin_config(spool: &Path) -> Config {
    let mut cfg = Config::from_toml_str(include_str!("../../config.example.toml")).unwrap();
    cfg.listeners.data_plane.bind = "127.0.0.1:0".parse().unwrap();
    cfg.listeners.apt_forward.enabled = false;
    cfg.listeners.apt_forward.bind = None;
    cfg.listeners.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.storage.cache_dir = spool.to_path_buf();
    // Example APT routes point to system keyring paths that may not exist in dev environments.
    cfg.routes.apt.clear();
    cfg.public_base_url = "https://cache.example.org/base/".into();
    cfg
}

#[tokio::test]
async fn anonymous_browsing_works_without_configured_tokens_and_grants_no_writes() {
    let spool = tempfile::tempdir().unwrap();
    let replica = spawn_replica(
        admin_config(spool.path()),
        InMemoryObjectStore::new(),
        MockClock::new(1_750_000_000),
        Vec::new(),
    )
    .await
    .unwrap();
    let client = aioduct::TokioClient::builder().build().unwrap();
    let base = format!("http://{}/admin/api", replica.admin_addr);
    for path in ["overview", "cache"] {
        let response = client
            .get(&format!("{base}/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    for path in ["refresh", "gc"] {
        let response = client
            .post(&format!("{base}/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    replica.abort();
}

#[tokio::test]
async fn admin_api_enforces_auth_scopes_and_serves_catalog_and_metrics() {
    let spool = tempfile::tempdir().unwrap();
    let cfg = admin_config(spool.path());
    let oci_ids: Vec<_> = cfg.routes.oci.keys().cloned().collect();

    let tokens = vec![
        AdminTokenEntry {
            token_id: "ro-token".into(),
            secret: SecretString::new("readonly-secret"),
            scope: AdminScope::ReadOnly,
        },
        AdminTokenEntry {
            token_id: "scoped-oci".into(),
            secret: SecretString::new("scoped-oci-secret"),
            scope: AdminScope::RefreshRoutes(vec!["oci:ghcr".into()]),
        },
        AdminTokenEntry {
            token_id: "full-admin".into(),
            secret: SecretString::new("full-admin-secret"),
            scope: AdminScope::RefreshRoutes(vec!["*".into()]),
        },
    ];

    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    let clock = MockClock::new(1_750_000_000);
    let replica = spawn_replica(cfg, store, clock, tokens).await.unwrap();

    let client = aioduct::TokioClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let admin_base = format!("http://{}", replica.admin_addr);

    // 1. Health, readiness, and Prometheus metrics endpoints (unauthenticated operational endpoints).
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
    assert_eq!(ready_json["cache_status"], "ok");

    let metrics_resp = client
        .get(&format!("{admin_base}/metrics"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_resp.bytes().await.unwrap().to_vec()).unwrap();
    for eco in [
        "crates_io",
        "pypi",
        "apt",
        "github",
        "go_proxy",
        "npm",
        "apk",
        "rpm",
        "pacman",
        "git",
        "releases",
        "conda",
        "maven",
        "oci",
        "rubygems",
        "nix",
        "pub",
        "cran",
        "nuget",
        "helm",
    ] {
        assert!(
            metrics_text.contains(&format!("ecosystem=\"{eco}\"")),
            "missing ecosystem `{eco}` in /metrics"
        );
    }

    // 2. Only absent credentials grant anonymous reads. Invalid credentials stay rejected.
    let unauth = client
        .get(&format!("{admin_base}/admin/api/overview"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::OK);
    assert_eq!(unauth.headers()["cache-control"], "no-store");
    let guest: serde_json::Value = serde_json::from_slice(&unauth.bytes().await.unwrap()).unwrap();
    assert_eq!(guest["can_gc"], false);
    assert_eq!(guest["jobs"], serde_json::json!([]));
    assert!(
        guest["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["can_refresh"] == false)
    );
    assert_eq!(
        guest["routes"][0]["endpoint"],
        "sparse+https://cache.example.org/base/cargo/default/index/"
    );
    for value in ["", "Bearer ", "Bearer unknown"] {
        let response = client
            .get(&format!("{admin_base}/admin/api/overview"))
            .unwrap()
            .header(http::header::AUTHORIZATION, HeaderValue::from_static(value))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let bad_tok = client
        .get(&format!("{admin_base}/admin/api/cache"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("wrong-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // 3. Authorization: Bearer fallback accepted alongside custom ocp-authorization header.
    let bearer_ok = client
        .get(&format!("{admin_base}/admin/api/overview"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer readonly-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_ok.status(), StatusCode::OK);

    assert_eq!(bearer_ok.headers()["cache-control"], "no-store");
    let overview: serde_json::Value =
        serde_json::from_slice(&bearer_ok.bytes().await.unwrap()).unwrap();
    assert_eq!(guest["routes"], overview["routes"]);
    assert_eq!(guest["public_base_url"], overview["public_base_url"]);
    let routes = overview["routes"].as_array().unwrap();
    assert_eq!(
        overview["public_base_url"],
        "https://cache.example.org/base/"
    );
    let ids = replica.state.oci().route_ids().collect::<Vec<_>>();
    assert_eq!(ids, oci_ids);
    let catalog_ids: Vec<_> = routes
        .iter()
        .filter(|r| r["ecosystem"] == "oci")
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(catalog_ids, ids);
    assert_eq!(
        replica.state.pypi().simple_index_url("default"),
        "https://cache.example.org/base/pypi/default/simple/"
    );
    assert!(
        routes
            .iter()
            .all(|r| r["can_refresh"] == false && !r["endpoint"].as_str().unwrap().is_empty())
    );
    assert_eq!(overview["can_gc"], false);
    assert!(!overview.to_string().contains("keyring_path"));
    assert!(!overview.to_string().contains("readonly-secret"));
    for (eco, n) in [
        ("crates_io", 1),
        ("pypi", 1),
        ("apt", 0),
        ("github", 1),
        ("go_proxy", 1),
        ("npm", 1),
        ("apk", 1),
        ("rpm", 1),
        ("pacman", 1),
        ("git", 1),
        ("releases", 2),
        ("conda", 1),
        ("maven", 2),
        ("oci", 2),
        ("rubygems", 1),
        ("nix", 1),
        ("pub", 1),
        ("cran", 1),
        ("nuget", 1),
        ("helm", 1),
    ] {
        assert_eq!(
            routes.iter().filter(|r| r["ecosystem"] == eco).count(),
            n,
            "{eco}"
        );
    }
    let get = |path: &str| {
        client
            .get(&format!("{admin_base}/admin/api/{path}"))
            .unwrap()
            .header(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("Bearer scoped-oci-secret"),
            )
            .send()
    };
    let scoped: serde_json::Value =
        serde_json::from_slice(&get("overview").await.unwrap().bytes().await.unwrap()).unwrap();
    let writable: Vec<_> = scoped["routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["can_refresh"] == true)
        .collect();
    assert_eq!(writable.len(), 1);
    assert_eq!(writable[0]["id"], "ghcr");
    assert_eq!(get("cache").await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        get("cache?cursor=invalid").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get("cache/0/1/versions").await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(get("oci").await.unwrap().status(), StatusCode::NOT_FOUND);
    for (path, expected) in [
        ("cache", StatusCode::OK),
        ("cache/0/1/versions", StatusCode::NOT_FOUND),
        ("refresh/ref-1", StatusCode::UNAUTHORIZED),
    ] {
        let response = client
            .get(&format!("{admin_base}/admin/api/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }

    // Admission must reject unauthenticated writes before parsing their bodies.
    for path in ["refresh", "gc"] {
        let response = client
            .post(&format!("{admin_base}/admin/api/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // 5. Refresh scope & validation enforcement.
    // 5a. ReadOnly token forbidden (403).
    let ro_refresh = client
        .post(&format!("{admin_base}/admin/api/refresh"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("readonly-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from_static(
            br#"{"ecosystem":"oci","route_id":"ghcr","resources":["homebrew/core/jq:1.7.1"]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_refresh.status(), StatusCode::FORBIDDEN);

    // 5b. Route-scoped token forbidden on another ecosystem/route (403).
    let wrong_scope = client
        .post(&format!("{admin_base}/admin/api/refresh"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("scoped-oci-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from_static(
            br#"{"ecosystem":"maven","route_id":"central","resources":["org/slf4j/slf4j-api"]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    // 5c. Unsupported ecosystem -> 400 Bad Request.
    let bad_eco = client
        .post(&format!("{admin_base}/admin/api/refresh"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("full-admin-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from_static(
            br#"{"ecosystem":"bogus","route_id":"default","resources":["x"]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_eco.status(), StatusCode::BAD_REQUEST);

    // 5d. Unknown route -> 404 Not Found.
    let bad_route = client
        .post(&format!("{admin_base}/admin/api/refresh"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("full-admin-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from_static(
            br#"{"ecosystem":"oci","route_id":"missing","resources":["a/b:v1"]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_route.status(), StatusCode::NOT_FOUND);

    // 5e. Empty resource list -> 400 Bad Request.
    let empty_res = client
        .post(&format!("{admin_base}/admin/api/refresh"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("full-admin-secret"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .body(Bytes::from_static(
            br#"{"ecosystem":"oci","route_id":"ghcr","resources":[]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_res.status(), StatusCode::BAD_REQUEST);

    // 5f. Unknown refresh job ID -> 404 Not Found.
    let missing_job = client
        .get(&format!("{admin_base}/admin/api/refresh/nonexistent-id"))
        .unwrap()
        .header(
            HeaderName::from_static("ocp-authorization"),
            HeaderValue::from_static("readonly-secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(missing_job.status(), StatusCode::NOT_FOUND);

    replica.abort();
}
