use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore, RustFsObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SecretString, SigningKeyRing, StorageCredentials,
};
use omni_cache_proxy::config::{
    AdminListenerConfig, AptForwardListenerConfig, Config, DataPlaneAuthMode,
    DataPlaneListenerConfig, GitHubRouteConfig, ListenersConfig, RoutesConfig, StorageConfig,
};
use omni_cache_proxy::server::{RunningReplica, spawn_replica_with_keys};
use omni_cache_proxy::transport::build_upstream_client;

#[derive(Clone)]
struct MockGitHubOrigin {
    addr: SocketAddr,
    latest_v2: Arc<AtomicBool>,
    repo_private: Arc<AtomicBool>,
    api_rate_limited: Arc<AtomicBool>,
    corrupt_lfs: Arc<AtomicBool>,
    asset_v1: Bytes,
    asset_v2: Bytes,
    zip_bytes: Bytes,
    tgz_bytes: Bytes,
    raw_bytes: Bytes,
    lfs_public_bytes: Bytes,
    lfs_public_oid: String,
    lfs_private_bytes: Bytes,
    lfs_private_oid: String,
    asset_body_hits: Arc<AtomicUsize>,
    raw_body_hits: Arc<AtomicUsize>,
    api_body_hits: Arc<AtomicUsize>,
    lfs_public_body_hits: Arc<AtomicUsize>,
    lfs_private_body_hits: Arc<AtomicUsize>,
    git_upload_pack_hits: Arc<AtomicUsize>,
}

impl MockGitHubOrigin {
    async fn start() -> Self {
        let asset_v1 = Bytes::from_static(b"github-release-tarball-v1-bytes");
        let asset_v2 = Bytes::from_static(b"github-release-tarball-v2-bytes-updated");
        let zip_bytes = Bytes::from_static(b"PK\x03\x04source-archive-zip-content");
        let tgz_bytes = Bytes::from_static(b"\x1f\x8bsource-archive-tgz-content");
        let raw_bytes = Bytes::from_static(b"# Public README v1\n");
        let lfs_public_bytes = Bytes::from([0xAB, 0xCD, 0xEF, 0x12].repeat(256));
        let lfs_public_oid = hex::encode(Sha256::digest(&lfs_public_bytes));
        let lfs_private_bytes = Bytes::from_static(b"TOP-SECRET-PRIVATE-LFS-PAYLOAD");
        let lfs_private_oid = hex::encode(Sha256::digest(&lfs_private_bytes));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            latest_v2: Arc::new(AtomicBool::new(false)),
            repo_private: Arc::new(AtomicBool::new(false)),
            api_rate_limited: Arc::new(AtomicBool::new(false)),
            corrupt_lfs: Arc::new(AtomicBool::new(false)),
            asset_v1,
            asset_v2,
            zip_bytes,
            tgz_bytes,
            raw_bytes,
            lfs_public_bytes,
            lfs_public_oid,
            lfs_private_bytes,
            lfs_private_oid,
            asset_body_hits: Arc::new(AtomicUsize::new(0)),
            raw_body_hits: Arc::new(AtomicUsize::new(0)),
            api_body_hits: Arc::new(AtomicUsize::new(0)),
            lfs_public_body_hits: Arc::new(AtomicUsize::new(0)),
            lfs_private_body_hits: Arc::new(AtomicUsize::new(0)),
            git_upload_pack_hits: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            // Web: Releases & Archives
            .route(
                "/web/org/repo/releases/latest/download/app.tgz",
                get(origin_release_latest),
            )
            .route(
                "/web/org/repo/releases/download/{tag}/app.tgz",
                get(origin_release_tag),
            )
            .route("/cdn/release/{tag}/app.tgz", get(origin_cdn_release))
            .route("/web/org/repo/archive/main.zip", get(origin_archive_zip))
            .route("/web/org/repo/archive/main.tar.gz", get(origin_archive_tgz))
            // Raw
            .route("/raw/org/repo/main/README.md", get(origin_raw_readme))
            // REST API
            .route("/api/repos/org/repo/releases", get(origin_api_releases))
            // Smart Git & LFS
            .route("/web/org/repo.git/info/refs", get(origin_git_info_refs))
            .route(
                "/web/org/repo.git/git-upload-pack",
                post(origin_git_upload_pack),
            )
            .route(
                "/web/org/repo.git/info/lfs/objects/batch",
                post(origin_lfs_batch),
            )
            .route("/cdn/lfs/public/{oid}", get(origin_lfs_public_download))
            .route("/cdn/lfs/private/{oid}", get(origin_lfs_private_download))
            .with_state(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }
}

async fn origin_release_latest(State(st): State<MockGitHubOrigin>) -> Response {
    let tag = if st.latest_v2.load(Ordering::SeqCst) {
        "v2.0"
    } else {
        "v1.0"
    };
    let loc = format!(
        "http://{}/web/org/repo/releases/download/{tag}/app.tgz",
        st.addr
    );
    (
        StatusCode::FOUND,
        [(
            axum::http::header::LOCATION,
            HeaderValue::from_str(&loc).unwrap(),
        )],
    )
        .into_response()
}

async fn origin_release_tag(
    State(st): State<MockGitHubOrigin>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let loc = format!(
        "http://{}/cdn/release/{tag}/app.tgz?X-Amz-Signature=ephemeral",
        st.addr
    );
    (
        StatusCode::FOUND,
        [(
            axum::http::header::LOCATION,
            HeaderValue::from_str(&loc).unwrap(),
        )],
    )
        .into_response()
}

async fn origin_cdn_release(
    State(st): State<MockGitHubOrigin>,
    AxumPath(tag): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let (etag, body) = if tag == "v2.0" {
        ("\"rel-v2\"", st.asset_v2.clone())
    } else {
        ("\"rel-v1\"", st.asset_v1.clone())
    };
    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag)
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(
                axum::http::header::ETAG,
                HeaderValue::from_str(etag).unwrap(),
            )],
        )
            .into_response();
    }
    st.asset_body_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [
            (
                axum::http::header::ETAG,
                HeaderValue::from_str(etag).unwrap(),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/gzip"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn origin_archive_zip(State(st): State<MockGitHubOrigin>) -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::ETAG,
            HeaderValue::from_static("\"zip-1\""),
        )],
        st.zip_bytes.clone(),
    )
        .into_response()
}

async fn origin_archive_tgz(State(st): State<MockGitHubOrigin>, headers: HeaderMap) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION) {
        return (StatusCode::OK, "private archive").into_response();
    }
    if st.repo_private.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if headers
        .get(http::header::IF_NONE_MATCH)
        .is_some_and(|tag| tag == "\"tgz-1\"")
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(http::header::ETAG, "\"tgz-1\"")],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(
            axum::http::header::ETAG,
            HeaderValue::from_static("\"tgz-1\""),
        )],
        st.tgz_bytes.clone(),
    )
        .into_response()
}

async fn origin_raw_readme(State(st): State<MockGitHubOrigin>, headers: HeaderMap) -> Response {
    let authed = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer ghp_private_secret");

    if st.repo_private.load(Ordering::SeqCst) && !authed {
        return (StatusCode::NOT_FOUND, "404: Not Found").into_response();
    }
    if authed {
        return (StatusCode::OK, "# Secret Private README\n").into_response();
    }

    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some("\"raw-v1\"")
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(
                axum::http::header::ETAG,
                HeaderValue::from_static("\"raw-v1\""),
            )],
        )
            .into_response();
    }
    st.raw_body_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [
            (
                axum::http::header::ETAG,
                HeaderValue::from_static("\"raw-v1\""),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
        ],
        st.raw_bytes.clone(),
    )
        .into_response()
}

async fn origin_api_releases(
    State(st): State<MockGitHubOrigin>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if st.api_rate_limited.load(Ordering::SeqCst) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("x-ratelimit-remaining", HeaderValue::from_static("0"))],
            "{\"message\":\"API rate limit exceeded\"}",
        )
            .into_response();
    }
    let authed = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer ghp_private_secret");
    if authed {
        return (
            StatusCode::OK,
            [("x-ratelimit-remaining", HeaderValue::from_static("4999"))],
            "[{\"tag_name\":\"v1-private\"}]",
        )
            .into_response();
    }

    let page = q.get("page").map(String::as_str).unwrap_or("1");
    let etag = format!("\"api-page-{page}\"");
    let link = format!(
        "<http://{}/api/repos/org/repo/releases?page=2>; rel=\"next\"",
        st.addr
    );
    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (
                    axum::http::header::ETAG,
                    HeaderValue::from_str(&etag).unwrap(),
                ),
                (
                    axum::http::header::LINK,
                    HeaderValue::from_str(&link).unwrap(),
                ),
                (
                    axum::http::header::HeaderName::from_static("x-ratelimit-remaining"),
                    HeaderValue::from_static("58"),
                ),
            ],
        )
            .into_response();
    }
    st.api_body_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [
            (
                axum::http::header::ETAG,
                HeaderValue::from_str(&etag).unwrap(),
            ),
            (
                axum::http::header::LINK,
                HeaderValue::from_str(&link).unwrap(),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (
                axum::http::header::HeaderName::from_static("x-ratelimit-remaining"),
                HeaderValue::from_static("59"),
            ),
        ],
        format!("[{{\"tag_name\":\"v1\",\"page\":\"{page}\"}}]"),
    )
        .into_response()
}

async fn origin_git_info_refs(headers: HeaderMap) -> Response {
    let proto = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("none");
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-git-upload-pack-advertisement"),
        )],
        format!("001e# service=git-upload-pack\n0000proto={proto}\n"),
    )
        .into_response()
}

async fn origin_git_upload_pack(State(st): State<MockGitHubOrigin>, body: Bytes) -> Response {
    st.git_upload_pack_hits.fetch_add(1, Ordering::SeqCst);
    let mut out = b"PACK-RESPONSE:".to_vec();
    out.extend_from_slice(&body);
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-git-upload-pack-result"),
        )],
        Bytes::from(out),
    )
        .into_response()
}

async fn origin_lfs_batch(
    State(st): State<MockGitHubOrigin>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers
        .get(http::header::ACCEPT_ENCODING)
        .is_none_or(|v| v != "identity")
    {
        return (StatusCode::NOT_ACCEPTABLE, "expected identity").into_response();
    }
    let authed = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer ghp_private_secret");
    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut out_objs = Vec::new();
    for obj in req["objects"].as_array().cloned().unwrap_or_default() {
        let oid = obj["oid"].as_str().unwrap_or_default();
        let size = obj["size"].as_u64().unwrap_or(0);
        if oid == st.lfs_public_oid {
            out_objs.push(serde_json::json!({
                "oid": oid,
                "size": size,
                "actions": {
                    "download": {
                        "href": format!("http://{}/cdn/lfs/public/{oid}?sig=temp", st.addr),
                        "expires_in": 600
                    }
                }
            }));
        } else if oid == "a".repeat(64) {
            out_objs.push(serde_json::json!({
                "oid": oid, "size": size,
                "actions": {"download": {
                    "href": "https://blocked.test/object?sig=private",
                    "header": {"Authorization": "Bearer private"}
                }}
            }));
        } else if oid == st.lfs_private_oid && authed {
            out_objs.push(serde_json::json!({
                "oid": oid,
                "size": size,
                "actions": {
                    "download": {
                        "href": format!("http://{}/cdn/lfs/private/{oid}", st.addr),
                        "header": { "Authorization": "Bearer upstream-lfs-signed-token" },
                        "expires_in": 600
                    }
                }
            }));
        } else {
            out_objs.push(serde_json::json!({
                "oid": oid,
                "size": size,
                "error": { "code": 404, "message": "Object does not exist" }
            }));
        }
    }
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.git-lfs+json"),
        )],
        serde_json::to_vec(&serde_json::json!({
            "transfer": "basic",
            "objects": out_objs
        }))
        .unwrap(),
    )
        .into_response()
}

async fn origin_lfs_public_download(State(st): State<MockGitHubOrigin>) -> Response {
    st.lfs_public_body_hits.fetch_add(1, Ordering::SeqCst);
    if st.corrupt_lfs.load(Ordering::SeqCst) {
        return (StatusCode::OK, Bytes::from_static(b"CORRUPTED-LFS")).into_response();
    }
    (StatusCode::OK, st.lfs_public_bytes.clone()).into_response()
}

async fn origin_lfs_private_download(
    State(st): State<MockGitHubOrigin>,
    headers: HeaderMap,
) -> Response {
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some("Bearer upstream-lfs-signed-token")
    {
        return (
            StatusCode::UNAUTHORIZED,
            "missing upstream LFS action token",
        )
            .into_response();
    }
    st.lfs_private_body_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, st.lfs_private_bytes.clone()).into_response()
}

async fn spawn_github_replica(
    origin_addr: SocketAddr,
    store: Arc<dyn ObjectStore>,
    clock: Arc<MockClock>,
    spool_dir: &Path,
    signing_keys: Arc<SigningKeyRing>,
    public_port_override: Option<u16>,
) -> RunningReplica {
    let mut github_routes = BTreeMap::new();
    github_routes.insert(
        "default".into(),
        GitHubRouteConfig {
            upstream_web_base_url: format!("http://{origin_addr}/web"),
            upstream_api_base_url: format!("http://{origin_addr}/api"),
            upstream_raw_base_url: format!("http://{origin_addr}/raw"),
            allowed_redirect_hosts: vec!["127.0.0.1".into()],
            allow_url_shortcut: true,
            allow_archive_prefix: true,
            allowed_shortcut_hosts: vec!["raw.githubusercontent.com".into(), "github.com".into()],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            artifact_retention_ttl_secs: 86400,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    let mut disabled = github_routes["default"].clone();
    disabled.allow_archive_prefix = false;
    github_routes.insert("disabled".into(), disabled);
    let mut unlisted = github_routes["default"].clone();
    unlisted.allowed_shortcut_hosts = vec!["raw.githubusercontent.com".into()];
    github_routes.insert("unlisted".into(), unlisted);

    let data_bind: SocketAddr = match public_port_override {
        Some(p) => format!("127.0.0.1:{p}").parse().unwrap(),
        None => "127.0.0.1:0".parse().unwrap(),
    };
    // Probe a free port if None so public_base_url matches the real bound port!
    let bound_port = match public_port_override {
        Some(p) => p,
        None => {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap().port()
        }
    };
    let _ = data_bind;

    let cfg = Config {
        schema_version: 1,
        // Select a proxy for a disallowed LFS host only. The domain rule
        // must neither authorize that host nor send the action to the client.
        proxies: BTreeMap::from([(
            "corp".to_owned(),
            omni_cache_proxy::config::ProxyConfig {
                url: "http://127.0.0.1:1".into(),
                basic_auth_env: None,
            },
        )]),
        transport: omni_cache_proxy::config::TransportConfig {
            default_proxy: None,
            domains: BTreeMap::from([("blocked.test".into(), "corp".into())]),
        },
        storage_epoch: 1,
        config_revision: 1,
        public_base_url: format!("http://127.0.0.1:{bound_port}"),
        listeners: ListenersConfig {
            data_plane: DataPlaneListenerConfig {
                bind: format!("127.0.0.1:{bound_port}").parse().unwrap(),
                auth_mode: DataPlaneAuthMode::Open,
                tls_cert_path: None,
                tls_key_path: None,
                client_ca_path: None,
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
            bucket: "unused".into(),
            cache_dir: spool_dir.to_path_buf(),
            shard_count: 4,
            max_entries_per_shard: 256,
            max_bytes_per_shard: 16 * 1024 * 1024,
            max_single_object_bytes: 8 * 1024 * 1024,
            max_concurrent_fill_bytes: 32 * 1024 * 1024,
        },
        routes: RoutesConfig {
            github: github_routes,
            ..RoutesConfig::default()
        },
    };

    let tokens = vec![AdminTokenEntry {
        token_id: "read".into(),
        secret: SecretString::new("admin-secret"),
        scope: AdminScope::ReadOnly,
    }];

    spawn_replica_with_keys(&cfg, store, clock, tokens, signing_keys)
        .await
        .expect("spawn GitHub replica")
}

#[tokio::test]
async fn archive_prefix_preserves_head_and_isolates_private_redirects() {
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web.local_addr().unwrap();
    let cdn = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_addr = cdn.local_addr().unwrap();
    let redirect = get(move |headers: HeaderMap| async move {
        let private = headers.contains_key(http::header::AUTHORIZATION)
            && headers.contains_key(http::header::COOKIE);
        axum::response::Redirect::temporary(&format!("http://{cdn_addr}/archive/{private}"))
    });
    let app = Router::new().route("/web/org/repo/archive/main.zip", redirect);
    tokio::spawn(async move { axum::serve(web, app).await.unwrap() });
    let app = Router::new().route(
        "/archive/{private}",
        get(
            |AxumPath(private): AxumPath<bool>, headers: HeaderMap| async move {
                if headers.contains_key(http::header::AUTHORIZATION)
                    || headers.contains_key(http::header::COOKIE)
                {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let body = if private { "private" } else { "public" };
                ([(http::header::ETAG, r#""archive""#)], body).into_response()
            },
        ),
    );
    tokio::spawn(async move { axum::serve(cdn, app).await.unwrap() });
    let tmp = tempfile::tempdir().unwrap();
    let store = InMemoryObjectStore::new();
    let replica = spawn_github_replica(
        web_addr,
        store.clone(),
        Arc::new(MockClock::new(1_797_600_000)),
        tmp.path(),
        Arc::new(SigningKeyRing {
            active_kid: "k1".into(),
            keys: BTreeMap::from([("k1".into(), b"github-lfs-key-gen-1".to_vec())]),
        }),
        None,
    )
    .await;
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let url = format!(
        "http://{}/github/default/prefix/https://github.com/org/repo/archive/main.zip",
        replica.data_plane_addr
    );
    let before = (
        store.conditional_get_count(),
        store.physical_object_count("").await,
        store.total_physical_bytes("").await,
    );
    let private = client
        .get(&url)
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture"),
        )
        .header(
            http::header::COOKIE,
            HeaderValue::from_static("session=fixture"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(private.status(), StatusCode::OK);
    assert_eq!(private.headers()["x-ocp-cache"], "private-pass-through");
    assert_eq!(private.bytes().await.unwrap(), "private");
    let bytes = replica.state.metrics().snapshot().origin_body_bytes;
    let head = client.head(&url).unwrap().send().await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], "6");
    assert!(head.bytes().await.unwrap().is_empty());
    assert_eq!(replica.state.metrics().snapshot().origin_body_bytes, bytes);
    assert_eq!(
        (
            store.conditional_get_count(),
            store.physical_object_count("").await,
            store.total_physical_bytes("").await
        ),
        before
    );
    let get = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(get.headers()["x-ocp-cache"], "origin-fill");
    assert_eq!(get.bytes().await.unwrap(), "public");
    replica.abort();
}

async fn run_github_dual_replica_scenario(store: Arc<dyn ObjectStore>) {
    let origin = MockGitHubOrigin::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_797_600_000));

    // Key rotation: Replica A signs with k1; Replica B signs with k2 and verifies both k1 & k2.
    let mut keys_a = BTreeMap::new();
    keys_a.insert("k1".into(), b"github-lfs-key-gen-1".to_vec());
    let ring_a = Arc::new(SigningKeyRing {
        active_kid: "k1".into(),
        keys: keys_a,
    });
    let mut keys_b = BTreeMap::new();
    keys_b.insert("k1".into(), b"github-lfs-key-gen-1".to_vec());
    keys_b.insert("k2".into(), b"github-lfs-key-gen-2".to_vec());
    let ring_b = Arc::new(SigningKeyRing {
        active_kid: "k2".into(),
        keys: keys_b,
    });

    let replica_a = spawn_github_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        &tmp.path().join("spool-a"),
        ring_a,
        None,
    )
    .await;
    let replica_b = spawn_github_replica(
        origin.addr,
        Arc::clone(&store),
        Arc::clone(&clock),
        &tmp.path().join("spool-b"),
        ring_b,
        None,
    )
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // 1. Release `latest` redirect chain: A fills v1.0, B revalidates v1.0 via 304 (0 origin body bytes!),
    //    then `latest` flips to v2.0 and B serves v2.0 without returning stale v1.0!
    let r1 = client
        .get(&format!(
            "http://{}/github/default/web/org/repo/releases/latest/download/app.tgz",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(r1.bytes().await.unwrap(), origin.asset_v1);
    assert_eq!(origin.asset_body_hits.load(Ordering::SeqCst), 1);

    let r2 = client
        .get(&format!(
            "http://{}/github/default/web/org/repo/releases/latest/download/app.tgz",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-ocp-cache").unwrap(), "revalidated-hit");
    assert_eq!(r2.bytes().await.unwrap(), origin.asset_v1);
    assert_eq!(origin.asset_body_hits.load(Ordering::SeqCst), 1);

    origin.latest_v2.store(true, Ordering::SeqCst);
    let r3 = client
        .get(&format!(
            "http://{}/github/default/web/org/repo/releases/latest/download/app.tgz",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.headers().get("x-ocp-cache").unwrap(), "origin-fill");
    assert_eq!(r3.bytes().await.unwrap(), origin.asset_v2);

    // 2. Source archives: ZIP vs tar.gz never collide!
    let r_zip = client
        .get(&format!(
            "http://{}/github/default/web/org/repo/archive/main.zip",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_zip.bytes().await.unwrap(), origin.zip_bytes);
    let r_tgz = client
        .get(&format!(
            "http://{}/github/default/web/org/repo/archive/main.tar.gz",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r_tgz.bytes().await.unwrap(), origin.tgz_bytes);

    // The opt-in archive prefix must share /web/ revalidation and privacy rules.
    let base = format!("http://{}/github", replica_a.data_plane_addr);
    let archive = "https://github.com/org/repo/archive/main.tar.gz";
    let url = format!("{base}/default/prefix/{archive}");
    let response = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-ocp-cache"], "revalidated-hit");
    assert_eq!(response.bytes().await.unwrap(), origin.tgz_bytes);
    for path in [
        "http://github.com/org/repo/archive/main.tar.gz",
        "https:/github.com/org/repo/archive/main.tar.gz",
        "https://example.org/org/repo/archive/main.tar.gz",
        "https://github.com/org/repo/releases/download/v1/app.tgz",
        "https://github.com/org/repo/archive/main.tar.gz?download=1",
    ] {
        let bad = client
            .get(&format!("{base}/default/prefix/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::NOT_FOUND, "{path}");
    }
    for (route, code) in [("disabled", 404), ("unlisted", 403)] {
        let bad = client
            .get(&format!("{base}/{route}/prefix/{archive}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), code, "{route}");
    }
    let write = client.post(&url).unwrap().send().await.unwrap();
    assert_eq!(write.status(), StatusCode::METHOD_NOT_ALLOWED);
    let old = client
        .get(&format!("{base}/default/url/{archive}"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(old.status(), StatusCode::NOT_FOUND);
    origin.repo_private.store(true, Ordering::SeqCst);
    let private = client
        .get(&url)
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(private.headers()["x-ocp-cache"], "private-pass-through");
    assert_eq!(private.bytes().await.unwrap(), "private archive");
    assert_eq!(
        client.get(&url).unwrap().send().await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    origin.repo_private.store(false, Ordering::SeqCst);

    // 3. Raw files & repo visibility flip to private:
    let raw1 = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/README.md",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(raw1.status(), StatusCode::OK);
    assert_eq!(raw1.bytes().await.unwrap(), origin.raw_bytes);
    assert_eq!(origin.raw_body_hits.load(Ordering::SeqCst), 1);

    let raw2 = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/README.md",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(raw2.status(), StatusCode::OK);
    assert_eq!(
        raw2.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(raw2.bytes().await.unwrap(), origin.raw_bytes);
    assert_eq!(origin.raw_body_hits.load(Ordering::SeqCst), 1);

    // Flip repo to private -> anonymous request MUST get 404 (never stale cache!),
    // while authenticated request gets private content via private-pass-through!
    origin.repo_private.store(true, Ordering::SeqCst);
    let raw_denied = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/README.md",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(raw_denied.status(), StatusCode::NOT_FOUND);

    let raw_priv = client
        .get(&format!(
            "http://{}/github/default/raw/org/repo/main/README.md",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer ghp_private_secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(raw_priv.status(), StatusCode::OK);
    assert_eq!(
        raw_priv.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert_eq!(raw_priv.bytes().await.unwrap(), "# Secret Private README\n");
    origin.repo_private.store(false, Ordering::SeqCst);

    // 4. REST API: pagination Link rewrite, 304 fresh X-RateLimit-Remaining, 429 non-bypass,
    //    private isolation, and POST 405 rejection!
    let api1 = client
        .get(&format!(
            "http://{}/github/default/api/repos/org/repo/releases?page=1",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(api1.status(), StatusCode::OK);
    assert!(
        api1.headers()
            .get(http::header::LINK)
            .unwrap()
            .to_str()
            .unwrap()
            .contains(&format!(
                "http://{}/github/default/api/repos/org/repo/releases?page=2",
                replica_a.data_plane_addr
            ))
    );
    assert_eq!(origin.api_body_hits.load(Ordering::SeqCst), 1);

    let api2 = client
        .get(&format!(
            "http://{}/github/default/api/repos/org/repo/releases?page=1",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(api2.status(), StatusCode::OK);
    assert_eq!(
        api2.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert_eq!(api2.headers().get("x-ratelimit-remaining").unwrap(), "58");
    assert_eq!(origin.api_body_hits.load(Ordering::SeqCst), 1);

    // Rate limit 429 must NEVER return cached body!
    origin.api_rate_limited.store(true, Ordering::SeqCst);
    let api_429 = client
        .get(&format!(
            "http://{}/github/default/api/repos/org/repo/releases?page=1",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(api_429.status(), StatusCode::TOO_MANY_REQUESTS);
    origin.api_rate_limited.store(false, Ordering::SeqCst);

    // Authenticated API request is strictly private-pass-through
    let api_priv = client
        .get(&format!(
            "http://{}/github/default/api/repos/org/repo/releases?page=1",
            replica_b.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer ghp_private_secret"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(api_priv.status(), StatusCode::OK);
    assert_eq!(
        api_priv.headers().get("x-ocp-cache").unwrap(),
        "private-pass-through"
    );
    assert!(
        std::str::from_utf8(&api_priv.bytes().await.unwrap())
            .unwrap()
            .contains("v1-private")
    );

    // Non-GET/HEAD REST call rejected with 405
    let api_post = client
        .post(&format!(
            "http://{}/github/default/api/repos/org/repo/releases",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(api_post.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 5. Smart HTTP Git: info/refs + git-upload-pack pass-through; git-receive-pack forbidden!
    let refs_resp = client
        .get(&format!(
            "http://{}/github/default/git/org/repo.git/info/refs?service=git-upload-pack",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(refs_resp.status(), StatusCode::OK);
    assert!(
        std::str::from_utf8(&refs_resp.bytes().await.unwrap())
            .unwrap()
            .contains("proto=version=2")
    );

    let upload_resp = client
        .post(&format!(
            "http://{}/github/default/git/org/repo.git/git-upload-pack",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .body(Bytes::from_static(b"want abcdef123456\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    assert_eq!(
        upload_resp.bytes().await.unwrap(),
        "PACK-RESPONSE:want abcdef123456\n"
    );
    assert_eq!(origin.git_upload_pack_hits.load(Ordering::SeqCst), 1);

    let push_blocked = client
        .get(&format!(
            "http://{}/github/default/git/org/repo.git/info/refs?service=git-receive-pack",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(push_blocked.status(), StatusCode::FORBIDDEN);

    // 6. Git LFS Batch (sealed on Replica A with k1, downloaded on Replica B with k2/k1 rotation!):
    let missing_oid = "0".repeat(64);
    let batch_req = serde_json::to_vec(&serde_json::json!({
        "operation": "download",
        "transfers": ["basic"],
        "objects": [
            { "oid": origin.lfs_public_oid, "size": origin.lfs_public_bytes.len() },
            { "oid": missing_oid, "size": 42 },
            { "oid": "a".repeat(64), "size": 1 }
        ]
    }))
    .unwrap();
    let batch_resp = client
        .post(&format!(
            "http://{}/github/default/git/org/repo.git/info/lfs/objects/batch",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.git-lfs+json"),
        )
        .header(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip"),
        )
        .body(Bytes::from(batch_req.clone()))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch_json: serde_json::Value =
        serde_json::from_slice(&batch_resp.bytes().await.unwrap()).unwrap();
    let sealed_href_on_a = batch_json["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap()
        .to_owned();
    // Per-object 404 error preserved verbatim inside HTTP 200!
    assert_eq!(batch_json["objects"][1]["error"]["code"], 404);
    assert_eq!(batch_json["objects"][2]["error"]["code"], 403);
    assert!(batch_json["objects"][2].get("actions").is_none());
    assert_eq!(
        replica_a.state.metrics().snapshot().outbound_proxy_requests,
        0
    );
    // Callback token lives on Replica A URL -> swap host to Replica B to prove cross-replica k1->k2 rotation!
    let sealed_href_on_b = sealed_href_on_a.replace(
        &replica_a.data_plane_addr.to_string(),
        &replica_b.data_plane_addr.to_string(),
    );

    // First LFS download on Replica B -> fills & verifies oid/size!
    let lfs_dl1 = client.get(&sealed_href_on_b).unwrap().send().await.unwrap();
    assert_eq!(lfs_dl1.status(), StatusCode::OK);
    assert_eq!(
        lfs_dl1.headers().get("x-ocp-cache").unwrap(),
        "origin-fill-verified"
    );
    assert_eq!(lfs_dl1.bytes().await.unwrap(), origin.lfs_public_bytes);
    assert_eq!(origin.lfs_public_body_hits.load(Ordering::SeqCst), 1);

    // Second LFS download on Replica A -> ZERO origin bytes (`direct-hit-verified`)!
    let lfs_dl2 = client.get(&sealed_href_on_a).unwrap().send().await.unwrap();
    assert_eq!(lfs_dl2.status(), StatusCode::OK);
    assert_eq!(
        lfs_dl2.headers().get("x-ocp-cache").unwrap(),
        "direct-hit-verified"
    );
    assert_eq!(lfs_dl2.bytes().await.unwrap(), origin.lfs_public_bytes);
    assert_eq!(origin.lfs_public_body_hits.load(Ordering::SeqCst), 1);

    // Private LFS batch + download -> strictly private-pass-through, never cached!
    let priv_batch_req = serde_json::to_vec(&serde_json::json!({
        "operation": "download",
        "transfers": ["basic"],
        "objects": [
            { "oid": origin.lfs_private_oid, "size": origin.lfs_private_bytes.len() }
        ]
    }))
    .unwrap();
    let priv_batch = client
        .post(&format!(
            "http://{}/github/default/git/org/repo.git/info/lfs/objects/batch",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer ghp_private_secret"),
        )
        .body(Bytes::from(priv_batch_req))
        .send()
        .await
        .unwrap();
    let priv_json: serde_json::Value =
        serde_json::from_slice(&priv_batch.bytes().await.unwrap()).unwrap();
    let priv_href = priv_json["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap()
        .to_owned();
    // Raw upstream LFS action Authorization header must be stripped from client-visible JSON!
    assert!(priv_json["objects"][0]["actions"]["download"]["header"].is_null());

    // Download private object twice on Replica B -> BOTH hit origin (never cached)!
    let priv_href_b = priv_href.replace(
        &replica_a.data_plane_addr.to_string(),
        &replica_b.data_plane_addr.to_string(),
    );
    for expected in 1..=2 {
        let p = client.get(&priv_href_b).unwrap().send().await.unwrap();
        assert_eq!(p.status(), StatusCode::OK);
        assert_eq!(
            p.headers().get("x-ocp-cache").unwrap(),
            "private-pass-through"
        );
        assert_eq!(p.bytes().await.unwrap(), origin.lfs_private_bytes);
        assert_eq!(
            origin.lfs_private_body_hits.load(Ordering::SeqCst),
            expected
        );
    }

    // Tampered LFS token -> 403 Forbidden
    let tampered_href = format!("{sealed_href_on_b}X");
    let bad_tok = client.get(&tampered_href).unwrap().send().await.unwrap();
    assert_eq!(bad_tok.status(), StatusCode::FORBIDDEN);

    // 7. Scheme-free /url/ shortcut: allowlisted host succeeds, unlisted host rejected 403!
    let sc_ok = client
        .get(&format!(
            "http://{}/github/default/url/raw.githubusercontent.com/org/repo/main/README.md",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sc_ok.status(), StatusCode::OK);
    assert_eq!(sc_ok.bytes().await.unwrap(), origin.raw_bytes);

    let sc_denied = client
        .get(&format!(
            "http://{}/github/default/url/evil.example.com/org/repo/main/README.md",
            replica_a.data_plane_addr
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sc_denied.status(), StatusCode::FORBIDDEN);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn e2e_github_all_surfaces_in_memory() {
    run_github_dual_replica_scenario(InMemoryObjectStore::new()).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_TEST_ENDPOINT"]
async fn e2e_github_all_surfaces_real_rustfs() {
    let endpoint =
        std::env::var("RUSTFS_TEST_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".into());
    let access_key = std::env::var("RUSTFS_TEST_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".into());
    let secret_key =
        std::env::var("RUSTFS_TEST_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".into());
    let bucket = format!(
        "omni-github-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );

    let s3 = S3Client::new(S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket,
        credentials: StorageCredentials {
            access_key_id: SecretString::new(access_key),
            secret_access_key: SecretString::new(secret_key),
        },
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(15),
    })
    .unwrap();
    s3.ensure_bucket().await.expect("create test bucket");

    run_github_dual_replica_scenario(RustFsObjectStore::new(s3)).await;
}
