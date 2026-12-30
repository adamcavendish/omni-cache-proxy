use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, GitHubRouteConfig, GitRouteConfig, RoutesConfig};
use omni_cache_proxy::server::{RunningReplica, spawn_replica};
use omni_cache_proxy::transport::build_upstream_client;

use crate::common::{base_test_config, live_rustfs_store};

fn init_bare_git_repo(dir: &Path) -> PathBuf {
    let work = dir.join("work");
    let bare = dir.join("sample.git");
    std::fs::create_dir_all(&work).unwrap();

    let run = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Omni Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Omni Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("native `git` binary must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed:\n{}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&work, &["init", "-b", "main"]);
    run(&work, &["commit", "--allow-empty", "-m", "parent"]);
    std::fs::write(work.join("README.md"), "hello omni git proxy\n").unwrap();
    std::fs::write(work.join(".gitattributes"), "* text=auto\n").unwrap();
    run(&work, &["add", "README.md", ".gitattributes"]);
    run(&work, &["commit", "-m", "initial commit"]);
    run(
        dir,
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    run(&bare, &["config", "uploadpack.allowFilter", "true"]);
    bare
}

#[derive(Clone)]
struct MockGitSmartOrigin {
    addr: SocketAddr,
    bare_repo: PathBuf,
    v1_refs_hits: Arc<AtomicUsize>,
    v2_refs_hits: Arc<AtomicUsize>,
    refs_304s: Arc<AtomicUsize>,
    fetches: Arc<AtomicUsize>,
    deny_fetch: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    forbid_storage: Arc<AtomicBool>,
    private_hits: Arc<AtomicUsize>,
}

impl MockGitSmartOrigin {
    async fn start(bare_repo: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Self {
            addr,
            bare_repo,
            v1_refs_hits: Arc::new(AtomicUsize::new(0)),
            v2_refs_hits: Arc::new(AtomicUsize::new(0)),
            refs_304s: Arc::new(AtomicUsize::new(0)),
            fetches: Arc::default(),
            deny_fetch: Arc::default(),
            revoked: Arc::default(),
            forbid_storage: Arc::default(),
            private_hits: Arc::new(AtomicUsize::new(0)),
        };

        let st = state.clone();
        let app = Router::new()
            .route("/sample.git/info/refs", get(origin_info_refs))
            .route(
                "/redirected.git/info/refs",
                get(|| async {
                    axum::response::Redirect::temporary(
                        "/sample.git/info/refs?service=git-upload-pack",
                    )
                }),
            )
            .route("/sample.git/git-upload-pack", post(origin_upload_pack))
            .with_state(st);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state
    }
}

async fn origin_info_refs(State(st): State<MockGitSmartOrigin>, headers: HeaderMap) -> Response {
    if st.revoked.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if headers.contains_key(http::header::AUTHORIZATION) {
        st.private_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [
                (
                    http::header::CONTENT_TYPE,
                    "application/x-git-upload-pack-advertisement",
                ),
                (http::header::CACHE_CONTROL, "private, no-store"),
            ],
            Bytes::from_static(b"001e# service=git-upload-pack\n0000private-marker"),
        )
            .into_response();
    }

    let is_v2 = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("version=2"));
    if is_v2 {
        st.v2_refs_hits.fetch_add(1, Ordering::SeqCst);
    } else {
        st.v1_refs_hits.fetch_add(1, Ordering::SeqCst);
    }

    let etag = if is_v2 { "\"git-v2\"" } else { "\"git-v1\"" };
    if headers
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        st.refs_304s.fetch_add(1, Ordering::SeqCst);
        let mut h = HeaderMap::new();
        h.insert(http::header::ETAG, HeaderValue::from_static(etag));
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }

    let bare = st.bare_repo.clone();
    let body = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new("git");
        cmd.args([
            "upload-pack",
            "--stateless-rpc",
            "--advertise-refs",
            bare.to_str().unwrap(),
        ]);
        if is_v2 {
            cmd.env("GIT_PROTOCOL", "version=2");
        }
        let out = cmd.output().expect("git upload-pack --advertise-refs");
        assert!(out.status.success());
        let mut payload = Vec::new();
        let pkt = b"# service=git-upload-pack\n";
        let len_hex = format!("{:04x}", pkt.len() + 4);
        payload.extend_from_slice(len_hex.as_bytes());
        payload.extend_from_slice(pkt);
        payload.extend_from_slice(b"0000");
        payload.extend_from_slice(&out.stdout);
        Bytes::from(payload)
    })
    .await
    .unwrap();

    let mut h = HeaderMap::new();
    h.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-upload-pack-advertisement"),
    );
    h.insert(http::header::ETAG, HeaderValue::from_static(etag));
    (StatusCode::OK, h, body).into_response()
}

async fn origin_upload_pack(
    State(st): State<MockGitSmartOrigin>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers.contains_key(http::header::AUTHORIZATION)
        || headers.contains_key(http::header::COOKIE)
    {
        return (StatusCode::FORBIDDEN, "credentialed fetch").into_response();
    }
    if st.revoked.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if body
        .get(4..)
        .is_some_and(|p| p.starts_with(b"command=fetch"))
    {
        st.fetches.fetch_add(1, Ordering::SeqCst);
        if st.deny_fetch.load(Ordering::SeqCst) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let is_v2 = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("version=2"));
    let bare = st.bare_repo.clone();
    let resp_bytes = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut cmd = Command::new("git");
        cmd.args(["upload-pack", "--stateless-rpc", bare.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if is_v2 {
            cmd.env("GIT_PROTOCOL", "version=2");
        }
        let mut child = cmd.spawn().expect("spawn git upload-pack");
        child.stdin.take().unwrap().write_all(&body).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git upload-pack failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Bytes::from(out.stdout)
    })
    .await
    .unwrap();

    (
        StatusCode::OK,
        [
            (
                http::header::CONTENT_TYPE,
                "application/x-git-upload-pack-result",
            ),
            (
                http::header::CACHE_CONTROL,
                if st.forbid_storage.load(Ordering::SeqCst) {
                    "private, no-store"
                } else {
                    "no-cache"
                },
            ),
        ],
        resp_bytes,
    )
        .into_response()
}

fn make_git_replica_config(origin_addr: SocketAddr, spool_dir: &Path, public_base: &str) -> Config {
    let mut git_routes = BTreeMap::new();
    git_routes.insert(
        "tuna".to_owned(),
        GitRouteConfig {
            upstream_base_url: format!("http://{origin_addr}"),
            allowed_redirect_hosts: vec![],
            revalidate_after_secs: 60,
            metadata_retention_ttl_secs: 3600,
            allow_private_upstream: true,
            proxy: None,
        },
    );

    base_test_config(
        spool_dir,
        public_base,
        RoutesConfig {
            git: git_routes,
            ..RoutesConfig::default()
        },
    )
}

async fn run_native_git_clone(url: &str, dest: &Path) {
    let u = url.to_owned();
    let d = dest.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let out = Command::new("git")
            .args(["clone", "--depth=1", &u, d.to_str().unwrap()])
            .output()
            .expect("native `git` binary must be installed");
        assert!(
            out.status.success(),
            "git clone {u} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    })
    .await
    .unwrap();
}

async fn run_git_dual_replica_suite(store: Arc<dyn ObjectStore>) {
    let repo_root = tempfile::tempdir().unwrap();
    let bare_repo = init_bare_git_repo(repo_root.path());
    let origin = MockGitSmartOrigin::start(bare_repo).await;
    let clock = Arc::new(MockClock::new(1_740_000_000));

    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();

    let cfg_a = make_git_replica_config(origin.addr, spool_a.path(), "http://127.0.0.1:1");
    let cfg_b = make_git_replica_config(origin.addr, spool_b.path(), "http://127.0.0.1:2");

    let replica_a: RunningReplica = spawn_replica(cfg_a, Arc::clone(&store), clock.clone(), vec![])
        .await
        .unwrap();
    let replica_b: RunningReplica = spawn_replica(cfg_b, store, clock.clone(), vec![])
        .await
        .unwrap();

    let repo_url_a = format!("http://{}/git/tuna/sample.git", replica_a.data_plane_addr);
    let repo_url_b = format!("http://{}/git/tuna/sample.git", replica_b.data_plane_addr);

    // 1. Native `git clone --depth=1` via Replica A fills info/refs and clones working tree.
    let clone_a = tempfile::tempdir().unwrap();
    let dest_a = clone_a.path().join("checkout-a");
    run_native_git_clone(&repo_url_a, &dest_a).await;
    assert_eq!(
        std::fs::read_to_string(dest_a.join("README.md")).unwrap(),
        "hello omni git proxy\n"
    );
    let v2_after_a = origin.v2_refs_hits.load(Ordering::SeqCst);
    let v1_after_a = origin.v1_refs_hits.load(Ordering::SeqCst);
    assert_eq!(v2_after_a + v1_after_a, 2);

    // The second client may refresh visibility and list refs, but cannot get packs upstream.
    assert_eq!(origin.fetches.load(Ordering::SeqCst), 1);
    origin.deny_fetch.store(true, Ordering::SeqCst);
    let clone_b = tempfile::tempdir().unwrap();
    let dest_b = clone_b.path().join("checkout-b");
    run_native_git_clone(&repo_url_b, &dest_b).await;
    assert_eq!(
        std::fs::read_to_string(dest_b.join("README.md")).unwrap(),
        "hello omni git proxy\n"
    );
    assert_eq!(
        origin.v2_refs_hits.load(Ordering::SeqCst) + origin.v1_refs_hits.load(Ordering::SeqCst),
        3,
        "Replica B must make a fresh anonymous visibility check"
    );
    assert_eq!(origin.fetches.load(Ordering::SeqCst), 1);
    let counts = replica_b.state.metrics().snapshot();
    assert_eq!(counts.git_mirror_hits, 1);
    assert_eq!(counts.git_origin_fetches, 0);
    assert!(counts.git_mirror_pack_bytes > 0);
    assert_eq!(counts.git_origin_pack_bytes, 0);
    assert_eq!(counts.git_origin_ls_refs, 1);
    assert!(counts.direct_hits >= 2);

    // 3. Protocol version isolation (v1 vs v2), window expiry 304, and scoped force_refresh_repo.
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let v1_resp = client
        .get(&format!("{repo_url_b}/info/refs?service=git-upload-pack"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(v1_resp.status(), StatusCode::OK);
    assert_eq!(
        v1_resp.headers().get(http::header::VARY).unwrap(),
        "Git-Protocol"
    );

    clock.advance(Duration::from_secs(65));
    let reval = client
        .get(&format!("{repo_url_b}/info/refs?service=git-upload-pack"))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(reval.status(), StatusCode::OK);
    assert_eq!(
        reval.headers().get("x-ocp-cache").unwrap(),
        "revalidated-hit"
    );
    assert!(origin.refs_304s.load(Ordering::SeqCst) >= 1);

    let refresh_res = replica_a
        .state
        .git()
        .force_refresh_repo("tuna", "sample.git")
        .await;
    assert_eq!(refresh_res.outcome, ResourceRefreshOutcome::Unchanged);

    // 4. git-receive-pack (push) is unconditionally forbidden (403).
    let push_refs = client
        .get(&format!("{repo_url_a}/info/refs?service=git-receive-pack"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(push_refs.status(), StatusCode::FORBIDDEN);

    let push_post = client
        .post(&format!("{repo_url_a}/git-receive-pack"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(push_post.status(), StatusCode::FORBIDDEN);

    // 5. Private authenticated request strictly bypasses shared cache.
    let priv_resp = client
        .get(&format!("{repo_url_a}/info/refs?service=git-upload-pack"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer git-secret"),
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

    let before = origin.v2_refs_hits.load(Ordering::SeqCst);
    let url = format!(
        "http://{}/git/tuna/redirected.git/info/refs?service=git-upload-pack",
        replica_a.data_plane_addr
    );
    let r = client
        .get(&url)
        .unwrap()
        .header(
            http::HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(origin.v2_refs_hits.load(Ordering::SeqCst), before + 1);

    replica_a.abort();
    replica_b.abort();
}

#[tokio::test]
async fn git_e2e_dual_replica_in_memory() {
    let store = InMemoryObjectStore::new();
    run_git_dual_replica_suite(store).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance (RUSTFS_ENDPOINT)"]
async fn git_e2e_dual_replica_live_rustfs() {
    run_git_dual_replica_suite(live_rustfs_store("ocp-git-e2e").await).await;
}

#[tokio::test]
async fn github_partial_mirror_coalesces_checks_visibility_and_expires() {
    let root = tempfile::tempdir().unwrap();
    let bare = init_bare_git_repo(root.path());
    let head = Command::new("git")
        .current_dir(&bare)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let commit = String::from_utf8(head.stdout).unwrap();
    let origin = MockGitSmartOrigin::start(bare).await;
    let clock = Arc::new(MockClock::new(1_740_000_000));
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    let spawn = |id: &str| {
        let base = format!("http://{}", origin.addr);
        let mut cfg =
            make_git_replica_config(origin.addr, &root.path().join(id), "http://127.0.0.1:1");
        cfg.routes.github.insert(
            "default".into(),
            GitHubRouteConfig {
                upstream_web_base_url: base.clone(),
                upstream_api_base_url: base.clone(),
                upstream_raw_base_url: base,
                allowed_redirect_hosts: vec!["127.0.0.1".into()],
                allow_url_shortcut: false,
                allow_archive_prefix: false,
                allowed_shortcut_hosts: vec![],
                revalidate_after_secs: 0,
                metadata_retention_ttl_secs: 3600,
                artifact_retention_ttl_secs: 3600,
                allow_private_upstream: true,
                proxy: None,
            },
        );
        let store = store.clone();
        let clock = clock.clone();
        async move { spawn_replica(cfg, store, clock, vec![]).await.unwrap() }
    };
    let a = spawn("a").await;
    let b = spawn("b").await;
    let url = |node: &RunningReplica| {
        format!(
            "http://{}/github/default/git/sample.git",
            node.data_plane_addr
        )
    };
    let clone = |node: &RunningReplica, name: &str| {
        let url = url(node);
        let dest = root.path().join(name);
        tokio::task::spawn_blocking(move || {
            let out = Command::new("git")
                .args([
                    "-c",
                    "protocol.version=2",
                    "clone",
                    "--depth=1",
                    "--filter=blob:none",
                    &url,
                ])
                .arg(&dest)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(dest.join("README.md")).unwrap(),
                "hello omni git proxy\n"
            );
        })
    };
    // Two distinct fills (commit + tree, then lazy blob), shared across replicas.
    tokio::try_join!(clone(&a, "one"), clone(&b, "two")).unwrap();
    assert_eq!(origin.fetches.load(Ordering::SeqCst), 2);
    a.abort();
    b.abort();

    let c = spawn("empty-spool").await;
    origin.deny_fetch.store(true, Ordering::SeqCst);
    clone(&c, "three").await.unwrap();
    // An unfiltered negotiation is also possible once all of the tree's blobs are present.
    run_native_git_clone(&url(&c), &root.path().join("four")).await;
    assert_eq!(c.state.metrics().snapshot().git_mirror_hits, 3);
    assert_eq!(origin.fetches.load(Ordering::SeqCst), 2);

    // Send POSTs directly so cached discovery cannot mask the visibility boundary.
    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let post = |repo: String| {
        client
            .post(&format!("{repo}/git-upload-pack"))
            .unwrap()
            .header(
                http::HeaderName::from_static("git-protocol"),
                HeaderValue::from_static("version=2"),
            )
            .header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-git-upload-pack-request"),
            )
            .body(Bytes::from(format!(
                "0011command=fetch0001000cdeepen 10032want {commit}0009done\n0000"
            )))
    };
    let send = || post(url(&c));
    assert_eq!(send().send().await.unwrap().status(), StatusCode::OK);
    for key in [http::header::AUTHORIZATION, http::header::COOKIE] {
        assert_eq!(
            send()
                .header(key, HeaderValue::from_static("test"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    origin.revoked.store(true, Ordering::SeqCst);
    assert_eq!(send().send().await.unwrap().status(), StatusCode::NOT_FOUND);
    origin.revoked.store(false, Ordering::SeqCst);
    let other = format!("http://{}/git/tuna/sample.git", c.data_plane_addr);
    assert_eq!(
        post(other).send().await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    clock.advance(Duration::from_secs(3700));
    assert_eq!(
        send().send().await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    origin.deny_fetch.store(false, Ordering::SeqCst);
    origin.forbid_storage.store(true, Ordering::SeqCst);
    assert_eq!(send().send().await.unwrap().status(), StatusCode::OK);
    origin.deny_fetch.store(true, Ordering::SeqCst);
    assert_eq!(
        send().send().await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(c.state.metrics().snapshot().git_mirror_hits, 4);
    c.abort();
}

#[tokio::test]
async fn git_outbound_proxy_covers_discovery_fetch_and_warm_visibility_without_direct_fallback() {
    let root = tempfile::tempdir().unwrap();
    let bare = init_bare_git_repo(root.path());
    let head = Command::new("git")
        .current_dir(&bare)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let commit = String::from_utf8(head.stdout).unwrap();
    let origin = MockGitSmartOrigin::start(bare).await;
    let addr = origin.addr;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = connects.clone();
    let reject = Arc::new(AtomicBool::new(false));
    let fail = reject.clone();
    let proxy = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let count = count.clone();
            let fail = fail.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    assert!(buf.len() < 8192);
                    buf.push(socket.read_u8().await.unwrap());
                }
                assert!(buf.starts_with(format!("CONNECT {addr} HTTP/1.1\r\n").as_bytes()));
                count.fetch_add(1, Ordering::SeqCst);
                if fail.load(Ordering::SeqCst) {
                    socket.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                    return;
                }
                let mut origin = TcpStream::connect(addr).await.unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut origin).await;
            });
        }
    });
    let store: Arc<dyn ObjectStore> = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1_740_000_000));
    let spawn = |id: &str| {
        let mut cfg = make_git_replica_config(addr, &root.path().join(id), "http://127.0.0.1:1");
        cfg.proxies.insert(
            "corp".into(),
            omni_cache_proxy::config::ProxyConfig {
                url: format!("http://localhost:{}", endpoint.port()),
                basic_auth_env: None,
            },
        );
        let mut direct = cfg.routes.git["tuna"].clone();
        direct.proxy = Some("direct".into());
        cfg.routes.git.insert("other".into(), direct);
        cfg.routes.git.get_mut("tuna").unwrap().proxy = Some("corp".into());
        let store = store.clone();
        let clock = clock.clone();
        async move { spawn_replica(cfg, store, clock, vec![]).await.unwrap() }
    };
    let url = |node: &RunningReplica, route: &str| {
        format!("http://{}/git/{route}/sample.git", node.data_plane_addr)
    };
    let a = spawn("a").await;
    run_native_git_clone(&url(&a, "tuna"), &root.path().join("cold")).await;
    let cold = a.state.metrics().snapshot();
    assert!(
        cold.git_origin_pack_bytes > 0
            && cold.git_visibility_checks > 0
            && cold.git_origin_ls_refs > 0
    );
    assert!(
        cold.outbound_proxy_requests >= 4
            && cold.outbound_proxy_body_bytes == cold.origin_body_bytes
    );
    let before = connects.load(Ordering::SeqCst);
    assert!(before > 0);
    run_native_git_clone(&url(&a, "other"), &root.path().join("direct")).await;
    assert_eq!(connects.load(Ordering::SeqCst), before);
    assert_eq!(
        a.state.metrics().snapshot().outbound_proxy_requests,
        cold.outbound_proxy_requests
    );
    a.abort();
    let b = spawn("b").await;
    run_native_git_clone(&url(&b, "tuna"), &root.path().join("warm")).await;
    let warm = b.state.metrics().snapshot();
    assert!(
        warm.git_mirror_hits > 0
            && warm.git_visibility_checks > 0
            && warm.outbound_proxy_requests > 0
    );
    assert_eq!(
        (warm.git_origin_fetches, warm.git_origin_pack_bytes),
        (0, 0)
    );
    b.abort();

    // A fresh pool guarantees the proxy must handle a new CONNECT.
    reject.store(true, Ordering::SeqCst);
    let c = spawn("c").await;
    let before = origin.v2_refs_hits.load(Ordering::SeqCst);
    let client =
        build_upstream_client(true, Duration::from_secs(3), Duration::from_secs(5)).unwrap();
    let response = client
        .post(&format!("{}/git-upload-pack", url(&c, "tuna")))
        .unwrap()
        .header(
            http::HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2"),
        )
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-git-upload-pack-request"),
        )
        .body(Bytes::from(format!(
            "0011command=fetch0001000cdeepen 10032want {commit}0009done\n0000"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let denied = c.state.metrics().snapshot();
    assert_eq!(denied.git_visibility_checks, 1);
    assert_eq!((denied.git_mirror_hits, denied.git_origin_fetches), (0, 0));
    assert_eq!(
        (denied.outbound_proxy_requests, denied.outbound_proxy_errors),
        (1, 1)
    );
    assert_eq!(origin.v2_refs_hits.load(Ordering::SeqCst), before);
    c.abort();
    proxy.abort();
}

#[tokio::test]
async fn git_discovery_recovers_after_client_disconnect() {
    const PATH: &str = "/git/tuna/sample.git/info/refs?service=git-upload-pack";
    const ADVERTISEMENT_TYPE: &str = "application/x-git-upload-pack-advertisement";
    const WAIT: Duration = Duration::from_secs(5);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (requests, mut arrivals) = mpsc::channel(1);
    let app = Router::new().route(
        "/sample.git/info/refs",
        get(async move |headers: HeaderMap| {
            assert_eq!(headers["git-protocol"], "version=2");
            let (reply, body) = oneshot::channel::<&'static str>();
            requests.send(reply).await.unwrap();
            (
                [(http::header::CONTENT_TYPE, ADVERTISEMENT_TYPE)],
                body.await.unwrap(),
            )
        }),
    );
    let origin = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let spool = tempfile::tempdir().unwrap();
    let mut cfg = make_git_replica_config(addr, spool.path(), "http://localhost");
    cfg.routes
        .git
        .get_mut("tuna")
        .unwrap()
        .revalidate_after_secs = 0;
    let replica = spawn_replica(
        cfg,
        InMemoryObjectStore::new(),
        MockClock::new(1000),
        vec![],
    )
    .await
    .unwrap();
    let proxy = replica.data_plane_addr;

    // Disconnect only after the sole request has reached the origin. Wait for
    // cancellation there so a retry cannot accidentally join the old request.
    timeout(WAIT, async {
        let mut socket = TcpStream::connect(proxy).await.unwrap();
        let request =
            format!("GET {PATH} HTTP/1.1\r\nHost: {proxy}\r\nGit-Protocol: version=2\r\n\r\n");
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut first = arrivals.recv().await.unwrap();
        drop(socket);
        first.closed().await;
    })
    .await
    .expect("the origin must observe cancellation of the pending discovery");

    // Git protocol v2, Capability Advertisement. Each retry must reach the
    // origin and return the current capabilities for the same repository.
    let client = build_upstream_client(true, WAIT, WAIT).unwrap();
    let url = format!("http://{proxy}{PATH}");
    for advertisement in [
        "000eversion 2\n000cls-refs\n0012fetch=shallow\n0000",
        "000eversion 2\n000cls-refs\n0019fetch=shallow filter\n0000",
    ] {
        let request = client
            .get(&url)
            .unwrap()
            .header(
                http::header::HeaderName::from_static("git-protocol"),
                HeaderValue::from_static("version=2"),
            )
            .send();
        tokio::pin!(request);
        tokio::select! {
            response = &mut request => {
                let response = response.unwrap();
                let status = response.status();
                let body = response.bytes().await.unwrap();
                panic!("discovery returned {status} without contacting the origin: {body:?}");
            }
            reply = arrivals.recv() => reply.unwrap().send(advertisement).unwrap(),
        }
        let response = request.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            ADVERTISEMENT_TYPE
        );
        assert_eq!(response.bytes().await.unwrap(), advertisement);
    }
    replica.abort();
    origin.abort();
}

#[tokio::test]
async fn cancelling_a_public_git_fetch_releases_the_reservation_on_both_replicas() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (started, mut fetch) = mpsc::channel(1);
    let app = Router::new()
        .route(
            "/demo.git/info/refs",
            get(async || {
                (
                    [(
                        http::header::CONTENT_TYPE,
                        "application/x-git-upload-pack-advertisement",
                    )],
                    "000eversion 2\n0012fetch=shallow\n0000",
                )
            }),
        )
        .route(
            "/demo.git/git-upload-pack",
            post(move || async move {
                started.send(()).await.unwrap();
                std::future::pending::<StatusCode>().await
            }),
        );
    let origin = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let root = tempfile::tempdir().unwrap();
    let store = InMemoryObjectStore::new();
    let clock = Arc::new(MockClock::new(1000));
    let config = |name| make_git_replica_config(addr, &root.path().join(name), "http://localhost");
    let a = spawn_replica(config("a"), store.clone(), clock.clone(), vec![])
        .await
        .unwrap();
    let b = spawn_replica(config("b"), store, clock, vec![])
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("git-protocol", HeaderValue::from_static("version=2"));
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-upload-pack-request"),
    );
    let body = Bytes::from_static(
        b"0011command=fetch00010032want 0123456789abcdef0123456789abcdef01234567\n0009done\n0000",
    );
    timeout(Duration::from_secs(5), async {
        let git = a.state.git();
        let request = git.handle("tuna", &Method::POST, "demo.git/git-upload-pack", None, &headers, body);
        tokio::pin!(request);
        tokio::select! {
            result = &mut request => panic!("unexpected Git response before cancellation: {}", result.status),
            started = fetch.recv() => {
                assert_eq!(started, Some(()));
                let before = b.state.cache().cluster_summary().await;
                assert_eq!(before.accounting.active_tickets, 1);
                assert!(before.accounting.reserved_bytes > 0);
            },
        }
    }).await.unwrap();

    // No lease can expire on the fixed clock. Only cancellation can release the charge.
    timeout(Duration::from_secs(5), async {
        loop {
            let summary = b.state.cache().cluster_summary().await;
            assert!(!summary.degraded);
            if summary.accounting.active_tickets == 0 {
                assert_eq!(summary.accounting.reserved_bytes, 0);
                assert_eq!(summary.accounting.published_entries, 0);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let local = a.state.cache().cluster_summary().await;
    assert_eq!(local.accounting.active_tickets, 0);
    assert_eq!(a.state.metrics().snapshot().git_visibility_checks, 1);
    a.abort();
    b.abort();
    origin.abort();
}
