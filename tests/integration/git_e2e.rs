use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use tokio::net::TcpListener;

use omni_cache_proxy::admin::refresh::ResourceRefreshOutcome;
use omni_cache_proxy::cache::backend::{InMemoryObjectStore, ObjectStore};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::config::{Config, GitRouteConfig, RoutesConfig};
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
    std::fs::write(work.join("README.md"), "hello omni git proxy\n").unwrap();
    run(&work, &["add", "README.md"]);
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
    bare
}

#[derive(Clone)]
struct MockGitSmartOrigin {
    addr: SocketAddr,
    bare_repo: PathBuf,
    v1_refs_hits: Arc<AtomicUsize>,
    v2_refs_hits: Arc<AtomicUsize>,
    refs_304s: Arc<AtomicUsize>,
    upload_pack_hits: Arc<AtomicUsize>,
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
            upload_pack_hits: Arc::new(AtomicUsize::new(0)),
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
    st.upload_pack_hits.fetch_add(1, Ordering::SeqCst);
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
        [(
            http::header::CONTENT_TYPE,
            "application/x-git-upload-pack-result",
        )],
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

    let replica_a: RunningReplica =
        spawn_replica(&cfg_a, Arc::clone(&store), clock.clone(), vec![])
            .await
            .unwrap();
    let replica_b: RunningReplica =
        spawn_replica(&cfg_b, Arc::clone(&store), clock.clone(), vec![])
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
    assert_eq!(v2_after_a + v1_after_a, 1);

    // 2. Native `git clone --depth=1` via Replica B reuses cached info/refs (0 new info/refs origin hits!).
    let clone_b = tempfile::tempdir().unwrap();
    let dest_b = clone_b.path().join("checkout-b");
    run_native_git_clone(&repo_url_b, &dest_b).await;
    assert_eq!(
        std::fs::read_to_string(dest_b.join("README.md")).unwrap(),
        "hello omni git proxy\n"
    );
    assert_eq!(
        origin.v2_refs_hits.load(Ordering::SeqCst) + origin.v1_refs_hits.load(Ordering::SeqCst),
        1,
        "Replica B must serve info/refs directly from shared cache"
    );
    assert!(replica_b.metrics.snapshot().direct_hits >= 1);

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
        .adapters
        .git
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
