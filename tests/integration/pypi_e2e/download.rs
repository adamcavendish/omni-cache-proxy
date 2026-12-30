use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::body::RequestBodySend;
use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use omni_cache_proxy::OmniCacheProxyError;
use omni_cache_proxy::cache::backend::{
    ConditionalGetResult, InMemoryObjectStore, ObjectStore, StoreFuture, StoredObject,
};
use omni_cache_proxy::cache::clock::MockClock;
use omni_cache_proxy::cache::spool::StagedObject;
use omni_cache_proxy::config::secrets::SigningKeyRing;
use omni_cache_proxy::server::RunningReplica;
use omni_cache_proxy::transport::build_upstream_client;
use omni_cache_proxy::upstreams::pypi_token::{SealedPypiFileRef, seal_pypi_file_ref};

use super::{spawn_pypi_replica, wait_for_spool_cleanup};

const PREFIX: &[u8] = b"first chunk of the wheel";
const TAIL: &[u8] = b"last chunk";
const WAIT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
enum Framing {
    Length,
    Truncated,
    UntilClose,
    Empty,
}

struct Download {
    replica: RunningReplica,
    url: String,
    hits: Arc<AtomicUsize>,
    gate: Arc<Semaphore>,
    spool: tempfile::TempDir,
    clock: Arc<MockClock>,
}

impl Download {
    // The origin cannot finish until the test has actually read downstream bytes.
    async fn start(policy: &'static str, expected: Option<&[u8]>, framing: Framing) -> Self {
        Self::with_store(policy, expected, framing, InMemoryObjectStore::new()).await
    }

    async fn with_store(
        policy: &'static str,
        expected: Option<&[u8]>,
        framing: Framing,
        store: Arc<dyn ObjectStore>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gate = Arc::new(Semaphore::new(0));
        let hits = Arc::new(AtomicUsize::new(0));
        let origin_gate = gate.clone();
        let origin_hits = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let gate = origin_gate.clone();
                let hits = origin_hits.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = socket.read_u8().await else {
                            return;
                        };
                        request.push(byte);
                    }
                    let request = String::from_utf8(request).unwrap().to_lowercase();
                    assert!(request.contains("\r\naccept-encoding: identity\r\n"));
                    let len = PREFIX.len() + TAIL.len();
                    if request.starts_with("head ") {
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    if request.contains("\r\nrange: bytes=0-4\r\n") {
                        socket.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\nContent-Range: bytes 0-4/{len}\r\nConnection: close\r\n\r\nfirst").as_bytes()).await.unwrap();
                        return;
                    }
                    let length = match framing {
                        Framing::Length => format!("Content-Length: {len}\r\n"),
                        Framing::Truncated => format!("Content-Length: {}\r\n", len + 1),
                        Framing::UntilClose => String::new(),
                        Framing::Empty => "Content-Length: 0\r\n".to_owned(),
                    };
                    socket.write_all(format!("HTTP/1.1 200 OK\r\n{length}Cache-Control: {policy}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    if matches!(framing, Framing::Empty) {
                        return;
                    }
                    socket.write_all(PREFIX).await.unwrap();
                    gate.acquire().await.unwrap().forget();
                    let _ = socket.write_all(TAIL).await;
                });
            }
        });
        let keys = SigningKeyRing {
            active_kid: "k1".into(),
            keys: BTreeMap::from([("k1".into(), vec![1; 32])]),
        };
        let token = seal_pypi_file_ref(
            &keys,
            &SealedPypiFileRef {
                route_id: "default".into(),
                filename: "demo.whl".into(),
                upstream_url: format!("http://{addr}/demo.whl"),
                file_sha256: expected.map(|body| hex::encode(Sha256::digest(body))),
                metadata_sha256: None,
                exp: 99_999,
            },
        )
        .unwrap();
        let spool = tempfile::tempdir().unwrap();
        let clock = Arc::new(MockClock::new(50_000));
        let replica = spawn_pypi_replica(addr, store, clock.clone(), spool.path(), keys).await;
        let url = format!(
            "http://{}/pypi/default/files/{token}/demo.whl",
            replica.data_plane_addr
        );
        Self {
            replica,
            url,
            hits,
            gate,
            spool,
            clock,
        }
    }

    async fn assert_finished(&self, entries: u32) {
        wait_for_spool_cleanup(self.spool.path()).await;
        let summary = self.replica.state.cache().cluster_summary().await;
        assert_eq!(summary.accounting.published_entries, entries);
        assert_eq!(summary.accounting.active_tickets, 0);
    }

    async fn read_prefix(&self, expected_mode: &str) -> (Vec<u8>, RequestBodySend) {
        let client = build_upstream_client(true, WAIT, WAIT).unwrap();
        let response = client.get(&self.url).unwrap().send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-ocp-cache"], expected_mode);
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(!first.is_empty() && PREFIX.starts_with(&first));
        (first.to_vec(), body)
    }
}

async fn shared_download(disconnect: bool) {
    let expected = [PREFIX, TAIL].concat();
    let fixture = Download::start(
        "public\r\nVary: Accept-Encoding",
        Some(&expected),
        Framing::Length,
    )
    .await;
    let mut first = Some(
        timeout(WAIT, fixture.read_prefix("origin-stream"))
            .await
            .expect("cold GET must stream before the origin finishes"),
    );
    if disconnect {
        drop(first.take());
    }
    let second = timeout(WAIT, fixture.read_prefix("coalesced"))
        .await
        .expect("a late subscriber must receive the prefix immediately");
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
    // A slow origin must not run down the publication ticket's lease.
    assert_eq!(
        fixture
            .replica
            .state
            .cache()
            .cluster_summary()
            .await
            .accounting
            .active_tickets,
        0
    );
    fixture.clock.advance(Duration::from_secs(300));
    fixture.gate.add_permits(1);
    for (mut out, body) in first.into_iter().chain([second]) {
        out.extend(body.collect().await.unwrap().to_bytes());
        assert_eq!(out, expected);
    }
    fixture.assert_finished(1).await;
    assert_eq!(
        fixture.replica.state.metrics().snapshot().origin_body_bytes,
        expected.len() as u64
    );
    fixture.replica.abort();
}

#[tokio::test]
async fn overlapping_downloads_share_one_progressing_get() {
    shared_download(false).await;
}

#[tokio::test]
async fn disconnected_client_can_rejoin_the_pending_get() {
    shared_download(true).await;
}

#[tokio::test]
async fn integrity_errors_interrupt_every_reader_and_never_publish() {
    let expected = [PREFIX, TAIL].concat();
    for (digest, framing) in [
        (&b"wrong"[..], Framing::Length),
        (&b"wrong"[..], Framing::UntilClose),
        (&expected[..], Framing::Truncated),
    ] {
        let fixture = Download::start("public", Some(digest), framing).await;
        let a = fixture.read_prefix("origin-stream").await;
        let b = fixture.read_prefix("coalesced").await;
        fixture.gate.add_permits(1);
        for (mut out, mut body) in [a, b] {
            loop {
                match timeout(WAIT, body.frame()).await.unwrap() {
                    Some(Ok(frame)) => out.extend(frame.into_data().unwrap()),
                    Some(Err(_)) => break,
                    None => panic!("invalid body finished successfully"),
                }
            }
            if digest != expected {
                assert!(out.len() < expected.len(), "must withhold the last byte");
            }
        }
        assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture
                .replica
                .state
                .metrics()
                .snapshot()
                .integrity_failures,
            1
        );
        fixture.assert_finished(0).await;
        fixture.replica.abort();
    }
}

#[tokio::test]
async fn invalid_zero_length_is_rejected_before_sending_headers() {
    let fixture = Download::start("public", Some(PREFIX), Framing::Empty).await;
    let client = build_upstream_client(true, WAIT, WAIT).unwrap();
    let resp = client.get(&fixture.url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    fixture.assert_finished(0).await;
    fixture.replica.abort();
}

#[tokio::test]
async fn unverified_or_unshareable_downloads_stream_independently() {
    let expected = [PREFIX, TAIL].concat();
    for (policy, digest) in [
        ("public", None),
        ("private", Some(expected.as_slice())),
        ("no-store", Some(&expected)),
        ("no-cache", Some(&expected)),
        ("public\r\nVary: *", Some(&expected)),
    ] {
        let fixture = Download::start(policy, digest, Framing::Length).await;
        let mode = if digest.is_some() {
            "origin-pass-through"
        } else {
            "pass-through-unverified"
        };
        let a = fixture.read_prefix(mode).await;
        let b = fixture.read_prefix(mode).await;
        assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
        fixture.gate.add_permits(2);
        for (mut out, body) in [a, b] {
            out.extend(body.collect().await.unwrap().to_bytes());
            assert_eq!(out, expected);
        }
        fixture.assert_finished(0).await;
        fixture.replica.abort();
    }
}

#[tokio::test]
async fn head_and_range_never_fill_a_cold_file() {
    let expected = [PREFIX, TAIL].concat();
    let fixture = Download::start("public", Some(&expected), Framing::Length).await;
    let client = build_upstream_client(true, WAIT, WAIT).unwrap();
    let head = client.head(&fixture.url).unwrap().send().await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], expected.len().to_string());
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 0);
    for cached in [false, true] {
        let resp = client
            .get(&fixture.url)
            .unwrap()
            .header(http::header::RANGE, HeaderValue::from_static("bytes=0-4"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()["content-range"],
            format!("bytes 0-4/{}", expected.len())
        );
        assert_eq!(
            resp.headers()["x-ocp-cache"],
            if cached { "direct-hit" } else { "pass-through" }
        );
        assert_eq!(resp.bytes().await.unwrap(), "first");
        if !cached {
            fixture.assert_finished(0).await;
            fixture.gate.add_permits(1);
            let get = client.get(&fixture.url).unwrap().send().await.unwrap();
            assert_eq!(get.bytes().await.unwrap(), expected);
            fixture.assert_finished(1).await;
        }
    }
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
    fixture.replica.abort();
}

#[tokio::test]
async fn missing_spool_does_not_prevent_verified_streaming() {
    let expected = [PREFIX, TAIL].concat();
    let fixture = Download::start("public", Some(&expected), Framing::UntilClose).await;
    tokio::fs::remove_dir(fixture.spool.path()).await.unwrap();
    let (mut out, body) = fixture.read_prefix("origin-pass-through").await;
    fixture.gate.add_permits(1);
    out.extend(body.collect().await.unwrap().to_bytes());
    assert_eq!(out, expected);
    assert_eq!(
        fixture
            .replica
            .state
            .cache()
            .cluster_summary()
            .await
            .accounting
            .published_entries,
        0
    );
    fixture.replica.abort();
}

#[tokio::test]
async fn abandoned_download_expires_while_origin_is_paused() {
    let expected = [PREFIX, TAIL].concat();
    let fixture = Download::start("public", Some(&expected), Framing::Length).await;
    drop(fixture.read_prefix("origin-stream").await);
    fixture.assert_finished(0).await;
    let (mut received, retry) = fixture.read_prefix("origin-stream").await;
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
    fixture.gate.add_permits(2);
    received.extend(retry.collect().await.unwrap().to_bytes());
    assert_eq!(received, expected);
    fixture.assert_finished(1).await;
    fixture.replica.abort();
}

// Only hold the immutable object PUT. Ledger operations stay available.
struct GatedStore {
    inner: Arc<InMemoryObjectStore>,
    started: Semaphore,
    release: Semaphore,
    fail: bool,
}

impl ObjectStore for GatedStore {
    fn put_staged_if_absent<'a>(
        &'a self,
        key: &'a str,
        prefix: Bytes,
        staged: &'a StagedObject,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            self.started.add_permits(1);
            self.release.acquire().await.unwrap().forget();
            if self.fail {
                return Err(OmniCacheProxyError::StoreUnavailable);
            }
            self.inner.put_staged_if_absent(key, prefix, staged).await
        })
    }

    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        etag: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult> {
        self.inner.get_conditional(key, etag)
    }

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String> {
        self.inner.put_if_none_match_star(key, body)
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String> {
        self.inner.put_if_match(key, body, etag)
    }

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject> {
        self.inner.get_object(key)
    }

    fn get_range<'a>(&'a self, key: &'a str, start: u64, end: u64) -> StoreFuture<'a, Bytes> {
        self.inner.get_range(key, start, end)
    }

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.delete_object(key)
    }
}

#[tokio::test]
async fn a_pending_or_failed_put_does_not_delay_verified_eof_or_force_a_second_get() {
    let expected = [PREFIX, TAIL].concat();
    for fail in [false, true] {
        let store = Arc::new(GatedStore {
            inner: InMemoryObjectStore::new(),
            started: Semaphore::new(0),
            release: Semaphore::new(0),
            fail,
        });
        let fixture = Download::with_store(
            "public",
            Some(&expected),
            Framing::UntilClose,
            store.clone(),
        )
        .await;
        let (mut out, body) = fixture.read_prefix("origin-stream").await;
        fixture.gate.add_permits(1);
        timeout(WAIT, store.started.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        assert_eq!(
            fixture
                .replica
                .state
                .cache()
                .cluster_summary()
                .await
                .accounting
                .published_entries,
            0
        );
        out.extend(
            timeout(WAIT, body.collect())
                .await
                .unwrap()
                .unwrap()
                .to_bytes(),
        );
        assert_eq!(out, expected);
        let client = build_upstream_client(true, WAIT, WAIT).unwrap();
        let retry = client.get(&fixture.url).unwrap().send().await.unwrap();
        assert_eq!(retry.headers()["x-ocp-cache"], "coalesced");
        assert_eq!(retry.bytes().await.unwrap(), expected);
        assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
        store.release.add_permits(1);
        fixture.assert_finished(u32::from(!fail)).await;
        fixture.replica.abort();
    }
}

#[tokio::test]
async fn pending_download_respects_request_policy_and_rechecks_expiry() {
    let expected = [PREFIX, TAIL].concat();
    let fixture = Download::start("public", Some(&expected), Framing::Length).await;
    let (mut out, body) = fixture.read_prefix("origin-stream").await;
    let client = build_upstream_client(true, WAIT, WAIT).unwrap();
    let mut independent = Vec::new();
    for (header, value) in [
        (http::header::AUTHORIZATION, "Bearer test-only"),
        (http::header::COOKIE, "a=b"),
        (http::header::CACHE_CONTROL, "no-store"),
        (http::header::IF_NONE_MATCH, "\"old\""),
    ] {
        let resp = client
            .get(&fixture.url)
            .unwrap()
            .header(header, HeaderValue::from_static(value))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.headers()["x-ocp-cache"], "origin-pass-through");
        independent.push(resp);
    }
    fixture.clock.set(100_000);
    let expired = client.get(&fixture.url).unwrap().send().await.unwrap();
    assert_eq!(expired.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 5);
    fixture.gate.add_permits(5);
    for resp in independent {
        assert_eq!(resp.bytes().await.unwrap(), expected);
    }
    out.extend(body.collect().await.unwrap().to_bytes());
    assert_eq!(out, expected);
    fixture.assert_finished(1).await;
    fixture.replica.abort();
}
