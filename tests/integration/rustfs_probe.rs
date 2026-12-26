//! RustFS S3 storage primitive probes.
//!
//! Run against a real RustFS deployment (two independent S3Client instances over aioduct):
//!   RUSTFS_ENDPOINT=http://127.0.0.1:9000 \
//!   RUSTFS_ACCESS_KEY=omniadmin \
//!   RUSTFS_SECRET_KEY=omniadminsecret \
//!   cargo test --test rustfs_probe -- --ignored --nocapture

use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};

use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::secrets::{SecretString, StorageCredentials};

fn build_probe_client(bucket: &str) -> S3Client {
    let endpoint =
        std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:9000".to_owned());
    build_probe_client_for_endpoint(bucket, endpoint)
}

fn build_peer_probe_client(bucket: &str) -> S3Client {
    let endpoint = std::env::var("RUSTFS_PEER_ENDPOINT")
        .or_else(|_| std::env::var("RUSTFS_ENDPOINT"))
        .unwrap_or_else(|_| "http://127.0.0.1:9000".to_owned());
    build_probe_client_for_endpoint(bucket, endpoint)
}

fn build_probe_client_for_endpoint(bucket: &str, endpoint: String) -> S3Client {
    let access_key = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "omniadmin".to_owned());
    let secret_key =
        std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "omniadminsecret".to_owned());
    let region = std::env::var("RUSTFS_REGION").unwrap_or_else(|_| "us-east-1".to_owned());

    S3Client::new(S3Config {
        endpoint,
        region,
        bucket: bucket.to_owned(),
        credentials: StorageCredentials {
            access_key_id: SecretString::new(access_key),
            secret_access_key: SecretString::new(secret_key),
        },
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(30),
    })
    .expect("S3Client creation must succeed")
}

fn unique_key(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("storage-probe/{prefix}-{nanos}")
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn probe_rustfs_conditional_create_if_none_match_star() {
    let bucket = "omni-storage-probe";
    let client_a = build_probe_client(bucket);
    let client_b = build_peer_probe_client(bucket);
    client_a.ensure_bucket().await.unwrap();

    let key = unique_key("if-none-match-star");
    let (res_a, res_b) = tokio::join!(
        client_a.put_object(&key, Bytes::from_static(b"writer-a"), Some("*"), None),
        client_b.put_object(&key, Bytes::from_static(b"writer-b"), Some("*"), None),
    );
    let res_a = res_a.unwrap();
    let res_b = res_b.unwrap();
    println!(
        "[if-none-match *] A: status={} etag={:?} | B: status={} etag={:?}",
        res_a.status, res_a.etag, res_b.status, res_b.etag
    );

    let successes = [res_a.status.is_success(), res_b.status.is_success()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent If-None-Match:* creator must succeed"
    );

    let winner_bytes = if res_a.status.is_success() {
        Bytes::from_static(b"writer-a")
    } else {
        Bytes::from_static(b"writer-b")
    };
    let got_a = client_a
        .get_object_raw(&key, None, None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let got_b = client_b
        .get_object_raw(&key, None, None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(got_a, winner_bytes);
    assert_eq!(got_b, winner_bytes);

    let _ = client_a.delete_object(&key).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn probe_rustfs_conditional_cas_if_match_and_cross_client_visibility() {
    let bucket = "omni-storage-probe";
    let client_a = build_probe_client(bucket);
    let client_b = build_peer_probe_client(bucket);
    client_a.ensure_bucket().await.unwrap();

    let key = unique_key("if-match-cas");
    let init = client_a
        .put_object(&key, Bytes::from_static(b"rev-0"), Some("*"), None)
        .await
        .unwrap();
    assert!(init.status.is_success());
    let etag_0 = init.etag.expect("PUT must return ETag");

    // Cross-client immediate read + conditional GET 304
    let head_b = client_b.head_object(&key).await.unwrap();
    assert_eq!(head_b.status, StatusCode::OK);
    assert_eq!(head_b.etag.as_deref(), Some(etag_0.as_str()));

    let cond_get = client_b
        .get_object_raw(&key, None, Some(&etag_0))
        .await
        .unwrap();
    println!(
        "[conditional GET If-None-Match] status={}",
        cond_get.status()
    );
    assert_eq!(cond_get.status(), StatusCode::NOT_MODIFIED);

    // Two clients race CAS update with the same ETag
    let (cas_a, cas_b) = tokio::join!(
        client_a.put_object(&key, Bytes::from_static(b"rev-1-a"), None, Some(&etag_0)),
        client_b.put_object(&key, Bytes::from_static(b"rev-1-b"), None, Some(&etag_0)),
    );
    let cas_a = cas_a.unwrap();
    let cas_b = cas_b.unwrap();
    println!(
        "[if-match CAS] A: status={} etag={:?} | B: status={} etag={:?}",
        cas_a.status, cas_a.etag, cas_b.status, cas_b.etag
    );

    let successes = [cas_a.status.is_success(), cas_b.status.is_success()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1, "exactly one concurrent If-Match CAS must win");

    // Stale ETag write must be rejected
    let stale = client_a
        .put_object(
            &key,
            Bytes::from_static(b"stale-write"),
            None,
            Some(&etag_0),
        )
        .await
        .unwrap();
    println!("[stale If-Match] status={}", stale.status);
    assert!(
        stale.status == StatusCode::PRECONDITION_FAILED || stale.status == StatusCode::CONFLICT,
        "stale ETag write must be rejected, got {}",
        stale.status
    );

    let _ = client_a.delete_object(&key).await;
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn probe_rustfs_range_and_concurrent_delete_during_slow_get() {
    let bucket = "omni-storage-probe";
    let client_a = build_probe_client(bucket);
    let client_b = build_peer_probe_client(bucket);
    client_a.ensure_bucket().await.unwrap();

    // 32 MiB deterministic payload so TCP socket buffers cannot hide concurrent DELETE truncation.
    let size = 32 * 1024 * 1024;
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let key = unique_key("range-and-read-delete");
    let put = client_a
        .put_object(&key, Bytes::from(payload.clone()), Some("*"), None)
        .await
        .unwrap();
    assert!(put.status.is_success());

    // 1. Verify Range request
    let range_resp = client_b
        .get_object_raw(&key, Some("bytes=1024-2047"), None)
        .await
        .unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    let range_bytes = range_resp.bytes().await.unwrap();
    assert_eq!(range_bytes.as_ref(), &payload[1024..=2047]);

    // 2. Open slow GET on client A, read ONLY initial frame, delete on client B, verify HEAD 404,
    //    wait briefly, then resume reading on client A to observe whether RustFS preserves open GET streams.
    let slow_get = client_a.get_object_raw(&key, None, None).await.unwrap();
    assert_eq!(slow_get.status(), StatusCode::OK);
    let mut slow_body = slow_get.into_body();
    let first_chunk = slow_body
        .frame()
        .await
        .expect("must read initial frame before delete")
        .unwrap()
        .into_data()
        .expect("initial frame must be data");
    assert!(
        first_chunk.len() < size / 4,
        "first frame unexpectedly large: {}",
        first_chunk.len()
    );
    let mut collected = Vec::with_capacity(size);
    collected.extend_from_slice(&first_chunk);

    let del_status = client_b.delete_object(&key).await.unwrap();
    println!(
        "[concurrent delete during slow 32MiB GET] read_before_delete={}B DELETE status={del_status}",
        collected.len()
    );
    assert!(del_status.is_success());

    let head_after_del = client_b.head_object(&key).await.unwrap();
    println!(
        "[concurrent delete during slow 32MiB GET] HEAD after DELETE status={}",
        head_after_del.status
    );
    assert_eq!(head_after_del.status, StatusCode::NOT_FOUND);

    // Pause briefly while holding open stream after delete
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Resume reading slow_body after object deletion
    let mut stream_err = None;
    while let Some(frame_res) = slow_body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    collected.extend_from_slice(&data);
                }
            }
            Err(e) => {
                stream_err = Some(e.to_string());
                break;
            }
        }
    }

    let actual_sha = hex::encode(Sha256::digest(&collected));
    println!(
        "[concurrent delete during slow 32MiB GET] read_bytes={}/{} sha_match={} stream_err={:?}",
        collected.len(),
        size,
        actual_sha == expected_sha,
        stream_err
    );
    assert!(
        stream_err.is_none() && collected.len() == size && actual_sha == expected_sha,
        "RustFS interrupted open GET stream on concurrent DELETE (read {}/{}, err={:?}); cross-replica read lease required before enabling physical GC",
        collected.len(),
        size,
        stream_err
    );
}

#[tokio::test]
#[ignore = "requires live RustFS instance via RUSTFS_ENDPOINT"]
async fn probe_rustfs_delete_reclaims_key_without_versioning_and_allows_recreate() {
    let bucket = "omni-storage-probe";
    let client_a = build_probe_client(bucket);
    let client_b = build_peer_probe_client(bucket);
    client_a.ensure_bucket().await.unwrap();

    let key = unique_key("delete-recreate");
    let p1 = client_a
        .put_object(&key, Bytes::from_static(b"gen-1"), Some("*"), None)
        .await
        .unwrap();
    assert!(p1.status.is_success());

    let del = client_a.delete_object(&key).await.unwrap();
    assert!(del.is_success());
    let head = client_b.head_object(&key).await.unwrap();
    assert_eq!(head.status, StatusCode::NOT_FOUND);

    // Re-create same key with If-None-Match:* must succeed when versioning is disabled
    let p2 = client_b
        .put_object(&key, Bytes::from_static(b"gen-2"), Some("*"), None)
        .await
        .unwrap();
    println!(
        "[delete + recreate If-None-Match:*] status={} etag={:?}",
        p2.status, p2.etag
    );
    assert!(p2.status.is_success());
    let got = client_a
        .get_object_raw(&key, None, None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(got, Bytes::from_static(b"gen-2"));

    let _ = client_a.delete_object(&key).await;
}
