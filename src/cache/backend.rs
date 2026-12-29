use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::StatusCode;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::sync::RwLock;

use crate::cache::s3_sigv4::{S3Client, S3Error, S3PutResult};
use crate::cache::spool::StagedObject;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("object not found")]
    NotFound,
    #[error("conditional precondition failed (CAS conflict)")]
    PreconditionFailed,
    #[error("object store timeout or unknown outcome: {0}")]
    UnknownOutcome(String),
    #[error("object store unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct StoredObject {
    pub etag: String,
    pub bytes: Bytes,
}

#[derive(Debug, Clone)]
pub enum ConditionalGetResult {
    NotModified,
    NotFound,
    Found(StoredObject),
}

pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Minimal object storage primitive interface shared by `InMemoryObjectStore` and `RustFsObjectStore`.
pub trait ObjectStore: Send + Sync {
    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        if_none_match: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult>;

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String>;

    /// Buffered fallback for in-memory stores. RustFS streams from disk.
    fn put_staged_if_absent<'a>(
        &'a self,
        key: &'a str,
        prefix: Bytes,
        staged: &'a StagedObject,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let mut bytes = prefix.to_vec();
            let count = tokio::fs::File::open(staged.path())
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?
                .take(staged.size().saturating_add(1))
                .read_to_end(&mut bytes)
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            if count as u64 != staged.size() {
                return Err(StoreError::Unavailable(
                    "staged object length changed".into(),
                ));
            }
            self.put_if_none_match_star(key, bytes.into()).await
        })
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String>;

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject>;

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> StoreFuture<'a, Bytes>;

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()>;
}

/// Deterministic in-memory S3-compatible object store with fault-injection hooks for tests.
#[derive(Debug, Default)]
pub struct InMemoryObjectStore {
    objects: RwLock<HashMap<String, StoredObject>>,
    /// Fault hook: if set, the next PUT on the matching key commits to memory AND returns UnknownOutcome!
    lost_reply_key: RwLock<Option<String>>,
    /// Counter of conditional GETs issued (useful for verifying in-flight lookup coalescing).
    conditional_get_count: AtomicU64,
}

impl InMemoryObjectStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn inject_lost_reply_once(&self, key: impl Into<String>) {
        *self.lost_reply_key.write().await = Some(key.into());
    }

    pub fn conditional_get_count(&self) -> u64 {
        self.conditional_get_count.load(Ordering::SeqCst)
    }

    pub async fn physical_object_count(&self, prefix: &str) -> usize {
        self.objects
            .read()
            .await
            .keys()
            .filter(|k| k.starts_with(prefix))
            .count()
    }

    pub async fn total_physical_bytes(&self, prefix: &str) -> u64 {
        self.objects
            .read()
            .await
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(_, obj)| obj.bytes.len() as u64)
            .sum()
    }

    fn compute_etag(body: &[u8]) -> String {
        format!("\"{}\"", hex::encode(Sha256::digest(body)))
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        if_none_match: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult> {
        Box::pin(async move {
            self.conditional_get_count.fetch_add(1, Ordering::SeqCst);
            let guard = self.objects.read().await;
            let Some(obj) = guard.get(key) else {
                return Ok(ConditionalGetResult::NotFound);
            };
            if if_none_match == Some(obj.etag.as_str()) {
                return Ok(ConditionalGetResult::NotModified);
            }
            Ok(ConditionalGetResult::Found(obj.clone()))
        })
    }

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let etag = Self::compute_etag(&body);
            let mut guard = self.objects.write().await;
            if guard.contains_key(key) {
                return Err(StoreError::PreconditionFailed);
            }
            guard.insert(
                key.to_owned(),
                StoredObject {
                    etag: etag.clone(),
                    bytes: body,
                },
            );
            drop(guard);

            let mut lost = self.lost_reply_key.write().await;
            if lost.as_deref() == Some(key) {
                *lost = None;
                return Err(StoreError::UnknownOutcome(
                    "injected lost reply after physical commit".into(),
                ));
            }
            Ok(etag)
        })
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let new_etag = Self::compute_etag(&body);
            let mut guard = self.objects.write().await;
            let matches = guard.get(key).is_some_and(|cur| cur.etag == etag);
            if !matches {
                return Err(StoreError::PreconditionFailed);
            }
            guard.insert(
                key.to_owned(),
                StoredObject {
                    etag: new_etag.clone(),
                    bytes: body,
                },
            );
            Ok(new_etag)
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject> {
        Box::pin(async move {
            self.objects
                .read()
                .await
                .get(key)
                .cloned()
                .ok_or(StoreError::NotFound)
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> StoreFuture<'a, Bytes> {
        Box::pin(async move {
            let guard = self.objects.read().await;
            let obj = guard.get(key).ok_or(StoreError::NotFound)?;
            let len = obj.bytes.len() as u64;
            if start >= len || end_inclusive < start {
                return Err(StoreError::Unavailable("invalid range".into()));
            }
            let end = end_inclusive.min(len - 1) as usize;
            Ok(obj.bytes.slice(start as usize..=end))
        })
    }

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.objects.write().await.remove(key);
            Ok(())
        })
    }
}

/// Real RustFS S3 object store adapter powered by `S3Client` (`aioduct 0.2.7` + SigV4).
#[derive(Clone)]
pub struct RustFsObjectStore {
    client: S3Client,
}

impl RustFsObjectStore {
    pub fn new(client: S3Client) -> Arc<Self> {
        Arc::new(Self { client })
    }
}

fn map_s3_err(err: S3Error) -> StoreError {
    match err {
        S3Error::Http(e) => StoreError::UnknownOutcome(e.to_string()),
        S3Error::Send(e) => StoreError::UnknownOutcome(e.to_string()),
        other => StoreError::Unavailable(other.to_string()),
    }
}

fn create_result(res: S3PutResult) -> Result<String, StoreError> {
    match res.status {
        s if s.is_success() => res
            .etag
            .ok_or_else(|| StoreError::Unavailable("S3 PUT missing ETag".into())),
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => {
            Err(StoreError::PreconditionFailed)
        }
        status => Err(StoreError::Unavailable(format!(
            "unexpected S3 conditional create status {status}"
        ))),
    }
}

impl ObjectStore for RustFsObjectStore {
    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        if_none_match: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult> {
        Box::pin(async move {
            let resp = self
                .client
                .get_object_raw(key, None, if_none_match)
                .await
                .map_err(map_s3_err)?;
            match resp.status() {
                StatusCode::NOT_MODIFIED => Ok(ConditionalGetResult::NotModified),
                StatusCode::NOT_FOUND => Ok(ConditionalGetResult::NotFound),
                StatusCode::OK => {
                    let etag = resp
                        .headers()
                        .get(http::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .ok_or_else(|| StoreError::Unavailable("S3 GET missing ETag".into()))?;
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
                    Ok(ConditionalGetResult::Found(StoredObject { etag, bytes }))
                }
                status => Err(StoreError::Unavailable(format!(
                    "unexpected S3 GET status {status}"
                ))),
            }
        })
    }

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self
                .client
                .put_object(key, body, Some("*"), None)
                .await
                .map_err(map_s3_err)?;
            create_result(res)
        })
    }

    fn put_staged_if_absent<'a>(
        &'a self,
        key: &'a str,
        prefix: Bytes,
        staged: &'a StagedObject,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self
                .client
                .put_staged(key, prefix, staged)
                .await
                .map_err(map_s3_err)?;
            create_result(res)
        })
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self
                .client
                .put_object(key, body, None, Some(etag))
                .await
                .map_err(map_s3_err)?;
            match res.status {
                s if s.is_success() => res
                    .etag
                    .ok_or_else(|| StoreError::Unavailable("S3 PUT missing ETag".into())),
                StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => {
                    Err(StoreError::PreconditionFailed)
                }
                status => Err(StoreError::Unavailable(format!(
                    "unexpected S3 CAS status {status}"
                ))),
            }
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject> {
        Box::pin(async move {
            let resp = self
                .client
                .get_object_raw(key, None, None)
                .await
                .map_err(map_s3_err)?;
            match resp.status() {
                StatusCode::NOT_FOUND => Err(StoreError::NotFound),
                StatusCode::OK => {
                    let etag = resp
                        .headers()
                        .get(http::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .unwrap_or_default();
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
                    Ok(StoredObject { etag, bytes })
                }
                status => Err(StoreError::Unavailable(format!(
                    "unexpected S3 GET status {status}"
                ))),
            }
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> StoreFuture<'a, Bytes> {
        Box::pin(async move {
            let range_hdr = format!("bytes={start}-{end_inclusive}");
            let resp = self
                .client
                .get_object_raw(key, Some(&range_hdr), None)
                .await
                .map_err(map_s3_err)?;
            match resp.status() {
                StatusCode::NOT_FOUND => Err(StoreError::NotFound),
                StatusCode::PARTIAL_CONTENT | StatusCode::OK => resp
                    .bytes()
                    .await
                    .map_err(|e| StoreError::Unavailable(e.to_string())),
                status => Err(StoreError::Unavailable(format!(
                    "unexpected S3 range GET status {status}"
                ))),
            }
        })
    }

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let status = self.client.delete_object(key).await.map_err(map_s3_err)?;
            if status.is_success() || status == StatusCode::NOT_FOUND {
                Ok(())
            } else {
                Err(StoreError::Unavailable(format!(
                    "unexpected S3 DELETE status {status}"
                )))
            }
        })
    }
}
