use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::StatusCode;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::RwLock;

use crate::cache::s3_sigv4::{S3Client, S3PutResult};
use crate::cache::spool::StagedObject;
use crate::{HttpPhase, OmniCacheProxyError};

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

pub type StoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, OmniCacheProxyError>> + Send + 'a>>;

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
                .map_err(|e| OmniCacheProxyError::io("read staged file", e))?
                .take(staged.size().saturating_add(1))
                .read_to_end(&mut bytes)
                .await
                .map_err(|e| OmniCacheProxyError::io("read staged file", e))?;
            if count as u64 != staged.size() {
                return Err(OmniCacheProxyError::Integrity("staged file length"));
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
    /// Fault hook: if set, the next PUT on the matching key commits to memory AND reports an uncertain outcome.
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

    async fn check_reply(&self, key: &str) -> Result<(), OmniCacheProxyError> {
        let mut lost = self.lost_reply_key.write().await;
        if lost.as_deref() == Some(key) {
            *lost = None;
            return Err(OmniCacheProxyError::http(false, HttpPhase::Request, true)
                .uncertain()
                .context("store PUT"));
        }
        Ok(())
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
                return Err(OmniCacheProxyError::PreconditionFailed);
            }
            guard.insert(
                key.to_owned(),
                StoredObject {
                    etag: etag.clone(),
                    bytes: body,
                },
            );
            drop(guard);

            self.check_reply(key).await?;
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
                return Err(OmniCacheProxyError::PreconditionFailed);
            }
            guard.insert(
                key.to_owned(),
                StoredObject {
                    etag: new_etag.clone(),
                    bytes: body,
                },
            );
            drop(guard);
            self.check_reply(key).await?;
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
                .ok_or(OmniCacheProxyError::ObjectNotFound)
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
            let obj = guard.get(key).ok_or(OmniCacheProxyError::ObjectNotFound)?;
            let len = obj.bytes.len() as u64;
            if start >= len || end_inclusive < start {
                return Err(OmniCacheProxyError::InvalidRange);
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

fn write_result(res: S3PutResult, operation: &'static str) -> Result<String, OmniCacheProxyError> {
    match res.status {
        s if s.is_success() => res
            .etag
            .filter(|tag| !tag.trim().is_empty())
            .ok_or_else(|| OmniCacheProxyError::MissingEtag("PUT").uncertain()),
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => {
            Err(OmniCacheProxyError::PreconditionFailed)
        }
        status if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT => {
            Err(OmniCacheProxyError::StorageStatus { operation, status }.uncertain())
        }
        status => Err(OmniCacheProxyError::StorageStatus { operation, status }),
    }
}

async fn read_object(resp: aioduct::Response) -> Result<StoredObject, OmniCacheProxyError> {
    let etag = resp
        .headers()
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .filter(|tag| !tag.trim().is_empty())
        .map(str::to_owned)
        .ok_or(OmniCacheProxyError::MissingEtag("GET"))?;
    let bytes = resp.bytes().await.map_err(|e| {
        OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout()).context("S3 GET")
    })?;
    Ok(StoredObject { etag, bytes })
}

impl ObjectStore for RustFsObjectStore {
    fn get_conditional<'a>(
        &'a self,
        key: &'a str,
        if_none_match: Option<&'a str>,
    ) -> StoreFuture<'a, ConditionalGetResult> {
        Box::pin(async move {
            let resp = self.client.get_object_raw(key, None, if_none_match).await?;
            match resp.status() {
                StatusCode::NOT_MODIFIED if if_none_match.is_some() => {
                    Ok(ConditionalGetResult::NotModified)
                }
                StatusCode::NOT_FOUND => Ok(ConditionalGetResult::NotFound),
                StatusCode::OK => read_object(resp).await.map(ConditionalGetResult::Found),
                status => Err(OmniCacheProxyError::StorageStatus {
                    operation: "conditional GET",
                    status,
                }),
            }
        })
    }

    fn put_if_none_match_star<'a>(&'a self, key: &'a str, body: Bytes) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self.client.put_object(key, body, Some("*"), None).await?;
            write_result(res, "conditional create")
        })
    }

    fn put_staged_if_absent<'a>(
        &'a self,
        key: &'a str,
        prefix: Bytes,
        staged: &'a StagedObject,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self.client.put_staged(key, prefix, staged).await?;
            write_result(res, "conditional create")
        })
    }

    fn put_if_match<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        etag: &'a str,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let res = self.client.put_object(key, body, None, Some(etag)).await?;
            write_result(res, "CAS")
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, StoredObject> {
        Box::pin(async move {
            let resp = self.client.get_object_raw(key, None, None).await?;
            match resp.status() {
                StatusCode::NOT_FOUND => Err(OmniCacheProxyError::ObjectNotFound),
                StatusCode::OK => read_object(resp).await,
                status => Err(OmniCacheProxyError::StorageStatus {
                    operation: "GET",
                    status,
                }),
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
                .await?;
            match resp.status() {
                StatusCode::NOT_FOUND => Err(OmniCacheProxyError::ObjectNotFound),
                StatusCode::PARTIAL_CONTENT | StatusCode::OK => resp.bytes().await.map_err(|e| {
                    OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout())
                        .context("S3 GET")
                }),
                status => Err(OmniCacheProxyError::StorageStatus {
                    operation: "range GET",
                    status,
                }),
            }
        })
    }

    fn delete_object<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let status = self.client.delete_object(key).await?;
            if status.is_success() || status == StatusCode::NOT_FOUND {
                Ok(())
            } else {
                Err(OmniCacheProxyError::StorageStatus {
                    operation: "DELETE",
                    status,
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::cache::s3_sigv4::S3Config;
    use crate::config::secrets::{SecretString, StorageCredentials};

    #[test]
    fn conditional_write_distinguishes_rejection_from_unknown_outcome() {
        let failure = |status| write_result(S3PutResult { status, etag: None }, "CAS").unwrap_err();
        for status in [StatusCode::CONFLICT, StatusCode::PRECONDITION_FAILED] {
            assert_eq!(failure(status), OmniCacheProxyError::PreconditionFailed);
        }
        for status in [
            StatusCode::OK,
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::BAD_GATEWAY,
        ] {
            assert!(matches!(
                failure(status),
                OmniCacheProxyError::WriteOutcomeUnknown { .. }
            ));
        }
        assert!(matches!(
            failure(StatusCode::FORBIDDEN),
            OmniCacheProxyError::StorageStatus {
                status: StatusCode::FORBIDDEN,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn missing_etag_and_bucket_errors_never_become_misses_or_echo_storage_input() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(|method: http::Method| async move {
            if method == http::Method::PUT {
                (StatusCode::FORBIDDEN, "private-body")
            } else {
                (StatusCode::OK, "private-body")
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = S3Client::new(S3Config {
            endpoint,
            region: "test".into(),
            bucket: "test".into(),
            credentials: StorageCredentials {
                access_key_id: SecretString::new("private-id"),
                secret_access_key: SecretString::new("private-key"),
            },
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let e = client.ensure_bucket().await.unwrap_err();
        assert!(matches!(
            e,
            OmniCacheProxyError::StorageStatus {
                status: StatusCode::FORBIDDEN,
                ..
            }
        ));
        assert!(!format!("{e} {e:?}").contains("private-"));
        let store = RustFsObjectStore::new(client);
        assert_eq!(
            store.get_conditional("ledger", None).await.unwrap_err(),
            OmniCacheProxyError::MissingEtag("GET")
        );
        assert_eq!(
            store.get_object("object").await.unwrap_err(),
            OmniCacheProxyError::MissingEtag("GET")
        );
        server.abort();
    }
}
