//! Cold PyPI downloads. The bounded queues carry live data. A reader that
//! arrives late or falls behind reads only its missing prefix from the spool.
use std::collections::HashMap;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout};

use crate::OmniCacheProxyError;
use crate::cache::CacheKey;
use crate::cache::engine::{FillOutcome, SharedCache};
use crate::cache::ledger::{ObjectEnvelopeMeta, ValidatorSummary};
use crate::cache::spool::{SpoolFile, SpoolManager, SpoolWriter};
use crate::transport::{DownloadBody, UpstreamResponse};

const CHUNK: usize = 64 * 1024;
const MAX_READERS: usize = 64;
const MAX_DOWNLOADS: usize = 256;
const STAGE_TIMEOUT: Duration = Duration::from_secs(1);
const STAGE_QUEUE: usize = 8;
const READER_TIMEOUT: Duration = Duration::from_millis(250);
const RECONNECT: Duration = Duration::from_secs(2);

pub(super) async fn begin(
    spool: &SpoolManager,
    length: Option<u64>,
) -> Result<SpoolWriter, OmniCacheProxyError> {
    let open = tokio::task::spawn_blocking(spool.prepare(length));
    timeout(STAGE_TIMEOUT, open)
        .await
        .map_err(|_| OmniCacheProxyError::TaskTimeout("open PyPI spool"))?
        .map_err(|_| OmniCacheProxyError::WorkerStopped("open PyPI spool"))?
}

pub(super) fn response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: Body,
    label: &'static str,
) -> Response {
    headers.insert("x-ocp-cache", HeaderValue::from_static(label));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

struct Origin {
    body: DownloadBody,
    length: Option<u64>,
    expected: Option<String>,
    hash: Sha256,
    received: u64,
    tail: Bytes,
    done: bool,
}

impl Origin {
    fn failed(&self, error: OmniCacheProxyError) -> OmniCacheProxyError {
        self.body
            .metrics
            .integrity_failures
            .fetch_add(1, Ordering::Relaxed);
        error
    }

    async fn next(mut self) -> Result<Option<(Bytes, Self)>, OmniCacheProxyError> {
        if self.done {
            return Ok(None);
        }
        while let Some(frame) = self.body.frame().await {
            let Ok(mut data) = frame.map_err(|e| self.failed(e))?.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let len = data.len() as u64;
            self.received += len;
            if let Some(expected) = self.length
                && self.received > expected
            {
                return Err(self.failed(OmniCacheProxyError::LengthMismatch {
                    resource: "PyPI download",
                    expected,
                    actual: self.received,
                }));
            }
            if self.expected.is_some() {
                self.hash.update(&data);
                // A Content-Length client can declare success without polling
                // EOF. Never give it the final byte until both checks pass.
                if self.length.is_none_or(|n| self.received == n) {
                    let tail = data.split_off(data.len() - 1);
                    if !self.tail.is_empty() {
                        let mut joined = BytesMut::with_capacity(data.len() + 1);
                        joined.extend_from_slice(&self.tail);
                        joined.extend_from_slice(&data);
                        data = joined.freeze();
                    }
                    self.tail = tail;
                }
            }
            if !data.is_empty() {
                return Ok(Some((data, self)));
            }
        }
        if let Some(expected) = self.length
            && self.received != expected
        {
            return Err(self.failed(OmniCacheProxyError::LengthMismatch {
                resource: "PyPI download",
                expected,
                actual: self.received,
            }));
        }
        if let Some(expected) = &self.expected {
            if !expected.eq_ignore_ascii_case(&hex::encode(self.hash.finalize_reset())) {
                return Err(self.failed(OmniCacheProxyError::Integrity("PyPI SHA-256")));
            }
            self.body
                .metrics
                .origin_full_fetches
                .fetch_add(1, Ordering::Relaxed);
        }
        self.done = true;
        Ok((!self.tail.is_empty()).then(|| (std::mem::take(&mut self.tail), self)))
    }
}

pub(super) fn verified(
    upstream: UpstreamResponse<'_>,
    expected: Option<String>,
) -> impl Stream<Item = Result<Bytes, OmniCacheProxyError>> + Send + 'static + use<> {
    let origin = Origin {
        length: upstream.content_length(),
        body: upstream.into_download(),
        expected,
        hash: Sha256::new(),
        received: 0,
        tail: Bytes::new(),
        done: false,
    };
    stream::try_unfold(origin, Origin::next)
}

// The exact target (including query) is only used in memory. Never log it
// or add it to the persistent content-addressed key.
type Identity = (CacheKey, String);
type Join = oneshot::Sender<Response>;
type Registry = Arc<Mutex<HashMap<Identity, mpsc::Sender<Join>>>>;

#[derive(Default)]
pub(super) struct Downloads(Registry);

pub(super) enum Claim {
    Lead(Leader),
    Joined(Response),
    Bypass,
}

pub(super) struct Leader {
    registry: Registry,
    id: Identity,
    joins: mpsc::Receiver<Join>,
}

impl Drop for Leader {
    fn drop(&mut self) {
        self.registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl Downloads {
    pub(super) async fn claim(&self, key: &CacheKey, target: &str) -> Claim {
        let id = (key.clone(), target.to_owned());
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(active) = map.get(&id) {
                if active.try_send(tx).is_err() {
                    return Claim::Bypass;
                }
            } else {
                if map.len() >= MAX_DOWNLOADS {
                    return Claim::Bypass;
                }
                let (tx, joins) = mpsc::channel(MAX_READERS);
                map.insert(id.clone(), tx);
                return Claim::Lead(Leader {
                    registry: self.0.clone(),
                    id,
                    joins,
                });
            }
        }
        // The owner may discover a private response, fail, or be cancelled
        // before sending headers. In that case each waiter fetches on its own.
        rx.await.map_or(Claim::Bypass, Claim::Joined)
    }
}

pub(super) struct Publication {
    pub cache: Arc<SharedCache>,
    pub expected_sha256: String,
    pub key: CacheKey,
    pub validator: ValidatorSummary,
    pub ttl: i64,
    pub content_type: &'static str,
    pub config_revision: u64,
}

impl Publication {
    async fn publish(self, writer: SpoolWriter) {
        let Ok(Ok(staged)) = tokio::task::spawn_blocking(move || writer.finish()).await else {
            tracing::debug!("PyPI staging finish failed");
            return;
        };
        let meta = ObjectEnvelopeMeta {
            status_code: 200,
            headers: vec![("content-type".into(), self.content_type.into())],
            sha256_hex: self.expected_sha256,
            content_length: staged.size(),
            config_revision: self.config_revision,
        };
        if !matches!(
            self.cache
                .fill_staged(&self.key, &meta, &staged, self.validator, self.ttl)
                .await,
            FillOutcome::Published(_)
        ) {
            tracing::debug!("PyPI download completed without cache publication");
        }
    }
}

struct Packet {
    offset: u64,
    bytes: Bytes,
}

struct Reader {
    replay: Option<tokio::fs::File>,
    file: Arc<SpoolFile>,
    live: mpsc::Receiver<Packet>,
    completion: watch::Receiver<Option<u64>>,
    pending: Option<Packet>,
    offset: u64,
}

impl Reader {
    async fn next(mut self) -> Result<Option<(Bytes, Self)>, OmniCacheProxyError> {
        loop {
            if self.pending.is_none() {
                self.pending = self.live.recv().await;
            }
            let end = match &self.pending {
                Some(packet) => packet.offset,
                None => self
                    .completion
                    .borrow()
                    .ok_or(OmniCacheProxyError::ReadCancelled)?,
            };
            if self.offset < end {
                let replay = match &mut self.replay {
                    Some(file) => file,
                    None => {
                        let mut file = tokio::fs::File::open(self.file.path())
                            .await
                            .map_err(|e| OmniCacheProxyError::io("open PyPI replay", e))?;
                        file.seek(io::SeekFrom::Start(self.offset))
                            .await
                            .map_err(|e| OmniCacheProxyError::io("seek PyPI replay", e))?;
                        self.replay.insert(file)
                    }
                };
                let mut bytes = vec![0; (end - self.offset).min(CHUNK as u64) as usize];
                replay
                    .read_exact(&mut bytes)
                    .await
                    .map_err(|e| OmniCacheProxyError::io("read PyPI replay", e))?;
                self.offset += bytes.len() as u64;
                return Ok(Some((bytes.into(), self)));
            }
            let Some(packet) = self.pending.take() else {
                return Ok(None);
            };
            if !packet.bytes.is_empty() {
                self.replay = None;
                self.offset += packet.bytes.len() as u64;
                return Ok(Some((packet.bytes, self)));
            }
        }
    }
}

// Let the origin and live readers keep moving during short disk stalls.
// Only a reader replaying a gap needs a confirmed on-disk prefix.
struct Staging {
    queue: mpsc::Sender<Bytes>,
    written: watch::Receiver<u64>,
    worker: tokio::task::JoinHandle<Result<SpoolWriter, OmniCacheProxyError>>,
}

impl Staging {
    fn new(mut writer: SpoolWriter) -> Self {
        let (queue, mut rx) = mpsc::channel::<Bytes>(STAGE_QUEUE);
        let (progress, written) = watch::channel(0);
        let worker = tokio::spawn(async move {
            let mut offset = 0;
            let mut batch = Vec::new();
            while rx.recv_many(&mut batch, STAGE_QUEUE).await != 0 {
                let write = tokio::task::spawn_blocking(move || {
                    for bytes in batch.drain(..) {
                        writer.write_chunk(&bytes)?;
                        offset += bytes.len() as u64;
                    }
                    Ok::<_, OmniCacheProxyError>((writer, batch, offset))
                });
                (writer, batch, offset) = write
                    .await
                    .map_err(|_| OmniCacheProxyError::WorkerStopped("write PyPI spool"))??;
                progress
                    .send(offset)
                    .map_err(|_| OmniCacheProxyError::ReadCancelled)?;
            }
            Ok(writer)
        });
        Self {
            queue,
            written,
            worker,
        }
    }

    async fn catch_up(&mut self, end: u64) -> bool {
        matches!(
            timeout(STAGE_TIMEOUT, self.written.wait_for(|&n| n >= end)).await,
            Ok(Ok(_))
        )
    }

    async fn finish(self) -> Result<SpoolWriter, OmniCacheProxyError> {
        drop(self.queue);
        // Keep the progress receiver alive until the last queued write.
        let result = self
            .worker
            .await
            .map_err(|_| OmniCacheProxyError::WorkerStopped("finish PyPI spool"))?;
        drop(self.written);
        result
    }
}

struct Transfer {
    file: Arc<SpoolFile>,
    headers: HeaderMap,
    completion: watch::Sender<Option<u64>>,
    readers: Vec<mpsc::Sender<Packet>>,
    offset: u64,
}

impl Transfer {
    fn new(headers: HeaderMap, writer: &SpoolWriter) -> Self {
        Self {
            file: writer.reader(),
            headers,
            completion: watch::channel(None).0,
            readers: Vec::new(),
            offset: 0,
        }
    }

    fn finish(&mut self) {
        // Closing queues without setting this marker signals a failed body.
        self.completion.send_replace(Some(self.offset));
        self.readers.clear();
    }

    fn subscribe(&mut self, label: &'static str) -> Response {
        let (tx, live) = mpsc::channel(4);
        if self.completion.borrow().is_none() {
            self.readers.push(tx);
        }
        let reader = Reader {
            replay: None,
            live,
            completion: self.completion.subscribe(),
            file: self.file.clone(),
            // Immediately replay the staged prefix even if the origin stalls.
            pending: Some(Packet {
                offset: self.offset,
                bytes: Bytes::new(),
            }),
            offset: 0,
        };
        response(
            StatusCode::OK,
            self.headers.clone(),
            Body::from_stream(stream::try_unfold(reader, Reader::next)),
            label,
        )
    }

    fn join(&mut self, request: Join) {
        self.readers.retain(|tx| !tx.is_closed());
        if self.completion.receiver_count() < MAX_READERS && !request.is_closed() {
            let _ = request.send(self.subscribe("coalesced"));
        }
    }

    async fn send(&mut self, bytes: Bytes, staging: &mut Option<Staging>) {
        let offset = self.offset;
        self.offset += bytes.len() as u64;
        let mut behind = Vec::new();
        self.readers.retain(|tx| {
            match tx.try_send(Packet {
                offset,
                bytes: bytes.clone(),
            }) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    behind.push((tx.clone(), packet));
                    true
                }
            }
        });
        if let Some(stage) = staging {
            let queued = matches!(
                timeout(STAGE_TIMEOUT, stage.queue.send(bytes)).await,
                Ok(Ok(()))
            );
            // Never skip a packet for a slow reader until it is safe to
            // replay. On failure, forward it directly to that reader.
            if !queued || (!behind.is_empty() && !stage.catch_up(self.offset).await) {
                tracing::debug!(
                    offset = self.offset,
                    "PyPI staging stopped, forwarding only"
                );
                *staging = None;
            }
        }
        // Normally a gap is recovered from the file on the next packet or
        // at EOF. After a staging failure, fall back to bounded backpressure.
        if staging.is_none() {
            // Once replay is unavailable, a stalled second reader cannot
            // hold every other download open indefinitely.
            let deadline = Instant::now() + READER_TIMEOUT;
            for (tx, packet) in behind {
                if self.readers.len() == 1 {
                    let _ = tx.send(packet).await;
                } else if tokio::time::timeout_at(deadline, tx.send(packet))
                    .await
                    .is_err()
                {
                    self.readers.retain(|reader| !reader.same_channel(&tx));
                }
            }
        }
    }
}

impl Leader {
    pub(super) fn start(
        self,
        headers: HeaderMap,
        stream: impl Stream<Item = Result<Bytes, OmniCacheProxyError>> + Send + 'static,
        writer: SpoolWriter,
        publication: Publication,
    ) -> Response {
        let mut transfer = Transfer::new(headers, &writer);
        let response = transfer.subscribe("origin-stream");
        tokio::spawn(async move {
            let mut stream = std::pin::pin!(stream);
            let mut leader = Some(self);
            let mut staging = Some(Staging::new(writer));
            let mut deadline = None;
            loop {
                tokio::select! {
                    Some(request) = async { leader.as_mut().unwrap().joins.recv().await }, if leader.is_some() => {
                        if let Some(stage) = &mut staging
                            && stage.catch_up(transfer.offset).await
                        {
                            transfer.join(request);
                            deadline = None;
                        }
                    }
                    _ = transfer.completion.closed(), if deadline.is_none() => {
                        if staging.is_none() {return}
                        deadline = Some(Instant::now() + RECONNECT);
                    }
                    _ = async { sleep_until(deadline.unwrap()).await }, if deadline.is_some() => return,
                    next = stream.next() => {
                        let Some(result) = next else {break};
                        let Ok(mut data) = result else {return};
                        while !data.is_empty() {
                            let bytes = data.split_to(data.len().min(CHUNK));
                            transfer.send(bytes,&mut staging).await;
                            if staging.is_none() {
                                leader = None;
                                if transfer.readers.is_empty() {return}
                            }
                        }
                    }
                }
            }
            transfer.finish();
            if let (Some(mut leader), Some(stage)) = (leader, staging) {
                // Readers have already received EOF. Finish the spool before
                // allowing any late arrivals to replay the complete file.
                let Ok(Ok(writer)) = timeout(Duration::from_secs(5), stage.finish()).await else {
                    tracing::debug!("PyPI staging did not complete");
                    return;
                };
                let mut publish = std::pin::pin!(publication.publish(writer));
                loop {
                    tokio::select! {
                        _ = &mut publish => break,
                        Some(request) = leader.joins.recv() => transfer.join(request),
                    }
                }
                // A join can race the final CAS. Serve requests already
                // admitted before retiring this flight.
                leader.joins.close();
                while let Ok(request) = leader.joins.try_recv() {
                    transfer.join(request);
                }
            }
        });
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::backend::InMemoryObjectStore;
    use crate::cache::clock::MockClock;
    use crate::cache::engine::SharedCacheConfig;

    #[tokio::test]
    async fn publication_checks_staged_bytes_against_the_index_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let spool = SpoolManager::new(tmp.path().to_owned(), 1024, 1024).unwrap();
        let store = InMemoryObjectStore::new();
        let cache = SharedCache::new(
            SharedCacheConfig {
                storage_epoch: 1,
                shard_count: 1,
                max_entries_per_shard: 8,
                max_bytes_per_shard: 4096,
                max_single_object_bytes: 1024,
                ticket_lease_secs: 60,
                clock_skew_margin_secs: 0,
            },
            store.clone(),
            MockClock::new(100),
        );
        let expected_sha256 = hex::encode(Sha256::digest(b"index-approved"));
        let publication = Publication {
            cache: Arc::new(cache),
            key: CacheKey {
                contract_version: 1,
                ecosystem: "pypi".into(),
                route_id: "default".into(),
                surface: "distribution".into(),
                share_scope: "public".into(),
                resource_id: format!("demo.whl/sha256:{expected_sha256}"),
                representation: "raw".into(),
            },
            expected_sha256,
            validator: ValidatorSummary::default(),
            ttl: 60,
            content_type: "application/octet-stream",
            config_revision: 1,
        };
        let mut writer = spool.begin(None).unwrap();
        writer.write_chunk(b"changed-bytes!").unwrap();
        publication.publish(writer).await;
        assert_eq!(store.physical_object_count("").await, 0);
        assert_eq!(spool.in_flight_bytes(), 0);
    }

    #[test]
    fn live_delivery_continues_when_the_disk_worker_is_busy() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let spool = SpoolManager::new(tmp.path().to_owned(), 32, 32).unwrap();
            let writer = spool.begin(None).unwrap();
            let mut transfer = Transfer::new(HeaderMap::new(), &writer);
            let mut staging = Some(Staging::new(writer));
            let mut body = transfer.subscribe("live").into_body();
            // Occupy the only blocking thread until the client gets all
            // four frames. A synchronous wait for each write would deadlock.
            let (release, wait) = oneshot::channel();
            let busy = tokio::task::spawn_blocking(move || wait.blocking_recv());
            timeout(Duration::from_millis(500), async {
                for byte in 0..4 {
                    transfer.send(Bytes::from(vec![byte]), &mut staging).await;
                    let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
                    assert_eq!(frame.as_ref(), &[byte]);
                }
            })
            .await
            .unwrap();
            assert_eq!(spool.in_flight_bytes(), 0);
            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
            let writer = staging.unwrap().finish().await.unwrap();
            assert_eq!(writer.finish().unwrap().size(), 4);
        });
    }

    #[tokio::test]
    async fn a_slow_reader_replays_gaps_and_keeps_its_budget_until_eof() {
        let tmp = tempfile::tempdir().unwrap();
        let limit = (CHUNK * 12) as u64;
        let spool = SpoolManager::new(tmp.path().to_owned(), limit, limit).unwrap();
        let writer = spool.begin(None).unwrap();
        let mut transfer = Transfer::new(HeaderMap::new(), &writer);
        let mut staging = Some(Staging::new(writer));
        let slow = transfer.subscribe("slow").into_body();
        let mut fast = transfer.subscribe("fast").into_body();
        // Deliberately never poll the first reader while filling beyond
        // the live queue's capacity. The fast reader still gets every frame.
        for n in 0..12 {
            let data = Bytes::from(vec![n; CHUNK]);
            transfer.send(data.clone(), &mut staging).await;
            assert_eq!(
                fast.frame().await.unwrap().unwrap().into_data().unwrap(),
                data
            );
        }
        transfer.finish();
        drop(fast);
        drop(transfer);
        drop(staging.unwrap().finish().await.unwrap());
        assert_eq!(spool.in_flight_bytes(), limit);
        let bytes = slow.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len() as u64, limit);
        for (n, chunk) in bytes.chunks(CHUNK).enumerate() {
            assert!(chunk.iter().all(|byte| *byte == n as u8));
        }
        assert_eq!(spool.in_flight_bytes(), 0);
    }

    #[tokio::test]
    async fn exhausted_quota_preserves_the_prefix_and_forwards_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let spool = SpoolManager::new(tmp.path().to_owned(), 32, 5).unwrap();
        assert!(matches!(
            begin(&spool, Some(33)).await,
            Err(OmniCacheProxyError::ObjectTooLarge { limit: 32 })
        ));
        let writer = spool.begin(None).unwrap();
        let mut transfer = Transfer::new(HeaderMap::new(), &writer);
        let mut staging = Some(Staging::new(writer));
        let first = transfer.subscribe("first");
        transfer
            .send(Bytes::from_static(b"hello"), &mut staging)
            .await;
        assert!(staging.as_mut().unwrap().catch_up(transfer.offset).await);
        let second = transfer.subscribe("second");
        transfer
            .send(Bytes::from_static(b" world"), &mut staging)
            .await;
        assert!(!staging.as_mut().unwrap().catch_up(transfer.offset).await);
        transfer.send(Bytes::from_static(b"!"), &mut staging).await;
        assert!(staging.is_none());
        transfer.finish();
        drop(transfer);
        for resp in [first, second] {
            assert_eq!(
                resp.into_body().collect().await.unwrap().to_bytes(),
                "hello world!"
            );
        }
        assert_eq!(spool.in_flight_bytes(), 0);
    }
}
