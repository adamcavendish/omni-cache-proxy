use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use aioduct::{Response, TokioClient};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, ReadBuf};
use url::Url;

use crate::cache::spool::StagedObject;
use crate::config::secrets::StorageCredentials;
use crate::transport::build_upstream_client;
use crate::{HttpPhase, OmniCacheProxyError};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub credentials: StorageCredentials,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct S3PutResult {
    pub status: StatusCode,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct S3HeadResult {
    pub status: StatusCode,
    pub etag: Option<String>,
    pub content_length: Option<u64>,
}

/// Minimal SigV4 S3 client running strictly over `aioduct::TokioClient` (path-style addressing).
///
/// Preserves exact `Host`, canonical URI, query string, `x-amz-content-sha256`, and `x-amz-date`
/// without letting aioduct inject default headers or alter encodings.
#[derive(Clone)]
pub struct S3Client {
    client: TokioClient,
    endpoint: Url,
    region: String,
    bucket: String,
    credentials: StorageCredentials,
}

const CHUNK: usize = 64 * 1024;

// aioduct derives Content-Length from the body size hint. RustFS requires
// the exact length, including the envelope header, even for a streamed PUT.
struct StagedBody {
    prefix: Option<Bytes>,
    file: tokio::fs::File,
    buffer: Vec<u8>,
    remaining: u64,
}

impl Body for StagedBody {
    type Data = Bytes;
    type Error = aioduct::Error;

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let bytes = if let Some(header) = this.prefix.take() {
            header
        } else {
            if this.remaining == 0 {
                return Poll::Ready(None);
            }
            this.buffer
                .resize(this.remaining.min(CHUNK as u64) as usize, 0);
            let mut buf = ReadBuf::new(&mut this.buffer);
            ready!(Pin::new(&mut this.file).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Some(Err(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )
                .into())));
            }
            this.buffer.truncate(n);
            Bytes::from(std::mem::take(&mut this.buffer))
        };
        this.remaining -= bytes.len() as u64;
        Poll::Ready(Some(Ok(Frame::data(bytes))))
    }
}

enum Payload {
    Buffered(Bytes),
    Streaming {
        hash: String,
        body: aioduct::body::RequestBodySend,
    },
}

impl From<Bytes> for Payload {
    fn from(value: Bytes) -> Self {
        Self::Buffered(value)
    }
}

impl S3Client {
    pub fn new(cfg: S3Config) -> Result<Self, OmniCacheProxyError> {
        let endpoint =
            Url::parse(&cfg.endpoint).map_err(|_| OmniCacheProxyError::InvalidEndpoint)?;
        if endpoint.host_str().is_none_or(|h| h.is_empty()) {
            return Err(OmniCacheProxyError::InvalidEndpoint);
        }
        // S3 storage endpoints frequently run on private/loopback networks inside the cluster.
        let client = build_upstream_client(true, cfg.connect_timeout, cfg.read_timeout)?;
        Ok(Self {
            client,
            endpoint,
            region: cfg.region,
            bucket: cfg.bucket,
            credentials: cfg.credentials,
        })
    }

    pub async fn ensure_bucket(&self) -> Result<StatusCode, OmniCacheProxyError> {
        let resp = self
            .send_signed(Method::PUT, "", &[], HeaderMap::new(), Bytes::new())
            .await?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::CONFLICT {
            Ok(status)
        } else {
            Err(OmniCacheProxyError::StorageStatus {
                operation: "create bucket",
                status,
            })
        }
    }

    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        if_none_match: Option<&str>,
        if_match: Option<&str>,
    ) -> Result<S3PutResult, OmniCacheProxyError> {
        self.put_payload(key, body.into(), if_none_match, if_match)
            .await
    }

    /// Sign the exact existing object envelope, then rewind the same file
    /// and stream a single conditional PUT with a known Content-Length.
    pub(crate) async fn put_staged(
        &self,
        key: &str,
        prefix: Bytes,
        staged: &StagedObject,
    ) -> Result<S3PutResult, OmniCacheProxyError> {
        let io_error = |e: std::io::Error| OmniCacheProxyError::io("prepare staged upload", e);
        let mut file = tokio::fs::File::open(staged.path())
            .await
            .map_err(io_error)?;
        let mut hash = Sha256::new();
        hash.update(&prefix);
        let mut buf = vec![0; CHUNK];
        let mut size = 0;
        loop {
            let n = file.read(&mut buf).await.map_err(io_error)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            hash.update(&buf[..n]);
        }
        if size != staged.size() {
            return Err(OmniCacheProxyError::Integrity("staged file length"));
        }
        file.rewind().await.map_err(io_error)?;
        let body = StagedBody {
            remaining: size + prefix.len() as u64,
            prefix: Some(prefix),
            file,
            buffer: Vec::new(),
        };
        let payload = Payload::Streaming {
            hash: hex::encode(hash.finalize()),
            body: body.boxed_unsync(),
        };
        self.put_payload(key, payload, Some("*"), None).await
    }

    async fn put_payload(
        &self,
        key: &str,
        body: Payload,
        if_none_match: Option<&str>,
        if_match: Option<&str>,
    ) -> Result<S3PutResult, OmniCacheProxyError> {
        let mut headers = HeaderMap::new();
        if let Some(val) = if_none_match {
            headers.insert(
                HeaderName::from_static("if-none-match"),
                HeaderValue::from_str(val).map_err(|_| OmniCacheProxyError::StorageHeader)?,
            );
        }
        if let Some(val) = if_match {
            headers.insert(
                HeaderName::from_static("if-match"),
                HeaderValue::from_str(val).map_err(|_| OmniCacheProxyError::StorageHeader)?,
            );
        }
        let resp = self
            .send_signed(Method::PUT, key, &[], headers, body)
            .await?;
        let status = resp.status();
        let etag = extract_header_str(resp.headers(), "etag");
        if status.is_success() {
            resp.bytes().await.map_err(|e| {
                OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout())
                    .context("S3 PUT")
                    .uncertain()
            })?;
        }
        Ok(S3PutResult { status, etag })
    }

    pub async fn get_object_raw(
        &self,
        key: &str,
        range: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<Response, OmniCacheProxyError> {
        let mut headers = HeaderMap::new();
        if let Some(r) = range {
            headers.insert(
                HeaderName::from_static("range"),
                HeaderValue::from_str(r).map_err(|_| OmniCacheProxyError::StorageHeader)?,
            );
        }
        if let Some(val) = if_none_match {
            headers.insert(
                HeaderName::from_static("if-none-match"),
                HeaderValue::from_str(val).map_err(|_| OmniCacheProxyError::StorageHeader)?,
            );
        }
        self.send_signed(Method::GET, key, &[], headers, Bytes::new())
            .await
    }

    pub async fn head_object(&self, key: &str) -> Result<S3HeadResult, OmniCacheProxyError> {
        let resp = self
            .send_signed(Method::HEAD, key, &[], HeaderMap::new(), Bytes::new())
            .await?;
        let status = resp.status();
        let etag = extract_header_str(resp.headers(), "etag");
        let content_length = extract_header_str(resp.headers(), "content-length")
            .and_then(|s| s.parse::<u64>().ok());
        Ok(S3HeadResult {
            status,
            etag,
            content_length,
        })
    }

    pub async fn delete_object(&self, key: &str) -> Result<StatusCode, OmniCacheProxyError> {
        let resp = self
            .send_signed(Method::DELETE, key, &[], HeaderMap::new(), Bytes::new())
            .await?;
        let status = resp.status();
        let _ = resp.bytes().await.map_err(|e| {
            OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout()).context("S3")
        })?;
        Ok(status)
    }

    pub async fn list_objects_v2(
        &self,
        prefix: &str,
    ) -> Result<(StatusCode, Bytes), OmniCacheProxyError> {
        let query = vec![("list-type", "2"), ("prefix", prefix)];
        let resp = self
            .send_signed(Method::GET, "", &query, HeaderMap::new(), Bytes::new())
            .await?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| {
            OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout()).context("S3")
        })?;
        Ok((status, body))
    }

    async fn send_signed(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        extra_headers: HeaderMap,
        body: impl Into<Payload>,
    ) -> Result<Response, OmniCacheProxyError> {
        let now = OffsetDateTime::now_utc();
        let amz_date = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year(),
            now.month() as u8,
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let date_stamp = &amz_date[..8];

        let canonical_uri = build_canonical_uri(&self.bucket, key);
        let canonical_query = build_canonical_query(query);
        let host_header = build_host_header(&self.endpoint);
        let body = body.into();
        let payload_hash = match &body {
            Payload::Buffered(bytes) => sha256_hex(bytes),
            Payload::Streaming { hash, .. } => hash.clone(),
        };

        let mut signed_map: BTreeMap<String, String> = BTreeMap::new();
        signed_map.insert("host".to_owned(), host_header.clone());
        signed_map.insert("x-amz-content-sha256".to_owned(), payload_hash.clone());
        signed_map.insert("x-amz-date".to_owned(), amz_date.clone());

        for (name, val) in &extra_headers {
            if let Ok(v) = val.to_str() {
                signed_map.insert(name.as_str().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let mut canonical_headers = String::new();
        let mut signed_header_names = Vec::with_capacity(signed_map.len());
        for (k, v) in &signed_map {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v);
            canonical_headers.push('\n');
            signed_header_names.push(k.as_str());
        }
        let signed_headers_str = signed_header_names.join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers_str,
            payload_hash
        );

        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_signing_key(
            self.credentials.secret_access_key.expose(),
            date_stamp,
            &self.region,
            "s3",
        );
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={signature}",
            self.credentials.access_key_id.expose()
        );

        let mut url_str = format!(
            "{}://{}{}",
            self.endpoint.scheme(),
            host_header,
            canonical_uri
        );
        if !canonical_query.is_empty() {
            url_str.push('?');
            url_str.push_str(&canonical_query);
        }

        let writing = method == Method::PUT;
        let mut req = self
            .client
            .request(method, &url_str)
            .map_err(|_| OmniCacheProxyError::http(false, HttpPhase::Build, false).context("S3"))?
            .header(
                HeaderName::from_static("x-amz-content-sha256"),
                HeaderValue::from_str(&payload_hash)
                    .map_err(|_| OmniCacheProxyError::StorageHeader)?,
            )
            .header(
                HeaderName::from_static("x-amz-date"),
                HeaderValue::from_str(&amz_date).map_err(|_| OmniCacheProxyError::StorageHeader)?,
            )
            .header(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&authorization)
                    .map_err(|_| OmniCacheProxyError::StorageHeader)?,
            );

        for (name, val) in extra_headers {
            if let Some(name) = name {
                req = req.header(name, val);
            }
        }
        req = match body {
            Payload::Buffered(bytes) if bytes.is_empty() => req,
            Payload::Buffered(bytes) => req.body(bytes),
            Payload::Streaming { body, .. } => req.body_stream(body),
        };

        req.send().await.map_err(|e| {
            let err =
                OmniCacheProxyError::http(false, HttpPhase::Request, e.is_timeout()).context("S3");
            if writing { err.uncertain() } else { err }
        })
    }
}

fn build_host_header(endpoint: &Url) -> String {
    let host = endpoint.host_str().unwrap_or_default();
    match endpoint.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

fn build_canonical_uri(bucket: &str, key: &str) -> String {
    let mut uri = String::from("/");
    uri.push_str(&aws_uri_encode(bucket, true));
    if !key.is_empty() {
        uri.push('/');
        let trimmed = key.trim_start_matches('/');
        uri.push_str(&aws_uri_encode(trimmed, false));
    }
    uri
}

fn build_canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn derive_signing_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn extract_header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uri_preserves_slashes_in_object_key_and_encodes_spaces() {
        assert_eq!(
            build_canonical_uri("omni-cache", "shards/000/index.json"),
            "/omni-cache/shards/000/index.json"
        );
        assert_eq!(
            build_canonical_uri("omni-cache", "dir/file name+1.crate"),
            "/omni-cache/dir/file%20name%2B1.crate"
        );
    }

    #[test]
    fn canonical_query_sorts_by_encoded_key() {
        assert_eq!(
            build_canonical_query(&[("prefix", "shards/"), ("list-type", "2")]),
            "list-type=2&prefix=shards%2F"
        );
    }
}
