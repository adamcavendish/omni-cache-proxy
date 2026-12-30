//! Select an egress path only after the adapter approved this hop.
//! A proxy is a trusted first hop, never an extension of the origin allowlist.
use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::response::ResponseBodySend;
use aioduct::runtime::Resolve;
use aioduct::{ProxyConfig, TokioClient};
use bytes::Bytes;
use http::{HeaderMap, Method, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;

use super::{ApprovedTarget, build_client, ssrf::SsrfGuardedResolver};
use crate::config::{Config, ProxyRules, secrets::load_secret_env_or_file};
use crate::metrics::{ProxyMetrics, TransferCounters};
use crate::{HttpPhase, OmniCacheProxyError};

fn record_failure(metrics: &TransferCounters, timeout: bool) {
    metrics.outbound_proxy_errors.fetch_add(1, Relaxed);
    if timeout {
        metrics.outbound_proxy_timeouts.fetch_add(1, Relaxed);
    }
}

// Ordinary handlers borrow the counters. Only a detached download keeps them
// after returning its response, and it counts origin bytes as frames arrive.
pub(crate) struct MeteredBody<M> {
    inner: ResponseBodySend,
    pub(crate) metrics: M,
    proxied: bool,
    count_origin_bytes: bool,
}

pub(crate) type DownloadBody = MeteredBody<Arc<TransferCounters>>;

impl<M: Borrow<TransferCounters> + Unpin> Body for MeteredBody<M> {
    type Data = Bytes;
    type Error = OmniCacheProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        let metrics = self.metrics.borrow();
        frame.map(|frame| {
            frame.map(|result| {
                let frame = result.map_err(|e| {
                    if self.proxied {
                        record_failure(metrics, e.is_timeout());
                    }
                    OmniCacheProxyError::http(self.proxied, HttpPhase::Body, e.is_timeout())
                })?;
                if let Some(chunk) = frame.data_ref() {
                    let count = chunk.len() as u64;
                    if self.proxied {
                        metrics.outbound_proxy_body_bytes.fetch_add(count, Relaxed);
                    }
                    if self.count_origin_bytes {
                        metrics.origin_body_bytes.fetch_add(count, Relaxed);
                    }
                }
                Ok(frame)
            })
        })
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

/// Count actual data frames on both buffered and streaming reads. A declared
/// Content-Length can be missing, incorrect or refer to a HEAD representation.
pub struct UpstreamResponse<'a> {
    response: aioduct::Response,
    metrics: &'a ProxyMetrics,
    proxied: bool,
}

impl std::ops::Deref for UpstreamResponse<'_> {
    type Target = aioduct::Response;
    fn deref(&self) -> &Self::Target {
        &self.response
    }
}

impl MeteredBody<&TransferCounters> {
    pub(crate) async fn bytes(self) -> Result<Bytes, OmniCacheProxyError> {
        Ok(self.collect().await?.to_bytes())
    }
}

impl<'a> UpstreamResponse<'a> {
    pub(crate) fn into_parts(self) -> (HeaderMap, MeteredBody<&'a TransferCounters>) {
        let (parts, inner) = self.response.into_http_response().into_parts();
        let body = MeteredBody {
            inner,
            metrics: self.metrics.transfer.as_ref(),
            proxied: self.proxied,
            count_origin_bytes: false,
        };
        (parts.headers, body)
    }

    pub(crate) fn into_body(self) -> MeteredBody<&'a TransferCounters> {
        self.into_parts().1
    }

    pub(crate) fn into_download(self) -> DownloadBody {
        MeteredBody {
            inner: self.response.into_http_response().into_body(),
            metrics: self.metrics.transfer.clone(),
            proxied: self.proxied,
            count_origin_bytes: true,
        }
    }

    pub(crate) async fn bytes(self) -> Result<Bytes, OmniCacheProxyError> {
        if !self.proxied {
            return self
                .response
                .bytes()
                .await
                .map_err(|e| OmniCacheProxyError::http(false, HttpPhase::Body, e.is_timeout()));
        }
        self.into_body().bytes().await
    }
}

// aioduct resolves the proxy separately from the forced final destination.
// Restrict this resolver to the configured endpoint, including its port.
#[derive(Clone)]
pub(super) struct ProxyResolver {
    host: String,
    port: u16,
}

impl Resolve for ProxyResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        let addresses = self.resolve_all(host, port);
        Box::pin(async move {
            addresses
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
        })
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        if port != self.port
            || !host
                .trim_matches(['[', ']'])
                .eq_ignore_ascii_case(&self.host)
        {
            return Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unexpected proxy endpoint",
                ))
            });
        }
        SsrfGuardedResolver::allow_private().resolve_all(&self.host, port)
    }
}

pub(super) struct Proxy {
    pub config: ProxyConfig,
    pub resolver: ProxyResolver,
}

#[derive(Clone, Copy)]
pub(crate) enum ReadTimeout {
    Short,
    Medium,
    Long,
}

struct ClientPair {
    public: TokioClient,
    private: TokioClient,
}

type Pool = BTreeMap<String, ClientPair>;

/// Rules and all timeout pools have exactly the lifetime of the replica.
pub(crate) struct Outbound {
    rules: ProxyRules,
    short: Pool,
    medium: Pool,
    long: Pool,
}

impl Outbound {
    pub(crate) fn load(cfg: &Config) -> Result<Self, OmniCacheProxyError> {
        Self::with_timeouts(cfg, [30, 60, 120])
    }

    fn with_timeouts(
        cfg: &Config,
        [short, medium, long]: [u64; 3],
    ) -> Result<Self, OmniCacheProxyError> {
        let rules = cfg.transport.rules(&cfg.proxies)?;
        let mut proxies = BTreeMap::new();
        for (name, definition) in &cfg.proxies {
            let url = definition.endpoint(name)?;
            let mut config = match url.scheme() {
                "https" => ProxyConfig::https(url.as_str()),
                _ => ProxyConfig::http(url.as_str()),
            }
            .map_err(|_| {
                OmniCacheProxyError::config(
                    format!("proxies.{name}.url"),
                    "is not a valid proxy endpoint",
                )
            })?;
            if let Some(env) = &definition.basic_auth_env {
                let secret = load_secret_env_or_file(env)?.ok_or_else(|| {
                    OmniCacheProxyError::config(format!("proxies.{name}"), "requires credentials")
                })?;
                let (user, password) = secret
                    .expose()
                    .split_once(':')
                    .filter(|(u, p)| {
                        !u.is_empty()
                            && !p.is_empty()
                            && !secret.expose().chars().any(char::is_control)
                    })
                    .ok_or_else(|| {
                        OmniCacheProxyError::config(
                            format!("proxies.{name}"),
                            "requires user:password credentials",
                        )
                    })?;
                config = config.basic_auth(user, password);
            }
            let resolver = ProxyResolver {
                host: url
                    .host_str()
                    .expect("validated endpoint")
                    .trim_matches(['[', ']'])
                    .to_owned(),
                port: url.port_or_known_default().expect("HTTP(S) endpoint"),
            };
            proxies.insert(name.clone(), Proxy { config, resolver });
        }
        Ok(Self {
            rules,
            short: build_pool(&proxies, short)?,
            medium: build_pool(&proxies, medium)?,
            long: build_pool(&proxies, long)?,
        })
    }

    pub(crate) fn route<'a>(
        &'a self,
        timeout: ReadTimeout,
        choice: Option<&'a str>,
        private: bool,
        metrics: &'a ProxyMetrics,
    ) -> RouteClient<'a> {
        let clients = match timeout {
            ReadTimeout::Short => &self.short,
            ReadTimeout::Medium => &self.medium,
            ReadTimeout::Long => &self.long,
        };
        RouteClient {
            rules: &self.rules,
            clients,
            metrics,
            choice,
            private,
        }
    }
}

fn build_pool(
    proxies: &BTreeMap<String, Proxy>,
    read_secs: u64,
) -> Result<Pool, OmniCacheProxyError> {
    let mut clients = BTreeMap::new();
    for (name, proxy) in std::iter::once(("direct", None)).chain(
        proxies
            .iter()
            .map(|(name, proxy)| (name.as_str(), Some(proxy))),
    ) {
        let build = |private| {
            build_client(
                private,
                Duration::from_secs(10),
                Duration::from_secs(read_secs),
                proxy,
            )
        };
        clients.insert(
            name.to_owned(),
            ClientPair {
                public: build(false)?,
                private: build(true)?,
            },
        );
    }
    Ok(clients)
}

#[derive(Clone, Copy)]
pub struct RouteClient<'a> {
    clients: &'a Pool,
    rules: &'a ProxyRules,
    metrics: &'a ProxyMetrics,
    choice: Option<&'a str>,
    private: bool,
}

impl<'a> RouteClient<'a> {
    pub(crate) fn uses_proxy(self, url: &url::Url) -> bool {
        self.rules.select(self.choice, url) != "direct"
    }

    pub(crate) async fn send(
        self,
        target: &ApprovedTarget,
        method: Method,
        mut headers: HeaderMap,
        body: Option<Bytes>,
    ) -> Result<UpstreamResponse<'a>, OmniCacheProxyError> {
        let name = self.rules.select(self.choice, &target.url);
        let pair = self
            .clients
            .get(name)
            .ok_or(OmniCacheProxyError::MissingProxy)?;
        let client = if self.private {
            &pair.private
        } else {
            &pair.public
        };
        // Only the proxy's CONNECT handshake may carry proxy credentials.
        headers.remove(header::PROXY_AUTHORIZATION);
        let mut request = client
            .request(method, target.url.as_str())
            .map_err(|_| OmniCacheProxyError::http(name != "direct", HttpPhase::Build, false))?
            .force_addr(target.peer_addr)
            .headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }
        if name == "direct" {
            return Ok(UpstreamResponse {
                response: request.send().await.map_err(|e| {
                    OmniCacheProxyError::http(false, HttpPhase::Request, e.is_timeout())
                })?,
                metrics: self.metrics,
                proxied: false,
            });
        }
        let metrics = self.metrics;
        metrics.outbound_proxy_requests.fetch_add(1, Relaxed);
        let response = request.send().await.map_err(|e| {
            record_failure(&metrics.transfer, e.is_timeout());
            OmniCacheProxyError::http(true, HttpPhase::Request, e.is_timeout())
        })?;
        Ok(UpstreamResponse {
            response,
            metrics,
            proxied: true,
        })
    }
}

#[cfg(test)]
mod tests;
