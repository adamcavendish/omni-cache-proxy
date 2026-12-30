//! Select an egress path only after the adapter approved this hop.
//! A proxy is a trusted first hop, never an extension of the origin allowlist.
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::runtime::Resolve;
use aioduct::{ProxyConfig, TokioClient};
use bytes::Bytes;
use http::{HeaderMap, Method, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;

use super::{ApprovedTarget, TransportError, build_client, ssrf::SsrfGuardedResolver};
use crate::config::{Config, ProxyRules, secrets::load_secret_env_or_file};
use crate::metrics::ProxyMetrics;

fn record_failure(metrics: &ProxyMetrics, timeout: bool) {
    metrics.outbound_proxy_errors.fetch_add(1, Relaxed);
    if timeout {
        metrics.outbound_proxy_timeouts.fetch_add(1, Relaxed);
    }
}

/// A streaming body can outlive its handler. Keep only its counters alive.
struct ProxyBody {
    inner: aioduct::body::RequestBodySend,
    metrics: Arc<ProxyMetrics>,
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = aioduct::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        match &frame {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(chunk) = frame.data_ref() {
                    self.metrics
                        .outbound_proxy_body_bytes
                        .fetch_add(chunk.len() as u64, Relaxed);
                }
            }
            Poll::Ready(Some(Err(e))) => record_failure(&self.metrics, e.is_timeout()),
            _ => {}
        }
        frame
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
pub struct UpstreamResponse {
    response: aioduct::Response,
    metrics: Option<Arc<ProxyMetrics>>,
}

impl std::ops::Deref for UpstreamResponse {
    type Target = aioduct::Response;
    fn deref(&self) -> &Self::Target {
        &self.response
    }
}

impl UpstreamResponse {
    pub(crate) fn into_body(self) -> aioduct::body::RequestBodySend {
        let body = self.response.into_body();
        let Some(metrics) = self.metrics else {
            return body;
        };
        ProxyBody {
            inner: body,
            metrics,
        }
        .boxed_unsync()
    }

    pub(crate) async fn bytes(self) -> Result<Bytes, aioduct::Error> {
        if self.metrics.is_none() {
            return self.response.bytes().await;
        }
        Ok(self.into_body().collect().await?.to_bytes())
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
        Box::pin(async move { Ok(addresses.await?[0]) })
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
    pub(crate) fn load(cfg: &Config) -> Result<Self, String> {
        Self::with_timeouts(cfg, [30, 60, 120])
    }

    fn with_timeouts(cfg: &Config, [short, medium, long]: [u64; 3]) -> Result<Self, String> {
        let rules = cfg
            .transport
            .rules(&cfg.proxies)
            .map_err(|e| e.to_string())?;
        let mut proxies = BTreeMap::new();
        for (name, definition) in &cfg.proxies {
            let url = definition.endpoint(name).map_err(|e| e.to_string())?;
            let mut config = match url.scheme() {
                "https" => ProxyConfig::https(url.as_str()),
                _ => ProxyConfig::http(url.as_str()),
            }
            .map_err(|_| format!("invalid endpoint for proxy {name}"))?;
            if let Some(env) = &definition.basic_auth_env {
                let secret = load_secret_env_or_file(env)?
                    .ok_or_else(|| format!("missing credentials for proxy {name}"))?;
                let (user, password) = secret
                    .expose()
                    .split_once(':')
                    .filter(|(u, p)| {
                        !u.is_empty()
                            && !p.is_empty()
                            && !secret.expose().chars().any(char::is_control)
                    })
                    .ok_or_else(|| {
                        format!("invalid credentials for proxy {name}, expected user:password")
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
        metrics: &'a Arc<ProxyMetrics>,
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

fn build_pool(proxies: &BTreeMap<String, Proxy>, read_secs: u64) -> Result<Pool, String> {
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
            .map_err(|_| format!("cannot build transport for {name}"))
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
    metrics: &'a Arc<ProxyMetrics>,
    choice: Option<&'a str>,
    private: bool,
}

impl RouteClient<'_> {
    pub(crate) fn uses_proxy(self, url: &url::Url) -> bool {
        self.rules.select(self.choice, url) != "direct"
    }

    pub(crate) async fn send(
        self,
        target: &ApprovedTarget,
        method: Method,
        mut headers: HeaderMap,
        body: Option<Bytes>,
    ) -> Result<UpstreamResponse, TransportError> {
        let name = self.rules.select(self.choice, &target.url);
        let pair = self.clients.get(name).ok_or(TransportError::MissingProxy)?;
        let client = if self.private {
            &pair.private
        } else {
            &pair.public
        };
        // Only the proxy's CONNECT handshake may carry proxy credentials.
        headers.remove(header::PROXY_AUTHORIZATION);
        let mut request = client
            .request(method, target.url.as_str())?
            .force_addr(target.peer_addr)
            .headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }
        if name == "direct" {
            return Ok(UpstreamResponse {
                response: request.send().await?,
                metrics: None,
            });
        }
        let metrics = self.metrics;
        metrics.outbound_proxy_requests.fetch_add(1, Relaxed);
        let response = request.send().await.map_err(|e| {
            record_failure(metrics, e.is_timeout());
            // Do not expose the URL, proxy response or credentials to the caller.
            if e.is_timeout() {
                TransportError::ProxyTimeout
            } else {
                TransportError::ProxyRequest
            }
        })?;
        Ok(UpstreamResponse {
            response,
            metrics: Some(metrics.clone()),
        })
    }
}

#[cfg(test)]
mod tests;
