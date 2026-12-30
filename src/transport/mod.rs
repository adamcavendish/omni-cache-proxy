mod outbound;
pub mod ssrf;

pub(crate) use outbound::{DownloadBody, Outbound, ReadTimeout};
pub use outbound::{RouteClient, UpstreamResponse};

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::OmniCacheProxyError;

use aioduct::{RedirectPolicy, TokioClient};
use url::Url;

use self::ssrf::{SsrfGuardedResolver, is_disallowed_public_ip};

/// Destination policy checked before every single hop (initial request or redirect).
#[derive(Debug, Clone)]
pub struct TargetPolicy {
    pub allowed_hosts: Vec<String>,
    pub allow_private_upstream: bool,
    pub allowed_ports: Vec<u16>,
}

impl TargetPolicy {
    pub fn default_http_https(allowed_hosts: Vec<String>, allow_private_upstream: bool) -> Self {
        Self {
            allowed_hosts,
            allow_private_upstream,
            allowed_ports: vec![80, 443],
        }
    }
}

/// An approved single-hop upstream target pinned to a validated `SocketAddr`.
#[derive(Debug, Clone)]
pub struct ApprovedTarget {
    pub url: Url,
    pub peer_addr: SocketAddr,
}

impl ApprovedTarget {
    /// Parses, validates scheme/host/port against `policy`, resolves DNS via `SsrfGuardedResolver`,
    /// and pins the first approved peer `SocketAddr` for TOCTOU-free dialing (`force_addr`).
    pub async fn approve(
        raw_url: &str,
        policy: &TargetPolicy,
    ) -> Result<Self, OmniCacheProxyError> {
        let url = Url::parse(raw_url).map_err(|_| OmniCacheProxyError::InvalidUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(OmniCacheProxyError::InvalidUrl);
        }
        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(OmniCacheProxyError::InvalidUrl)?;

        let host_lower = host.to_ascii_lowercase();
        if !policy
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host_lower))
        {
            return Err(OmniCacheProxyError::TargetNotAllowed);
        }

        let port = url
            .port_or_known_default()
            .ok_or(OmniCacheProxyError::InvalidUrl)?;
        if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&port) {
            return Err(OmniCacheProxyError::TargetNotAllowed);
        }

        if let Ok(ip) = host.parse::<IpAddr>()
            && !policy.allow_private_upstream
            && is_disallowed_public_ip(ip)
        {
            return Err(OmniCacheProxyError::SsrfBlocked);
        }

        let resolver = if policy.allow_private_upstream {
            SsrfGuardedResolver::allow_private()
        } else {
            SsrfGuardedResolver::public_only()
        };

        let addrs = resolver.resolve_and_validate(host, port).await?;
        let peer_addr = addrs[0];
        Ok(Self { url, peer_addr })
    }
}

/// Builds an `aioduct::TokioClient` configured strictly for Omni Cache Proxy upstream hops:
/// - automatic decompression disabled (preserves exact upstream representation & headers)
/// - automatic redirects disabled (each redirect hop is explicitly evaluated by the adapter)
/// - default headers cleared (prevents injecting unexpected User-Agent into signed/forwarded requests)
/// - SSRF-guarded custom `Resolve` attached
pub fn build_upstream_client(
    allow_private_upstream: bool,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<TokioClient, OmniCacheProxyError> {
    build_client(allow_private_upstream, connect_timeout, read_timeout, None)
}

fn build_client(
    allow_private_upstream: bool,
    connect_timeout: Duration,
    read_timeout: Duration,
    proxy: Option<&outbound::Proxy>,
) -> Result<TokioClient, OmniCacheProxyError> {
    let resolver = if allow_private_upstream {
        SsrfGuardedResolver::allow_private()
    } else {
        SsrfGuardedResolver::public_only()
    };

    let builder = TokioClient::builder()
        .no_decompression()
        .no_default_headers()
        .redirect_policy(RedirectPolicy::none())
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout);
    match proxy {
        Some(proxy) => builder
            .proxy(proxy.config.clone())
            .resolver(proxy.resolver.clone()),
        None => builder.resolver(resolver),
    }
    .build()
    .map_err(|_| OmniCacheProxyError::HttpClient)
}
