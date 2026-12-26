use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::transport::ssrf::{SsrfGuardedResolver, is_disallowed_public_ip};

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("invalid CONNECT authority `{0}`")]
    InvalidAuthority(String),
    #[error("CONNECT target `{host}:{port}` is not allowed by APT tunnel policy")]
    TargetNotAllowed { host: String, port: u16 },
    #[error("CONNECT target blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    #[error("upstream TCP connect timed out")]
    ConnectTimeout,
    #[error("upstream TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct TunnelPolicy {
    pub allowed_hosts: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub allow_private_upstream: bool,
    pub connect_timeout: Duration,
}

impl TunnelPolicy {
    pub fn apt_https_default(allowed_hosts: Vec<String>, allow_private_upstream: bool) -> Self {
        Self {
            allowed_hosts,
            allowed_ports: vec![443],
            allow_private_upstream,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelTarget {
    pub host: String,
    pub port: u16,
    pub peer_addr: SocketAddr,
}

/// Validates a `CONNECT host:port` authority and resolves a permitted peer address.
pub async fn approve_connect_target(
    authority: &str,
    policy: &TunnelPolicy,
) -> Result<TunnelTarget, TunnelError> {
    let (host, port_str) = split_authority(authority)
        .ok_or_else(|| TunnelError::InvalidAuthority(authority.to_owned()))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| TunnelError::InvalidAuthority(authority.to_owned()))?;

    let host_lower = host.to_ascii_lowercase();
    if !policy
        .allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host_lower))
        || !policy.allowed_ports.contains(&port)
    {
        return Err(TunnelError::TargetNotAllowed {
            host: host_lower,
            port,
        });
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && !policy.allow_private_upstream
        && is_disallowed_public_ip(ip)
    {
        return Err(TunnelError::SsrfBlocked(ip.to_string()));
    }

    let resolver = if policy.allow_private_upstream {
        SsrfGuardedResolver::allow_private()
    } else {
        SsrfGuardedResolver::public_only()
    };

    let addrs = resolver
        .resolve_and_validate(host, port)
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                TunnelError::SsrfBlocked(e.to_string())
            } else {
                TunnelError::Io(e)
            }
        })?;

    Ok(TunnelTarget {
        host: host_lower,
        port,
        peer_addr: addrs[0],
    })
}

/// Dials the approved target before confirming `200 Connection Established` to the client.
pub async fn dial_approved_tunnel(
    target: &TunnelTarget,
    timeout: Duration,
) -> Result<TcpStream, TunnelError> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(target.peer_addr))
        .await
        .map_err(|_| TunnelError::ConnectTimeout)??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Pure bidirectional byte pump for APT HTTPS `CONNECT` (no TLS termination, zero cache I/O).
pub async fn relay_tunnel<C>(
    mut client_io: C,
    mut upstream_io: TcpStream,
) -> std::io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
}

fn split_authority(authority: &str) -> Option<(&str, &str)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, port_part) = rest.split_once(']')?;
        let port = port_part.strip_prefix(':')?;
        if ipv6.is_empty() || port.is_empty() {
            return None;
        }
        Some((ipv6, port))
    } else {
        let (host, port) = authority.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() || host.contains('/') {
            return None;
        }
        Some((host, port))
    }
}
