use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use aioduct::runtime::Resolve;

/// Returns `true` when `ip` is a loopback, RFC1918 private, link-local (including cloud metadata
/// 169.254.169.254), CGNAT, ULA, unspecified, multicast, or IPv4-mapped disallowed address.
pub fn is_disallowed_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Shared Address Space / CGNAT: 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // "This network": 0.0.0.0/8
        || o[0] == 0
        // Benchmarking: 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved: 240.0.0.0/4
        || o[0] >= 240
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(mapped_v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses (ULA): fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local unicast: fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation: 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Custom `aioduct::runtime::Resolve` enforcing per-hop SSRF IP rules.
///
/// When `allow_private` is `false`, any resolution that yields a disallowed IP fails closed
/// with `io::ErrorKind::PermissionDenied` so DNS rebinding or mixed public/private records
/// cannot bypass destination policy.
#[derive(Debug, Clone, Copy)]
pub struct SsrfGuardedResolver {
    pub allow_private: bool,
}

impl SsrfGuardedResolver {
    pub const fn public_only() -> Self {
        Self {
            allow_private: false,
        }
    }

    pub const fn allow_private() -> Self {
        Self {
            allow_private: true,
        }
    }

    pub async fn resolve_and_validate(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !self.allow_private && is_disallowed_public_ip(ip) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("blocked disallowed IP target `{ip}`"),
                ));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS returned no addresses for `{host}:{port}`"),
            ));
        }

        if !self.allow_private {
            for addr in &resolved {
                if is_disallowed_public_ip(addr.ip()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "blocked disallowed IP `{}` resolved for host `{host}`",
                            addr.ip()
                        ),
                    ));
                }
            }
        }
        Ok(resolved)
    }
}

impl Resolve for SsrfGuardedResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        let this = *self;
        let host = host.to_owned();
        Box::pin(async move {
            let addrs = this.resolve_and_validate(&host, port).await?;
            addrs.into_iter().next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no usable address for `{host}:{port}`"),
                )
            })
        })
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let this = *self;
        let host = host.to_owned();
        Box::pin(async move { this.resolve_and_validate(&host, port).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_private_link_local_metadata_and_mapped_ipv6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_disallowed_public_ip(ip),
                "expected `{raw}` to be blocked"
            );
        }
    }

    #[test]
    fn allows_public_unicast_ips() {
        let allowed = ["1.1.1.1", "8.8.8.8", "140.82.121.4", "2606:4700:4700::1111"];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_disallowed_public_ip(ip),
                "expected `{raw}` to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn resolver_rejects_loopback_when_private_not_allowed() {
        let resolver = SsrfGuardedResolver::public_only();
        let err = resolver
            .resolve_and_validate("127.0.0.1", 80)
            .await
            .expect_err("loopback must be blocked");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn resolver_allows_loopback_when_explicitly_permitted() {
        let resolver = SsrfGuardedResolver::allow_private();
        let addrs = resolver
            .resolve_and_validate("127.0.0.1", 8080)
            .await
            .expect("explicitly allowed private upstream should pass");
        assert_eq!(addrs, vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);
    }
}
