//! Ecosystem-specific upstream protocol adapters (`crates.io`, `PyPI`, `APT`, `GitHub`).
//!
//! Each surface defines its own cacheability, key dimensions, revalidation window,
//! integrity checks, and client acceptance tests; shared transport and storage modules
//! never make implicit cacheability decisions.

use std::sync::Arc;

use crate::cache::{clock::Clock, engine::SharedCache, spool::SpoolManager};
use crate::config::secrets::SigningKeyRing;
use crate::metrics::ProxyMetrics;
use crate::transport::{Outbound, ReadTimeout};

/// One per replica. Only resources used by independent tasks, streams or
/// other replicas need their own shared handles.
pub(crate) struct Context {
    pub public_base_url: String,
    pub config_revision: u64,
    pub outbound: Outbound,
    pub cache: Arc<SharedCache>,
    pub spool: Arc<SpoolManager>,
    pub clock: Arc<dyn Clock>,
    pub metrics: Arc<ProxyMetrics>,
    pub signing_keys: Arc<SigningKeyRing>,
}

/// A protocol handler borrows both its protocol state and the services
/// of the same replica for the duration of a request or refresh.
pub struct Upstream<'a, A> {
    pub(crate) adapter: &'a A,
    pub(crate) ctx: &'a Context,
    pub(crate) timeout: ReadTimeout,
}

impl<'a, A> Upstream<'a, A> {
    pub fn public_base_url(&self) -> &'a str {
        &self.ctx.public_base_url
    }
}

// Route tables are private to each protocol. Use the same lookup and
// outbound policy for requests, redirects and manual refreshes.
macro_rules! upstream_routes {
    ($adapter:ty, $route:ty) => {
        impl<'replica> Upstream<'replica, $adapter> {
            pub fn has_route(&self, route_id: &str) -> bool {
                self.adapter.routes.contains_key(route_id)
            }

            pub fn route_ids(&self) -> Vec<String> {
                let mut ids: Vec<_> = self.adapter.routes.keys().cloned().collect();
                ids.sort();
                ids
            }

            pub fn route_config(&self, route_id: &str) -> Option<&'replica $route> {
                self.adapter.routes.get(route_id)
            }

            fn client_for<'a>(&'a self, route: &'a $route) -> crate::transport::RouteClient<'a> {
                self.ctx.outbound.route(
                    self.timeout,
                    route.proxy.as_deref(),
                    route.allow_private_upstream,
                    &self.ctx.metrics,
                )
            }
        }
    };
}

pub mod apk;
pub mod apt;
pub mod apt_verify;
pub mod common;
pub mod conda;
pub mod cran;
pub mod crates_io;
pub mod git;
mod git_mirror;
pub mod github;
pub mod github_token;
pub mod go_proxy;
pub mod helm;
pub mod http_cache;
pub mod maven;
pub mod md5_util;
pub mod nix;
pub mod npm;
pub mod nuget;
pub mod oci;
pub mod pacman;
pub mod pub_dart;
pub mod pypi;
pub mod pypi_token;
pub mod releases;
pub mod rpm;
pub mod rubygems;
pub mod sha1_util;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    CratesIo,
    Pypi,
    Apt,
    GitHub,
    GoProxy,
    Npm,
    Apk,
    Rpm,
    Pacman,
    Git,
    Releases,
    Conda,
    Maven,
    Oci,
    RubyGems,
    Nix,
    Pub,
    Cran,
    NuGet,
    Helm,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CratesIo => "crates_io",
            Self::Pypi => "pypi",
            Self::Apt => "apt",
            Self::GitHub => "github",
            Self::GoProxy => "go_proxy",
            Self::Npm => "npm",
            Self::Apk => "apk",
            Self::Rpm => "rpm",
            Self::Pacman => "pacman",
            Self::Git => "git",
            Self::Releases => "releases",
            Self::Conda => "conda",
            Self::Maven => "maven",
            Self::Oci => "oci",
            Self::RubyGems => "rubygems",
            Self::Nix => "nix",
            Self::Pub => "pub",
            Self::Cran => "cran",
            Self::NuGet => "nuget",
            Self::Helm => "helm",
        }
    }
}
