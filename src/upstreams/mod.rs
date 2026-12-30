//! Ecosystem-specific upstream protocol adapters (`crates.io`, `PyPI`, `APT`, `GitHub`).
//!
//! Each surface defines its own cacheability, key dimensions, revalidation window,
//! integrity checks, and client acceptance tests; shared transport and storage modules
//! never make implicit cacheability decisions.

use std::sync::Arc;

use crate::cache::{CacheKey, engine::SharedCache, ledger::PublishedEntry, spool::SpoolManager};
use crate::config::secrets::SigningKeyRing;
use crate::metrics::ProxyMetrics;
use crate::transport::{Outbound, ReadTimeout};

/// Services borrowed by every handler on this replica.
pub(crate) struct Context {
    pub public_base_url: String,
    pub config_revision: u64,
    pub outbound: Outbound,
    pub cache: Arc<SharedCache>,
    pub spool: SpoolManager,
    pub metrics: ProxyMetrics,
    pub signing_keys: SigningKeyRing,
}

/// A protocol handler borrows both its protocol state and the services
/// of the same replica for the duration of a request or refresh.
pub struct Upstream<'a, A> {
    pub(crate) adapter: &'a A,
    pub(crate) ctx: &'a Context,
    pub(crate) timeout: ReadTimeout,
}

impl<'a, A> Upstream<'a, A> {
    /// Use only for requests that can still be served from the origin.
    /// Publication always rereads the ledger, even after a failed lookup.
    async fn lookup_for_forwarding(&self, key: &CacheKey) -> Option<PublishedEntry> {
        match self.ctx.cache.lookup(key).await {
            Ok(entry) => entry,
            Err(error) => {
                tracing::debug!(%error, "cache unavailable, forward to origin");
                None
            }
        }
    }

    /// The configured public URL without trailing slashes, for constructing client links.
    pub fn public_base_url(&self) -> &'a str {
        self.ctx.public_base_url.trim_end_matches('/')
    }
}

// Route tables are private to each protocol. Use the same lookup and
// outbound policy for requests, redirects and manual refreshes.
macro_rules! upstream_routes {
    ($adapter:ty, $route:ty) => {
        impl<'replica> Upstream<'replica, $adapter> {
            /// Whether this replica serves the given route.
            pub fn has_route(&self, route_id: &str) -> bool {
                self.adapter.routes.contains_key(route_id)
            }

            /// Iterate over route IDs in lexical order without copying them.
            pub fn route_ids(&self) -> impl Iterator<Item = &'replica str> + use<'replica> {
                self.adapter.routes.keys().map(String::as_str)
            }

            pub(crate) fn routes(
                &self,
            ) -> impl Iterator<Item = (&'replica str, &'replica $route)> + use<'replica> {
                self.adapter
                    .routes
                    .iter()
                    .map(|(id, route)| (id.as_str(), route))
            }

            /// Borrow the configuration used for requests to this route.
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
