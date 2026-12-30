use std::sync::atomic::AtomicBool;

use crate::cache::engine::SharedCache;
use crate::config::RoutesConfig;
use crate::metrics::ProxyMetrics;
use crate::transport::ReadTimeout;
use crate::upstreams::apk::ApkAdapter;
use crate::upstreams::apt::AptAdapter;
use crate::upstreams::conda::CondaAdapter;
use crate::upstreams::cran::CranAdapter;
use crate::upstreams::crates_io::CratesIoAdapter;
use crate::upstreams::git::GitAdapter;
use crate::upstreams::github::GitHubAdapter;
use crate::upstreams::go_proxy::GoProxyAdapter;
use crate::upstreams::helm::HelmAdapter;
use crate::upstreams::maven::MavenAdapter;
use crate::upstreams::nix::NixAdapter;
use crate::upstreams::npm::NpmAdapter;
use crate::upstreams::nuget::NuGetAdapter;
use crate::upstreams::oci::OciAdapter;
use crate::upstreams::pacman::PacmanAdapter;
use crate::upstreams::pub_dart::PubAdapter;
use crate::upstreams::pypi::PypiAdapter;
use crate::upstreams::releases::ReleasesAdapter;
use crate::upstreams::rpm::RpmAdapter;
use crate::upstreams::rubygems::RubyGemsAdapter;
use crate::upstreams::{Context, Upstream};

// Keep each adapter, its configuration table and its read timeout together.
// Only this registry pairs a protocol with its replica's context.
macro_rules! adapters {
    ($($field:ident: $adapter:ident => $timeout:ident),+ $(,)?) => {
        /// One running replica, including the route tables served by both listeners.
        pub struct ReplicaState {
            pub(crate) draining: AtomicBool,
            context: Context,
            $($field: $adapter,)+
        }

        impl ReplicaState {
            pub(super) fn build(routes: RoutesConfig, context: Context) -> Result<Self, crate::OmniCacheProxyError> {
                Ok(Self {
                    draining: AtomicBool::new(false),
                    context,
                    $($field: $adapter::new(routes.$field)?,)+
                })
            }

            $(
                /// Borrow this protocol handler and its replica services.
                pub fn $field(&self) -> Upstream<'_, $adapter> {
                    Upstream {
                        adapter: &self.$field,
                        ctx: &self.context,
                        timeout: ReadTimeout::$timeout,
                    }
                }
            )+
        }
    };
}

adapters! {
    crates_io: CratesIoAdapter => Short,
    pypi: PypiAdapter => Short,
    apt: AptAdapter => Medium,
    github: GitHubAdapter => Long,
    go_proxy: GoProxyAdapter => Medium,
    npm: NpmAdapter => Medium,
    apk: ApkAdapter => Medium,
    rpm: RpmAdapter => Medium,
    pacman: PacmanAdapter => Medium,
    git: GitAdapter => Long,
    releases: ReleasesAdapter => Medium,
    conda: CondaAdapter => Long,
    maven: MavenAdapter => Long,
    oci: OciAdapter => Long,
    rubygems: RubyGemsAdapter => Long,
    nix: NixAdapter => Long,
    pub_dart: PubAdapter => Long,
    cran: CranAdapter => Long,
    nuget: NuGetAdapter => Long,
    helm: HelmAdapter => Long,
}

impl ReplicaState {
    pub(crate) fn public_base_url(&self) -> &str {
        &self.context.public_base_url
    }

    pub(crate) fn config_revision(&self) -> u64 {
        self.context.config_revision
    }

    /// Borrow the cache used for this replica's requests and maintenance.
    pub fn cache(&self) -> &SharedCache {
        &self.context.cache
    }

    /// Borrow this replica's counters.
    pub fn metrics(&self) -> &ProxyMetrics {
        &self.context.metrics
    }
}
