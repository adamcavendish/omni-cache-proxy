use std::sync::Arc;

use crate::admin::metrics::ProxyMetrics;
use crate::cache::{clock::Clock, engine::SharedCache, spool::SpoolManager};
use crate::config::{Config, secrets::SigningKeyRing};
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

/// The two listeners and administration share one immutable registry per replica.
pub struct Adapters {
    pub crates_io: Arc<CratesIoAdapter>,
    pub pypi: Arc<PypiAdapter>,
    pub apt: Arc<AptAdapter>,
    pub github: Arc<GitHubAdapter>,
    pub go_proxy: Arc<GoProxyAdapter>,
    pub npm: Arc<NpmAdapter>,
    pub apk: Arc<ApkAdapter>,
    pub rpm: Arc<RpmAdapter>,
    pub pacman: Arc<PacmanAdapter>,
    pub git: Arc<GitAdapter>,
    pub releases: Arc<ReleasesAdapter>,
    pub conda: Arc<CondaAdapter>,
    pub maven: Arc<MavenAdapter>,
    pub oci: Arc<OciAdapter>,
    pub rubygems: Arc<RubyGemsAdapter>,
    pub nix: Arc<NixAdapter>,
    pub pub_dart: Arc<PubAdapter>,
    pub cran: Arc<CranAdapter>,
    pub nuget: Arc<NuGetAdapter>,
    pub helm: Arc<HelmAdapter>,
}

impl Adapters {
    pub(super) fn build(
        cfg: &Config,
        cache: &Arc<SharedCache>,
        spool: &Arc<SpoolManager>,
        clock: &Arc<dyn Clock>,
        metrics: &Arc<ProxyMetrics>,
        signing_keys: Arc<SigningKeyRing>,
    ) -> Result<Arc<Self>, String> {
        // Most protocols need the same dependencies. Keep exceptions explicit.
        macro_rules! standard {
            ($adapter:ident, $routes:ident) => {
                $adapter::new(
                    cfg.public_base_url.clone(),
                    cfg.config_revision,
                    cfg.routes.$routes.clone().into_iter().collect(),
                    Arc::clone(cache),
                    Arc::clone(spool),
                    Arc::clone(clock),
                    Arc::clone(metrics),
                )?
            };
        }
        Ok(Arc::new(Self {
            crates_io: standard!(CratesIoAdapter, crates_io),
            pypi: PypiAdapter::new(
                cfg.public_base_url.clone(),
                cfg.config_revision,
                cfg.routes.pypi.clone().into_iter().collect(),
                Arc::clone(cache),
                Arc::clone(spool),
                Arc::clone(clock),
                Arc::clone(metrics),
                Arc::clone(&signing_keys),
            )?,
            apt: standard!(AptAdapter, apt),
            github: GitHubAdapter::new(
                cfg.public_base_url.clone(),
                cfg.config_revision,
                cfg.routes.github.clone().into_iter().collect(),
                signing_keys,
                Arc::clone(cache),
                Arc::clone(spool),
                Arc::clone(clock),
                Arc::clone(metrics),
            )?,
            go_proxy: standard!(GoProxyAdapter, go_proxy),
            npm: standard!(NpmAdapter, npm),
            apk: standard!(ApkAdapter, apk),
            rpm: standard!(RpmAdapter, rpm),
            pacman: standard!(PacmanAdapter, pacman),
            git: GitAdapter::new(
                cfg.public_base_url.clone(),
                cfg.config_revision,
                cfg.routes.git.clone().into_iter().collect(),
                Arc::clone(cache),
                Arc::clone(clock),
                Arc::clone(metrics),
            )?,
            releases: standard!(ReleasesAdapter, releases),
            conda: standard!(CondaAdapter, conda),
            maven: standard!(MavenAdapter, maven),
            oci: standard!(OciAdapter, oci),
            rubygems: standard!(RubyGemsAdapter, rubygems),
            nix: standard!(NixAdapter, nix),
            pub_dart: standard!(PubAdapter, pub_dart),
            cran: standard!(CranAdapter, cran),
            nuget: standard!(NuGetAdapter, nuget),
            helm: standard!(HelmAdapter, helm),
        }))
    }
}
