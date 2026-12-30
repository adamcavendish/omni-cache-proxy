use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use super::{validate_http_url, validate_route_id};
use crate::OmniCacheProxyError;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutesConfig {
    #[serde(default)]
    pub crates_io: BTreeMap<String, CratesIoRouteConfig>,
    #[serde(default)]
    pub pypi: BTreeMap<String, PypiRouteConfig>,
    #[serde(default)]
    pub apt: BTreeMap<String, AptRouteConfig>,
    #[serde(default)]
    pub github: BTreeMap<String, GitHubRouteConfig>,
    #[serde(default)]
    pub go_proxy: BTreeMap<String, GoProxyRouteConfig>,
    #[serde(default)]
    pub npm: BTreeMap<String, NpmRouteConfig>,
    #[serde(default)]
    pub apk: BTreeMap<String, ApkRouteConfig>,
    #[serde(default)]
    pub rpm: BTreeMap<String, RpmRouteConfig>,
    #[serde(default)]
    pub pacman: BTreeMap<String, PacmanRouteConfig>,
    #[serde(default)]
    pub git: BTreeMap<String, GitRouteConfig>,
    #[serde(default)]
    pub releases: BTreeMap<String, ReleasesRouteConfig>,
    #[serde(default)]
    pub conda: BTreeMap<String, CondaRouteConfig>,
    #[serde(default)]
    pub maven: BTreeMap<String, MavenRouteConfig>,
    #[serde(default)]
    pub oci: BTreeMap<String, OciRouteConfig>,
    #[serde(default)]
    pub rubygems: BTreeMap<String, RubyGemsRouteConfig>,
    #[serde(default)]
    pub nix: BTreeMap<String, NixRouteConfig>,
    #[serde(default, rename = "pub")]
    pub pub_dart: BTreeMap<String, PubRouteConfig>,
    #[serde(default)]
    pub cran: BTreeMap<String, CranRouteConfig>,
    #[serde(default)]
    pub nuget: BTreeMap<String, NuGetRouteConfig>,
    #[serde(default)]
    pub helm: BTreeMap<String, HelmRouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CratesIoRouteConfig {
    pub upstream_index_url: String,
    pub upstream_download_url: String,
    /// Extra CDN hosts for .crate downloads only. Never used for sparse metadata.
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PypiRouteConfig {
    pub upstream_simple_url: String,
    pub allowed_file_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptRouteConfig {
    pub upstream_base_url: String,
    pub keyring_path: PathBuf,
    #[serde(default)]
    pub is_security_source: bool,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    pub max_packages_decompressed_bytes: u64,
    pub max_packages_entries: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_github_web_base_url() -> String {
    "https://github.com".to_owned()
}

fn default_github_api_base_url() -> String {
    "https://api.github.com".to_owned()
}

fn default_github_raw_base_url() -> String {
    "https://raw.githubusercontent.com".to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubRouteConfig {
    #[serde(default = "default_github_web_base_url")]
    pub upstream_web_base_url: String,
    #[serde(default = "default_github_api_base_url")]
    pub upstream_api_base_url: String,
    #[serde(default = "default_github_raw_base_url")]
    pub upstream_raw_base_url: String,
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub allow_url_shortcut: bool,
    #[serde(default)]
    pub allow_archive_prefix: bool,
    #[serde(default)]
    pub allowed_shortcut_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_sumdb_hosts() -> Vec<String> {
    vec!["sum.golang.org".to_owned()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoProxyRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub allow_sumdb_passthrough: bool,
    #[serde(default = "default_sumdb_hosts")]
    pub allowed_sumdb_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NpmRouteConfig {
    pub upstream_registry_url: String,
    pub allowed_tarball_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_apk_max_index_bytes() -> u64 {
    64 * 1024 * 1024 // 64 MiB
}

fn default_apk_max_index_entries() -> u64 {
    200_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApkRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default = "default_apk_max_index_bytes")]
    pub max_index_decompressed_bytes: u64,
    #[serde(default = "default_apk_max_index_entries")]
    pub max_index_entries: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_rpm_max_primary_bytes() -> u64 {
    128 * 1024 * 1024 // 128 MiB
}

fn default_rpm_max_primary_entries() -> u64 {
    250_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub keyring_path: Option<PathBuf>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default = "default_rpm_max_primary_bytes")]
    pub max_primary_decompressed_bytes: u64,
    #[serde(default = "default_rpm_max_primary_entries")]
    pub max_primary_entries: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_pacman_max_db_bytes() -> u64 {
    64 * 1024 * 1024 // 64 MiB
}

fn default_pacman_max_db_entries() -> u64 {
    200_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacmanRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default = "default_pacman_max_db_bytes")]
    pub max_db_decompressed_bytes: u64,
    #[serde(default = "default_pacman_max_db_entries")]
    pub max_db_entries: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseManifestMode {
    #[default]
    ChecksumFile,
    SidecarSha256,
}

fn default_release_manifest_filenames() -> Vec<String> {
    vec![
        "SHASUMS256.txt".to_owned(),
        "SHA256SUMS".to_owned(),
        "sha256sums.txt".to_owned(),
    ]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasesRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub manifest_mode: ReleaseManifestMode,
    #[serde(default = "default_release_manifest_filenames")]
    pub manifest_filenames: Vec<String>,
    #[serde(default)]
    pub keyring_path: Option<PathBuf>,
    #[serde(default)]
    pub require_manifest_match: bool,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_conda_max_repodata_bytes() -> u64 {
    134_217_728
}

fn default_conda_max_repodata_entries() -> u64 {
    500_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CondaRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default = "default_conda_max_repodata_bytes")]
    pub max_repodata_decompressed_bytes: u64,
    #[serde(default = "default_conda_max_repodata_entries")]
    pub max_repodata_entries: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_maven_require_checksum() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MavenRouteConfig {
    pub upstream_base_url: String,
    #[serde(default = "default_maven_require_checksum")]
    pub require_checksum: bool,
    #[serde(default)]
    pub keyring_path: Option<PathBuf>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_oci_max_manifest_bytes() -> u64 {
    10 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_auth_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default = "default_oci_max_manifest_bytes")]
    pub max_manifest_bytes: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_rubygems_require_checksum() -> bool {
    true
}

fn default_rubygems_max_info_bytes() -> u64 {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RubyGemsRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub compact_index_base_url: Option<String>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default = "default_rubygems_require_checksum")]
    pub require_checksum: bool,
    #[serde(default = "default_rubygems_max_info_bytes")]
    pub max_info_bytes: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_nix_max_narinfo_bytes() -> u64 {
    1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NixRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub trusted_public_keys: Vec<String>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default = "default_nix_max_narinfo_bytes")]
    pub max_narinfo_bytes: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_pub_require_sha256() -> bool {
    true
}

fn default_pub_max_metadata_bytes() -> u64 {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PubRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_archive_hosts: Vec<String>,
    #[serde(default = "default_pub_require_sha256")]
    pub require_sha256: bool,
    #[serde(default = "default_pub_max_metadata_bytes")]
    pub max_metadata_bytes: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_cran_require_md5() -> bool {
    true
}

fn default_cran_max_packages_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_cran_max_packages_entries() -> u64 {
    250_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CranRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
    #[serde(default = "default_cran_require_md5")]
    pub require_md5: bool,
    #[serde(default = "default_cran_max_packages_bytes")]
    pub max_packages_decompressed_bytes: u64,
    #[serde(default = "default_cran_max_packages_entries")]
    pub max_packages_entries: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_nuget_max_metadata_bytes() -> u64 {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NuGetRouteConfig {
    pub service_index_url: String,
    #[serde(default)]
    pub allowed_resource_hosts: Vec<String>,
    #[serde(default = "default_nuget_max_metadata_bytes")]
    pub max_metadata_bytes: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

fn default_helm_require_digest() -> bool {
    true
}

fn default_helm_max_index_bytes() -> u64 {
    64 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelmRouteConfig {
    pub upstream_base_url: String,
    #[serde(default)]
    pub allowed_chart_hosts: Vec<String>,
    #[serde(default = "default_helm_require_digest")]
    pub require_digest: bool,
    #[serde(default = "default_helm_max_index_bytes")]
    pub max_index_bytes: u64,
    #[serde(default)]
    pub revalidate_after_secs: u64,
    pub metadata_retention_ttl_secs: u64,
    pub artifact_retention_ttl_secs: u64,
    #[serde(default)]
    pub allow_private_upstream: bool,
    pub proxy: Option<String>,
}

// Keep the common schema checks next to the per-protocol requirements. These
// checks also apply to programmatically built configs, not only TOML parsing.
struct Route<'a> {
    path: &'static str,
    id: &'a str,
}

impl Route<'_> {
    fn require(&self, valid: bool, reason: &'static str) -> Result<(), OmniCacheProxyError> {
        if valid {
            Ok(())
        } else {
            Err(OmniCacheProxyError::config(
                format!("routes.{}.{}", self.path, self.id),
                reason,
            ))
        }
    }

    fn url(&self, url: &str) -> Result<(), OmniCacheProxyError> {
        validate_http_url(
            url,
            &format!("routes.{}.{} upstream URL", self.path, self.id),
        )
    }

    fn hosts(&self, list: &[String], required: bool) -> Result<(), OmniCacheProxyError> {
        self.require(
            !required || !list.is_empty(),
            "requires at least one allowed host",
        )?;
        for host in list {
            self.require(
                !host.trim().is_empty()
                    && !host.contains(['/', '*', '@', '?', '#'])
                    && !host.chars().any(char::is_whitespace),
                "contains an invalid allowed host",
            )?;
        }
        Ok(())
    }
}

impl RoutesConfig {
    pub(super) fn validate(&self, proxies: &super::Proxies) -> Result<(), OmniCacheProxyError> {
        // Git has no artifact retention policy. Dart's TOML name is "pub".
        macro_rules! check {
            ($field:ident, $name:expr, $ctx:ident, $r:ident, $url:ident, $ttl:expr, $extra:block) => {
                for (id, $r) in &self.$field {
                    validate_route_id(id, $name)?;
                    let $ctx = Route { path: $name, id };
                    if let Some(proxy) = &$r.proxy {
                        super::proxy::validate_choice(
                            proxies,
                            proxy,
                            &format!("routes.{}.{}.proxy", $name, id),
                        )?;
                    }
                    $ctx.url(&$r.$url)?;
                    $ctx.require(
                        $r.metadata_retention_ttl_secs > 0 && $ttl != Some(0),
                        "retention TTLs must be > 0",
                    )?;
                    $extra
                }
            };
            ($field:ident, $ctx:ident, $r:ident, $url:ident, $extra:block) => {
                check!(
                    $field,
                    stringify!($field),
                    $ctx,
                    $r,
                    $url,
                    Some($r.artifact_retention_ttl_secs),
                    $extra
                );
            };
        }
        check!(crates_io, c, r, upstream_index_url, {
            c.url(&r.upstream_download_url)?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
            for host in &r.allowed_redirect_hosts {
                c.require(
                    url::Host::parse(host).is_ok(),
                    "requires bare redirect hostnames",
                )?;
            }
        });
        check!(pypi, c, r, upstream_simple_url, {
            c.hosts(&r.allowed_file_hosts, true)?;
        });
        check!(apt, c, r, upstream_base_url, {
            c.require(
                !r.keyring_path.as_os_str().is_empty(),
                "requires a keyring_path",
            )?;
            c.require(
                !r.is_security_source || r.revalidate_after_secs == 0,
                "is a security source; revalidate_after_secs must be 0",
            )?;
            c.require(
                r.max_packages_decompressed_bytes > 0 && r.max_packages_entries > 0,
                "requires positive Packages limits",
            )?;
        });
        check!(github, c, r, upstream_web_base_url, {
            c.url(&r.upstream_api_base_url)?;
            c.url(&r.upstream_raw_base_url)?;
            c.hosts(&r.allowed_redirect_hosts, true)?;
            c.hosts(
                &r.allowed_shortcut_hosts,
                r.allow_url_shortcut || r.allow_archive_prefix,
            )?;
        });
        check!(go_proxy, c, r, upstream_base_url, {
            c.hosts(&r.allowed_redirect_hosts, false)?;
            c.hosts(&r.allowed_sumdb_hosts, r.allow_sumdb_passthrough)?;
        });
        check!(npm, c, r, upstream_registry_url, {
            c.hosts(&r.allowed_tarball_hosts, true)?;
        });
        check!(apk, c, r, upstream_base_url, {
            c.require(
                r.max_index_decompressed_bytes > 0 && r.max_index_entries > 0,
                "requires positive index limits",
            )?;
        });
        check!(rpm, c, r, upstream_base_url, {
            c.require(
                r.keyring_path
                    .as_ref()
                    .is_none_or(|p| !p.as_os_str().is_empty()),
                "requires a nonempty keyring_path when set",
            )?;
            c.require(
                r.max_primary_decompressed_bytes > 0 && r.max_primary_entries > 0,
                "requires positive primary limits",
            )?;
        });
        check!(pacman, c, r, upstream_base_url, {
            c.require(
                r.max_db_decompressed_bytes > 0 && r.max_db_entries > 0,
                "requires positive database limits",
            )?;
        });
        check!(git, "git", c, r, upstream_base_url, None, {
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(releases, c, r, upstream_base_url, {
            c.require(
                r.manifest_mode != ReleaseManifestMode::ChecksumFile
                    || !r.manifest_filenames.is_empty(),
                "requires manifest_filenames in checksum_file mode",
            )?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(conda, c, r, upstream_base_url, {
            c.require(
                r.max_repodata_decompressed_bytes > 0 && r.max_repodata_entries > 0,
                "requires positive repodata limits",
            )?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(maven, c, r, upstream_base_url, {
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(oci, c, r, upstream_base_url, {
            c.require(r.max_manifest_bytes > 0, "max_manifest_bytes must be > 0")?;
            c.hosts(&r.allowed_auth_hosts, false)?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(rubygems, c, r, upstream_base_url, {
            if let Some(url) = &r.compact_index_base_url {
                c.url(url)?;
            }
            c.require(r.max_info_bytes > 0, "max_info_bytes must be > 0")?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(nix, c, r, upstream_base_url, {
            c.require(r.max_narinfo_bytes > 0, "max_narinfo_bytes must be > 0")?;
            for key in &r.trusted_public_keys {
                c.require(
                    crate::upstreams::nix::parse_nix_public_key(key).is_ok(),
                    "has an invalid trusted public key",
                )?;
            }
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(
            pub_dart,
            "pub",
            c,
            r,
            upstream_base_url,
            Some(r.artifact_retention_ttl_secs),
            {
                c.require(r.max_metadata_bytes > 0, "max_metadata_bytes must be > 0")?;
                c.hosts(&r.allowed_archive_hosts, false)?;
            }
        );
        check!(cran, c, r, upstream_base_url, {
            c.require(
                r.max_packages_decompressed_bytes > 0 && r.max_packages_entries > 0,
                "requires positive PACKAGES limits",
            )?;
            c.hosts(&r.allowed_redirect_hosts, false)?;
        });
        check!(nuget, c, r, service_index_url, {
            c.require(r.max_metadata_bytes > 0, "max_metadata_bytes must be > 0")?;
            c.hosts(&r.allowed_resource_hosts, false)?;
        });
        check!(helm, c, r, upstream_base_url, {
            c.require(r.max_index_bytes > 0, "max_index_bytes must be > 0")?;
            c.hosts(&r.allowed_chart_hosts, false)?;
        });
        Ok(())
    }
}
