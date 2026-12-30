//! Public client-facing projection. Never serialize deployment configs or credential paths.
use serde::Serialize;
use serde_json::{Value, json};

use super::{AdminState, refresh::ResourceRefreshResult};
use crate::config::{ReleaseManifestMode, secrets::AdminScope};

#[derive(Serialize)]
pub(super) struct Route {
    ecosystem: &'static str,
    id: String,
    endpoint: String,
    upstream: String,
    revalidate_after_secs: u64,
    metadata_retention_ttl_secs: u64,
    artifact_retention_ttl_secs: Option<u64>,
    can_refresh: bool,
    details: Value,
}

// One declaration drives capabilities, admission and dispatch. GitHub has no
// manual refresh operation. An unknown ecosystem is distinct from a missing route.
macro_rules! refreshable {
    ($($name:literal => $field:ident.$method:ident),* $(,)?) => {
        impl AdminState {
            pub(super) fn refresh_route(&self, ecosystem: &str, id: &str) -> Option<bool> {
                match ecosystem {
                    $($name => Some(self.replica.$field().has_route(id)),)*
                    _ => None,
                }
            }

            pub(super) async fn refresh_one(&self, ecosystem: &str, id: &str, resource: &str) -> ResourceRefreshResult {
                match ecosystem {
                    $($name => self.replica.$field().$method(id, resource).await,)*
                    _ => unreachable!("validated at admission"),
                }
            }
        }
    };
}
refreshable! {
    "crates_io" => crates_io.force_refresh_crate,
    "pypi" => pypi.force_refresh_project,
    "apt" => apt.force_refresh_suite,
    "go_proxy" => go_proxy.force_refresh_module,
    "npm" => npm.force_refresh_package,
    "apk" => apk.force_refresh_repo,
    "rpm" => rpm.force_refresh_repo,
    "pacman" => pacman.force_refresh_db,
    "git" => git.force_refresh_repo,
    "releases" => releases.force_refresh_manifest,
    "conda" => conda.force_refresh_subdir,
    "maven" => maven.force_refresh_metadata,
    "oci" => oci.force_refresh_manifest,
    "rubygems" => rubygems.force_refresh_resource,
    "nix" => nix.force_refresh_resource,
    "pub" => pub_dart.force_refresh_package,
    "cran" => cran.force_refresh_contrib,
    "nuget" => nuget.force_refresh_resource,
    "helm" => helm.force_refresh_index,
}

impl AdminState {
    pub(super) fn catalog(&self, scope: &AdminScope) -> Vec<Route> {
        let mut routes = Vec::new();
        let a = &self.replica;
        macro_rules! add {
            ($field:ident, $name:expr, $id:ident, $r:ident, $endpoint:expr, $upstream:ident, $ttl:expr, $details:tt) => {
                for ($id, $r) in &self.config.routes.$field {
                    let ecosystem = $name;
                    routes.push(Route {
                        ecosystem,
                        id: $id.clone(),
                        endpoint: $endpoint,
                        upstream: $r.$upstream.clone(),
                        revalidate_after_secs: $r.revalidate_after_secs,
                        metadata_retention_ttl_secs: $r.metadata_retention_ttl_secs,
                        artifact_retention_ttl_secs: $ttl,
                        can_refresh: self.refresh_route(ecosystem, $id) == Some(true)
                            && scope.permits(&format!("{ecosystem}:{}", $id)),
                        details: json!($details),
                    });
                }
            };
            ($field:ident, $id:ident, $r:ident, $endpoint:ident, $upstream:ident, $details:tt) => {
                add!(
                    $field,
                    stringify!($field),
                    $id,
                    $r,
                    a.$field().$endpoint($id),
                    $upstream,
                    Some($r.artifact_retention_ttl_secs),
                    $details
                );
            };
        }
        add!(crates_io, id, r, sparse_registry_url, upstream_index_url, {
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
        });
        add!(pypi, id, r, simple_index_url, upstream_simple_url, {
            "allowed_file_hosts": r.allowed_file_hosts,
        });
        add!(apt, id, r, rewrite_base_url, upstream_base_url, {
            "is_security_source": r.is_security_source,
            "keyring_loaded": a.apt().has_loaded_keyring(id),
        });
        add!(
            github, "github", id, r,
            format!("{}/github/{id}/", a.github().public_base_url()),
            upstream_web_base_url, Some(r.artifact_retention_ttl_secs),
            {
                "allowed_redirect_hosts": r.allowed_redirect_hosts,
                "allow_url_shortcut": r.allow_url_shortcut,
                "allow_archive_prefix": r.allow_archive_prefix,
                "allowed_shortcut_hosts": r.allowed_shortcut_hosts,
            }
        );
        add!(go_proxy, id, r, goproxy_url, upstream_base_url, {
            "allow_sumdb_passthrough": r.allow_sumdb_passthrough,
            "allowed_sumdb_hosts": r.allowed_sumdb_hosts,
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
        });
        add!(npm, id, r, registry_url, upstream_registry_url, {
            "allowed_tarball_hosts": r.allowed_tarball_hosts,
        });
        add!(apk, id, r, repo_base_url, upstream_base_url, {
            "max_index_decompressed_bytes": r.max_index_decompressed_bytes,
            "max_index_entries": r.max_index_entries,
        });
        add!(rpm, id, r, repo_base_url, upstream_base_url, {
            "keyring_configured": r.keyring_path.is_some(),
            "keyring_loaded": a.rpm().has_loaded_keyring(id),
            "max_primary_decompressed_bytes": r.max_primary_decompressed_bytes,
            "max_primary_entries": r.max_primary_entries,
        });
        add!(pacman, id, r, mirror_base_url, upstream_base_url, {
            "max_db_decompressed_bytes": r.max_db_decompressed_bytes,
            "max_db_entries": r.max_db_entries,
        });
        add!(git, "git", id, r, a.git().git_prefix_url(id), upstream_base_url, None, {
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
        });
        add!(releases, id, r, release_base_url, upstream_base_url, {
            "manifest_mode": manifest_mode(&r.manifest_mode),
            "manifest_filenames": r.manifest_filenames,
            "require_manifest_match": r.require_manifest_match,
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
            "keyring_configured": r.keyring_path.is_some(),
            "keyring_loaded": a.releases().has_loaded_keyring(id),
        });
        add!(conda, id, r, channel_base_url, upstream_base_url, {
            "max_repodata_decompressed_bytes": r.max_repodata_decompressed_bytes,
            "max_repodata_entries": r.max_repodata_entries,
        });
        add!(maven, id, r, repo_base_url, upstream_base_url, {
            "require_checksum": r.require_checksum,
            "keyring_configured": r.keyring_path.is_some(),
            "keyring_loaded": a.maven().has_loaded_keyring(id),
        });
        add!(oci, id, r, registry_host_prefix, upstream_base_url, {
            "allowed_auth_hosts": r.allowed_auth_hosts,
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
            "max_manifest_bytes": r.max_manifest_bytes,
        });
        add!(rubygems, id, r, source_base_url, upstream_base_url, {
            "require_checksum": r.require_checksum,
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
            "max_info_bytes": r.max_info_bytes,
            "compact_index_base_url": r.compact_index_base_url,
        });
        add!(nix, id, r, cache_base_url, upstream_base_url, {
            "trusted_public_keys": r.trusted_public_keys,
            "trusted_key_names": a.nix().trusted_key_names(id),
            "allowed_redirect_hosts": r.allowed_redirect_hosts,
            "max_narinfo_bytes": r.max_narinfo_bytes,
        });
        add!(
            pub_dart, "pub", id, r,
            a.pub_dart().hosted_url(id), upstream_base_url, Some(r.artifact_retention_ttl_secs),
            {
                "require_sha256": r.require_sha256,
                "allowed_archive_hosts": r.allowed_archive_hosts,
                "max_metadata_bytes": r.max_metadata_bytes,
            }
        );
        add!(cran, id, r, repo_base_url, upstream_base_url, {
            "require_md5": r.require_md5,
            "max_packages_decompressed_bytes": r.max_packages_decompressed_bytes,
            "max_packages_entries": r.max_packages_entries,
        });
        add!(nuget, id, r, service_index_proxy_url, service_index_url, {
            "allowed_resource_hosts": r.allowed_resource_hosts,
            "max_metadata_bytes": r.max_metadata_bytes,
        });
        add!(helm, id, r, repo_base_url, upstream_base_url, {
            "require_digest": r.require_digest,
            "allowed_chart_hosts": r.allowed_chart_hosts,
            "max_index_bytes": r.max_index_bytes,
        });
        routes
    }
}

fn manifest_mode(mode: &ReleaseManifestMode) -> &'static str {
    match mode {
        ReleaseManifestMode::ChecksumFile => "checksum_file",
        ReleaseManifestMode::SidecarSha256 => "sidecar_sha256",
    }
}
