use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

// Keep the increment site, JSON snapshot and Prometheus label pair tied to one declaration.
macro_rules! counters {
    (transfer { $($transfer:ident),* $(,)? } global { $($global:ident),* $(,)? } surfaces { $($counter:ident => ($eco:literal, $kind:literal)),* $(,)? }) => {
        #[derive(Debug, Default)]
        pub(crate) struct TransferCounters {
            $(pub(crate) $transfer: AtomicU64,)*
        }

        /// Replica counters exposed through the admin overview and Prometheus.
        #[derive(Debug, Default)]
        pub struct ProxyMetrics {
            pub(crate) transfer: Arc<TransferCounters>,
            $(pub $global: AtomicU64,)*
            $(pub $counter: AtomicU64,)*
        }

        #[derive(Debug, Clone, Serialize)]
        pub struct MetricsSnapshot {
            $(pub $transfer: u64,)*
            $(pub $global: u64,)*
            $(pub $counter: u64,)*
        }

        impl ProxyMetrics {
            /// Read the current values of all replica counters.
            pub fn snapshot(&self) -> MetricsSnapshot {
                MetricsSnapshot {
                    $($transfer: self.transfer.$transfer.load(Ordering::Relaxed),)*
                    $($global: self.$global.load(Ordering::Relaxed),)*
                    $($counter: self.$counter.load(Ordering::Relaxed),)*
                }
            }
        }

        impl MetricsSnapshot {
            pub fn surfaces(&self) -> impl Iterator<Item = (&'static str, &'static str, u64)> {
                [$(($eco, $kind, self.$counter)),*].into_iter()
            }
        }
    };
}

counters! {
    transfer {
        outbound_proxy_body_bytes, outbound_proxy_errors, outbound_proxy_timeouts,
        origin_full_fetches, integrity_failures, origin_body_bytes,
    }
    global {
        outbound_proxy_requests, direct_hits, revalidated_hits, pass_through, cache_served_bytes,
        npm_errors, npm_packument_origin_operations, npm_tarball_origin_operations,
        npm_attestation_origin_operations,
        git_origin_fetches, git_origin_pack_bytes, git_origin_ls_refs,
        git_visibility_checks, git_mirror_hits, git_mirror_pack_bytes,
    }
    surfaces {
        cargo_index_requests => ("crates_io", "index"),
        cargo_crate_requests => ("crates_io", "crate"),
        pypi_index_requests => ("pypi", "index"),
        pypi_file_requests => ("pypi", "file"),
        pypi_metadata_requests => ("pypi", "metadata"),
        apt_inrelease_requests => ("apt", "inrelease"),
        apt_by_hash_requests => ("apt", "by_hash"),
        apt_deb_requests => ("apt", "deb"),
        apt_connect_tunnels => ("apt", "connect_tunnel"),
        github_web_requests => ("github", "web"),
        github_raw_requests => ("github", "raw"),
        github_api_requests => ("github", "api"),
        github_git_requests => ("github", "git"),
        github_lfs_requests => ("github", "lfs"),
        github_private_pass_through => ("github", "private_pass_through"),
        go_proxy_metadata_requests => ("go_proxy", "metadata"),
        go_proxy_artifact_requests => ("go_proxy", "artifact"),
        npm_packument_requests => ("npm", "packument"),
        npm_tarball_requests => ("npm", "tarball"),
        npm_attestation_requests => ("npm", "attestations"),
        apk_index_requests => ("apk", "index"),
        apk_package_requests => ("apk", "package"),
        rpm_repomd_requests => ("rpm", "repomd"),
        rpm_metadata_requests => ("rpm", "metadata"),
        rpm_package_requests => ("rpm", "package"),
        pacman_db_requests => ("pacman", "db"),
        pacman_package_requests => ("pacman", "package"),
        git_info_refs_requests => ("git", "info_refs"),
        git_upload_pack_requests => ("git", "upload_pack"),
        releases_manifest_requests => ("releases", "manifest"),
        releases_artifact_requests => ("releases", "artifact"),
        conda_repodata_requests => ("conda", "repodata"),
        conda_package_requests => ("conda", "package"),
        maven_metadata_requests => ("maven", "metadata"),
        maven_artifact_requests => ("maven", "artifact"),
        oci_manifest_requests => ("oci", "manifest"),
        oci_blob_requests => ("oci", "blob"),
        rubygems_index_requests => ("rubygems", "index"),
        rubygems_artifact_requests => ("rubygems", "artifact"),
        rubygems_private_pass_through => ("rubygems", "private_pass_through"),
        nix_narinfo_requests => ("nix", "narinfo"),
        nix_nar_requests => ("nix", "nar"),
        nix_private_pass_through => ("nix", "private_pass_through"),
        pub_metadata_requests => ("pub", "metadata"),
        pub_archive_requests => ("pub", "archive"),
        pub_private_pass_through => ("pub", "private_pass_through"),
        cran_index_requests => ("cran", "index"),
        cran_package_requests => ("cran", "package"),
        cran_private_pass_through => ("cran", "private_pass_through"),
        nuget_metadata_requests => ("nuget", "metadata"),
        nuget_package_requests => ("nuget", "package"),
        nuget_private_pass_through => ("nuget", "private_pass_through"),
        helm_index_requests => ("helm", "index"),
        helm_chart_requests => ("helm", "chart"),
        helm_private_pass_through => ("helm", "private_pass_through"),
    }
}

impl ProxyMetrics {
    pub(crate) fn record_origin_bytes(&self, bytes: u64) {
        self.transfer
            .origin_body_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_origin_fetch(&self) {
        self.transfer
            .origin_full_fetches
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_integrity_failure(&self) {
        self.transfer
            .integrity_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, cas_conflicts: u64, quota_rejections: u64) -> String {
        let s = self.snapshot();
        let mut out = format!(
            "# HELP ocp_up Omni Cache Proxy process status\n\
             # TYPE ocp_up gauge\n\
             ocp_up 1\n\
             # HELP ocp_requests_total Requests classified by cache outcome (error currently covers npm only)\n\
             # TYPE ocp_requests_total counter\n\
             ocp_requests_total{{outcome=\"direct_hit\"}} {}\n\
             ocp_requests_total{{outcome=\"revalidated_hit\"}} {}\n\
             ocp_requests_total{{outcome=\"origin_full_fetch\"}} {}\n\
             ocp_requests_total{{outcome=\"pass_through\"}} {}\n\
             ocp_requests_total{{outcome=\"error\"}} {}\n\
             # HELP ocp_npm_origin_operations_total Logical npm registry fetches including internal lookups and refreshes, counting redirect chains once\n\
             # TYPE ocp_npm_origin_operations_total counter\n\
             ocp_npm_origin_operations_total{{surface=\"packument\"}} {}\n\
             ocp_npm_origin_operations_total{{surface=\"tarball\"}} {}\n\
             ocp_npm_origin_operations_total{{surface=\"attestations\"}} {}\n\
             # HELP ocp_integrity_failures_total Failed digest verifications rejected before publish\n\
             # TYPE ocp_integrity_failures_total counter\n\
             ocp_integrity_failures_total {}\n\
             # HELP ocp_bytes_total Response body bytes by source\n\
             # TYPE ocp_bytes_total counter\n\
             ocp_bytes_total{{source=\"origin\"}} {}\n\
             ocp_bytes_total{{source=\"cache\"}} {}\n\
             # HELP ocp_cache_cas_conflicts_total Shard ledger CAS conflicts\n\
             # TYPE ocp_cache_cas_conflicts_total counter\n\
             ocp_cache_cas_conflicts_total {}\n\
             # HELP ocp_cache_quota_rejections_total Cache fills skipped due to shard quota\n\
             # TYPE ocp_cache_quota_rejections_total counter\n\
             ocp_cache_quota_rejections_total {}\n\
             # HELP ocp_ecosystem_requests_total Requests broken down by upstream ecosystem and surface\n\
             # TYPE ocp_ecosystem_requests_total counter\n",
            s.direct_hits,
            s.revalidated_hits,
            s.origin_full_fetches,
            s.pass_through,
            s.npm_errors,
            s.npm_packument_origin_operations,
            s.npm_tarball_origin_operations,
            s.npm_attestation_origin_operations,
            s.integrity_failures,
            s.origin_body_bytes,
            s.cache_served_bytes,
            cas_conflicts,
            quota_rejections,
        );
        for (name, count) in [
            ("requests", s.outbound_proxy_requests),
            ("body_bytes", s.outbound_proxy_body_bytes),
            ("errors", s.outbound_proxy_errors),
            ("timeouts", s.outbound_proxy_timeouts),
        ] {
            writeln!(out,"# TYPE ocp_outbound_proxy_{name}_total counter\nocp_outbound_proxy_{name}_total {count}")
                .expect("writing to a String is infallible");
        }
        for (ecosystem, surface, count) in s.surfaces() {
            writeln!(out, "ocp_ecosystem_requests_total{{ecosystem=\"{ecosystem}\",surface=\"{surface}\"}} {count}")
                .expect("writing to a String is infallible");
        }
        for (name, count) in [
            ("origin_fetches", s.git_origin_fetches),
            ("origin_pack_bytes", s.git_origin_pack_bytes),
            ("origin_ls_refs", s.git_origin_ls_refs),
            ("visibility_checks", s.git_visibility_checks),
            ("mirror_hits", s.git_mirror_hits),
            ("mirror_pack_bytes", s.git_mirror_pack_bytes),
        ] {
            writeln!(
                out,
                "# TYPE ocp_git_{name}_total counter\nocp_git_{name}_total {count}"
            )
            .expect("writing to a String is infallible");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_with_all_ecosystems() {
        let m = ProxyMetrics::default();
        m.outbound_proxy_requests.fetch_add(2, Ordering::Relaxed);
        m.direct_hits.fetch_add(7, Ordering::Relaxed);
        m.conda_package_requests.fetch_add(3, Ordering::Relaxed);
        m.maven_artifact_requests.fetch_add(5, Ordering::Relaxed);
        m.oci_blob_requests.fetch_add(11, Ordering::Relaxed);

        let text = m.render_prometheus(2, 1);
        assert_eq!(m.snapshot().outbound_proxy_requests, 2);
        assert!(text.contains("ocp_outbound_proxy_requests_total 2\n"));
        assert!(text.contains("ocp_requests_total{outcome=\"direct_hit\"} 7\n"));
        assert!(text.contains("ocp_cache_cas_conflicts_total 2\n"));
        assert!(text.contains("ocp_cache_quota_rejections_total 1\n"));
        for eco in [
            "crates_io",
            "pypi",
            "apt",
            "github",
            "go_proxy",
            "npm",
            "apk",
            "rpm",
            "pacman",
            "git",
            "releases",
            "conda",
            "maven",
            "oci",
            "rubygems",
            "nix",
            "pub",
            "cran",
            "nuget",
            "helm",
        ] {
            assert!(
                text.contains(&format!("ecosystem=\"{eco}\"")),
                "missing Prometheus metric for ecosystem `{eco}`"
            );
        }
        assert!(
            text.contains(
                "ocp_ecosystem_requests_total{ecosystem=\"conda\",surface=\"package\"} 3\n"
            )
        );
        assert!(text.contains(
            "ocp_ecosystem_requests_total{ecosystem=\"maven\",surface=\"artifact\"} 5\n"
        ));
        assert!(
            text.contains("ocp_ecosystem_requests_total{ecosystem=\"oci\",surface=\"blob\"} 11\n")
        );
    }
}
