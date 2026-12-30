pub mod secrets;

mod proxy;
pub(crate) use proxy::ProxyRules;
pub use proxy::{Proxies, ProxyConfig, TransportConfig};

mod routes;
pub use routes::*;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use url::Url;

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_SINGLE_OBJECT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const DEFAULT_MAX_CONCURRENT_FILL_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const DEFAULT_ADMIN_AUTH_HEADER: &str = "ocp-authorization";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub storage_epoch: u64,
    pub config_revision: u64,
    pub public_base_url: String,
    pub listeners: ListenersConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub routes: RoutesConfig,
    #[serde(default)]
    pub proxies: Proxies,
    #[serde(default)]
    pub transport: TransportConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    pub data_plane: DataPlaneListenerConfig,
    #[serde(default)]
    pub apt_forward: AptForwardListenerConfig,
    pub admin: AdminListenerConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataPlaneAuthMode {
    Open,
    Mtls,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneListenerConfig {
    pub bind: SocketAddr,
    pub auth_mode: DataPlaneAuthMode,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptForwardListenerConfig {
    #[serde(default)]
    pub enabled: bool,
    pub bind: Option<SocketAddr>,
    #[serde(default)]
    pub proxy_auth_required: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminListenerConfig {
    pub bind: SocketAddr,
    #[serde(default = "default_admin_auth_header")]
    pub auth_header: String,
}

fn default_admin_auth_header() -> String {
    DEFAULT_ADMIN_AUTH_HEADER.to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Stateless write-path staging directory (spool files deleted immediately; NOT an L1 read cache).
    pub cache_dir: PathBuf,
    pub shard_count: u32,
    pub max_entries_per_shard: u32,
    pub max_bytes_per_shard: u64,
    #[serde(default = "default_max_single_object_bytes")]
    pub max_single_object_bytes: u64,
    #[serde(default = "default_max_concurrent_fill_bytes")]
    pub max_concurrent_fill_bytes: u64,
}

fn default_max_single_object_bytes() -> u64 {
    DEFAULT_MAX_SINGLE_OBJECT_BYTES
}

fn default_max_concurrent_fill_bytes() -> u64 {
    DEFAULT_MAX_CONCURRENT_FILL_BYTES
}

impl Config {
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(ConfigError::Validation(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, SUPPORTED_SCHEMA_VERSION
            )));
        }
        if self.storage_epoch == 0 {
            return Err(ConfigError::Validation("storage_epoch must be >= 1".into()));
        }
        if self.config_revision == 0 {
            return Err(ConfigError::Validation(
                "config_revision must be >= 1".into(),
            ));
        }

        validate_http_url(&self.public_base_url, "public_base_url")?;
        self.validate_listeners()?;
        self.validate_storage()?;
        self.transport.rules(&self.proxies)?;
        self.routes.validate(&self.proxies)?;
        if self.listeners.apt_forward.enabled {
            let mut roots = std::collections::HashMap::new();
            for (id, route) in &self.routes.apt {
                let url = Url::parse(&route.upstream_base_url)
                    .map_err(|e| ConfigError::Validation(e.to_string()))?;
                let root = (
                    url.host_str().map(str::to_owned),
                    url.port_or_known_default(),
                    url.path().trim_end_matches('/').to_owned(),
                );
                if let Some(other) = roots.insert(root, id) {
                    return Err(ConfigError::Validation(format!(
                        "ambiguous APT forward routes {other} and {id}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_listeners(&self) -> Result<(), ConfigError> {
        let dp = &self.listeners.data_plane;
        if dp.auth_mode == DataPlaneAuthMode::Mtls
            && (dp.tls_cert_path.is_none()
                || dp.tls_key_path.is_none()
                || dp.client_ca_path.is_none())
        {
            return Err(ConfigError::Validation(
                "listeners.data_plane in mtls mode requires tls_cert_path, tls_key_path, and client_ca_path"
                    .into(),
            ));
        }

        if dp.bind == self.listeners.admin.bind {
            return Err(ConfigError::Validation(
                "listeners.admin.bind must be distinct from listeners.data_plane.bind".into(),
            ));
        }

        if self.listeners.apt_forward.enabled {
            let Some(apt_bind) = self.listeners.apt_forward.bind else {
                return Err(ConfigError::Validation(
                    "listeners.apt_forward.bind is required when apt_forward.enabled = true".into(),
                ));
            };
            if apt_bind == dp.bind || apt_bind == self.listeners.admin.bind {
                return Err(ConfigError::Validation(
                    "listeners.apt_forward.bind must be distinct from data_plane and admin listeners"
                        .into(),
                ));
            }
        }

        let auth_hdr = self.listeners.admin.auth_header.trim();
        if auth_hdr.is_empty() || http::header::HeaderName::from_bytes(auth_hdr.as_bytes()).is_err()
        {
            return Err(ConfigError::Validation(format!(
                "invalid listeners.admin.auth_header: `{auth_hdr}`"
            )));
        }
        Ok(())
    }

    fn validate_storage(&self) -> Result<(), ConfigError> {
        let s = &self.storage;
        validate_http_url(&s.endpoint, "storage.endpoint")?;
        if s.region.trim().is_empty() {
            return Err(ConfigError::Validation(
                "storage.region must not be empty".into(),
            ));
        }
        if s.bucket.trim().is_empty() {
            return Err(ConfigError::Validation(
                "storage.bucket must not be empty".into(),
            ));
        }
        if s.cache_dir.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "storage.cache_dir must not be empty".into(),
            ));
        }
        if s.shard_count == 0 {
            return Err(ConfigError::Validation(
                "storage.shard_count must be >= 1".into(),
            ));
        }
        if s.max_entries_per_shard == 0 || s.max_entries_per_shard > 8192 {
            return Err(ConfigError::Validation(
                "storage.max_entries_per_shard must be in 1..=8192 to keep shard CAS index bounded"
                    .into(),
            ));
        }
        if s.max_single_object_bytes == 0 {
            return Err(ConfigError::Validation(
                "storage.max_single_object_bytes must be > 0".into(),
            ));
        }
        if s.max_bytes_per_shard < s.max_single_object_bytes {
            return Err(ConfigError::Validation(
                "storage.max_bytes_per_shard must be >= storage.max_single_object_bytes".into(),
            ));
        }
        if s.max_concurrent_fill_bytes < s.max_single_object_bytes {
            return Err(ConfigError::Validation(
                "storage.max_concurrent_fill_bytes must be >= storage.max_single_object_bytes"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Computes default PyPI sealed-token TTL in seconds: `max(4 * revalidate_after, 2h)`.
    pub fn pypi_sealed_token_ttl_secs(&self, route_id: &str) -> Option<u64> {
        let route = self.routes.pypi.get(route_id)?;
        let four_x = route.revalidate_after_secs.saturating_mul(4);
        Some(four_x.max(2 * 3600))
    }
}

fn validate_route_id(id: &str, ecosystem: &str) -> Result<(), ConfigError> {
    let valid = !id.is_empty()
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        return Err(ConfigError::Validation(format!(
            "invalid {ecosystem} route id `{id}` (allowed: [a-z0-9][a-z0-9_-]*)"
        )));
    }
    Ok(())
}

fn validate_http_url(raw: &str, field: &str) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw)
        .map_err(|e| ConfigError::Validation(format!("{field} is not a valid URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::Validation(format!(
            "{field} scheme must be http or https"
        )));
    }
    if parsed.host_str().is_none_or(|h| h.is_empty()) {
        return Err(ConfigError::Validation(format!(
            "{field} must include a host"
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Validation(format!(
            "{field} must not embed credentials in the URL"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Validation(format!(
            "{field} must not contain query parameters or fragments"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../config.example.toml");

    #[test]
    fn example_config_is_valid() {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).expect("example config must validate");
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.storage_epoch, 1);
        assert_eq!(cfg.storage.max_single_object_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.storage.max_concurrent_fill_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.pypi_sealed_token_ttl_secs("default"), Some(7200));
    }

    #[test]
    fn cargo_redirect_hosts_are_optional_and_must_be_bare_hosts() {
        let mut cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        assert!(!cfg.routes.github["default"].allow_archive_prefix);
        assert!(
            cfg.routes.crates_io["default"]
                .allowed_redirect_hosts
                .is_empty()
        );
        for host in [
            "",
            "*.example.org",
            "https://cdn.example.org",
            "host:9000",
            "x@y",
        ] {
            cfg.routes
                .crates_io
                .get_mut("default")
                .unwrap()
                .allowed_redirect_hosts = vec![host.into()];
            assert!(cfg.validate().is_err(), "{host}");
        }
    }

    #[test]
    fn reject_embedded_github_credentials_or_signed_urls() {
        for url in [
            "https://example.com/?token=private",
            "https://user:pass@example.com",
        ] {
            let mut cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
            cfg.routes
                .github
                .get_mut("default")
                .unwrap()
                .upstream_api_base_url = url.into();
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn mtls_requires_cert_key_and_client_ca() {
        let broken = EXAMPLE_CONFIG.replace("auth_mode = \"open\"", "auth_mode = \"mtls\"");
        let err = Config::from_toml_str(&broken).expect_err("mtls without paths must fail");
        assert!(err.to_string().contains("client_ca_path"));
    }

    #[test]
    fn security_apt_source_forbids_nonzero_revalidate_window() {
        let broken = EXAMPLE_CONFIG.replace(
            "is_security_source = true\nrevalidate_after_secs = 0",
            "is_security_source = true\nrevalidate_after_secs = 60",
        );
        let err = Config::from_toml_str(&broken)
            .expect_err("security source with nonzero window must fail");
        assert!(err.to_string().contains("security source"));
    }

    #[test]
    fn ambiguous_apt_roots_are_only_rejected_for_forward_proxy() {
        let mut cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        let mut duplicate = cfg.routes.apt["debian"].clone();
        duplicate.upstream_base_url = "https://DEB.debian.org:443/debian".into();
        cfg.routes.apt.insert("other".into(), duplicate);
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("ambiguous APT")
        );
        cfg.listeners.apt_forward.enabled = false;
        cfg.validate().unwrap();
    }

    #[test]
    fn embedded_credentials_in_public_base_url_are_rejected() {
        let broken = EXAMPLE_CONFIG.replace(
            "public_base_url = \"https://cache.internal.example.com\"",
            "public_base_url = \"https://user:pass@cache.internal.example.com\"",
        );
        let err = Config::from_toml_str(&broken).expect_err("userinfo in URL must fail");
        assert!(err.to_string().contains("credentials"));
    }

    #[test]
    fn admin_and_data_plane_cannot_share_bind_address() {
        let broken = EXAMPLE_CONFIG.replace(
            "[listeners.admin]\nbind = \"127.0.0.1:9090\"",
            "[listeners.admin]\nbind = \"127.0.0.1:8080\"",
        );
        let err = Config::from_toml_str(&broken).expect_err("shared listener bind must fail");
        assert!(err.to_string().contains("distinct"));
    }
}
