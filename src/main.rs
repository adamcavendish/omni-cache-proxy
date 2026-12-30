use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};

use omni_cache_proxy::OmniCacheProxyError;
use omni_cache_proxy::cache::backend::RustFsObjectStore;
use omni_cache_proxy::cache::clock::SystemClock;
use omni_cache_proxy::cache::engine::SharedCache;
use omni_cache_proxy::cache::s3_sigv4::{S3Client, S3Config};
use omni_cache_proxy::config::Config;
use omni_cache_proxy::config::secrets::{
    AdminScope, AdminTokenEntry, SigningKeyRing, StorageCredentials, load_secret_env_or_file,
    parse_scoped_admin_tokens,
};
use omni_cache_proxy::server::spawn_replica_with_keys;

#[derive(Debug, Parser)]
#[command(name = "omni-cache-proxy", version, about = "Omni Cache Proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Load and validate a configuration file without starting listeners.
    ValidateConfig {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Print the validated configuration and storage layout summary.
    Info {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Probe an operational HTTP health endpoint (`/healthz` or `/readyz`) for container healthchecks.
    Healthcheck {
        /// Target URL to probe.
        #[arg(long, default_value = "http://127.0.0.1:9090/healthz")]
        url: String,
        /// Timeout in seconds for connect + read.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Run the data-plane and dedicated admin listeners backed by S3/RustFS.
    Serve {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

async fn wait_for_termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

// The sweep is scoped to the serving period and stops when draining starts.
async fn periodic_gc(cache: &SharedCache, interval_secs: u64) -> ! {
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    // Skip the immediate tick so starting replicas do not stampede storage.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let report = cache.gc_all_shards().await;
        tracing::info!(
            storage_epoch = report.storage_epoch,
            reclaimed_objects = report.total_reclaimed_objects,
            failed_shards = report.failed_shards,
            "periodic shard GC sweep completed"
        );
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
async fn run() -> Result<(), OmniCacheProxyError> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::ValidateConfig { config } => {
            let cfg = Config::from_toml_file(&config)?;
            println!(
                "config ok: schema_version={} storage_epoch={} config_revision={} cache_dir={}",
                cfg.schema_version,
                cfg.storage_epoch,
                cfg.config_revision,
                cfg.storage.cache_dir.display()
            );
        }
        Command::Info { config } => {
            let cfg = Config::from_toml_file(&config)?;
            println!(
                "omni-cache-proxy config loaded: public_base_url={} data_plane_auth={:?} shards={} single_obj_cap={}B",
                cfg.public_base_url,
                cfg.listeners.data_plane.auth_mode,
                cfg.storage.shard_count,
                cfg.storage.max_single_object_bytes
            );
        }
        Command::Healthcheck { url, timeout_secs } => {
            let timeout = Duration::from_secs(timeout_secs.max(1));
            let client = aioduct::TokioClient::builder()
                .connect_timeout(timeout)
                .read_timeout(timeout)
                .build()
                .map_err(|_| OmniCacheProxyError::HttpClient)?;
            let resp = client
                .get(&url)
                .map_err(|_| OmniCacheProxyError::InvalidUrl)?
                .send()
                .await
                .map_err(|e| OmniCacheProxyError::Http {
                    proxied: false,
                    phase: omni_cache_proxy::HttpPhase::Request,
                    timeout: e.is_timeout(),
                })?;
            if resp.status() != http::StatusCode::OK {
                return Err(OmniCacheProxyError::Healthcheck(resp.status()));
            }
            println!("ok: {url}");
        }
        Command::Serve { config } => {
            let cfg = Config::from_toml_file(&config)?;
            let strict_secrets = env_flag("OCP_STRICT_SECRETS");

            let access_key = load_secret_env_or_file("OCP_S3_ACCESS_KEY")?.ok_or(
                OmniCacheProxyError::MissingSecret {
                    variable: "OCP_S3_ACCESS_KEY",
                },
            )?;
            let secret_key = load_secret_env_or_file("OCP_S3_SECRET_KEY")?.ok_or(
                OmniCacheProxyError::MissingSecret {
                    variable: "OCP_S3_SECRET_KEY",
                },
            )?;

            let s3 = S3Client::new(S3Config {
                endpoint: cfg.storage.endpoint.clone(),
                region: cfg.storage.region.clone(),
                bucket: cfg.storage.bucket.clone(),
                credentials: StorageCredentials {
                    access_key_id: access_key,
                    secret_access_key: secret_key,
                },
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(30),
            })?;
            if let Err(error) = s3.ensure_bucket().await {
                tracing::warn!(%error, "bucket creation failed, continuing with storage checks");
            }

            let mut tokens = Vec::new();
            if let Some(read_tok) = load_secret_env_or_file("OCP_ADMIN_READ_TOKEN")? {
                tokens.push(AdminTokenEntry {
                    token_id: "admin-read".into(),
                    secret: read_tok,
                    scope: AdminScope::ReadOnly,
                });
            }
            if let Some(refresh_tok) = load_secret_env_or_file("OCP_ADMIN_REFRESH_TOKEN")? {
                tokens.push(AdminTokenEntry {
                    token_id: "admin-refresh".into(),
                    secret: refresh_tok,
                    scope: AdminScope::RefreshRoutes(vec!["*".into()]),
                });
            }
            if let Some(scoped_raw) = load_secret_env_or_file("OCP_ADMIN_SCOPED_TOKENS")? {
                let extra = parse_scoped_admin_tokens(scoped_raw.expose())?;
                tokens.extend(extra);
            }

            let mut signing_map = BTreeMap::new();
            let active_kid = std::env::var("OCP_SIGNING_KID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "k1".to_owned());
            let active_secret = match load_secret_env_or_file("OCP_SIGNING_KEY")? {
                Some(sec) => sec.expose().as_bytes().to_vec(),
                None => {
                    if strict_secrets {
                        return Err(OmniCacheProxyError::MissingSecret {
                            variable: "OCP_SIGNING_KEY",
                        });
                    }
                    tracing::warn!(
                        active_kid = %active_kid,
                        "OCP_SIGNING_KEY not set; using built-in development fallback signing key (set OCP_SIGNING_KEY or OCP_SIGNING_KEY_FILE in production)"
                    );
                    b"omni-cache-proxy-default-signing-key".to_vec()
                }
            };
            signing_map.insert(active_kid.clone(), active_secret);
            if let (Ok(prev_kid), Some(prev_key)) = (
                std::env::var("OCP_SIGNING_PREV_KID"),
                load_secret_env_or_file("OCP_SIGNING_PREV_KEY")?,
            ) {
                let prev_kid = prev_kid.trim().to_owned();
                if !prev_kid.is_empty() {
                    signing_map.insert(prev_kid, prev_key.expose().as_bytes().to_vec());
                }
            }
            let signing_keys = SigningKeyRing {
                active_kid,
                keys: signing_map,
            };

            let replica = spawn_replica_with_keys(
                cfg,
                RustFsObjectStore::new(s3),
                SystemClock,
                tokens,
                signing_keys,
            )
            .await?;

            // Optional periodic shard GC sweeper (disabled when OCP_GC_INTERVAL_SECS=0).
            let gc_interval_secs = env_u64("OCP_GC_INTERVAL_SECS", 300);
            tracing::info!(
                data_plane = %replica.data_plane_addr,
                admin = %replica.admin_addr,
                gc_interval_secs,
                "omni-cache-proxy listening"
            );

            let sig = tokio::select! {
                signal = wait_for_termination_signal() => signal,
                never = periodic_gc(replica.state.cache(), gc_interval_secs), if gc_interval_secs > 0 => never,
            };
            let pre_wait_secs = env_u64("OCP_PRE_SHUTDOWN_WAIT_SECS", 0);
            let drain_secs = env_u64("OCP_SHUTDOWN_DRAIN_SECS", 15);
            tracing::info!(
                signal = sig,
                pre_wait_secs,
                drain_secs,
                "termination signal received; entering drain mode"
            );

            replica.begin_drain();
            if pre_wait_secs > 0 {
                tokio::time::sleep(Duration::from_secs(pre_wait_secs)).await;
            }
            replica.shutdown(Duration::from_secs(drain_secs)).await;
            tracing::info!("omni-cache-proxy shutdown complete");
        }
    }
    Ok(())
}
