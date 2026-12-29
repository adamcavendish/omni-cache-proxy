use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tower::ServiceExt;

use crate::admin::metrics::ProxyMetrics;
use crate::admin::refresh::RefreshManager;
use crate::admin::{AdminState, build_admin_router};
use crate::cache::backend::ObjectStore;
use crate::cache::clock::Clock;
use crate::cache::engine::{SharedCache, SharedCacheConfig};
use crate::cache::spool::SpoolManager;
use crate::config::secrets::{AdminTokenEntry, SigningKeyRing};
use crate::config::{Config, DataPlaneAuthMode};
use crate::ingress::mtls::load_mtls_acceptor;
use crate::ingress::tunnel::{
    TunnelPolicy, approve_connect_target, dial_approved_tunnel, relay_tunnel,
};
use crate::ingress::{ReverseRoute, classify_reverse_path};
use crate::upstreams::{apt::AptAdapter, crates_io::ProxyHttpResponse, oci::oci_v2_ping_response};

mod adapters;
pub use adapters::Adapters;

pub struct RunningReplica {
    pub data_plane_addr: SocketAddr,
    pub apt_forward_addr: Option<SocketAddr>,
    pub admin_addr: SocketAddr,
    pub cache: Arc<SharedCache>,
    pub metrics: Arc<ProxyMetrics>,
    pub adapters: Arc<Adapters>,
    draining: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    data_task: tokio::task::JoinHandle<()>,
    apt_forward_task: Option<tokio::task::JoinHandle<()>>,
    admin_task: tokio::task::JoinHandle<()>,
}

impl RunningReplica {
    /// Marks this replica as draining so `/readyz` immediately returns `503 Service Unavailable`
    /// while existing connections continue to be served.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Gracefully stops accepting new connections and waits up to `drain_timeout` for in-flight
    /// requests to finish before aborting any remaining tasks.
    pub async fn shutdown(self, drain_timeout: Duration) {
        self.draining.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);

        let mut data_task = self.data_task;
        let mut apt_forward_task = self.apt_forward_task;
        let mut admin_task = self.admin_task;

        let wait_all = async {
            let _ = (&mut data_task).await;
            if let Some(ref mut t) = apt_forward_task {
                let _ = t.await;
            }
            let _ = (&mut admin_task).await;
        };

        if tokio::time::timeout(drain_timeout, wait_all).await.is_err() {
            data_task.abort();
            if let Some(t) = apt_forward_task {
                t.abort();
            }
            admin_task.abort();
        }
    }

    pub fn abort(self) {
        self.draining.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        self.data_task.abort();
        if let Some(t) = self.apt_forward_task {
            t.abort();
        }
        self.admin_task.abort();
    }
}

struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = {
            let mut read_buf = ReadBuf::uninit(unsafe { buf.as_mut() });
            match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => read_buf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct HyperUpgradedIo(hyper::upgrade::Upgraded);

impl AsyncRead for HyperUpgradedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut hyper_buf = hyper::rt::ReadBuf::uninit(unsafe { buf.unfilled_mut() });
        match hyper::rt::Read::poll_read(Pin::new(&mut self.0), cx, hyper_buf.unfilled()) {
            Poll::Ready(Ok(())) => {
                let filled = hyper_buf.filled().len();
                unsafe { buf.assume_init(filled) };
                buf.advance(filled);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for HyperUpgradedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

/// Starts a full Omni Cache Proxy replica (data-plane listener in `open` or `mtls` mode +
/// optional independent APT forward listener + dedicated admin listener).
pub async fn spawn_replica(
    cfg: &Config,
    store: Arc<dyn ObjectStore>,
    clock: Arc<dyn Clock>,
    admin_tokens: Vec<AdminTokenEntry>,
) -> Result<RunningReplica, String> {
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(
        "default".to_owned(),
        b"omni-cache-proxy-default-dev-key".to_vec(),
    );
    let signing_keys = Arc::new(SigningKeyRing {
        active_kid: "default".to_owned(),
        keys,
    });
    spawn_replica_with_keys(cfg, store, clock, admin_tokens, signing_keys).await
}

/// Starts a full Omni Cache Proxy replica with an explicit shared `SigningKeyRing`.
pub async fn spawn_replica_with_keys(
    cfg: &Config,
    store: Arc<dyn ObjectStore>,
    clock: Arc<dyn Clock>,
    admin_tokens: Vec<AdminTokenEntry>,
    signing_keys: Arc<SigningKeyRing>,
) -> Result<RunningReplica, String> {
    let cache = SharedCache::new(
        SharedCacheConfig {
            storage_epoch: cfg.storage_epoch,
            shard_count: cfg.storage.shard_count,
            max_entries_per_shard: cfg.storage.max_entries_per_shard,
            max_bytes_per_shard: cfg.storage.max_bytes_per_shard,
            max_single_object_bytes: cfg.storage.max_single_object_bytes,
            ticket_lease_secs: 60,
            clock_skew_margin_secs: 0,
        },
        store,
        Arc::clone(&clock),
    );

    let spool = Arc::new(
        SpoolManager::new(
            cfg.storage.cache_dir.clone(),
            cfg.storage.max_single_object_bytes,
            cfg.storage.max_concurrent_fill_bytes,
        )
        .map_err(|e| format!("failed to initialize cache_dir spool: {e}"))?,
    );

    let metrics = Arc::new(ProxyMetrics::default());
    let refresh_manager = RefreshManager::new(Arc::clone(&clock));

    let adapters = Adapters::build(cfg, &cache, &spool, &clock, &metrics, signing_keys)?;
    let data_router = Router::new()
        .fallback(handle_data_plane)
        .with_state(Arc::clone(&adapters));

    let mtls_acceptor = if cfg.listeners.data_plane.auth_mode == DataPlaneAuthMode::Mtls {
        let cert = cfg
            .listeners
            .data_plane
            .tls_cert_path
            .as_deref()
            .ok_or_else(|| "mtls mode requires tls_cert_path".to_owned())?;
        let key = cfg
            .listeners
            .data_plane
            .tls_key_path
            .as_deref()
            .ok_or_else(|| "mtls mode requires tls_key_path".to_owned())?;
        let ca = cfg
            .listeners
            .data_plane
            .client_ca_path
            .as_deref()
            .ok_or_else(|| "mtls mode requires client_ca_path".to_owned())?;
        Some(load_mtls_acceptor(cert, key, ca)?)
    } else {
        None
    };

    let data_listener = TcpListener::bind(cfg.listeners.data_plane.bind)
        .await
        .map_err(|e| format!("failed to bind data_plane listener: {e}"))?;
    let data_plane_addr = data_listener
        .local_addr()
        .map_err(|e| format!("data_plane local_addr failed: {e}"))?;

    let draining = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Optional dedicated APT Forward Proxy listener (HTTP absolute-form + HTTPS CONNECT tunnel)
    let (apt_forward_addr, apt_forward_task) = if cfg.listeners.apt_forward.enabled {
        let bind = cfg
            .listeners
            .apt_forward
            .bind
            .ok_or_else(|| "apt_forward.bind is required when enabled".to_owned())?;
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|e| format!("failed to bind apt_forward listener: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("apt_forward local_addr failed: {e}"))?;

        let proxy_auth_required = cfg.listeners.apt_forward.proxy_auth_required;
        let expected_proxy_auth = std::env::var("OCP_APT_PROXY_AUTH").ok();
        let apt = &adapters.apt;
        let apt_for_fwd = Arc::clone(apt);
        let metrics_for_fwd = Arc::clone(&metrics);
        let mut tunnel_policy = TunnelPolicy::apt_https_default(
            apt.allowed_forward_hosts(),
            apt.any_private_upstream_allowed(),
        );
        // Allow explicit ports from configured APT routes when running local TLS fixtures.
        for route_id in apt.route_ids() {
            if let Some(rcfg) = apt.route_config(&route_id)
                && let Ok(u) = url::Url::parse(&rcfg.upstream_base_url)
                && let Some(p) = u.port()
                && !tunnel_policy.allowed_ports.contains(&p)
            {
                tunnel_policy.allowed_ports.push(p);
            }
        }
        let tunnel_policy = Arc::new(tunnel_policy);

        let mut apt_shutdown_rx = shutdown_rx.clone();
        let task = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = wait_for_shutdown(&mut apt_shutdown_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accept else {
                    break;
                };
                let apt_h = Arc::clone(&apt_for_fwd);
                let metrics_h = Arc::clone(&metrics_for_fwd);
                let policy_h = Arc::clone(&tunnel_policy);
                let expected_auth_h = expected_proxy_auth.clone();
                tokio::spawn(async move {
                    let conn = http1::Builder::new()
                        .preserve_header_case(true)
                        .serve_connection(
                            TokioIo(stream),
                            service_fn(move |req: Request<Incoming>| {
                                let apt_r = Arc::clone(&apt_h);
                                let metrics_r = Arc::clone(&metrics_h);
                                let policy_r = Arc::clone(&policy_h);
                                let expected_auth_r = expected_auth_h.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_apt_forward_request(
                                            req,
                                            apt_r,
                                            metrics_r,
                                            policy_r,
                                            proxy_auth_required,
                                            expected_auth_r.as_deref(),
                                        )
                                        .await,
                                    )
                                }
                            }),
                        )
                        .with_upgrades();
                    let _ = conn.await;
                });
            }
        });
        (Some(bound_addr), Some(task))
    } else {
        (None, None)
    };

    let admin_router = build_admin_router(AdminState {
        config: Arc::new(cfg.clone()),
        tokens: Arc::new(admin_tokens),
        cache: Arc::clone(&cache),
        metrics: Arc::clone(&metrics),
        refresh_manager,
        adapters: Arc::clone(&adapters),
        apt_forward_addr: apt_forward_addr.map(|a| a.to_string()),
        draining: Arc::clone(&draining),
    });

    let admin_listener = TcpListener::bind(cfg.listeners.admin.bind)
        .await
        .map_err(|e| format!("failed to bind admin listener: {e}"))?;
    let admin_addr = admin_listener
        .local_addr()
        .map_err(|e| format!("admin local_addr failed: {e}"))?;

    let mut data_shutdown_rx = shutdown_rx.clone();
    let data_task = if let Some(acceptor) = mtls_acceptor {
        tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = wait_for_shutdown(&mut data_shutdown_rx) => break,
                    res = data_listener.accept() => res,
                };
                let Ok((tcp_stream, _)) = accept else {
                    break;
                };
                let acc = acceptor.clone();
                let router = data_router.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acc.accept(tcp_stream).await else {
                        return;
                    };
                    let service = service_fn(move |req: Request<Incoming>| {
                        let router = router.clone();
                        async move {
                            let axum_req = req.map(Body::new);
                            router.oneshot(axum_req).await
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(tls_stream), service)
                        .await;
                });
            }
        })
    } else {
        tokio::spawn(async move {
            let _ = axum::serve(data_listener, data_router)
                .with_graceful_shutdown(async move {
                    wait_for_shutdown(&mut data_shutdown_rx).await;
                })
                .await;
        })
    };

    let mut admin_shutdown_rx = shutdown_rx;
    let admin_task = tokio::spawn(async move {
        let _ = axum::serve(admin_listener, admin_router)
            .with_graceful_shutdown(async move {
                wait_for_shutdown(&mut admin_shutdown_rx).await;
            })
            .await;
    });

    Ok(RunningReplica {
        data_plane_addr,
        apt_forward_addr,
        admin_addr,
        cache,
        metrics,
        adapters,
        draining,
        shutdown_tx,
        data_task,
        apt_forward_task,
        admin_task,
    })
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn handle_apt_forward_request(
    req: Request<Incoming>,
    apt: Arc<AptAdapter>,
    metrics: Arc<ProxyMetrics>,
    tunnel_policy: Arc<TunnelPolicy>,
    proxy_auth_required: bool,
    expected_proxy_auth: Option<&str>,
) -> http::Response<Full<Bytes>> {
    if proxy_auth_required {
        let presented = req
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let ok = match (presented, expected_proxy_auth) {
            (Some(p), Some(exp)) => p == exp,
            _ => false,
        };
        if !ok {
            return http::Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header(http::header::PROXY_AUTHENTICATE, "Basic realm=\"omni-apt\"")
                .body(Full::new(Bytes::from_static(
                    b"proxy authentication required",
                )))
                .unwrap();
        }
    }

    // HTTPS CONNECT -> controlled TCP byte tunnel (zero TLS MITM, zero cache I/O)
    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .unwrap_or_default();
        let target = match approve_connect_target(&authority, &tunnel_policy).await {
            Ok(t) => t,
            Err(_) => {
                return http::Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Full::new(Bytes::from_static(b"CONNECT target forbidden")))
                    .unwrap();
            }
        };
        let upstream_io = match dial_approved_tunnel(&target, tunnel_policy.connect_timeout).await {
            Ok(s) => s,
            Err(_) => {
                return http::Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Full::new(Bytes::from_static(
                        b"upstream tunnel connect failed",
                    )))
                    .unwrap();
            }
        };
        metrics.apt_connect_tunnels.fetch_add(1, Ordering::Relaxed);
        metrics.pass_through.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let _ = relay_tunnel(HyperUpgradedIo(upgraded), upstream_io).await;
            }
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    // HTTP absolute-form -> strip Proxy-Authorization and route into configured APT adapter
    let raw_uri = req.uri().to_string();
    let Some((route_id, repo_path)) = apt.match_forward_absolute_uri(&raw_uri) else {
        return http::Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::from_static(
                b"APT forward target is not in configured routes",
            )))
            .unwrap();
    };

    let mut clean_headers = req.headers().clone();
    clean_headers.remove(http::header::PROXY_AUTHORIZATION);

    let proxy_resp = apt
        .handle_with_query(
            &route_id,
            req.method(),
            &repo_path,
            req.uri().query(),
            &clean_headers,
        )
        .await;
    let http_resp = proxy_resp.into_http_response();
    let (parts, body) = http_resp.into_parts();
    http::Response::from_parts(parts, Full::new(body))
}

impl ProxyHttpResponse {
    pub(crate) fn into_axum_response(self, method: &Method) -> Response {
        let http_resp = self.into_http_response();
        let (parts, body) = http_resp.into_parts();
        let body = if *method == Method::HEAD
            && body.is_empty()
            && !parts.headers.contains_key(http::header::CONTENT_LENGTH)
        {
            // Axum infers Content-Length from the body size hint. An empty HEAD
            // body says nothing about the size of the corresponding GET.
            Body::from_stream(Body::empty().into_data_stream())
        } else {
            Body::from(body)
        };
        Response::from_parts(parts, body)
    }
}

async fn read_post_body(method: &Method, req: Request<Body>) -> Result<Bytes, Response> {
    if *method == Method::POST {
        axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
            .await
            .map_err(|_| {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds 16 MiB limit",
                )
                    .into_response()
            })
    } else {
        Ok(Bytes::new())
    }
}

async fn handle_data_plane(State(state): State<Arc<Adapters>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();

    let proxy_resp = match classify_reverse_path(&path) {
        Ok(ReverseRoute::CratesIo {
            route_id,
            remainder,
        }) => {
            state
                .crates_io
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Pypi {
            route_id,
            remainder,
        }) => {
            return state
                .pypi
                .handle_http(&route_id, &method, &remainder, &headers)
                .await;
        }
        Ok(ReverseRoute::Apt {
            route_id,
            remainder,
        }) => {
            state
                .apt
                .handle_with_query(&route_id, &method, &remainder, query.as_deref(), &headers)
                .await
        }
        Ok(ReverseRoute::GitHub { route_id, surface }) => {
            let req_body = match read_post_body(&method, req).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            state
                .github
                .handle(
                    &route_id,
                    surface,
                    &method,
                    query.as_deref(),
                    &headers,
                    req_body,
                )
                .await
        }
        Ok(ReverseRoute::GoProxy {
            route_id,
            remainder,
        }) => {
            state
                .go_proxy
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Npm {
            route_id,
            remainder,
        }) => {
            state
                .npm
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Apk {
            route_id,
            remainder,
        }) => {
            state
                .apk
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Rpm {
            route_id,
            remainder,
        }) => {
            state
                .rpm
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Pacman {
            route_id,
            remainder,
        }) => {
            state
                .pacman
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Git {
            route_id,
            remainder,
        }) => {
            let req_body = match read_post_body(&method, req).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            state
                .git
                .handle(
                    &route_id,
                    &method,
                    &remainder,
                    query.as_deref(),
                    &headers,
                    req_body,
                )
                .await
        }
        Ok(ReverseRoute::Releases {
            route_id,
            remainder,
        }) => {
            state
                .releases
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Conda {
            route_id,
            remainder,
        }) => {
            state
                .conda
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Maven {
            route_id,
            remainder,
        }) => {
            state
                .maven
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::OciPing) => {
            let mut resp = oci_v2_ping_response();
            if method == Method::HEAD {
                resp.body = Bytes::new();
            }
            resp
        }
        Ok(ReverseRoute::Oci {
            route_id,
            remainder,
        }) => {
            state
                .oci
                .handle(&route_id, &method, &remainder, query.as_deref(), &headers)
                .await
        }
        Ok(ReverseRoute::RubyGems {
            route_id,
            remainder,
        }) => {
            state
                .rubygems
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Nix {
            route_id,
            remainder,
        }) => {
            state
                .nix
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Pub {
            route_id,
            remainder,
        }) => {
            state
                .pub_dart
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Cran {
            route_id,
            remainder,
        }) => {
            state
                .cran
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::NuGet {
            route_id,
            remainder,
        }) => {
            state
                .nuget
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Ok(ReverseRoute::Helm {
            route_id,
            remainder,
        }) => {
            state
                .helm
                .handle(&route_id, &method, &remainder, &headers)
                .await
        }
        Err(_) => return (StatusCode::NOT_FOUND, "unknown proxy route").into_response(),
    };

    proxy_resp.into_axum_response(&method)
}
