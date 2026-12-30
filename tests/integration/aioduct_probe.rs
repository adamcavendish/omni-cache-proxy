use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use omni_cache_proxy::ingress::tunnel::{
    TunnelPolicy, approve_connect_target, dial_approved_tunnel, relay_tunnel,
};
use omni_cache_proxy::transport::{ApprovedTarget, TargetPolicy, build_upstream_client};

/// Tokio IO adapter for hyper 1.x server connections without pulling in hyper-util.
struct TokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let n = {
            let mut read_buf = tokio::io::ReadBuf::uninit(unsafe { buf.as_mut() });
            match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
                std::task::Poll::Ready(Ok(())) => read_buf.filled().len(),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn spawn_http1_server<F, Fut, B>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<B>, std::convert::Infallible>>
        + Send
        + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), service_fn(move |req| h(req)))
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn probe_raw_bytes_no_decompression_conditional_304_and_no_default_ua() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(b"raw-payload-for-omni-cache-proxy")
        .unwrap();
    let gz_bytes = Bytes::from(encoder.finish().unwrap());
    let gz_for_srv = gz_bytes.clone();

    let saw_ua = Arc::new(AtomicUsize::new(0));
    let saw_ua_srv = Arc::clone(&saw_ua);

    let addr = spawn_http1_server(move |req: Request<Incoming>| {
        let gz = gz_for_srv.clone();
        let ua_counter = Arc::clone(&saw_ua_srv);
        async move {
            if req.headers().contains_key(http::header::USER_AGENT) {
                ua_counter.fetch_add(1, Ordering::SeqCst);
            }
            if req
                .headers()
                .get(http::header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some("\"gzip-v1\"")
            {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(http::header::ETAG, "\"gzip-v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_ENCODING, "gzip")
                .header(http::header::ETAG, "\"gzip-v1\"")
                .header(http::header::CONTENT_LENGTH, gz.len().to_string())
                .body(Full::new(gz))
                .unwrap())
        }
    })
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let url = format!("http://{addr}/index.gz");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "aioduct must preserve Content-Encoding without decompressing"
    );
    let body = resp.bytes().await.unwrap();
    assert_eq!(body, gz_bytes, "aioduct must return exact raw gzip bytes");
    assert_eq!(
        saw_ua.load(Ordering::SeqCst),
        0,
        "no_default_headers must not inject User-Agent"
    );

    let cond = client
        .get(&url)
        .unwrap()
        .header(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("\"gzip-v1\""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(cond.status(), StatusCode::NOT_MODIFIED);
    assert!(cond.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn probe_redirect_not_auto_followed() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&target_hits);

    let addr = spawn_http1_server(move |req: Request<Incoming>| {
        let hits = Arc::clone(&hits_srv);
        async move {
            if req.uri().path() == "/target" {
                hits.fetch_add(1, Ordering::SeqCst);
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"secret")))
                    .unwrap());
            }
            Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(http::header::LOCATION, "/target")
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
    })
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let resp = client
        .get(&format!("http://{addr}/release"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/target")
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must not be auto-followed"
    );
}

#[tokio::test]
async fn probe_streaming_cancellation_aborts_cleanly() {
    let upstream_dropped = Arc::new(Notify::new());
    let drop_flag = Arc::clone(&upstream_dropped);

    let addr = spawn_http1_server(move |_req: Request<Incoming>| {
        let flag = Arc::clone(&drop_flag);
        async move {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(1);
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(Frame::data(Bytes::from(vec![b'a'; 16 * 1024]))))
                    .await;
                // Wait until receiver disconnects when client drops response stream
                tx.closed().await;
                flag.notify_one();
            });
            let stream = tokio_stream_from_mpsc(rx);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(StreamBody::new(stream))
                .unwrap())
        }
    })
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let resp = client
        .get(&format!("http://{addr}/slow-stream"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let first = body
        .frame()
        .await
        .expect("must receive first frame")
        .unwrap()
        .into_data()
        .expect("first frame must be data");
    assert!(!first.is_empty());
    // Cancel by dropping response body before EOF
    drop(body);

    tokio::time::timeout(Duration::from_secs(3), upstream_dropped.notified())
        .await
        .expect("dropping aioduct response stream should propagate cancellation upstream");
}

fn tokio_stream_from_mpsc(
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
) -> impl futures_core::Stream<Item = Result<Frame<Bytes>, std::io::Error>> {
    struct RxStream(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>);
    impl futures_core::Stream for RxStream {
        type Item = Result<Frame<Bytes>, std::io::Error>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
    RxStream(rx)
}

#[tokio::test]
async fn probe_ssrf_resolver_blocks_localhost_on_both_request_and_forward_and_force_addr_pins_peer()
{
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let observed_host = Arc::new(tokio::sync::Mutex::new(String::new()));
    let host_srv = Arc::clone(&observed_host);

    let addr = spawn_http1_server(move |req: Request<Incoming>| {
        let hits = Arc::clone(&hits_srv);
        let host_lock = Arc::clone(&host_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if let Some(h) = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
            {
                *host_lock.lock().await = h.to_owned();
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"ok")))
                .unwrap())
        }
    })
    .await;

    // 1. Public-only client must block `localhost` on BOTH `get()` and `forward()`.
    let public_client =
        build_upstream_client(false, Duration::from_secs(5), Duration::from_secs(5)).unwrap();

    let req_err = public_client
        .get(&format!("http://localhost:{}/secret", addr.port()))
        .unwrap()
        .send()
        .await
        .expect_err("public-only client must block localhost on request()");
    println!("SSRF request() blocked error: {req_err}");

    let incoming = Request::builder()
        .method(Method::GET)
        .uri("/secret")
        .header(http::header::HOST, "proxy.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let fwd_err = public_client
        .forward(incoming)
        .upstream(
            format!("http://localhost:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .expect_err("public-only client must block localhost on forward()");
    println!("SSRF forward() blocked error: {fwd_err}");
    assert!(
        fwd_err.to_string().contains("blocked disallowed IP"),
        "expected SSRF block error on forward(), got: {fwd_err}"
    );

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "local listener must receive zero hits when SSRF blocks localhost"
    );

    // 2. ApprovedTarget rejects literal 127.0.0.1 when allow_private_upstream = false
    let policy = TargetPolicy {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_upstream: false,
        allowed_ports: vec![addr.port()],
    };
    assert!(
        ApprovedTarget::approve(&format!("http://{addr}/secret"), &policy)
            .await
            .is_err(),
        "ApprovedTarget must reject IP-literal loopback when allow_private_upstream = false"
    );

    // 3. RequestBuilderSend::force_addr() dials pinned peer while preserving logical Host header
    let private_client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let resp = private_client
        .get("http://crates.example.invalid/api/v1/crates")
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        observed_host.lock().await.as_str(),
        "crates.example.invalid"
    );
}

#[tokio::test]
async fn probe_forward_strips_proxy_auth_and_hop_headers_but_preserves_upstream_authorization() {
    let seen_auth = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let seen_proxy_auth = Arc::new(AtomicUsize::new(0));
    let seen_hop_secret = Arc::new(AtomicUsize::new(0));

    let auth_srv = Arc::clone(&seen_auth);
    let pa_srv = Arc::clone(&seen_proxy_auth);
    let hop_srv = Arc::clone(&seen_hop_secret);

    let addr = spawn_http1_server(move |req: Request<Incoming>| {
        let auth_lock = Arc::clone(&auth_srv);
        let pa = Arc::clone(&pa_srv);
        let hop = Arc::clone(&hop_srv);
        async move {
            if req
                .headers()
                .contains_key(http::header::PROXY_AUTHORIZATION)
            {
                pa.fetch_add(1, Ordering::SeqCst);
            }
            if req.headers().contains_key("x-hop-secret") {
                hop.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(a) = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                *auth_lock.lock().await = Some(a.to_owned());
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"forwarded")))
                .unwrap())
        }
    })
    .await;

    let client =
        build_upstream_client(true, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
    let incoming = Request::builder()
        .method(Method::GET)
        .uri("/private/repo")
        .header(http::header::HOST, "proxy.example")
        .header(http::header::AUTHORIZATION, "Bearer ghp_upstream_token")
        .header(http::header::PROXY_AUTHORIZATION, "Basic cHJveHk6c2VjcmV0")
        .header(http::header::CONNECTION, "keep-alive, x-hop-secret")
        .header("x-hop-secret", "must-be-stripped")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(incoming)
        .upstream(format!("http://{addr}").parse::<http::Uri>().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.bytes().await.unwrap(),
        Bytes::from_static(b"forwarded")
    );
    assert_eq!(
        seen_auth.lock().await.as_deref(),
        Some("Bearer ghp_upstream_token")
    );
    assert_eq!(seen_proxy_auth.load(Ordering::SeqCst), 0);
    assert_eq!(seen_hop_secret.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[allow(deprecated)]
async fn probe_inbound_apt_connect_tunnel_with_end_to_end_tls() {
    // 1. Start a real TLS upstream server with a self-signed cert for `deb.example.test`.
    let cert = rcgen::generate_simple_self_signed(vec!["deb.example.test".to_owned()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let tls_server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_server_cfg));

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = upstream_listener.accept().await
            && let Ok(mut tls_stream) = acceptor.accept(tcp).await
        {
            let mut req_buf = [0u8; 512];
            let _ = tls_stream.read(&mut req_buf).await;
            let _ = tls_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\ntunnel-tls-valid",
                )
                .await;
            let _ = tls_stream.shutdown().await;
        }
    });

    // 2. Start a minimal Hyper HTTP/1.1 CONNECT proxy using `ingress::tunnel`.
    let policy = Arc::new(TunnelPolicy {
        allowed_hosts: vec!["127.0.0.1".into()],
        allowed_ports: vec![upstream_addr.port()],
        allow_private_upstream: true,
        connect_timeout: Duration::from_secs(5),
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = proxy_listener.accept().await {
            let pol = Arc::clone(&policy);
            tokio::spawn(async move {
                let conn = http1::Builder::new()
                    .preserve_header_case(true)
                    .serve_connection(
                        TokioIo(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let pol = Arc::clone(&pol);
                            async move {
                                if req.method() != Method::CONNECT {
                                    return Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::METHOD_NOT_ALLOWED)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                let authority = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                let target = match approve_connect_target(&authority, &pol).await {
                                    Ok(t) => t,
                                    Err(_) => {
                                        return Ok(Response::builder()
                                            .status(StatusCode::FORBIDDEN)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                };
                                // Dial upstream BEFORE confirming 200 to client
                                let upstream_io = match dial_approved_tunnel(
                                    &target,
                                    pol.connect_timeout,
                                )
                                .await
                                {
                                    Ok(s) => s,
                                    Err(_) => {
                                        return Ok(Response::builder()
                                            .status(StatusCode::BAD_GATEWAY)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                };
                                tokio::spawn(async move {
                                    if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                        let _ =
                                            relay_tunnel(HyperUpgradedIo(upgraded), upstream_io)
                                                .await;
                                    }
                                });
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }),
                    )
                    .with_upgrades();
                let _ = conn.await;
            });
        }
    });

    // 3a. Disallowed CONNECT target must receive 403 Forbidden.
    let mut bad_sock = TcpStream::connect(proxy_addr).await.unwrap();
    bad_sock
        .write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf = [0u8; 256];
    let n = bad_sock.read(&mut resp_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&resp_buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 403"),
        "disallowed CONNECT target must be rejected with 403"
    );

    // 3b. Allowed CONNECT target establishes raw TCP tunnel; client performs end-to-end TLS handshake.
    let mut sock = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        upstream_addr.port(),
        upstream_addr.port()
    );
    sock.write_all(connect_req.as_bytes()).await.unwrap();
    let n = sock.read(&mut resp_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&resp_buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200"),
        "approved CONNECT target must return 200"
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let tls_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_client_cfg));
    let server_name = rustls::pki_types::ServerName::try_from("deb.example.test").unwrap();
    let mut tls_client = connector.connect(server_name, sock).await.unwrap();
    tls_client
        .write_all(b"GET /dists/bookworm/InRelease HTTP/1.1\r\nHost: deb.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut tls_resp = Vec::new();
    tls_client.read_to_end(&mut tls_resp).await.unwrap();
    let tls_text = String::from_utf8(tls_resp).unwrap();
    assert!(tls_text.ends_with("tunnel-tls-valid"));
}

struct HyperUpgradedIo(hyper::upgrade::Upgraded);

impl tokio::io::AsyncRead for HyperUpgradedIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut hyper_buf = hyper::rt::ReadBuf::uninit(unsafe { buf.unfilled_mut() });
        match hyper::rt::Read::poll_read(std::pin::Pin::new(&mut self.0), cx, hyper_buf.unfilled())
        {
            std::task::Poll::Ready(Ok(())) => {
                let filled = hyper_buf.filled().len();
                unsafe { buf.assume_init(filled) };
                buf.advance(filled);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for HyperUpgradedIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}

mod outbound;
