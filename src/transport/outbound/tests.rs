use super::*;
use crate::OmniCacheProxyError;
use crate::transport::TargetPolicy;
use crate::upstreams::common::send_get_following_redirects;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        assert!(data.len() < 8192);
        data.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(data).unwrap().to_ascii_lowercase()
}

fn clients(addr: SocketAddr, read_secs: u64) -> Outbound {
    let cfg = Config::from_toml_str(&format!(
        r#"{}
[proxies.first]
url="http://localhost:{}"
[proxies.second]
url="http://{addr}"
[transport.domains]
"localhost"="first"
"#,
        include_str!("../../../config.example.toml"),
        addr.port()
    ))
    .unwrap();
    Outbound::with_timeouts(&cfg, [read_secs; 3]).unwrap()
}

#[tokio::test]
async fn internal_proxy_permission_applies_only_to_that_endpoint() {
    let resolver = ProxyResolver {
        host: "localhost".into(),
        port: 3128,
    };
    assert!(
        resolver
            .resolve("localhost", 3128)
            .await
            .unwrap()
            .ip()
            .is_loopback()
    );
    assert!(resolver.resolve("localhost", 80).await.is_err());
    assert!(resolver.resolve("127.0.0.1", 3128).await.is_err());
    let policy = TargetPolicy {
        allowed_hosts: vec!["localhost".into()],
        allowed_ports: vec![3128],
        allow_private_upstream: false,
    };
    assert!(matches!(
        ApprovedTarget::approve("http://localhost:3128/", &policy).await,
        Err(OmniCacheProxyError::SsrfBlocked)
    ));
}

#[tokio::test]
async fn redirect_reselects_only_after_approval_and_drops_credentials() {
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = source.local_addr().unwrap();
    let metrics = ProxyMetrics::default();
    let pool = clients(relay.local_addr().unwrap(), 3);
    let first = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut io, _) = source.accept().await.unwrap();
            let head = request(&mut io).await;
            assert!(head.contains("authorization: bearer fixture"));
            assert!(!head.contains("proxy-authorization"));
            io.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://localhost/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        }
    });
    let second = tokio::spawn(async move {
        let (mut io, _) = relay.accept().await.unwrap();
        let connect = request(&mut io).await;
        let dst: SocketAddr = connect.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(dst.ip().is_loopback() && dst.port() == 80);
        assert!(!connect.contains("authorization"));
        io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let head = request(&mut io).await;
        assert!(head.starts_with("get /target ") && !head.contains("authorization"));
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata")
            .await
            .unwrap();
    });
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
    headers.insert(
        header::PROXY_AUTHORIZATION,
        "Basic inbound".parse().unwrap(),
    );
    let mut policy = TargetPolicy::default_http_https(vec!["127.0.0.1".into()], true);
    policy.allowed_ports.push(addr.port());
    let url = format!("http://{addr}/start");
    let client = pool.route(ReadTimeout::Short, None, true, &metrics);
    assert!(
        send_get_following_redirects(client, &url, &policy, &headers, 1, None, "test")
            .await
            .is_err()
    );
    assert_eq!(metrics.outbound_proxy_requests.load(Relaxed), 0);
    policy.allowed_hosts.push("localhost".into());
    let resp = send_get_following_redirects(client, &url, &policy, &headers, 1, None, "test")
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), "data");
    assert_eq!(metrics.outbound_proxy_requests.load(Relaxed), 1);
    assert_eq!(metrics.snapshot().outbound_proxy_body_bytes, 4);
    first.await.unwrap();
    second.await.unwrap();
}

#[tokio::test]
async fn same_origin_keeps_direct_and_proxy_connections_separate() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let target = ApprovedTarget {
        url: "http://origin.test/".parse().unwrap(),
        peer_addr: addr,
    };
    let metrics = ProxyMetrics::default();
    let pool = clients(relay.local_addr().unwrap(), 3);
    let upstream = tokio::spawn(async move {
        let (mut io, _) = origin.accept().await.unwrap();
        request(&mut io).await;
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect")
            .await
            .unwrap();
    });
    let proxy = tokio::spawn(async move {
        let mut conns = Vec::new();
        for body in ["first", "other", "moved"] {
            let (mut io, _) = relay.accept().await.unwrap();
            let dst = if body == "moved" {
                "127.0.0.2:80".parse().unwrap()
            } else {
                addr
            };
            assert!(
                request(&mut io)
                    .await
                    .starts_with(&format!("connect {dst} "))
            );
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert!(request(&mut io).await.contains("host: origin.test"));
            io.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
            conns.push(io);
        }
    });
    let read = async |name: &str, target: &ApprovedTarget| {
        pool.route(ReadTimeout::Short, Some(name), true, &metrics)
            .send(target, Method::GET, HeaderMap::new(), None)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
    };
    let (direct, first) = tokio::join!(read("direct", &target), read("first", &target));
    assert_eq!(direct, "direct");
    assert_eq!(first, "first");
    assert_eq!(read("second", &target).await, "other");
    let moved = ApprovedTarget {
        peer_addr: "127.0.0.2:80".parse().unwrap(),
        ..target
    };
    assert_eq!(read("first", &moved).await, "moved");
    assert_eq!(metrics.snapshot().outbound_proxy_body_bytes, 15);
    upstream.await.unwrap();
    proxy.await.unwrap();
}

#[tokio::test]
async fn proxied_body_timeout_and_truncation_fail_without_counting_missing_bytes() {
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics = ProxyMetrics::default();
    let pool = clients(relay.local_addr().unwrap(), 1);
    let proxy = tokio::spawn(async move {
        for stall in [false, true] {
            let (mut io, _) = relay.accept().await.unwrap();
            request(&mut io).await;
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            request(&mut io).await;
            io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")
                .await
                .unwrap();
            if stall {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    });
    let target = ApprovedTarget {
        url: "http://origin.test/".parse().unwrap(),
        peer_addr: "127.0.0.1:80".parse().unwrap(),
    };
    for timeout in [false, true] {
        let res = pool
            .route(ReadTimeout::Short, Some("first"), true, &metrics)
            .send(&target, Method::GET, HeaderMap::new(), None)
            .await
            .unwrap();
        assert_eq!(
            res.bytes().await.unwrap_err(),
            OmniCacheProxyError::Http {
                proxied: true,
                phase: HttpPhase::Body,
                timeout
            }
        );
    }
    assert_eq!(metrics.snapshot().outbound_proxy_body_bytes, 6);
    assert_eq!(metrics.snapshot().outbound_proxy_errors, 2);
    assert_eq!(metrics.snapshot().outbound_proxy_timeouts, 1);
    proxy.abort();
}

#[tokio::test]
async fn streaming_body_keeps_its_counters_after_the_pool_is_dropped() {
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = clients(relay.local_addr().unwrap(), 3);
    let target = ApprovedTarget {
        url: "http://origin.test/".parse().unwrap(),
        peer_addr: "127.0.0.1:80".parse().unwrap(),
    };
    let proxy = tokio::spawn(async move {
        let (mut io, _) = relay.accept().await.unwrap();
        request(&mut io).await;
        io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        request(&mut io).await;
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata")
            .await
            .unwrap();
    });

    let metrics = ProxyMetrics::default();
    let counters = Arc::downgrade(&metrics.transfer);
    let body = pool
        .route(ReadTimeout::Long, Some("first"), true, &metrics)
        .send(&target, Method::GET, HeaderMap::new(), None)
        .await
        .unwrap()
        .into_download();
    drop(pool);
    drop(metrics);
    let observer = counters.upgrade().unwrap();
    assert_eq!(observer.outbound_proxy_body_bytes.load(Relaxed), 0);
    assert_eq!(body.collect().await.unwrap().to_bytes(), "data");
    assert_eq!(observer.outbound_proxy_body_bytes.load(Relaxed), 4);
    assert_eq!(observer.origin_body_bytes.load(Relaxed), 4);
    drop(observer);
    assert!(counters.upgrade().is_none());
    proxy.await.unwrap();
}
