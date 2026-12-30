use std::{sync::Arc, time::Duration};

use aioduct::{ProxyConfig, TokioClient};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[allow(deprecated)]
fn certificate(host: &str) -> (TlsAcceptor, String) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], cert.signing_key.into())
    .unwrap();
    (TlsAcceptor::from(Arc::new(config)), cert.cert.pem())
}

async fn headers(io: &mut (impl AsyncRead + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 8192);
        bytes.push(io.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap().to_ascii_lowercase()
}

async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    let request = headers(&mut stream).await;
    assert!(request.starts_with("get /info/refs "));
    assert!(request.contains("\r\nhost: origin.test\r\n"));
    assert!(!request.contains("proxy-authorization"));
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
}

async fn tunnel(mut stream: impl AsyncRead + AsyncWrite + Unpin, addr: std::net::SocketAddr) {
    let request = headers(&mut stream).await;
    assert!(request.starts_with(&format!("connect {addr} http/1.1\r\n")));
    assert!(request.contains("\r\nproxy-authorization: basic "));
    let mut upstream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
}

async fn probe(proxy_tls: bool, origin_tls: bool, bad_name: Option<&str>) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = proxy.local_addr().unwrap();
    let (proxy_acceptor, proxy_cert) = certificate(if bad_name == Some("proxy") {
        "wrong.test"
    } else {
        "proxy.test"
    });
    let (origin_acceptor, origin_cert) = certificate(if bad_name == Some("origin") {
        "wrong.test"
    } else {
        "origin.test"
    });
    let server = tokio::spawn(async move {
        let (socket, _) = origin.accept().await.unwrap();
        if origin_tls {
            if let Ok(tls) = origin_acceptor.accept(socket).await {
                assert_eq!(tls.get_ref().1.server_name(), Some("origin.test"));
                serve(tls).await;
            }
        } else {
            serve(socket).await;
        }
    });
    let relay = tokio::spawn(async move {
        let (socket, _) = proxy.accept().await.unwrap();
        if proxy_tls {
            if let Ok(tls) = proxy_acceptor.accept(socket).await {
                assert_eq!(tls.get_ref().1.server_name(), Some("proxy.test"));
                tunnel(tls, addr).await;
            }
        } else {
            tunnel(socket, addr).await;
        }
    });
    let config = if proxy_tls {
        ProxyConfig::https(&format!("https://proxy.test:{}", endpoint.port()))
    } else {
        ProxyConfig::http(&format!("http://proxy.test:{}", endpoint.port()))
    }
    .unwrap()
    .basic_auth("test", "fixture");
    let client = TokioClient::builder()
        .proxy(config)
        .resolve("proxy.test", endpoint)
        .add_root_certificates_pem_bundle(format!("{proxy_cert}\n{origin_cert}").as_bytes())
        .unwrap()
        .connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let scheme = if origin_tls { "https" } else { "http" };
    let result = client
        .get(&format!("{scheme}://origin.test/info/refs"))
        .unwrap()
        .force_addr(addr)
        .send()
        .await;
    if bad_name.is_some() {
        assert!(result.is_err());
        server.abort();
        relay.abort();
    } else {
        assert_eq!(result.unwrap().text().await.unwrap(), "hello");
        server.await.unwrap();
        relay.await.unwrap();
    }
}

#[tokio::test]
async fn connect_pins_only_the_origin_and_keeps_both_tls_names() {
    for proxy_tls in [false, true] {
        for origin_tls in [false, true] {
            probe(proxy_tls, origin_tls, None).await;
        }
    }
    probe(true, true, Some("origin")).await;
    probe(true, true, Some("proxy")).await;
}
