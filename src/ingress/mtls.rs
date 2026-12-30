use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use crate::OmniCacheProxyError;

use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio_rustls::TlsAcceptor;

/// Loads server certificate chain, server private key, and required client CA bundle
/// to construct a strict mutual-TLS `TlsAcceptor` for data-plane `auth_mode = "mtls"`.
#[allow(deprecated)]
pub fn load_mtls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<TlsAcceptor, OmniCacheProxyError> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let ca_certs = load_certs(client_ca_path)?;

    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(|_| OmniCacheProxyError::Tls {
            component: "client CA",
        })?;
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_| OmniCacheProxyError::Tls {
                component: "client verifier",
            })?;

    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| OmniCacheProxyError::Tls {
            component: "protocol versions",
        })?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|_| OmniCacheProxyError::Tls {
            component: "server certificate and key",
        })?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, OmniCacheProxyError> {
    let file = File::open(path).map_err(|e| OmniCacheProxyError::io("open TLS certificate", e))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| OmniCacheProxyError::Tls {
            component: "certificate PEM",
        })?;
    if certs.is_empty() {
        return Err(OmniCacheProxyError::Tls {
            component: "certificate PEM",
        });
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, OmniCacheProxyError> {
    let file = File::open(path).map_err(|e| OmniCacheProxyError::io("open TLS key", e))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|_| OmniCacheProxyError::Tls {
            component: "private key PEM",
        })?
        .ok_or(OmniCacheProxyError::Tls {
            component: "private key PEM",
        })
}
