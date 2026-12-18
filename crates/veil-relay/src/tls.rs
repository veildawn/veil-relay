use crate::config::{Config, Tls};
use anyhow::{Result, ensure};
use futures::StreamExt;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering::Relaxed},
};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls_acme::{AcmeAcceptor, AcmeConfig, caches::DirCache};
use veil_link_proto::management::now;

#[derive(Clone)]
pub struct Accept {
    pub config: Arc<ServerConfig>,
    acme: Option<AcmeAcceptor>,
    pub expires: Arc<AtomicI64>,
}

fn expiry(cert: &CertificateDer<'_>) -> Result<i64> {
    let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    Ok(x509.validity().not_after.timestamp())
}

#[derive(Debug)]
struct MeteredResolver {
    inner: Arc<dyn ResolvesServerCert>,
    expires: Arc<AtomicI64>,
}

impl ResolvesServerCert for MeteredResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let cert = self.inner.resolve(hello)?;
        if let Some(leaf) = cert.cert.first()
            && let Ok(exp) = expiry(leaf)
        {
            self.expires.store(exp, Relaxed);
        }
        Some(cert)
    }
}

impl Accept {
    pub fn configure(config: &Config) -> Result<Self> {
        let expires = Arc::new(AtomicI64::new(0));
        let (server, acme) = match &config.tls {
            Tls::Manual { cert, key } => {
                let chain = CertificateDer::pem_file_iter(cert)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let expiry = expiry(
                    chain
                        .first()
                        .ok_or_else(|| anyhow::anyhow!("empty certificate chain"))?,
                )?;
                ensure!(expiry > now(), "expired certificate");
                expires.store(expiry, Relaxed);
                let server =
                    ServerConfig::builder_with_provider(iroh_relay::tls::default_provider())
                        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
                        .with_no_client_auth()
                        .with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
                (server, None)
            }
            Tls::Acme { contact, staging } => {
                let mut state = AcmeConfig::new([config.hostname.clone()])
                    .contact(contact.iter().map(|email| format!("mailto:{email}")))
                    .cache(DirCache::new(config.data_dir.join("acme")))
                    .directory_lets_encrypt(!*staging)
                    .state();
                let server = ServerConfig::builder_with_provider(state.crypto_provider())
                    .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(MeteredResolver {
                        inner: state.resolver(),
                        expires: expires.clone(),
                    }));
                let acceptor = state.acceptor();
                tokio::spawn(async move {
                    while let Some(result) = state.next().await {
                        if result.is_err() {
                            eprintln!(r#"{{"event":"acme_error"}}"#);
                        }
                    }
                });
                (server, Some(acceptor))
            }
        };
        Ok(Self {
            config: Arc::new(server),
            acme,
            expires,
        })
    }
    pub async fn accept(&self, tcp: TcpStream) -> Result<Option<TlsStream<TcpStream>>> {
        if let Some(acme) = &self.acme {
            let Some(start) = acme.accept(tcp).await? else {
                return Ok(None);
            };
            Ok(Some(start.into_stream(self.config.clone()).await?))
        } else {
            Ok(Some(
                tokio_rustls::TlsAcceptor::from(self.config.clone())
                    .accept(tcp)
                    .await?,
            ))
        }
    }
}
