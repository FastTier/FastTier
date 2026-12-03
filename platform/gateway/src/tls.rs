//! TLS on both sides of the proxy.

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme, ServerConfig,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, OnceLock},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn parse(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey> {
    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("parsing the certificate chain")?;
    anyhow::ensure!(!chain.is_empty(), "the certificate is empty");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parsing the private key")?;
    let key = rustls::crypto::ring::sign::any_supported_type(&key).context("the private key type is not supported")?;
    Ok(CertifiedKey::new(chain, key))
}

/// The certificate served for each host, replaceable while the listener keeps
/// running. The empty name is the fallback for clients without SNI.
#[derive(Default)]
pub struct CertStore {
    certs: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
    default: ArcSwap<Option<Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore").field("hosts", &self.certs.load().keys().collect::<Vec<_>>()).finish()
    }
}

impl CertStore {
    pub fn set_pem(&self, host: &str, cert_pem: &str, key_pem: &str) -> Result<()> {
        let certified = Arc::new(parse(cert_pem, key_pem)?);
        if host.is_empty() {
            self.default.store(Arc::new(Some(certified)));
        } else {
            let mut certs = (*self.certs.load_full()).clone();
            certs.insert(host.to_ascii_lowercase(), certified);
            self.certs.store(Arc::new(certs));
        }
        Ok(())
    }

    pub fn hosts(&self) -> Vec<String> {
        self.certs.load().keys().cloned().collect()
    }

    /// A listener's acceptor reading this store on every handshake.
    pub fn acceptor(self: &Arc<Self>) -> TlsAcceptor {
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default protocol versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(self.clone())));
        TlsAcceptor::from(Arc::new(config))
    }
}

struct Resolver(Arc<CertStore>);

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        name.and_then(|name| self.0.certs.load().get(&name).cloned()).or_else(|| self.0.default.load_full().as_ref().clone())
    }
}

/// A TLS acceptor for the public listener, from PEM files on disk.
pub fn acceptor_from_pem(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let chain = std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
    let key = std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
    let store = Arc::new(CertStore::default());
    store.set_pem("", &chain, &key)?;
    Ok(store.acceptor())
}

/// Upstream certificates are not checked. The target is addressed by its
/// virtual-network IP and the path to it is already encrypted and
/// authenticated by the overlay, so a name-based check would only reject the
/// self-signed certificates internal services usually carry.
#[derive(Debug)]
struct Unchecked(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn upstream_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let provider = provider();
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Unchecked(provider)))
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    })
}
