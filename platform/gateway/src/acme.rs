//! Certificates from an ACME CA (RFC 8555), proved over HTTP-01.
//!
//! The CA fetches `http://<host>/.well-known/acme-challenge/<token>` from the
//! gateway's challenge listener, so the host must point at this node and port 80
//! must reach it. Issued certificates are cached on disk and reloaded into the
//! TLS listener without a restart.

use crate::tls::CertStore;
use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, KeyPair};
use std::{collections::HashMap, net::SocketAddr, path::{Path, PathBuf}, sync::Arc, time::{Duration, SystemTime}};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Mutex, RwLock},
};

/// Let's Encrypt production.
pub const DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging, for trying things out without spending production rate limits.
pub const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const PREFIX: &str = "/.well-known/acme-challenge/";
/// Renew well before the 90-day lifetime ends.
const RENEW_AFTER: Duration = Duration::from_secs(60 * 24 * 60 * 60);
const POLL: RetryPolicy = RetryPolicy::new().initial_delay(Duration::from_secs(2)).backoff(1.5).timeout(Duration::from_secs(180));

#[derive(Debug, Clone)]
pub struct AcmeConfig {
    pub directory_url: String,
    /// Contact address, e.g. `admin@example.com`.
    pub contact: String,
    pub cache_dir: PathBuf,
    /// Where the CA reaches the challenge listener, usually port 80.
    pub http_listen: SocketAddr,
}

impl AcmeConfig {
    pub fn new(contact: impl Into<String>, cache_dir: impl Into<PathBuf>, http_listen: SocketAddr) -> Self {
        Self { directory_url: DIRECTORY.into(), contact: contact.into(), cache_dir: cache_dir.into(), http_listen }
    }

    fn contact_uri(&self) -> String {
        if self.contact.contains(':') { self.contact.clone() } else { format!("mailto:{}", self.contact) }
    }
}

pub struct Acme {
    config: AcmeConfig,
    /// Token to key authorization, filled while an order is pending.
    challenges: RwLock<HashMap<String, String>>,
    account: Mutex<Option<Account>>,
}

impl Acme {
    pub fn new(config: AcmeConfig) -> Self {
        Self { config, challenges: RwLock::new(HashMap::new()), account: Mutex::new(None) }
    }

    pub fn config(&self) -> &AcmeConfig {
        &self.config
    }

    /// Makes `token` answerable, e.g. by tests.
    pub async fn add_challenge(&self, token: &str, key_authorization: &str) {
        self.challenges.write().await.insert(token.to_string(), key_authorization.to_string());
    }

    /// The body a challenge request should return, if the token is live.
    pub async fn challenge_response(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(PREFIX)?.split('?').next()?;
        self.challenges.read().await.get(token).cloned()
    }

    /// Answers challenge requests until the listener fails.
    pub async fn serve_challenges(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { continue };
            let me = self.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or_default();
                let response = match me.challenge_response(path).await {
                    Some(body) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
                    None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }

    /// Certifies every host that is missing a fresh certificate and installs all
    /// cached ones into `store`. Returns the hosts that could not be certified.
    pub async fn ensure(&self, store: &CertStore, hosts: &[String]) -> Vec<String> {
        let mut failed = Vec::new();
        for host in hosts {
            if host.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            let dir = self.config.cache_dir.join(host);
            let (cert_file, key_file) = (dir.join("cert.pem"), dir.join("key.pem"));
            let cached = read_optional(&cert_file).zip(read_optional(&key_file)).filter(|_| fresh(&cert_file));
            if let Some((cert, key)) = cached {
                if !store.hosts().contains(host) {
                    if let Err(error) = store.set_pem(host, &cert, &key) {
                        tracing::warn!(%host, error = %format_args!("{error:#}"), "cached certificate is unusable");
                        failed.push(host.clone());
                    }
                }
                continue;
            }
            match self.obtain(host).await {
                Ok((cert, key)) => {
                    if let Err(error) = std::fs::create_dir_all(&dir).and_then(|_| {
                        std::fs::write(&cert_file, &cert)?;
                        std::fs::write(&key_file, &key)
                    }) {
                        tracing::warn!(%host, %error, "writing the certificate failed");
                    }
                    if let Err(error) = store.set_pem(host, &cert, &key) {
                        tracing::warn!(%host, error = %format_args!("{error:#}"), "installing the certificate failed");
                        failed.push(host.clone());
                    } else {
                        tracing::info!(%host, "certificate issued");
                    }
                }
                Err(error) => {
                    tracing::warn!(%host, error = %format_args!("{error:#}"), "issuing a certificate failed");
                    failed.push(host.clone());
                }
            }
        }
        failed
    }

    async fn account(&self) -> Result<Account> {
        let mut slot = self.account.lock().await;
        if let Some(account) = slot.as_ref() {
            return Ok(account.clone());
        }
        let credentials_file = self.config.cache_dir.join("account.json");
        let builder = || Account::builder().context("building the ACME client");
        let account = match read_optional(&credentials_file).and_then(|text| serde_json::from_str::<AccountCredentials>(&text).ok()) {
            Some(credentials) => builder()?.from_credentials(credentials).await.context("restoring the ACME account")?,
            None => {
                let contact = [self.config.contact_uri()];
                let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
                let (account, credentials) = builder()?
                    .create(&NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false }, self.config.directory_url.clone(), None)
                    .await
                    .context("creating the ACME account")?;
                std::fs::create_dir_all(&self.config.cache_dir).ok();
                std::fs::write(&credentials_file, serde_json::to_vec(&credentials)?).context("saving the ACME account")?;
                account
            }
        };
        *slot = Some(account.clone());
        Ok(account)
    }

    /// Orders a certificate for one host: `(chain PEM, private key PEM)`.
    async fn obtain(&self, host: &str) -> Result<(String, String)> {
        let account = self.account().await?;
        let identifiers = [Identifier::Dns(host.to_string())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                let mut handle = authorization.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("no http-01 challenge offered"))?;
                let token = handle.token.clone();
                let key_authorization = handle.key_authorization().as_str().to_string();
                self.add_challenge(&token, &key_authorization).await;
                handle.set_ready().await.context("answering the challenge")?;
                self.challenges.write().await.remove(&token);
            }
        }
        // The CA validates the challenges while the order moves to ready.
        if order.poll_ready(&POLL).await? != OrderStatus::Ready {
            bail!("the order is not ready");
        }

        let params = CertificateParams::new(vec![host.to_string()])?;
        let key = KeyPair::generate()?;
        let csr = params.serialize_request(&key)?;
        order.finalize_csr(csr.der()).await.context("finalizing the order")?;
        let chain = order.poll_certificate(&POLL).await.context("collecting the certificate")?;
        Ok((chain, key.serialize_pem()))
    }
}

fn read_optional(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// A cached certificate is reused until it is old enough to renew.
fn fresh(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age < RENEW_AFTER)
}
