//! FastTier access gateway.
//!
//! A reverse proxy that publishes services of a virtual network under public
//! host names. Each application carries an access policy. For a protected
//! application the gateway sends the visitor to the platform to sign in; the
//! platform answers with an EdDSA grant bound to the host, which the gateway
//! verifies against the platform's JWKS and keeps in a cookie.
//!
//! The upstream is reached through the operating system, so it works when the
//! node runs with a TUN device (or the target is otherwise routable).

pub mod acme;
mod proxy;
pub mod tls;

use arc_swap::ArcSwap;
use fasttier_platform_domain::{
    access::{EvaluateRequest, Policy, Subject, evaluate},
    jwt::{Jwk, VerifyRequest, verify},
};
use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::{SystemTime, UNIX_EPOCH}};
use tokio::{io::{AsyncRead, AsyncWrite}, net::TcpListener};

pub use acme::{Acme, AcmeConfig, DIRECTORY, STAGING};
pub use tls::{CertStore, acceptor_from_pem};

pub const CALLBACK_PATH: &str = "/__fasttier/callback";
pub const COOKIE: &str = "ft_gw";

/// One published application, as the network map describes it.
#[derive(Debug, Clone, Deserialize)]
pub struct App {
    pub host: String,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    pub target_ip: String,
    pub target_port: u16,
    #[serde(default)]
    pub policy: Policy,
}

fn default_scheme() -> String {
    "http".into()
}

pub struct Gateway {
    apps: ArcSwap<HashMap<String, App>>,
    keys: ArcSwap<Vec<Jwk>>,
    /// Console page that signs the visitor in and returns a grant.
    login_url: String,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The host of a `Host` header value without port, lower-cased.
pub(crate) fn host_only(value: &str) -> String {
    let value = value.trim();
    let host = match value.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => value.rsplit_once(':').map_or(value, |(h, _)| h),
    };
    host.to_ascii_lowercase()
}

/// What the grant says about the visitor.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    pub subject: String,
    pub email: Option<String>,
    pub role: Option<String>,
}

pub(crate) enum Access {
    Allowed(Option<Identity>),
    Login,
    Denied,
}

impl Gateway {
    pub fn new(login_url: impl Into<String>) -> Arc<Self> {
        Arc::new(Self { apps: ArcSwap::from_pointee(HashMap::new()), keys: ArcSwap::from_pointee(Vec::new()), login_url: login_url.into() })
    }

    /// Replaces the published applications.
    pub fn set_apps(&self, apps: impl IntoIterator<Item = App>) {
        self.apps.store(Arc::new(apps.into_iter().map(|a| (a.host.to_ascii_lowercase(), a)).collect()));
    }

    /// Replaces the platform's signing keys.
    /// Replaces the applications from network-map entries. Entries that do not
    /// parse are skipped with a warning; returns how many were accepted.
    pub fn set_apps_json(&self, entries: &[serde_json::Value]) -> usize {
        let apps: Vec<App> = entries
            .iter()
            .filter_map(|entry| match serde_json::from_value::<App>(entry.clone()) {
                Ok(app) => Some(app),
                Err(error) => {
                    tracing::warn!(%error, "published application skipped");
                    None
                }
            })
            .collect();
        let count = apps.len();
        self.set_apps(apps);
        count
    }

    /// Replaces the verification keys from a JWK set document (`{"keys": [...]}`).
    pub fn set_keys_json(&self, document: &serde_json::Value) -> usize {
        let keys: Vec<Jwk> = document.get("keys").and_then(|k| serde_json::from_value(k.clone()).ok()).unwrap_or_default();
        let count = keys.len();
        self.set_keys(keys);
        count
    }

    pub fn set_keys(&self, keys: Vec<Jwk>) {
        self.keys.store(Arc::new(keys));
    }

    pub fn app_count(&self) -> usize {
        self.apps.load().len()
    }

    /// The host names currently published, the candidates for a certificate.
    pub fn hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.apps.load().keys().cloned().collect();
        hosts.sort();
        hosts
    }

    pub(crate) fn app(&self, host: &str) -> Option<App> {
        self.apps.load().get(host).cloned()
    }

    /// `authority` is the Host header as the visitor sent it (with any port),
    /// so the sign-in page can send the grant back to the same origin.
    pub(crate) fn login_location(&self, authority: &str, https: bool, next: &str) -> String {
        let origin = format!("{}://{authority}", if https { "https" } else { "http" });
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("host", &host_only(authority)).append_pair("origin", &origin).append_pair("next", next);
        let separator = if self.login_url.contains('?') { '&' } else { '?' };
        format!("{}{separator}{}", self.login_url, query.finish())
    }

    /// Verifies a grant for `host`. The error is only for logs.
    pub(crate) fn check_grant(&self, token: &str, host: &str) -> Result<(Identity, i64), String> {
        let verified = verify(&VerifyRequest { token: token.into(), keys: self.keys.load().as_ref().clone(), now: now(), audience: Some(host.into()) })?;
        let claims = verified.claims;
        let text = |key: &str| claims[key].as_str().map(str::to_string);
        let identity = Identity { subject: text("sub").unwrap_or_default(), email: text("email"), role: text("role") };
        Ok((identity, claims["exp"].as_i64().unwrap_or(0) - now()))
    }

    pub(crate) fn decide(&self, app: &App, cookie: Option<&str>) -> Access {
        use fasttier_platform_domain::access::Require;
        if app.policy.require == Require::Public {
            return Access::Allowed(None);
        }
        let Some(token) = cookie else { return Access::Login };
        let Ok((identity, _)) = self.check_grant(token, &app.host.to_ascii_lowercase()) else { return Access::Login };
        let decision = evaluate(&EvaluateRequest {
            policy: app.policy.clone(),
            subject: Subject { email: identity.email.clone(), role: identity.role.clone() },
            now: now(),
        });
        if decision.allow { Access::Allowed(Some(identity)) } else { Access::Denied }
    }

    /// Accepts connections until the task is dropped. With `tls` the listener speaks HTTPS.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, tls: Option<tokio_rustls::TlsAcceptor>) {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(%error, "gateway accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let gateway = self.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(stream) => gateway.serve_io(stream, peer, true).await,
                        Err(error) => tracing::debug!(%peer, %error, "tls handshake failed"),
                    },
                    None => gateway.serve_io(stream, peer, false).await,
                }
            });
        }
    }

    async fn serve_io<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(self: Arc<Self>, io: I, peer: SocketAddr, https: bool) {
        let service = hyper::service::service_fn(move |request| {
            let gateway = self.clone();
            async move { Ok::<_, std::convert::Infallible>(proxy::handle(gateway, request, peer, https).await) }
        });
        let connection = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(io), service).with_upgrades();
        if let Err(error) = connection.await {
            tracing::debug!(%peer, %error, "gateway connection ended");
        }
    }
}

#[cfg(test)]
mod tests;
