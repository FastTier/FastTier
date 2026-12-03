//! Request handling: sign-in redirect, grant callback and the reverse proxy.

use crate::{Access, App, CALLBACK_PATH, COOKIE, Gateway, Identity, host_only, tls};
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::Incoming,
    header::{CONNECTION, COOKIE as COOKIE_HEADER, HOST, HeaderName, HeaderValue, LOCATION, SET_COOKIE, UPGRADE},
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

type Body = BoxBody<Bytes, hyper::Error>;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HOP_BY_HOP: [&str; 8] = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];

fn body(text: impl Into<Bytes>) -> Body {
    Full::new(text.into()).map_err(|never| match never {}).boxed()
}

fn text(status: u16, message: &'static str) -> Response<Body> {
    let mut response = Response::new(body(message));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

fn redirect(status: u16, location: &str) -> Response<Body> {
    let mut response = text(status, "");
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

/// Only same-site paths are valid redirect targets after sign-in.
fn safe_next(next: &str) -> &str {
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') && !next.contains(['\r', '\n']) { next } else { "/" }
}

pub(crate) async fn handle(gateway: Arc<Gateway>, request: Request<Incoming>, peer: SocketAddr, https: bool) -> Response<Body> {
    let authority = request.headers().get(HOST).and_then(|v| v.to_str().ok()).map(str::to_ascii_lowercase).or_else(|| request.uri().authority().map(|a| a.as_str().to_ascii_lowercase())).unwrap_or_default();
    let host = host_only(&authority);
    let Some(app) = gateway.app(&host) else { return text(404, "unknown host") };
    if request.uri().path() == CALLBACK_PATH {
        return callback(&gateway, &host, https, request.uri().query().unwrap_or_default());
    }
    let cookie = cookie_value(request.headers(), COOKIE);
    let identity = match gateway.decide(&app, cookie.as_deref()) {
        Access::Allowed(identity) => identity,
        Access::Login => {
            let next = request.uri().path_and_query().map_or("/", |p| p.as_str());
            return redirect(302, &gateway.login_location(&authority, https, next));
        }
        Access::Denied => return text(403, "access denied"),
    };
    match forward(&app, request, identity, peer, https, &host).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%host, target = %format_args!("{}:{}", app.target_ip, app.target_port), error = %format_args!("{error:#}"), "upstream failed");
            text(502, "bad gateway")
        }
    }
}

fn callback(gateway: &Gateway, host: &str, https: bool, query: &str) -> Response<Body> {
    let mut token = None;
    let mut next = String::from("/");
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "token" => token = Some(value.into_owned()),
            "next" => next = value.into_owned(),
            _ => {}
        }
    }
    let Some(token) = token else { return text(400, "missing grant") };
    let remaining = match gateway.check_grant(&token, host) {
        Ok((_, remaining)) => remaining.max(0),
        Err(error) => {
            tracing::info!(%host, %error, "grant rejected");
            return text(400, "invalid grant");
        }
    };
    let secure = if https { "; Secure" } else { "" };
    let mut response = redirect(303, safe_next(&next));
    if let Ok(value) = HeaderValue::from_str(&format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={remaining}{secure}")) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE) && headers.get_all(CONNECTION).iter().filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<String> = headers.get_all(CONNECTION).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(|t| t.trim().to_ascii_lowercase()).collect();
    for name in HOP_BY_HOP.iter().copied().chain(listed.iter().map(String::as_str)) {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
}

fn prepare_headers(headers: &mut HeaderMap, upgrade: bool, identity: Option<&Identity>, peer: SocketAddr, https: bool, host: &str) {
    let upgrade_value = headers.get(UPGRADE).cloned();
    strip_hop_by_hop(headers);
    if let (true, Some(value)) = (upgrade, upgrade_value) {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, value);
    }

    let spoofed: Vec<HeaderName> = headers.keys().filter(|k| k.as_str().starts_with("x-fasttier-")).cloned().collect();
    for name in spoofed {
        headers.remove(name);
    }
    let kept: Vec<String> = headers
        .get_all(COOKIE_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && !pair.starts_with(&format!("{COOKIE}=")))
        .map(str::to_string)
        .collect();
    headers.remove(COOKIE_HEADER);
    if !kept.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&kept.join("; ")) {
            headers.insert(COOKIE_HEADER, value);
        }
    }

    let forwarded = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        Some(existing) => format!("{existing}, {}", peer.ip()),
        None => peer.ip().to_string(),
    };
    for (name, value) in [("x-forwarded-for", forwarded), ("x-forwarded-proto", if https { "https" } else { "http" }.into()), ("x-forwarded-host", host.into())] {
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(HeaderName::from_static(name), value);
        }
    }
    if let Some(identity) = identity {
        let pairs = [("x-fasttier-user", Some(identity.subject.as_str())), ("x-fasttier-email", identity.email.as_deref()), ("x-fasttier-role", identity.role.as_deref())];
        for (name, value) in pairs {
            if let Some(Ok(value)) = value.map(HeaderValue::from_str) {
                headers.insert(HeaderName::from_static(name), value);
            }
        }
    }
}

async fn connect(app: &App) -> Result<Box<dyn Io>> {
    let address = format!("{}:{}", app.target_ip, app.target_port);
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(&address)).await.context("connect timed out")?.with_context(|| format!("connecting to {address}"))?;
    tcp.set_nodelay(true).ok();
    if app.scheme == "https" {
        let name = ServerName::try_from(app.target_ip.clone()).context("target is not a valid TLS name")?;
        return Ok(Box::new(tls::upstream_connector().connect(name, tcp).await.context("upstream TLS handshake failed")?));
    }
    Ok(Box::new(tcp))
}

async fn forward(app: &App, mut request: Request<Incoming>, identity: Option<Identity>, peer: SocketAddr, https: bool, host: &str) -> Result<Response<Body>> {
    let upgrade = is_upgrade(request.headers());
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut request));
    let (parts, incoming) = request.into_parts();
    let mut headers = parts.headers;
    prepare_headers(&mut headers, upgrade, identity.as_ref(), peer, https, host);

    let mut outgoing = Request::new(incoming);
    *outgoing.method_mut() = parts.method;
    *outgoing.uri_mut() = parts.uri.path_and_query().cloned().map(hyper::Uri::from).unwrap_or_default();
    *outgoing.headers_mut() = headers;

    let io = connect(app).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.context("upstream handshake failed")?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "upstream connection ended");
        }
    });
    let mut response = sender.send_request(outgoing).await.context("upstream request failed")?;

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_upgrade) = client_upgrade {
            let upstream_upgrade = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                match (client_upgrade.await, upstream_upgrade.await) {
                    (Ok(client), Ok(upstream)) => {
                        let (mut client, mut upstream) = (TokioIo::new(client), TokioIo::new(upstream));
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                    (client, upstream) => tracing::debug!(client = ?client.err(), upstream = ?upstream.err(), "upgrade failed"),
                }
            });
        }
    } else {
        strip_hop_by_hop(response.headers_mut());
    }
    let (parts, incoming) = response.into_parts();
    Ok(Response::from_parts(parts, incoming.boxed()))
}
