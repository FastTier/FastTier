use super::FromUrl;
use crate::tunnel::common::bind;
use crate::{proto::common::TunnelInfo, socket::tcp::RuntimeTcpSocket};
use anyhow::Context as _;
use bytes::BytesMut;
use cidr::IpCidr;
use easytier_core::{
    packet::{ZCPacket, ZCPacketType},
    socket::tcp::VirtualTcpSocket,
    tunnel::{IpVersion, Tunnel, TunnelError, wrapper::TunnelWrapper},
};
use forwarded_header_value::ForwardedHeaderValue;
use futures::{Sink, StreamExt};
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;
use tokio_websockets::{ClientBuilder, Limits, MaybeTlsStream, Message, ServerBuilder};
use zerocopy::AsBytes as _;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

static TRUSTED_PROXIES: LazyLock<Vec<IpCidr>> = LazyLock::new(|| {
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    ]
    .into_iter()
    .map(|cidr| cidr.parse().unwrap())
    .collect()
});

fn trusted_proxy_contains(ip: IpAddr) -> bool {
    TRUSTED_PROXIES.iter().any(|cidr| match (cidr, ip) {
        (IpCidr::V4(cidr), IpAddr::V4(ip)) => cidr.contains(&ip),
        (IpCidr::V6(cidr), IpAddr::V6(ip)) => cidr.contains(&ip),
        _ => false,
    })
}

fn websocket_error(error: impl std::fmt::Display) -> TunnelError {
    TunnelError::ProtocolError(format!("websocket error: {error}"))
}

fn is_wss(url: &url::Url) -> Result<bool, TunnelError> {
    match url.scheme() {
        "ws" => Ok(false),
        "wss" => Ok(true),
        scheme => Err(TunnelError::InvalidProtocol(scheme.to_owned())),
    }
}

struct WebSocketPacketSink<S> {
    inner: S,
}

impl<S> WebSocketPacketSink<S> {
    fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S, E> Sink<ZCPacket> for WebSocketPacketSink<S>
where
    S: Sink<Message, Error = E> + Unpin,
    E: std::fmt::Display,
{
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_ready(cx)
            .map(|result| result.map_err(websocket_error))
    }

    fn start_send(mut self: Pin<&mut Self>, packet: ZCPacket) -> Result<(), Self::Error> {
        Pin::new(&mut self.inner)
            .start_send(Message::binary(packet.tunnel_payload_bytes().freeze()))
            .map_err(websocket_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map(|result| result.map_err(websocket_error))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map(|result| result.map_err(websocket_error))
    }
}

async fn map_from_ws_message(
    message: Result<Message, tokio_websockets::Error>,
) -> Option<Result<ZCPacket, TunnelError>> {
    let message = match message {
        Ok(message) => message,
        Err(error) => {
            tracing::error!(?error, "recv from websocket error");
            return Some(Err(websocket_error(error)));
        }
    };
    if message.is_close() {
        tracing::warn!("recv close message from websocket");
        return None;
    }
    if !message.is_binary() {
        let message = format!("{message:?}");
        tracing::error!(?message, "Invalid packet");
        return Some(Err(TunnelError::InvalidPacket(message)));
    }
    Some(Ok(ZCPacket::new_from_buf(
        BytesMut::from(message.into_payload().as_bytes()),
        ZCPacketType::DummyTunnel,
    )))
}

#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

impl SkipServerVerification {
    fn new(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<Self> {
        Arc::new(Self(provider))
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn get_insecure_tls_client_config() -> rustls::ClientConfig {
    // Library callers may not have initialized a process-wide provider.
    // Use the same explicit backend for TLS and signature verification.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new(provider))
        .with_no_client_auth();
    config.enable_sni = true;
    config.enable_early_data = false;
    config
}

pub(crate) fn get_insecure_tls_cert<'a>() -> (
    Vec<rustls::pki_types::CertificateDer<'a>>,
    rustls::pki_types::PrivateKeyDer<'a>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let private_key = cert.signing_key.serialize_der();
    let private_key = rustls::pki_types::PrivatePkcs8KeyDer::from(private_key);
    (vec![cert_der], private_key.into())
}

pub(crate) async fn upgrade_accepted<S>(
    stream: S,
    local_url: url::Url,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let peer_addr = stream.peer_addr()?;
    let mut remote_url = socket_url(local_url.scheme(), peer_addr);
    let stream = if is_wss(&local_url)? {
        let (certificates, private_key) = get_insecure_tls_cert();
        // Do not rely on another tunnel initializing the global provider.
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .with_context(|| "Failed to select TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .with_context(|| "Failed to create server config")?;
        Either::Left(TlsAcceptor::from(Arc::new(config)).accept(stream).await?)
    } else {
        Either::Right(stream)
    };

    let (request, stream) = ServerBuilder::new()
        .limits(Limits::unlimited())
        .max_headers(128)
        .accept(stream)
        .await
        .map_err(websocket_error)?;

    if trusted_proxy_contains(peer_addr.ip())
        && let Some(forwarded) = request
            .headers()
            .get("Forwarded")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| ForwardedHeaderValue::from_forwarded(value).ok())
            .or_else(|| {
                request
                    .headers()
                    .get("X-Forwarded-For")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| ForwardedHeaderValue::from_x_forwarded_for(value).ok())
            })
        && let Some(ip) = forwarded.remotest_forwarded_for_ip()
    {
        remote_url
            .set_ip_host(ip)
            .map_err(|_| TunnelError::InvalidAddr(format!("invalid forwarded ip {ip}")))?;
        remote_url
            .query_pairs_mut()
            .append_pair("proxy", &peer_addr.to_string());
    }

    let (write, read) = stream.split();
    let remote_url: crate::proto::common::Url = remote_url.into();
    let info = TunnelInfo {
        tunnel_type: local_url.scheme().to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.clone()),
        resolved_remote_addr: Some(remote_url),
    };
    Ok(Box::new(TunnelWrapper::new(
        read.filter_map(map_from_ws_message),
        WebSocketPacketSink::new(write),
        Some(info),
    )))
}

fn socket_url(scheme: &str, addr: SocketAddr) -> url::Url {
    let mut url = url::Url::parse(&format!("{scheme}://0.0.0.0"))
        .expect("WebSocket transport scheme should be a valid URL scheme");
    url.set_ip_host(addr.ip()).unwrap();
    url.set_port(Some(addr.port())).unwrap();
    url
}

#[derive(Debug)]
pub struct WsTunnelListener {
    addr: url::Url,
    listener: Option<TcpListener>,
    socket_mark: Option<u32>,
}

impl WsTunnelListener {
    pub fn new(addr: url::Url) -> Self {
        WsTunnelListener {
            addr,
            listener: None,
            socket_mark: None,
        }
    }

    pub fn set_socket_mark(&mut self, socket_mark: Option<u32>) {
        self.socket_mark = socket_mark;
    }

    async fn listen_tunnel(&mut self) -> Result<(), TunnelError> {
        self.listener = None;

        let addr = SocketAddr::from_url(self.addr.clone(), IpVersion::Both).await?;
        let listener = bind::<TcpListener>()
            .addr(addr)
            .only_v6(true)
            .maybe_socket_mark(self.socket_mark)
            .call()
            .await?;

        self.addr
            .set_port(Some(listener.local_addr()?.port()))
            .unwrap();
        self.listener = Some(listener);

        Ok(())
    }

    async fn accept_tunnel(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
        loop {
            let listener = self.listener.as_ref().unwrap();
            // only fail on tcp accept error
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true).unwrap();
            match timeout(
                SERVER_HANDSHAKE_TIMEOUT,
                upgrade_accepted(RuntimeTcpSocket::new(stream), self.addr.clone()),
            )
            .await
            {
                Ok(Ok(tunnel)) => return Ok(tunnel),
                e => {
                    tracing::error!(?e, ?self, "Failed to accept ws/wss tunnel");
                    continue;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl easytier_core::socket::SocketListener for WsTunnelListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(self.listen_tunnel().await?)
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        Ok(self.accept_tunnel().await?)
    }

    fn local_url(&self) -> url::Url {
        self.addr.clone()
    }
}

/// Traffic style of the HTTP request that carries the WebSocket upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficStyle {
    Speedtest,
    Video,
}

impl std::str::FromStr for TrafficStyle {
    type Err = TunnelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "speedtest" => Ok(Self::Speedtest),
            "video" => Ok(Self::Video),
            other => Err(TunnelError::InvalidProtocol(format!(
                "unknown traffic_disguise {other:?}, expected speedtest or video"
            ))),
        }
    }
}

impl TrafficStyle {
    fn default_path(self) -> &'static str {
        match self {
            Self::Speedtest => "/speedtest/upload",
            Self::Video => "/videoplayback",
        }
    }

    fn accept(self) -> &'static str {
        match self {
            Self::Speedtest => "*/*",
            Self::Video => "video/webm,video/ogg,video/*;q=0.9,application/ogg;q=0.7,audio/*;q=0.6,*/*;q=0.5",
        }
    }

    fn cache_control(self) -> &'static str {
        match self {
            Self::Speedtest => "no-store",
            Self::Video => "no-cache",
        }
    }
}

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

/// Process-wide defaults for the disguise of outbound WebSocket connections;
/// every field can be overridden by the connection URL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsDisguiseDefaults {
    pub sni: Option<String>,
    pub style: Option<TrafficStyle>,
}

impl WsDisguiseDefaults {
    pub fn from_flags(sni: &str, traffic_disguise: &str) -> Result<Self, TunnelError> {
        Ok(Self {
            sni: Some(sni.trim().to_owned()).filter(|sni| !sni.is_empty()),
            style: match traffic_disguise.trim() {
                "" => None,
                style => Some(style.parse()?),
            },
        })
    }
}

/// How one outbound WebSocket connection presents itself.
///
/// Recognised URL query parameters: `sni`, `host`, `path`, `ua`, `lang` and
/// `traffic_disguise`. They are consumed here and never sent to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WsDisguise {
    pub sni: Option<String>,
    pub authority: String,
    pub path_and_query: String,
    pub headers: Vec<(&'static str, String)>,
}

impl WsDisguise {
    pub(crate) fn resolve(
        url: &url::Url,
        defaults: &WsDisguiseDefaults,
    ) -> Result<Self, TunnelError> {
        let mut sni = None;
        let mut host = None;
        let mut path = None;
        let mut user_agent = None;
        let mut language = None;
        let mut style = None;
        let mut forwarded = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "sni" => sni = Some(value.into_owned()),
                "host" => host = Some(value.into_owned()),
                "path" => path = Some(value.into_owned()),
                "ua" => user_agent = Some(value.into_owned()),
                "lang" => language = Some(value.into_owned()),
                "traffic_disguise" => style = Some(value.parse::<TrafficStyle>()?),
                _ => {
                    forwarded.append_pair(&key, &value);
                }
            }
        }
        let style = style.or(defaults.style);
        let sni = sni
            .filter(|sni| !sni.is_empty())
            .or_else(|| defaults.sni.clone());

        let path = path.or_else(|| {
            let url_path = url.path();
            if url_path.is_empty() || url_path == "/" {
                style.map(|style| style.default_path().to_owned())
            } else {
                Some(url_path.to_owned())
            }
        });
        let mut path = path.unwrap_or_else(|| "/".to_owned());
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let query = forwarded.finish();
        let path_and_query = if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        };

        let url_host = url
            .host_str()
            .ok_or_else(|| TunnelError::InvalidAddr(url.to_string()))?;
        let authority = match host.filter(|host| !host.is_empty()) {
            Some(host) if host.contains(':') && !host.starts_with('[') => host,
            Some(host) => match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            },
            None => match url.port() {
                Some(port) => format!("{url_host}:{port}"),
                None => url_host.to_owned(),
            },
        };

        let mut headers = Vec::new();
        if let Some(style) = style {
            headers.push(("accept", style.accept().to_owned()));
            headers.push(("cache-control", style.cache_control().to_owned()));
        }
        if user_agent.is_some() || style.is_some() {
            headers.push((
                "user-agent",
                user_agent.unwrap_or_else(|| DEFAULT_USER_AGENT.to_owned()),
            ));
        }
        if let Some(language) = language {
            headers.push(("accept-language", language));
        } else if style.is_some() {
            headers.push(("accept-language", "en-US,en;q=0.9".to_owned()));
        }
        Ok(Self {
            sni,
            authority,
            path_and_query,
            headers,
        })
    }
}

pub(crate) async fn upgrade_connected<S>(
    stream: S,
    remote_url: url::Url,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    upgrade_connected_with(stream, remote_url, &WsDisguiseDefaults::default()).await
}

pub(crate) async fn upgrade_connected_with<S>(
    stream: S,
    remote_url: url::Url,
    defaults: &WsDisguiseDefaults,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let disguise = WsDisguise::resolve(&remote_url, defaults)?;
    let is_wss = is_wss(&remote_url)?;
    let local_addr = stream.local_addr()?;
    let resolved_remote_addr = stream.peer_addr()?;
    let info = TunnelInfo {
        tunnel_type: remote_url.scheme().to_owned(),
        local_addr: Some(
            super::build_url_from_socket_addr(&local_addr.to_string(), remote_url.scheme()).into(),
        ),
        remote_addr: Some(remote_url.clone().into()),
        resolved_remote_addr: Some(
            super::build_url_from_socket_addr(
                &resolved_remote_addr.to_string(),
                remote_url.scheme(),
            )
            .into(),
        ),
    };

    let request_uri = http::Uri::try_from(format!(
        "{}://{}{}",
        remote_url.scheme(),
        disguise.authority,
        disguise.path_and_query
    ))
    .map_err(|error| TunnelError::InvalidAddr(format!("invalid websocket uri: {error}")))?;
    let mut client = ClientBuilder::from_uri(request_uri).max_headers(128);
    for (name, value) in &disguise.headers {
        client = client
            .add_header(
                http::HeaderName::from_static(name),
                http::HeaderValue::from_str(value).map_err(|_| {
                    TunnelError::InvalidProtocol(format!("invalid {name} header value"))
                })?,
            )
            .map_err(websocket_error)?;
    }
    let stream: MaybeTlsStream<S> = if is_wss {
        let tls = tokio_rustls::TlsConnector::from(Arc::new(get_insecure_tls_client_config()));
        let sni = disguise
            .sni
            .clone()
            .unwrap_or_else(|| remote_url.domain().unwrap_or("localhost").to_owned());
        let server_name = rustls::pki_types::ServerName::try_from(sni)
            .map_err(|_| TunnelError::InvalidProtocol("Invalid SNI".to_owned()))?;
        MaybeTlsStream::Rustls(tls.connect(server_name, stream).await?)
    } else {
        MaybeTlsStream::Plain(stream)
    };

    let (client, _) = client.connect_on(stream).await.map_err(websocket_error)?;
    let (write, read) = client.split();
    Ok(Box::new(TunnelWrapper::new(
        read.filter_map(map_from_ws_message),
        WebSocketPacketSink::new(write),
        Some(info),
    )))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use easytier_core::socket::SocketListener;
    use futures::SinkExt;
    use std::io;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpSocket,
    };

    struct FailingWebSocketSink {
        close_called: bool,
    }

    impl Sink<Message> for FailingWebSocketSink {
        type Error = io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "send failed",
            )))
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.close_called = true;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "close failed",
            )))
        }
    }

    #[tokio::test]
    async fn packet_sink_maps_send_and_close_errors_independently() {
        let mut sink = WebSocketPacketSink::new(FailingWebSocketSink {
            close_called: false,
        });

        sink.send(ZCPacket::new_with_payload(b"packet"))
            .await
            .expect_err("send should fail");
        sink.close().await.expect_err("close should fail");
        assert!(sink.inner.close_called);
    }

    #[rstest::rstest]
    #[case::xff_ipv4("X-Forwarded-For: 203.0.113.5, 192.168.1.1", "203.0.113.5")]
    #[case::xff_ipv6("X-Forwarded-For: 2409:8a21:0:1::e87b", "2409:8a21:0:1::e87b")]
    #[case::xff_ipv6_private("X-Forwarded-For: fd00::1", "fd00::1")]
    #[case::xff_ipv6_loopback("X-Forwarded-For: ::1", "::1")]
    #[case::forwarded_ipv4("Forwarded: for=203.0.113.5", "203.0.113.5")]
    #[case::forwarded_ipv6(
        "Forwarded: for=\"[2409:8a21:0:1::e87b]\";proto=https",
        "2409:8a21:0:1::e87b"
    )]
    #[case::forwarded_ipv6_loopback("Forwarded: for=\"[::1]\"", "::1")]
    #[case::forwarded_preferred(
        "Forwarded: for=\"[2409:8a21:0:1::e87b]\"\r\nX-Forwarded-For: 203.0.113.5",
        "2409:8a21:0:1::e87b"
    )]
    #[case::invalid_forwarded_falls_back(
        "Forwarded: for=invalid\r\nX-Forwarded-For: 2409:8a21:0:1::e87b",
        "2409:8a21:0:1::e87b"
    )]
    #[tokio::test]
    async fn ws_forwarded(#[case] forwarded_headers: &str, #[case] expected_ip: &str) {
        let mut listener = WsTunnelListener::new("ws://127.0.0.1:0".parse().unwrap());
        listener.listen().await.unwrap();
        let listener_addr =
            SocketAddr::from(([127, 0, 0, 1], listener.local_url().port().unwrap()));
        let server_task = tokio::spawn(async move { listener.accept().await.unwrap() });

        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut stream = socket.connect(listener_addr).await.unwrap();
        let peer_addr = stream.local_addr().unwrap();

        let handshake = format!(
            "GET / HTTP/1.1\r\n\
                         Host: {listener_addr}\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                         Sec-WebSocket-Version: 13\r\n\
                         {forwarded_headers}\r\n\
                         \r\n"
        );

        stream.write_all(handshake.as_bytes()).await.unwrap();

        let mut buf = [0u8; 1024];
        let bytes_read = stream.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..bytes_read]);

        assert!(response.contains("101 Switching Protocols"));

        let tunnel = timeout(Duration::from_secs(3), server_task)
            .await
            .expect("forwarded WebSocket connection should be accepted")
            .unwrap();
        let info = tunnel.info().unwrap();
        assert_eq!(info.remote_addr, info.resolved_remote_addr);
        let remote_addr: url::Url = info.remote_addr.unwrap().into();
        let expected_host = match expected_ip.parse::<IpAddr>().unwrap() {
            IpAddr::V4(ip) => url::Host::Ipv4(ip),
            IpAddr::V6(ip) => url::Host::Ipv6(ip),
        };
        assert_eq!(remote_addr.host(), Some(expected_host));
        assert_eq!(remote_addr.port(), Some(peer_addr.port()));
        let proxy_addr = remote_addr
            .query_pairs()
            .find(|(k, _)| k == "proxy")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        assert_eq!(proxy_addr, peer_addr.to_string());
    }
    fn resolve(url: &str, defaults: &WsDisguiseDefaults) -> WsDisguise {
        WsDisguise::resolve(&url.parse().unwrap(), defaults).unwrap()
    }

    #[test]
    fn plain_url_keeps_the_stock_request() {
        let plain = resolve("ws://203.0.113.5:11011", &WsDisguiseDefaults::default());
        assert_eq!(plain.authority, "203.0.113.5:11011");
        assert_eq!(plain.path_and_query, "/");
        assert!(plain.headers.is_empty());
        assert_eq!(plain.sni, None);

        let kept = resolve("wss://[2001:db8::1]:8443/relay?token=1", &WsDisguiseDefaults::default());
        assert_eq!(kept.authority, "[2001:db8::1]:8443");
        assert_eq!(kept.path_and_query, "/relay?token=1");
    }

    #[test]
    fn url_parameters_override_the_global_defaults() {
        let defaults = WsDisguiseDefaults::from_flags("global.example", "video").unwrap();
        let global = resolve("wss://203.0.113.5:8443", &defaults);
        assert_eq!(global.sni.as_deref(), Some("global.example"));
        assert_eq!(global.path_and_query, "/videoplayback");
        assert!(global.headers.iter().any(|(name, _)| *name == "user-agent"));
        assert!(
            global
                .headers
                .iter()
                .any(|(name, value)| *name == "accept" && value.starts_with("video/"))
        );

        let url = resolve(
            "wss://203.0.113.5:8443/?sni=cdn.example&host=front.example&path=/up&traffic_disguise=speedtest&ua=curl&lang=de&keep=1",
            &defaults,
        );
        assert_eq!(url.sni.as_deref(), Some("cdn.example"));
        assert_eq!(url.authority, "front.example:8443");
        assert_eq!(url.path_and_query, "/up?keep=1");
        assert!(url.headers.contains(&("user-agent", "curl".to_owned())));
        assert!(url.headers.contains(&("accept-language", "de".to_owned())));
        assert!(url.headers.contains(&("accept", "*/*".to_owned())));
    }

    #[test]
    fn invalid_traffic_style_is_rejected() {
        assert!(WsDisguiseDefaults::from_flags("", "bogus").is_err());
        assert!(
            WsDisguise::resolve(
                &"ws://127.0.0.1:1?traffic_disguise=bogus".parse().unwrap(),
                &WsDisguiseDefaults::default()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn disguised_client_sends_the_configured_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let read = stream.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..read]).into_owned()
        });
        let socket = TcpSocket::new_v4().unwrap();
        let stream = socket.connect(addr).await.unwrap();
        let url: url::Url = format!(
            "ws://127.0.0.1:{}/?host=front.example&path=/speedtest/x&ua=probe&lang=fr&traffic_disguise=video",
            addr.port()
        )
        .parse()
        .unwrap();
        let _ = timeout(
            Duration::from_millis(300),
            upgrade_connected_with(
                RuntimeTcpSocket::new(stream),
                url,
                &WsDisguiseDefaults::default(),
            ),
        )
        .await;
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /speedtest/x HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("Host: front.example:{}\r\n", addr.port())));
        assert!(request.contains("user-agent: probe\r\n"));
        assert!(request.contains("accept-language: fr\r\n"));
        assert!(request.contains("accept: video/"));
    }
}
