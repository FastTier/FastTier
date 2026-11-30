use std::{marker::PhantomData, num::NonZeroUsize, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

use crate::{
    socket::{tcp::VirtualTcpSocket, udp::UdpSession},
    tunnel::{Tunnel, vless},
};

use super::transport::{ConnectedTransport, UdpSessionMode};

pub mod raw;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtocolTransport {
    Tcp,
    FakeTcp,
    Udp(UdpSessionMode),
}

/// Query parameter on a requested URL marking which end of a wrapped punched
/// connection acts as the TLS/WebSocket server (`punch_role=server`).
pub const PUNCH_ROLE_PARAM: &str = "punch_role";

pub(crate) const fn protocol_transport(scheme: &str) -> Option<ProtocolTransport> {
    match scheme.as_bytes() {
        b"tcp" | b"ws" | b"wss" | b"vless" | b"vmess" => Some(ProtocolTransport::Tcp),
        b"faketcp" => Some(ProtocolTransport::FakeTcp),
        b"udp" => Some(ProtocolTransport::Udp(UdpSessionMode::EasyTierMux)),
        b"wg" => Some(ProtocolTransport::Udp(UdpSessionMode::Classified(
            crate::socket::udp::UdpSessionProtocol::WireGuard,
        ))),
        b"quic" | b"http3" => Some(ProtocolTransport::Udp(UdpSessionMode::Classified(
            crate::socket::udp::UdpSessionProtocol::Quic,
        ))),
        _ => None,
    }
}

pub(crate) const fn protocol_uses_udp(scheme: &str) -> bool {
    matches!(protocol_transport(scheme), Some(ProtocolTransport::Udp(_)))
}

/// Returns the listener-port offset used when expanding a single base port
/// into EasyTier's protocol-specific listener set.
pub const fn protocol_port_offset(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"tcp" | b"udp" => Some(0),
        b"wg" | b"ws" => Some(1),
        b"quic" | b"wss" => Some(2),
        b"faketcp" => Some(3),
        _ => None,
    }
}

/// Returns the default port for a concrete EasyTier IP protocol.
pub const fn protocol_default_port(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"ws" => Some(80),
        b"wss" | b"vless" | b"vmess" => Some(443),
        // Never part of the default listener set, so it has no port offset.
        b"http3" => Some(11014),
        _ => match protocol_port_offset(scheme) {
            Some(offset) => Some(11010 + offset),
            None => None,
        },
    }
}

#[async_trait]
pub trait ClientProtocolUpgrader<TcpSocket>: Send + Sync + 'static {
    fn supports_scheme(&self, scheme: &str) -> bool;

    fn connect_timeout(&self, _scheme: &str) -> Option<Duration> {
        None
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<TcpSocket>,
        requested_url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>>;
}

#[async_trait]
pub trait ServerTunnelAcceptor: Send + 'static {
    async fn accept(&mut self) -> anyhow::Result<Box<dyn Tunnel>>;
}

pub enum ServerProtocolUpgrade {
    Tunnel(Box<dyn Tunnel>),
    Acceptor(Box<dyn ServerTunnelAcceptor>),
}

pub struct ServerProtocolAdmission {
    active_session: OwnedSemaphorePermit,
    handshake_slots: Arc<Semaphore>,
}

impl ServerProtocolAdmission {
    pub fn into_parts(self) -> (OwnedSemaphorePermit, Arc<Semaphore>) {
        (self.active_session, self.handshake_slots)
    }
}

pub struct ServerProtocolAdmissionController {
    active_sessions: Arc<Semaphore>,
    handshake_slots: Arc<Semaphore>,
}

impl ServerProtocolAdmissionController {
    pub fn new(max_active_sessions: usize, max_in_flight_handshakes: usize) -> Self {
        Self {
            active_sessions: Arc::new(Semaphore::new(max_active_sessions)),
            handshake_slots: Arc::new(Semaphore::new(max_in_flight_handshakes)),
        }
    }

    pub fn try_admit(&self) -> Option<ServerProtocolAdmission> {
        Some(ServerProtocolAdmission {
            active_session: self.active_sessions.clone().try_acquire_owned().ok()?,
            handshake_slots: self.handshake_slots.clone(),
        })
    }

    pub fn quic() -> Self {
        Self::new(1024, 128)
    }
}

#[async_trait]
pub trait ServerProtocolUpgrader<TcpSocket>: Send + Sync + 'static {
    fn supports_scheme(&self, scheme: &str) -> bool;

    fn max_pending_tcp_upgrades(&self, _scheme: &str) -> Option<NonZeroUsize> {
        None
    }

    async fn upgrade_tcp(
        &self,
        socket: TcpSocket,
        local_url: Url,
    ) -> anyhow::Result<ServerProtocolUpgrade>;

    async fn upgrade_udp(
        &self,
        session: UdpSession,
        local_url: Url,
        admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade>;

    async fn upgrade_byte_stream(
        &self,
        socket: TcpSocket,
        local_url: Url,
        remote_url: Option<Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoreClientProtocolConfig {
    pub unix: bool,
    pub faketcp: bool,
}

/// Owns portable client protocol dispatch and delegates only protocol engines
/// that are not yet available in core.
pub struct CoreClientProtocolUpgrader<TcpSocket> {
    config: CoreClientProtocolConfig,
    external: Option<Arc<dyn ClientProtocolUpgrader<TcpSocket>>>,
}

impl<TcpSocket> CoreClientProtocolUpgrader<TcpSocket> {
    pub fn new(config: CoreClientProtocolConfig) -> Self {
        Self {
            config,
            external: None,
        }
    }

    pub fn with_external(
        config: CoreClientProtocolConfig,
        external: Arc<dyn ClientProtocolUpgrader<TcpSocket>>,
    ) -> Self {
        Self {
            config,
            external: Some(external),
        }
    }
}

#[async_trait]
impl<TcpSocket> ClientProtocolUpgrader<TcpSocket> for CoreClientProtocolUpgrader<TcpSocket>
where
    TcpSocket: VirtualTcpSocket,
{
    fn supports_scheme(&self, scheme: &str) -> bool {
        match scheme {
            "tcp" | "udp" | "ring" | "vless" => true,
            "vmess" => cfg!(feature = "aes-gcm"),
            "unix" => self.config.unix,
            "faketcp" => self.config.faketcp,
            _ => self
                .external
                .as_ref()
                .is_some_and(|external| external.supports_scheme(scheme)),
        }
    }

    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        self.external
            .as_ref()
            .filter(|external| external.supports_scheme(scheme))
            .and_then(|external| external.connect_timeout(scheme))
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<TcpSocket>,
        requested_url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        match requested_url.scheme() {
            "tcp" => match connected {
                ConnectedTransport::Tcp(socket) => {
                    Ok(raw::upgrade_connected_tcp(socket, requested_url)?)
                }
                ConnectedTransport::Udp(_) | ConnectedTransport::ByteStream(_) => {
                    anyhow::bail!("TCP protocol requires a TCP transport")
                }
            },
            "udp" => match connected {
                ConnectedTransport::Udp(session) => {
                    Ok(raw::upgrade_connected_udp(session, requested_url)?)
                }
                ConnectedTransport::Tcp(_) | ConnectedTransport::ByteStream(_) => {
                    anyhow::bail!("UDP protocol requires a UDP session")
                }
            },
            "vless" => match connected {
                ConnectedTransport::Tcp(socket) => {
                    let config = vless::VlessClientConfig::from_url(&requested_url)
                        .map_err(anyhow::Error::msg)?;
                    let socket = vless::connect(socket, &config.uuid, &config.dest).await?;
                    Ok(raw::upgrade_connected_tcp(
                        socket,
                        redacted_vless_url(&requested_url),
                    )?)
                }
                ConnectedTransport::Udp(_) | ConnectedTransport::ByteStream(_) => {
                    anyhow::bail!("VLESS protocol requires a TCP transport")
                }
            },
            "vmess" => match connected {
                ConnectedTransport::Tcp(socket) => upgrade_connected_vmess(socket, requested_url).await,
                ConnectedTransport::Udp(_) | ConnectedTransport::ByteStream(_) => {
                    anyhow::bail!("VMess protocol requires a TCP transport")
                }
            },
            "ring" => upgrade_byte_stream(connected),
            "unix" if self.config.unix => upgrade_byte_stream(connected),
            "faketcp" if self.config.faketcp => match connected {
                ConnectedTransport::Tcp(socket) => {
                    Ok(raw::upgrade_connected_tcp(socket, requested_url)?)
                }
                ConnectedTransport::Udp(_) | ConnectedTransport::ByteStream(_) => {
                    anyhow::bail!("FakeTCP protocol requires a TCP transport")
                }
            },
            "unix" | "faketcp" => anyhow::bail!(
                "unsupported client protocol upgrader: {}",
                requested_url.scheme()
            ),
            scheme => {
                let Some(external) = &self.external else {
                    anyhow::bail!("unsupported client protocol upgrader: {scheme}");
                };
                if !external.supports_scheme(scheme) {
                    anyhow::bail!("unsupported client protocol upgrader: {scheme}");
                }
                external.upgrade_client(connected, requested_url).await
            }
        }
    }
}

fn upgrade_byte_stream<TcpSocket>(
    connected: ConnectedTransport<TcpSocket>,
) -> anyhow::Result<Box<dyn Tunnel>>
where
    TcpSocket: VirtualTcpSocket,
{
    match connected {
        ConnectedTransport::ByteStream(stream) => Ok(raw::upgrade_connected_byte_stream(stream)?),
        ConnectedTransport::Tcp(_) | ConnectedTransport::Udp(_) => {
            anyhow::bail!("external protocol requires a host-created byte stream")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoreServerProtocolConfig {
    pub unix: bool,
    pub faketcp: bool,
}

/// Owns portable server protocol dispatch and delegates only protocol engines
/// that are not available in core.
pub struct CoreServerProtocolUpgrader<TcpSocket> {
    config: CoreServerProtocolConfig,
    external: Option<Arc<dyn ServerProtocolUpgrader<TcpSocket>>>,
    tcp_socket: PhantomData<fn() -> TcpSocket>,
}

impl<TcpSocket: 'static> CoreServerProtocolUpgrader<TcpSocket> {
    pub fn new(config: CoreServerProtocolConfig) -> Self {
        Self {
            config,
            external: None,
            tcp_socket: PhantomData,
        }
    }

    pub fn with_external(
        config: CoreServerProtocolConfig,
        external: Arc<dyn ServerProtocolUpgrader<TcpSocket>>,
    ) -> Self {
        Self {
            config,
            external: Some(external),
            tcp_socket: PhantomData,
        }
    }

    fn supports_core_scheme(&self, scheme: &str) -> Option<bool> {
        match scheme {
            "tcp" | "udp" | "ring" | "vless" => Some(true),
            "vmess" => Some(cfg!(feature = "aes-gcm")),
            "unix" => Some(self.config.unix),
            "faketcp" => Some(self.config.faketcp),
            _ => None,
        }
    }

    fn external(&self, scheme: &str) -> anyhow::Result<&dyn ServerProtocolUpgrader<TcpSocket>> {
        let external = self
            .external
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("unsupported server protocol upgrader: {scheme}"))?;
        if !external.supports_scheme(scheme) {
            anyhow::bail!("unsupported server protocol upgrader: {scheme}");
        }
        Ok(external)
    }
}

#[async_trait]
impl<TcpSocket> ServerProtocolUpgrader<TcpSocket> for CoreServerProtocolUpgrader<TcpSocket>
where
    TcpSocket: VirtualTcpSocket,
{
    fn supports_scheme(&self, scheme: &str) -> bool {
        self.supports_core_scheme(scheme).unwrap_or_else(|| {
            self.external
                .as_ref()
                .is_some_and(|external| external.supports_scheme(scheme))
        })
    }

    fn max_pending_tcp_upgrades(&self, scheme: &str) -> Option<NonZeroUsize> {
        if scheme == "vless" || (scheme == "vmess" && cfg!(feature = "aes-gcm")) {
            return NonZeroUsize::new(VLESS_MAX_PENDING_UPGRADES);
        }
        self.external
            .as_ref()
            .filter(|external| external.supports_scheme(scheme))
            .and_then(|external| external.max_pending_tcp_upgrades(scheme))
    }

    async fn upgrade_tcp(
        &self,
        socket: TcpSocket,
        local_url: Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        match local_url.scheme() {
            "tcp" | "faketcp" => Ok(ServerProtocolUpgrade::Tunnel(
                upgrade_accepted_tcp(socket, local_url, self.config).await?,
            )),
            "vless" => Ok(ServerProtocolUpgrade::Tunnel(
                upgrade_accepted_vless(socket, local_url).await?,
            )),
            "vmess" => Ok(ServerProtocolUpgrade::Tunnel(
                upgrade_accepted_vmess(socket, local_url).await?,
            )),
            "udp" | "wg" | "quic" | "http3" => {
                anyhow::bail!("{} protocol requires a UDP session", local_url.scheme())
            }
            "ring" | "unix" => {
                anyhow::bail!("{} protocol requires a byte stream", local_url.scheme())
            }
            scheme => self.external(scheme)?.upgrade_tcp(socket, local_url).await,
        }
    }

    async fn upgrade_udp(
        &self,
        session: UdpSession,
        local_url: Url,
        admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        match local_url.scheme() {
            "udp" => Ok(ServerProtocolUpgrade::Tunnel(upgrade_accepted_udp(
                session, &local_url,
            )?)),
            "tcp" | "faketcp" | "vless" | "vmess" => {
                anyhow::bail!("{} protocol requires a TCP transport", local_url.scheme())
            }
            "ring" | "unix" => {
                anyhow::bail!("{} protocol requires a byte stream", local_url.scheme())
            }
            scheme => {
                self.external(scheme)?
                    .upgrade_udp(session, local_url, admission)
                    .await
            }
        }
    }

    async fn upgrade_byte_stream(
        &self,
        socket: TcpSocket,
        local_url: Url,
        remote_url: Option<Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        match local_url.scheme() {
            "ring" => Ok(ServerProtocolUpgrade::Tunnel(
                raw::upgrade_accepted_byte_stream(socket, local_url, remote_url)?,
            )),
            "unix" if self.config.unix => Ok(ServerProtocolUpgrade::Tunnel(
                raw::upgrade_accepted_byte_stream(socket, local_url, remote_url)?,
            )),
            "tcp" | "faketcp" | "vless" | "vmess" => {
                anyhow::bail!("{} protocol requires a TCP transport", local_url.scheme())
            }
            "udp" | "wg" | "quic" | "http3" => {
                anyhow::bail!("{} protocol requires a UDP session", local_url.scheme())
            }
            "unix" => anyhow::bail!("unsupported server protocol upgrader: unix"),
            scheme => {
                self.external(scheme)?
                    .upgrade_byte_stream(socket, local_url, remote_url)
                    .await
            }
        }
    }
}

const VLESS_MAX_PENDING_UPGRADES: usize = 64;
const VLESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The tunnel metadata must not carry credentials: keep scheme, host and port.
fn redacted_vless_url(url: &Url) -> Url {
    let mut redacted = url.clone();
    let _ = redacted.set_username("");
    let _ = redacted.set_password(None);
    redacted.set_query(None);
    redacted
}

async fn upgrade_accepted_vless<TcpSocket>(
    mut socket: TcpSocket,
    local_url: Url,
) -> anyhow::Result<Box<dyn Tunnel>>
where
    TcpSocket: VirtualTcpSocket,
{
    let allowed = vless::listener_uuids(&local_url).map_err(anyhow::Error::msg)?;
    crate::foundation::time::timeout(VLESS_HANDSHAKE_TIMEOUT, vless::accept(&mut socket, &allowed))
        .await
        .map_err(|_| anyhow::anyhow!("vless handshake timed out"))??;
    Ok(raw::upgrade_accepted_tcp_with_local_url(
        socket,
        redacted_vless_url(&local_url),
    )?)
}

#[cfg(feature = "aes-gcm")]
async fn upgrade_connected_vmess<TcpSocket>(
    socket: TcpSocket,
    requested_url: Url,
) -> anyhow::Result<Box<dyn Tunnel>>
where
    TcpSocket: VirtualTcpSocket,
{
    use crate::tunnel::vmess;
    let config =
        vless::VlessClientConfig::from_url(&requested_url).map_err(anyhow::Error::msg)?;
    let socket = vmess::connect(socket, &config.uuid, &config.dest).await?;
    Ok(raw::upgrade_connected_tcp(
        socket,
        redacted_vless_url(&requested_url),
    )?)
}

#[cfg(not(feature = "aes-gcm"))]
async fn upgrade_connected_vmess<TcpSocket>(
    _socket: TcpSocket,
    _requested_url: Url,
) -> anyhow::Result<Box<dyn Tunnel>> {
    anyhow::bail!("VMess requires the aes-gcm feature")
}

#[cfg(feature = "aes-gcm")]
async fn upgrade_accepted_vmess<TcpSocket>(
    socket: TcpSocket,
    local_url: Url,
) -> anyhow::Result<Box<dyn Tunnel>>
where
    TcpSocket: VirtualTcpSocket,
{
    use crate::tunnel::vmess;
    let allowed = vless::listener_uuids(&local_url).map_err(anyhow::Error::msg)?;
    let (socket, _dest) = crate::foundation::time::timeout(
        VLESS_HANDSHAKE_TIMEOUT,
        vmess::accept(socket, &allowed),
    )
    .await
    .map_err(|_| anyhow::anyhow!("vmess handshake timed out"))??;
    Ok(raw::upgrade_accepted_tcp_with_local_url(
        socket,
        redacted_vless_url(&local_url),
    )?)
}

#[cfg(not(feature = "aes-gcm"))]
async fn upgrade_accepted_vmess<TcpSocket>(
    _socket: TcpSocket,
    _local_url: Url,
) -> anyhow::Result<Box<dyn Tunnel>> {
    anyhow::bail!("VMess requires the aes-gcm feature")
}

pub(crate) async fn upgrade_accepted_tcp<TcpSocket>(
    socket: TcpSocket,
    local_url: Url,
    config: CoreServerProtocolConfig,
) -> anyhow::Result<Box<dyn Tunnel>>
where
    TcpSocket: VirtualTcpSocket,
{
    match local_url.scheme() {
        "tcp" => Ok(raw::upgrade_accepted_tcp_with_local_url(socket, local_url)?),
        "faketcp" if config.faketcp => {
            Ok(raw::upgrade_accepted_tcp_with_local_url(socket, local_url)?)
        }
        scheme => anyhow::bail!("unsupported TCP listener protocol: {scheme}"),
    }
}

pub(crate) fn upgrade_accepted_udp(
    session: UdpSession,
    local_url: &Url,
) -> anyhow::Result<Box<dyn Tunnel>> {
    match local_url.scheme() {
        "udp" => Ok(raw::upgrade_accepted_udp_with_local_url(
            session,
            local_url.clone(),
        )?),
        scheme => anyhow::bail!("unsupported UDP listener protocol: {scheme}"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::SocketAddr,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;
    use crate::socket::udp::{UdpSessionKind, VirtualUdpSocket};

    #[test]
    fn protocol_port_metadata_is_authoritative_for_all_ip_protocols() {
        let cases = [
            ("tcp", 0, 11010),
            ("udp", 0, 11010),
            ("wg", 1, 11011),
            ("quic", 2, 11012),
            ("ws", 1, 80),
            ("wss", 2, 443),
            ("faketcp", 3, 11013),
        ];

        for (scheme, offset, port) in cases {
            assert_eq!(protocol_port_offset(scheme), Some(offset));
            assert_eq!(protocol_default_port(scheme), Some(port));
        }
        assert_eq!(protocol_default_port("ring"), None);
        assert_eq!(protocol_port_offset("http3"), None);
        assert_eq!(protocol_default_port("http3"), Some(11014));
        assert!(protocol_uses_udp("http3"));
    }

    struct MockTcpSocket;

    impl AsyncRead for MockTcpSocket {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for MockTcpSocket {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<Result<usize, io::Error>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), io::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    impl VirtualTcpSocket for MockTcpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:1000".parse().unwrap())
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:2000".parse().unwrap())
        }
    }

    struct MockUdpSocket {
        local_addr: SocketAddr,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockUdpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    struct MockExternalUpgrader;

    #[async_trait]
    impl ClientProtocolUpgrader<MockTcpSocket> for MockExternalUpgrader {
        fn supports_scheme(&self, _scheme: &str) -> bool {
            true
        }

        async fn upgrade_client(
            &self,
            _connected: ConnectedTransport<MockTcpSocket>,
            _requested_url: Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            anyhow::bail!("external protocol invoked")
        }
    }

    #[async_trait]
    impl ServerProtocolUpgrader<MockTcpSocket> for MockExternalUpgrader {
        fn supports_scheme(&self, scheme: &str) -> bool {
            matches!(scheme, "external" | "ring" | "unix")
        }

        async fn upgrade_tcp(
            &self,
            _socket: MockTcpSocket,
            _local_url: Url,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("external server protocol invoked")
        }

        async fn upgrade_udp(
            &self,
            _session: UdpSession,
            _local_url: Url,
            _admission: Option<ServerProtocolAdmission>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("external server UDP protocol invoked")
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: MockTcpSocket,
            _local_url: Url,
            _remote_url: Option<Url>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("external server byte-stream protocol invoked")
        }
    }

    #[tokio::test]
    async fn default_core_upgrader_rejects_external_and_mismatched_protocols() {
        let upgrader =
            CoreClientProtocolUpgrader::<MockTcpSocket>::new(CoreClientProtocolConfig::default());

        assert!(upgrader.supports_scheme("ring"));
        assert!(!upgrader.supports_scheme("unix"));

        let unsupported = upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(MockTcpSocket),
                "ws://127.0.0.1:2000".parse().unwrap(),
            )
            .await;
        assert!(unsupported.is_err());

        let mismatched = upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(MockTcpSocket),
                "udp://127.0.0.1:2000".parse().unwrap(),
            )
            .await;
        assert!(mismatched.is_err());
    }

    #[tokio::test]
    async fn core_upgrader_owns_builtin_capabilities_and_delegates_external_protocols() {
        let upgrader = CoreClientProtocolUpgrader::with_external(
            CoreClientProtocolConfig {
                unix: false,
                faketcp: false,
            },
            Arc::new(MockExternalUpgrader),
        );

        assert!(upgrader.supports_scheme("tcp"));
        assert!(upgrader.supports_scheme("ring"));
        assert!(upgrader.supports_scheme("ws"));
        assert!(!upgrader.supports_scheme("unix"));
        assert!(!upgrader.supports_scheme("faketcp"));

        let external = upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(MockTcpSocket),
                "ws://127.0.0.1:2000".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(external.to_string(), "external protocol invoked");

        let disabled_builtin = upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(MockTcpSocket),
                "faketcp://127.0.0.1:2000".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            disabled_builtin
                .to_string()
                .contains("unsupported client protocol upgrader")
        );

        let mismatched_udp = upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(MockTcpSocket),
                "udp://127.0.0.1:2000".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            mismatched_udp.to_string(),
            "UDP protocol requires a UDP session"
        );

        let mismatched_tcp = upgrader
            .upgrade_client(
                ConnectedTransport::ByteStream(super::super::transport::ConnectedByteStream::new(
                    MockTcpSocket,
                    None,
                    "ring://remote".parse().unwrap(),
                    None,
                )),
                "tcp://127.0.0.1:2000".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            mismatched_tcp.to_string(),
            "TCP protocol requires a TCP transport"
        );
    }

    #[tokio::test]
    async fn core_server_dispatches_raw_tcp_and_enforces_host_capabilities() {
        let tunnel = upgrade_accepted_tcp(
            MockTcpSocket,
            "tcp://0.0.0.0:2000".parse().unwrap(),
            CoreServerProtocolConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            tunnel.info().unwrap().local_addr.unwrap().url,
            "tcp://0.0.0.0:2000"
        );

        let disabled = upgrade_accepted_tcp(
            MockTcpSocket,
            "ws://0.0.0.0:2000".parse().unwrap(),
            CoreServerProtocolConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            disabled.to_string(),
            "unsupported TCP listener protocol: ws"
        );
    }

    struct DuplexTcpSocket {
        stream: tokio::io::DuplexStream,
        local: SocketAddr,
        peer: SocketAddr,
    }

    impl AsyncRead for DuplexTcpSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DuplexTcpSocket {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    impl VirtualTcpSocket for DuplexTcpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer)
        }
    }

    fn duplex_pair() -> (DuplexTcpSocket, DuplexTcpSocket) {
        let (a, b) = tokio::io::duplex(65536);
        let client_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:11015".parse().unwrap();
        (
            DuplexTcpSocket {
                stream: a,
                local: client_addr,
                peer: server_addr,
            },
            DuplexTcpSocket {
                stream: b,
                local: server_addr,
                peer: client_addr,
            },
        )
    }

    #[tokio::test]
    async fn vless_tunnel_round_trips_packets_and_hides_credentials() {
        use crate::packet::ZCPacket;
        use futures::{SinkExt, StreamExt};

        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let client_upgrader = CoreClientProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreClientProtocolConfig::default(),
        );
        let server_upgrader = CoreServerProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreServerProtocolConfig::default(),
        );
        assert!(client_upgrader.supports_scheme("vless"));
        assert!(server_upgrader.supports_scheme("vless"));
        assert!(server_upgrader.max_pending_tcp_upgrades("vless").is_some());

        let (client_socket, server_socket) = duplex_pair();
        let server_url: Url = format!("vless://0.0.0.0:11015?uuid={id}").parse().unwrap();
        let server = tokio::spawn(async move {
            server_upgrader
                .upgrade_tcp(server_socket, server_url)
                .await
                .unwrap()
        });
        let client_tunnel = client_upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(client_socket),
                format!("vless://{id}@relay.example.com:11015").parse().unwrap(),
            )
            .await
            .unwrap();
        let ServerProtocolUpgrade::Tunnel(server_tunnel) = server.await.unwrap() else {
            panic!("vless must produce a tunnel");
        };

        for info in [client_tunnel.info().unwrap(), server_tunnel.info().unwrap()] {
            assert_eq!(info.tunnel_type, "vless");
            for url in [info.local_addr, info.remote_addr, info.resolved_remote_addr]
                .into_iter()
                .flatten()
            {
                assert!(!url.url.contains(id), "credential leaked in {}", url.url);
            }
        }

        let (mut client_stream, mut client_sink) = client_tunnel.split();
        let (mut server_stream, mut server_sink) = server_tunnel.split();
        client_sink.send(ZCPacket::new_with_payload(b"ping")).await.unwrap();
        let got = server_stream.next().await.unwrap().unwrap();
        assert_eq!(got.payload(), b"ping");
        server_sink.send(ZCPacket::new_with_payload(b"pong")).await.unwrap();
        let got = client_stream.next().await.unwrap().unwrap();
        assert_eq!(got.payload(), b"pong");
    }

    #[cfg(feature = "aes-gcm")]
    #[tokio::test]
    async fn vmess_tunnel_round_trips_packets_and_hides_credentials() {
        use crate::packet::ZCPacket;
        use futures::{SinkExt, StreamExt};

        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let client_upgrader = CoreClientProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreClientProtocolConfig::default(),
        );
        let server_upgrader = CoreServerProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreServerProtocolConfig::default(),
        );
        assert!(client_upgrader.supports_scheme("vmess"));
        assert!(server_upgrader.supports_scheme("vmess"));
        assert!(server_upgrader.max_pending_tcp_upgrades("vmess").is_some());

        let (client_socket, server_socket) = duplex_pair();
        let server_url: Url = format!("vmess://0.0.0.0:11015?uuid={id}").parse().unwrap();
        let server = tokio::spawn(async move {
            server_upgrader
                .upgrade_tcp(server_socket, server_url)
                .await
                .unwrap()
        });
        let client_tunnel = client_upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(client_socket),
                format!("vmess://{id}@relay.example.com:11015").parse().unwrap(),
            )
            .await
            .unwrap();
        let ServerProtocolUpgrade::Tunnel(server_tunnel) = server.await.unwrap() else {
            panic!("vmess must produce a tunnel");
        };

        for info in [client_tunnel.info().unwrap(), server_tunnel.info().unwrap()] {
            assert_eq!(info.tunnel_type, "vmess");
            for url in [info.local_addr, info.remote_addr, info.resolved_remote_addr]
                .into_iter()
                .flatten()
            {
                assert!(!url.url.contains(id), "credential leaked in {}", url.url);
            }
        }

        let (mut client_stream, mut client_sink) = client_tunnel.split();
        let (mut server_stream, mut server_sink) = server_tunnel.split();
        client_sink.send(ZCPacket::new_with_payload(b"ping")).await.unwrap();
        let got = server_stream.next().await.unwrap().unwrap();
        assert_eq!(got.payload(), b"ping");
        server_sink.send(ZCPacket::new_with_payload(b"pong")).await.unwrap();
        let got = client_stream.next().await.unwrap().unwrap();
        assert_eq!(got.payload(), b"pong");
    }

    #[tokio::test]
    async fn vless_server_rejects_unknown_uuid_and_missing_listener_uuid() {
        let server_upgrader = CoreServerProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreServerProtocolConfig::default(),
        );
        let client_upgrader = CoreClientProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreClientProtocolConfig::default(),
        );
        let (client_socket, server_socket) = duplex_pair();
        let server_url: Url = "vless://0.0.0.0:11015?uuid=0f8fad5b-d9cb-469f-a165-70867728950e"
            .parse()
            .unwrap();
        let server =
            tokio::spawn(async move { server_upgrader.upgrade_tcp(server_socket, server_url).await });
        let _client = client_upgrader
            .upgrade_client(
                ConnectedTransport::Tcp(client_socket),
                "vless://11111111-1111-1111-1111-111111111111@h:11015"
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(server.await.unwrap().is_err());

        let server_upgrader = CoreServerProtocolUpgrader::<DuplexTcpSocket>::new(
            CoreServerProtocolConfig::default(),
        );
        let (_client_socket, server_socket) = duplex_pair();
        let error = server_upgrader
            .upgrade_tcp(server_socket, "vless://0.0.0.0:11015".parse().unwrap())
            .await;
        assert!(error.is_err());
    }

    #[tokio::test]
    async fn core_server_raw_udp_preserves_explicit_listener_url() {
        let local_url: Url = "udp://listener.example:1000/path?bind_device=eth0"
            .parse()
            .unwrap();
        let session = UdpSession::identity_standalone(
            Arc::new(MockUdpSocket {
                local_addr: "127.0.0.1:1000".parse().unwrap(),
            }),
            "127.0.0.1:2000".parse().unwrap(),
            UdpSessionKind::EasyTierMux,
        )
        .unwrap();

        let tunnel = upgrade_accepted_udp(session, &local_url).unwrap();

        assert_eq!(
            tunnel.info().unwrap().local_addr.unwrap().url,
            local_url.as_str()
        );
    }

    #[tokio::test]
    async fn core_server_upgrader_owns_builtin_dispatch_and_delegates_external_protocols() {
        let upgrader = CoreServerProtocolUpgrader::with_external(
            CoreServerProtocolConfig::default(),
            Arc::new(MockExternalUpgrader),
        );

        assert!(upgrader.supports_scheme("tcp"));
        assert!(upgrader.supports_scheme("udp"));
        assert!(!upgrader.supports_scheme("ws"));
        assert!(!upgrader.supports_scheme("quic"));
        assert!(upgrader.supports_scheme("ring"));
        assert!(!upgrader.supports_scheme("unix"));
        assert!(upgrader.supports_scheme("external"));

        let external = upgrader
            .upgrade_tcp(MockTcpSocket, "external://0.0.0.0:2000".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(external.to_string(), "external server protocol invoked");

        let mismatched = upgrader
            .upgrade_tcp(MockTcpSocket, "quic://0.0.0.0:2000".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(
            mismatched.to_string(),
            "quic protocol requires a UDP session"
        );

        let wrong_ring_transport = upgrader
            .upgrade_tcp(MockTcpSocket, "ring://local".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(
            wrong_ring_transport.to_string(),
            "ring protocol requires a byte stream"
        );

        let disabled_unix = upgrader
            .upgrade_byte_stream(
                MockTcpSocket,
                "unix:///tmp/easytier.sock".parse().unwrap(),
                None,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            disabled_unix.to_string(),
            "unsupported server protocol upgrader: unix"
        );
    }

    #[test]
    fn server_protocol_admission_is_scoped_to_its_controller() {
        let controller = ServerProtocolAdmissionController::new(1, 2);
        let admission = controller.try_admit().unwrap();
        assert!(controller.try_admit().is_none());

        let (active_session, handshake_slots) = admission.into_parts();
        assert_eq!(handshake_slots.available_permits(), 2);
        drop(active_session);
        assert!(controller.try_admit().is_some());

        let other = ServerProtocolAdmissionController::new(1, 1);
        assert!(other.try_admit().is_some());
    }
}
