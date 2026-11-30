//! VLESS wire protocol (Xray-core compatible, TCP command, no flow).
//!
//! EasyTier carries its own packets inside the VLESS data stream, so a
//! `vless://` link looks like an ordinary VLESS proxy connection on the wire
//! and can sit behind or in front of Xray. Request layout:
//!
//! ```text
//! version(1)=0 | uuid(16) | addons_len(1) | addons | cmd(1)=1 (TCP)
//!   | port(2, big endian) | addr_type(1) | addr
//! ```
//!
//! The response is `version(1) | addons_len(1) | addons`. Xray sends it
//! together with the first reply bytes, so the client strips it lazily on the
//! first read instead of waiting for it.
//!
//! URL forms:
//!
//! * client: `vless://<uuid>@host:port[?dest=host:port]` (the UUID may also be
//!   given as `?uuid=`). `dest` is the VLESS destination field and defaults to
//!   the URL host and port; set it when an Xray node forwards to the real
//!   listener.
//! * listener: `vless://0.0.0.0:port?uuid=<uuid>[,<uuid>...]`.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use url::{Host, Url};
use uuid::Uuid;

use crate::socket::tcp::VirtualTcpSocket;

pub const VLESS_VERSION: u8 = 0;
const CMD_TCP: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;
const DEFAULT_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessAddr {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessDest {
    pub addr: VlessAddr,
    pub port: u16,
}

impl VlessDest {
    fn parse_host_port(text: &str) -> Result<Self, String> {
        let url = Url::parse(&format!("vless://{text}"))
            .map_err(|error| format!("invalid vless dest `{text}`: {error}"))?;
        Self::from_url_host(&url)
    }

    fn from_url_host(url: &Url) -> Result<Self, String> {
        let addr = match url.host() {
            // Non-special schemes keep dotted IPv4 hosts as opaque domains.
            Some(Host::Domain(domain)) if domain.parse::<Ipv4Addr>().is_ok() => {
                VlessAddr::Ip(IpAddr::V4(domain.parse().unwrap()))
            }
            Some(Host::Domain(domain)) => {
                if domain.len() > u8::MAX as usize {
                    return Err("vless domain is too long".to_owned());
                }
                VlessAddr::Domain(domain.to_owned())
            }
            Some(Host::Ipv4(ip)) => VlessAddr::Ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => VlessAddr::Ip(IpAddr::V6(ip)),
            None => return Err(format!("vless URL has no host: {url}")),
        };
        Ok(Self {
            addr,
            port: url.port().unwrap_or(DEFAULT_PORT),
        })
    }
}

/// Client side parameters taken from a `vless://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessClientConfig {
    pub uuid: Uuid,
    pub dest: VlessDest,
}

fn query_value(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

impl VlessClientConfig {
    pub fn from_url(url: &Url) -> Result<Self, String> {
        let uuid = if !url.username().is_empty() {
            url.username().to_owned()
        } else {
            query_value(url, "uuid")
                .and_then(|value| value.split(',').next().map(str::to_owned))
                .ok_or_else(|| {
                    "vless URL needs a UUID: vless://<uuid>@host:port or ?uuid=<uuid>".to_owned()
                })?
        };
        let uuid = Uuid::parse_str(uuid.trim()).map_err(|error| format!("invalid uuid: {error}"))?;
        let dest = match query_value(url, "dest") {
            Some(dest) => VlessDest::parse_host_port(&dest)?,
            None => VlessDest::from_url_host(url)?,
        };
        Ok(Self { uuid, dest })
    }
}

/// UUIDs a `vless://` listener accepts, from its `uuid=` query.
pub fn listener_uuids(url: &Url) -> Result<Vec<Uuid>, String> {
    let value = query_value(url, "uuid")
        .or_else(|| query_value(url, "users"))
        .ok_or_else(|| "vless listener needs ?uuid=<uuid>[,<uuid>...]".to_owned())?;
    let uuids = value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| Uuid::parse_str(part).map_err(|error| format!("invalid uuid `{part}`: {error}")))
        .collect::<Result<Vec<_>, _>>()?;
    if uuids.is_empty() {
        return Err("vless listener needs at least one uuid".to_owned());
    }
    Ok(uuids)
}

pub fn encode_request(uuid: &Uuid, dest: &VlessDest) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + 1 + 255);
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid.as_bytes());
    out.push(0); // no addons
    out.push(CMD_TCP);
    out.extend_from_slice(&dest.port.to_be_bytes());
    match &dest.addr {
        VlessAddr::Ip(IpAddr::V4(ip)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddr::Domain(domain) => {
            out.push(ATYP_DOMAIN);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
        VlessAddr::Ip(IpAddr::V6(ip)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Read and authenticate one request, then send the response header.
pub async fn accept<S>(stream: &mut S, allowed: &[Uuid]) -> io::Result<VlessDest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = stream.read_u8().await?;
    if version != VLESS_VERSION {
        return Err(invalid(format!("unsupported vless version {version}")));
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let uuid = Uuid::from_bytes(uuid);
    let addons_len = stream.read_u8().await? as usize;
    let mut addons = vec![0u8; addons_len];
    stream.read_exact(&mut addons).await?;
    let cmd = stream.read_u8().await?;
    if cmd != CMD_TCP {
        return Err(invalid(format!("unsupported vless command {cmd}")));
    }
    let port = stream.read_u16().await?;
    let addr = match stream.read_u8().await? {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            VlessAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            stream.read_exact(&mut domain).await?;
            VlessAddr::Domain(
                String::from_utf8(domain).map_err(|_| invalid("vless domain is not utf-8"))?,
            )
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            VlessAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => return Err(invalid(format!("unknown vless address type {other}"))),
    };

    // Check every entry so the time taken does not reveal which one matched.
    let known = allowed
        .iter()
        .fold(false, |found, candidate| found | (candidate == &uuid));
    if !known {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vless uuid is not allowed",
        ));
    }

    stream.write_all(&[VLESS_VERSION, 0]).await?;
    stream.flush().await?;
    Ok(VlessDest { addr, port })
}

enum ResponseState {
    Version,
    AddonsLen,
    Addons(usize),
    Done,
}

/// Client stream that has already sent its request and drops the response
/// header ahead of the first payload byte.
pub struct VlessClientStream<S> {
    inner: S,
    state: ResponseState,
}

/// Send the request and return the stream to carry EasyTier packets.
pub async fn connect<S>(
    mut stream: S,
    uuid: &Uuid,
    dest: &VlessDest,
) -> io::Result<VlessClientStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(&encode_request(uuid, dest)).await?;
    stream.flush().await?;
    Ok(VlessClientStream {
        inner: stream,
        state: ResponseState::Version,
    })
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let want = match this.state {
                ResponseState::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ResponseState::Version | ResponseState::AddonsLen => 1,
                ResponseState::Addons(remaining) => remaining.min(255),
            };
            let mut scratch = [0u8; 255];
            let mut header = ReadBuf::new(&mut scratch[..want]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut header))?;
            let filled = header.filled();
            if filled.is_empty() {
                // Closed before the response header: report plain EOF.
                return Poll::Ready(Ok(()));
            }
            match this.state {
                ResponseState::Version => {
                    if filled[0] != VLESS_VERSION {
                        return Poll::Ready(Err(invalid("unexpected vless response version")));
                    }
                    this.state = ResponseState::AddonsLen;
                }
                ResponseState::AddonsLen => {
                    this.state = match filled[0] as usize {
                        0 => ResponseState::Done,
                        len => ResponseState::Addons(len),
                    };
                }
                ResponseState::Addons(remaining) => {
                    let left = remaining - filled.len();
                    this.state = if left == 0 {
                        ResponseState::Done
                    } else {
                        ResponseState::Addons(left)
                    };
                }
                ResponseState::Done => unreachable!(),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: VirtualTcpSocket> VirtualTcpSocket for VlessClientStream<S> {
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    fn transport_label(&self) -> Option<&str> {
        self.inner.transport_label()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn dest() -> VlessDest {
        VlessDest {
            addr: VlessAddr::Domain("relay.example.com".to_owned()),
            port: 11015,
        }
    }

    #[test]
    fn request_matches_the_vless_layout() {
        let uuid = Uuid::from_u128(0x0123456789abcdef0123456789abcdef);
        let ipv4 = encode_request(
            &uuid,
            &VlessDest {
                addr: VlessAddr::Ip(Ipv4Addr::new(1, 2, 3, 4).into()),
                port: 443,
            },
        );
        let mut expected = vec![0];
        expected.extend_from_slice(uuid.as_bytes());
        expected.extend_from_slice(&[0, 1, 0x01, 0xbb, 1, 1, 2, 3, 4]);
        assert_eq!(ipv4, expected);

        let domain = encode_request(&uuid, &dest());
        assert_eq!(&domain[17..22], &[0, 1, 0x2b, 0x07, 2]);
        assert_eq!(domain[22] as usize, "relay.example.com".len());
    }

    #[test]
    fn parses_client_and_listener_urls() {
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let url = Url::parse(&format!("vless://{id}@relay.example.com:11015")).unwrap();
        let config = VlessClientConfig::from_url(&url).unwrap();
        assert_eq!(config.uuid, Uuid::parse_str(id).unwrap());
        assert_eq!(config.dest, dest());

        let url = Url::parse(&format!(
            "vless://relay.example.com:11015?uuid={id}&dest=10.0.0.1:11010"
        ))
        .unwrap();
        let config = VlessClientConfig::from_url(&url).unwrap();
        assert_eq!(
            config.dest,
            VlessDest {
                addr: VlessAddr::Ip(Ipv4Addr::new(10, 0, 0, 1).into()),
                port: 11010
            }
        );

        let listener = Url::parse(&format!("vless://0.0.0.0:11015?uuid={id},{id}")).unwrap();
        assert_eq!(listener_uuids(&listener).unwrap().len(), 2);
        assert!(listener_uuids(&Url::parse("vless://0.0.0.0:1").unwrap()).is_err());
        assert!(VlessClientConfig::from_url(&Url::parse("vless://h:1").unwrap()).is_err());
        assert!(VlessClientConfig::from_url(&Url::parse("vless://nope@h:1").unwrap()).is_err());
    }

    #[tokio::test]
    async fn client_and_server_exchange_data_after_handshake() {
        let uuid = Uuid::new_v4();
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let accepted = accept(&mut server_io, &[Uuid::new_v4(), uuid]).await.unwrap();
            let mut got = [0u8; 5];
            server_io.read_exact(&mut got).await.unwrap();
            server_io.write_all(b"world").await.unwrap();
            (accepted, got)
        });

        let mut client = connect(client_io, &uuid, &dest()).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");

        let (accepted, got) = server.await.unwrap();
        assert_eq!(accepted, dest());
        assert_eq!(&got, b"hello");
    }

    #[tokio::test]
    async fn wrong_uuid_is_rejected_without_a_response() {
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move { accept(&mut server_io, &[Uuid::new_v4()]).await });
        let mut client = connect(client_io, &Uuid::new_v4(), &dest()).await.unwrap();
        let error = server.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        // The server side was dropped, so the client just sees EOF.
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn response_header_with_addons_may_arrive_late_and_split() {
        let uuid = Uuid::new_v4();
        let (client_io, mut peer) = duplex(4096);
        let mut client = connect(client_io, &uuid, &dest()).await.unwrap();
        let writer = tokio::spawn(async move {
            // Consume the request, then answer Xray-style: header + payload,
            // delivered one byte at a time.
            let mut request = vec![0u8; encode_request(&uuid, &dest()).len()];
            peer.read_exact(&mut request).await.unwrap();
            for byte in [0u8, 3, 9, 9, 9, b'o', b'k'] {
                peer.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut payload = [0u8; 2];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ok");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_unsupported_command_and_version() {
        for request in [vec![1u8], {
            let mut bad = encode_request(&Uuid::nil(), &dest());
            bad[18] = 2; // UDP command
            bad
        }] {
            let (mut client_io, mut server_io) = duplex(4096);
            client_io.write_all(&request).await.unwrap();
            let result = accept(&mut server_io, &[Uuid::nil()]).await;
            assert!(result.is_err());
        }
    }

    /// Manual interop against a real Xray: `XRAY_VLESS_CLIENT_ADDR` is an Xray
    /// vless inbound that forwards to an echo server, and `XRAY_VLESS_SERVER_BIND`
    /// is where this test listens for an Xray vless outbound. Both use `XRAY_UUID`.
    #[tokio::test]
    #[ignore = "needs a running Xray, see the doc comment"]
    async fn xray_interop() {
        let uuid: Uuid = std::env::var("XRAY_UUID").unwrap().parse().unwrap();
        if let Ok(addr) = std::env::var("XRAY_VLESS_CLIENT_ADDR") {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let target = VlessDest {
                addr: VlessAddr::Ip(Ipv4Addr::LOCALHOST.into()),
                port: 20010,
            };
            let mut client = connect(stream, &uuid, &target).await.unwrap();
            client.write_all(b"through-xray").await.unwrap();
            let mut got = [0u8; 12];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"through-xray");
        }
        if let Ok(bind) = std::env::var("XRAY_VLESS_SERVER_BIND") {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            accept(&mut stream, &[uuid]).await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
            let _ = stream.read(&mut buf).await;
        }
    }
}
