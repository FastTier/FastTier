//! `http3://` transport: EasyTier packets travel in the body of one streaming
//! HTTP/3 POST request, over a real QUIC v1 / TLS 1.3 connection that
//! negotiates the standard `h3` ALPN. Any other request is answered like an
//! ordinary web server would (404).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use easytier_core::{
    connectivity::{
        protocol::{ServerProtocolAdmission, ServerTunnelAcceptor},
        transport::ConnectedUdpSession,
    },
    socket::udp::UdpSession,
    tunnel::{
        Tunnel, TunnelError,
        framed::{FramedReader, FramedWriter},
        wrapper::TunnelWrapper,
    },
};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connecting, Connection, Endpoint, Incoming, ServerConfig,
    TransportConfig,
    congestion::BbrConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    default_runtime,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{
        OwnedSemaphorePermit, Semaphore,
        mpsc::{Receiver, Sender, channel},
    },
    task::JoinSet,
};
use tokio_util::task::AbortOnDropHandle;

use super::{
    quic::{QuicUdpSessionSocket, endpoint_config_with_versions},
    websocket::{
        WsDisguise, WsDisguiseDefaults, get_insecure_tls_cert, get_insecure_tls_client_config,
    },
};
use crate::proto::common::TunnelInfo;

const ALPN_H3: &[u8] = b"h3";
const ACCEPT_COMPLETION_TIMEOUT: Duration = Duration::from_secs(10);
const PIPE_CAPACITY: usize = 256 * 1024;
const SEND_CHUNK: usize = 16 * 1024;
const MAX_FRAME: usize = 4500;
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    // HTTP/3 needs the peer to open its control and QPACK unidirectional streams.
    config
        .max_concurrent_bidi_streams(16u8.into())
        .max_concurrent_uni_streams(16u8.into())
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .initial_mtu(1200)
        .min_mtu(1200)
        .enable_segmentation_offload(true)
        .congestion_controller_factory(Arc::new(BbrConfig::default()));
    Arc::new(config)
}

fn client_config() -> Result<ClientConfig, TunnelError> {
    let mut tls = get_insecure_tls_client_config();
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    let crypto = QuicClientConfig::try_from(tls)
        .map_err(|error| TunnelError::InternalError(format!("invalid TLS client config: {error}")))?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport_config());
    Ok(config)
}

fn server_config() -> Result<ServerConfig, TunnelError> {
    let (certificates, private_key) = get_insecure_tls_cert();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|error| TunnelError::InternalError(format!("TLS 1.3 unavailable: {error}")))?
    .with_no_client_auth()
    .with_single_cert(certificates, private_key)
    .map_err(|error| TunnelError::InternalError(format!("invalid TLS certificate: {error}")))?;
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|error| TunnelError::InternalError(format!("invalid TLS server config: {error}")))?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config());
    Ok(config)
}

fn endpoint_config() -> quinn::EndpointConfig {
    endpoint_config_with_versions(vec![1])
}

fn h3_error(error: impl std::fmt::Display) -> TunnelError {
    TunnelError::InternalError(format!("http3: {error}"))
}

/// One direction of an HTTP/3 request stream, as the pumps see it.
#[async_trait]
trait BodySender: Send + 'static {
    async fn send(&mut self, data: Bytes) -> Result<(), String>;
    async fn finish(&mut self);
}

#[async_trait]
trait BodyReceiver: Send + 'static {
    async fn recv(&mut self) -> Result<Option<Bytes>, String>;
}

type ClientSend = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ClientRecv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type ServerSend = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ServerRecv = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

macro_rules! body_halves {
    ($send:ty, $recv:ty) => {
        #[async_trait]
        impl BodySender for $send {
            async fn send(&mut self, data: Bytes) -> Result<(), String> {
                self.send_data(data).await.map_err(|error| error.to_string())
            }

            async fn finish(&mut self) {
                let _ = <$send>::finish(self).await;
            }
        }

        #[async_trait]
        impl BodyReceiver for $recv {
            async fn recv(&mut self) -> Result<Option<Bytes>, String> {
                match self.recv_data().await {
                    Ok(Some(mut chunk)) => Ok(Some(chunk.copy_to_bytes(chunk.remaining()))),
                    Ok(None) => Ok(None),
                    Err(error) => Err(error.to_string()),
                }
            }
        }
    };
}

body_halves!(ClientSend, ClientRecv);
body_halves!(ServerSend, ServerRecv);

/// Everything that has to live as long as the tunnel.
struct Http3Guard {
    connection: Connection,
    _endpoint: Endpoint,
    _tasks: Vec<AbortOnDropHandle<()>>,
    _keep: Box<dyn Send + Sync>,
}

impl Drop for Http3Guard {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"done");
    }
}

/// Connects the two request-stream halves to a pair of in-memory pipes so the
/// ordinary framed packet reader and writer can run on top of them.
fn bridge(
    mut sender: impl BodySender,
    mut receiver: impl BodyReceiver,
) -> (DuplexStream, DuplexStream, Vec<AbortOnDropHandle<()>>) {
    let (read_side, mut recv_pipe) = tokio::io::duplex(PIPE_CAPACITY);
    let (write_side, mut send_pipe) = tokio::io::duplex(PIPE_CAPACITY);

    let recv_task = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(Some(chunk)) => {
                    if recv_pipe.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = recv_pipe.shutdown().await;
    }));
    let send_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buffer = BytesMut::with_capacity(SEND_CHUNK);
        loop {
            buffer.clear();
            match send_pipe.read_buf(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while !buffer.is_empty() {
                        let chunk = buffer.split_to(buffer.len().min(SEND_CHUNK)).freeze();
                        if sender.send(chunk).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
        sender.finish().await;
    }));
    (read_side, write_side, vec![recv_task, send_task])
}

fn build_tunnel(
    read: DuplexStream,
    write: DuplexStream,
    guard: Http3Guard,
    info: TunnelInfo,
) -> Box<dyn Tunnel> {
    let guard = Arc::new(guard);
    Box::new(TunnelWrapper::new(
        FramedReader::new_with_associate_data(read, MAX_FRAME, Some(Box::new(guard.clone()))),
        FramedWriter::new_with_associate_data(write, Some(Box::new(guard))),
        Some(info),
    ))
}

fn server_name(disguise: &WsDisguise, remote_url: &url::Url) -> String {
    disguise
        .sni
        .clone()
        .or_else(|| remote_url.domain().map(str::to_owned))
        .unwrap_or_else(|| "localhost".to_owned())
}

pub(crate) async fn upgrade_connected(
    connected: ConnectedUdpSession,
    remote_url: url::Url,
    defaults: &WsDisguiseDefaults,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    let disguise = WsDisguise::resolve(&remote_url, defaults)?;
    let socket = Arc::new(QuicUdpSessionSocket::new(connected)?);
    let local_addr = socket.local_addr()?;
    let remote_addr = socket.peer_addr();
    let runtime = default_runtime().ok_or(TunnelError::InternalError(
        "no async runtime found".to_owned(),
    ))?;
    let mut endpoint = Endpoint::new_with_abstract_socket(endpoint_config(), None, socket, runtime)?;
    endpoint.set_default_client_config(client_config()?);

    let connection = endpoint
        .connect(remote_addr, &server_name(&disguise, &remote_url))
        .with_context(|| format!("failed to start connection to {remote_addr}"))?
        .await
        .with_context(|| format!("failed to connect to {remote_addr}"))?;

    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(h3_error)?;
    let driver_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    }));

    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{}{}", disguise.authority, disguise.path_and_query))
        .header("content-type", "application/octet-stream");
    for (name, value) in &disguise.headers {
        request = request.header(*name, value);
    }
    let request = request.body(()).map_err(h3_error)?;
    let mut stream = send_request.send_request(request).await.map_err(h3_error)?;
    let response = tokio::time::timeout(CONNECT_TIMEOUT, stream.recv_response())
        .await
        .map_err(TunnelError::Timeout)?
        .map_err(h3_error)?;
    if !response.status().is_success() {
        return Err(h3_error(format!("server answered {}", response.status())));
    }
    let (send, recv) = stream.split();
    let (read, write, mut tasks) = bridge(send, recv);
    tasks.push(driver_task);

    let resolved_remote_addr = connection.remote_address();
    let info = TunnelInfo {
        tunnel_type: "http3".to_owned(),
        local_addr: Some(super::build_url_from_socket_addr(&local_addr.to_string(), "http3").into()),
        remote_addr: Some(remote_url.into()),
        resolved_remote_addr: Some(
            super::build_url_from_socket_addr(&resolved_remote_addr.to_string(), "http3").into(),
        ),
    };
    Ok(build_tunnel(
        read,
        write,
        Http3Guard {
            connection,
            _endpoint: endpoint,
            _tasks: tasks,
            _keep: Box::new(send_request),
        },
        info,
    ))
}

fn not_found() -> http::Response<()> {
    http::Response::builder()
        .status(http::StatusCode::NOT_FOUND)
        .header("server", "nginx")
        .body(())
        .expect("static response is valid")
}

struct PendingHttp3Tunnel {
    connecting: Connecting,
    endpoint: Endpoint,
    local_url: url::Url,
    remote_addr: SocketAddr,
    _handshake_permit: OwnedSemaphorePermit,
}

async fn finish_http3_tunnel(pending: PendingHttp3Tunnel) -> Result<Box<dyn Tunnel>, TunnelError> {
    let PendingHttp3Tunnel {
        connecting,
        endpoint,
        local_url,
        remote_addr,
        _handshake_permit,
    } = pending;
    let connection = tokio::time::timeout(ACCEPT_COMPLETION_TIMEOUT, connecting)
        .await
        .map_err(TunnelError::Timeout)?
        .with_context(|| "accept connection failed")?;
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(h3_error)?;

    let tunnel_stream = tokio::time::timeout(ACCEPT_COMPLETION_TIMEOUT, async {
        loop {
            let Some(resolver) = h3.accept().await.map_err(h3_error)? else {
                return Err(h3_error("connection closed before a tunnel request"));
            };
            let (request, mut stream) = resolver.resolve_request().await.map_err(h3_error)?;
            if request.method() == http::Method::POST {
                let response = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("content-type", "application/octet-stream")
                    .body(())
                    .expect("static response is valid");
                stream.send_response(response).await.map_err(h3_error)?;
                return Ok(stream);
            }
            let _ = stream.send_response(not_found()).await;
            let _ = stream.finish().await;
        }
    })
    .await
    .map_err(TunnelError::Timeout)??;

    // The connection state machine only advances while `accept` is polled.
    let keep_alive = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok(Some(resolver)) = h3.accept().await {
            if let Ok((_, mut stream)) = resolver.resolve_request().await {
                let _ = stream.send_response(not_found()).await;
                let _ = stream.finish().await;
            }
        }
    }));

    let (send, recv) = tunnel_stream.split();
    let (read, write, mut tasks) = bridge(send, recv);
    tasks.push(keep_alive);

    let remote_url = super::build_url_from_socket_addr(&remote_addr.to_string(), "http3");
    let info = TunnelInfo {
        tunnel_type: "http3".to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.clone().into()),
        resolved_remote_addr: Some(remote_url.into()),
    };
    Ok(build_tunnel(
        read,
        write,
        Http3Guard {
            connection,
            _endpoint: endpoint,
            _tasks: tasks,
            _keep: Box::new(()),
        },
        info,
    ))
}

async fn run_accepted_session(
    endpoint: Endpoint,
    local_url: url::Url,
    handshakes: Arc<Semaphore>,
    completed: Sender<Result<Box<dyn Tunnel>, TunnelError>>,
) {
    let mut complete_tasks = JoinSet::new();
    let mut pending_incoming: Option<Incoming> = None;
    loop {
        tokio::select! {
            Some(result) = complete_tasks.join_next(), if !complete_tasks.is_empty() => {
                let result = match result {
                    Ok(result) => result,
                    Err(error) => Err(TunnelError::InternalError(
                        format!("http3 accept task failed: {error}"),
                    )),
                };
                if completed.send(result).await.is_err() {
                    break;
                }
            }
            incoming = endpoint.accept(), if pending_incoming.is_none() => {
                match incoming {
                    Some(incoming) => pending_incoming = Some(incoming),
                    None => break,
                }
            }
            permit = handshakes.clone().acquire_owned(), if pending_incoming.is_some() => {
                let Ok(handshake_permit) = permit else {
                    break;
                };
                let incoming = pending_incoming.take().unwrap();
                let remote_addr = incoming.remote_address();
                match incoming.accept() {
                    Ok(connecting) => {
                        complete_tasks.spawn(finish_http3_tunnel(PendingHttp3Tunnel {
                            connecting,
                            endpoint: endpoint.clone(),
                            local_url: local_url.clone(),
                            remote_addr,
                            _handshake_permit: handshake_permit,
                        }));
                    }
                    Err(error) => {
                        drop(handshake_permit);
                        if completed
                            .send(Err(anyhow::Error::new(error)
                                .context("http3 accept connection failed")
                                .into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Takes the TLS/QUIC server role on a hole-punched session whose peer dials
/// as the client, and completes the first HTTP/3 tunnel on it.
pub(crate) async fn accept_connected(
    connected: ConnectedUdpSession,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    let socket = Arc::new(QuicUdpSessionSocket::new(connected)?);
    let local_addr = socket.local_addr()?;
    let runtime = default_runtime().ok_or(TunnelError::InternalError(
        "no async runtime found".to_owned(),
    ))?;
    let endpoint = Endpoint::new_with_abstract_socket(
        endpoint_config(),
        Some(server_config()?),
        socket,
        runtime,
    )?;
    let incoming = tokio::time::timeout(ACCEPT_COMPLETION_TIMEOUT, endpoint.accept())
        .await
        .map_err(TunnelError::Timeout)?
        .ok_or_else(|| h3_error("endpoint closed before a connection arrived"))?;
    let remote_addr = incoming.remote_address();
    let connecting = incoming
        .accept()
        .map_err(|error| h3_error(format!("accept connection failed: {error}")))?;
    let handshake_permit = Arc::new(Semaphore::new(1))
        .acquire_owned()
        .await
        .map_err(h3_error)?;
    finish_http3_tunnel(PendingHttp3Tunnel {
        connecting,
        endpoint,
        local_url: super::build_url_from_socket_addr(&local_addr.to_string(), "http3"),
        remote_addr,
        _handshake_permit: handshake_permit,
    })
    .await
}

pub(crate) struct Http3AcceptedSession {
    completed: Receiver<Result<Box<dyn Tunnel>, TunnelError>>,
    _accept_task: AbortOnDropHandle<()>,
}

impl Http3AcceptedSession {
    pub(crate) fn new(
        session: UdpSession,
        local_url: url::Url,
        admission: ServerProtocolAdmission,
    ) -> Result<Self, TunnelError> {
        let (active_session, handshakes) = admission.into_parts();
        let socket = Arc::new(QuicUdpSessionSocket::from_accepted(session, active_session)?);
        let runtime = default_runtime().ok_or(TunnelError::InternalError(
            "no async runtime found".to_owned(),
        ))?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            Some(server_config()?),
            socket,
            runtime,
        )?;
        let (completed_tx, completed) = channel(100);
        let accept_task = AbortOnDropHandle::new(tokio::spawn(run_accepted_session(
            endpoint,
            local_url,
            handshakes,
            completed_tx,
        )));
        Ok(Self {
            completed,
            _accept_task: accept_task,
        })
    }

    pub(crate) async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
        while let Some(result) = self.completed.recv().await {
            match result {
                Ok(tunnel) => return Ok(tunnel),
                Err(error) => {
                    tracing::warn!(?error, "HTTP/3 session connection failed");
                }
            }
        }
        Err(TunnelError::Shutdown)
    }
}

#[async_trait]
impl ServerTunnelAcceptor for Http3AcceptedSession {
    async fn accept(&mut self) -> anyhow::Result<Box<dyn Tunnel>> {
        Ok(Http3AcceptedSession::accept(self).await?)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use easytier_core::{
        connectivity::{
            protocol::ServerProtocolAdmissionController,
            transport::{UdpSessionMode, connect_udp},
        },
        packet::ZCPacket,
        socket::{
            SocketListener,
            udp::{
                UdpBindOptions, UdpSessionAcceptKind, UdpSessionListenRequest, UdpSessionProtocol,
                VirtualUdpSocket,
            },
        },
    };
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        common::netns::NetNS, host_runtime::native_host_runtime,
        socket::udp::new_runtime_udp_session_listener,
    };

    async fn listen() -> (
        impl SocketListener<Accepted = easytier_core::socket::udp::UdpSession>,
        SocketAddr,
        url::Url,
    ) {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut listener = new_runtime_udp_session_listener(
            format!("http3://{bind_addr}").parse().unwrap(),
            UdpSessionListenRequest::new(
                UdpBindOptions::direct_connect().with_local_addr(Some(bind_addr)),
            ),
            UdpSessionAcceptKind::Classified(UdpSessionProtocol::Quic),
            NetNS::new(None),
        );
        listener.listen().await.unwrap();
        let remote_addr = listener.bound_socket().unwrap().local_addr().unwrap();
        let local_url = listener.local_url();
        (listener, remote_addr, local_url)
    }

    async fn dial(remote_addr: SocketAddr) -> ConnectedUdpSession {
        connect_udp(
            native_host_runtime(),
            remote_addr,
            Vec::new(),
            UdpBindOptions::direct_connect(),
            UdpSessionMode::Classified(UdpSessionProtocol::Quic),
        )
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn packets_round_trip_over_a_real_http3_post() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut listener, remote_addr, local_url) = listen().await;
            let server = tokio::spawn(async move {
                let session = listener.accept().await.unwrap();
                let admission = ServerProtocolAdmissionController::new(1, 2)
                    .try_admit()
                    .unwrap();
                let mut accepted = Http3AcceptedSession::new(session, local_url, admission).unwrap();
                let tunnel = accepted.accept().await.unwrap();
                let (mut reader, mut writer) = tunnel.split();
                while let Some(Ok(packet)) = reader.next().await {
                    writer.send(packet).await.unwrap();
                }
                drop(accepted);
            });

            let url: url::Url = format!(
                "http3://127.0.0.1:{}/?sni=cdn.example&traffic_disguise=video",
                remote_addr.port()
            )
            .parse()
            .unwrap();
            let tunnel =
                upgrade_connected(dial(remote_addr).await, url, &WsDisguiseDefaults::default())
                    .await
                    .unwrap();
            assert_eq!(tunnel.info().unwrap().tunnel_type, "http3");
            let (mut reader, mut writer) = tunnel.split();
            for round in 0..64u32 {
                let payload = vec![round as u8; 1 + (round as usize * 37) % 3000];
                writer
                    .send(ZCPacket::new_with_payload(&payload))
                    .await
                    .unwrap();
                let echoed = reader.next().await.unwrap().unwrap();
                assert_eq!(echoed.payload(), payload.as_slice());
            }
            drop(writer);
            drop(reader);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn punched_session_takes_the_server_role_without_a_listener() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut listener, remote_addr, _) = listen().await;
            let server = tokio::spawn(async move {
                let session = listener.accept().await.unwrap();
                let tunnel = accept_connected(ConnectedUdpSession::new(session, ()))
                    .await
                    .unwrap();
                assert_eq!(tunnel.info().unwrap().tunnel_type, "http3");
                let (mut reader, mut writer) = tunnel.split();
                while let Some(Ok(packet)) = reader.next().await {
                    writer.send(packet).await.unwrap();
                }
                drop(listener);
            });

            let url: url::Url = format!("http3://127.0.0.1:{}", remote_addr.port())
                .parse()
                .unwrap();
            let tunnel =
                upgrade_connected(dial(remote_addr).await, url, &WsDisguiseDefaults::default())
                    .await
                    .unwrap();
            let (mut reader, mut writer) = tunnel.split();
            for round in 0..16u32 {
                let payload = vec![round as u8; 1 + (round as usize * 101) % 3000];
                writer
                    .send(ZCPacket::new_with_payload(&payload))
                    .await
                    .unwrap();
                let echoed = reader.next().await.unwrap().unwrap();
                assert_eq!(echoed.payload(), payload.as_slice());
            }
            drop(writer);
            drop(reader);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ordinary_requests_get_a_web_server_answer() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut listener, remote_addr, local_url) = listen().await;
            let _server = tokio::spawn(async move {
                let session = listener.accept().await.unwrap();
                let admission = ServerProtocolAdmissionController::new(1, 2)
                    .try_admit()
                    .unwrap();
                let mut accepted = Http3AcceptedSession::new(session, local_url, admission).unwrap();
                let _ = accepted.accept().await;
            });

            let socket = Arc::new(QuicUdpSessionSocket::new(dial(remote_addr).await).unwrap());
            let mut endpoint = Endpoint::new_with_abstract_socket(
                endpoint_config(),
                None,
                socket,
                default_runtime().unwrap(),
            )
            .unwrap();
            endpoint.set_default_client_config(client_config().unwrap());
            let connection = endpoint
                .connect(remote_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let (mut driver, mut send_request) =
                h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
            let _driver = tokio::spawn(async move { driver.wait_idle().await });
            let mut stream = send_request
                .send_request(
                    http::Request::get("https://localhost/")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        })
        .await
        .unwrap();
    }
}
