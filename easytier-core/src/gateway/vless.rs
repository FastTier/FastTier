//! Host-listener adapter that turns authenticated VLESS sessions into data-plane
//! TCP connections.
//!
//! A VLESS terminal (for example a phone running an Xray outbound) reaches the
//! overlay by pointing its `vless://` link at this listener. Each request names
//! the TCP destination it wants, and the adapter dials that destination through
//! the gateway data plane before relaying bytes in both directions.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{io::copy_bidirectional, sync::Mutex, task::JoinSet};
use uuid::Uuid;

use crate::{
    config::runtime::CoreRuntimeConfigStore,
    foundation::task::reap_joinset_background,
    gateway::{
        dataplane::{
            DataPlaneConsumerLease, DataPlaneError, DataPlaneRuntime, DataPlaneTcpConnectOptions,
        },
    },
    host::dns::{DnsQuery, DnsResolver},
    socket::{
        SocketContext,
        tcp::{
            TcpListenOptions, TcpSocketPurpose, VirtualTcpListener, VirtualTcpListenerFactory,
            VirtualTcpSocketFactory,
        },
        udp::VirtualUdpSocketFactory,
    },
    tunnel::vless::{self, VlessAddr, VlessDest},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How one session reaches the requested destination.
#[async_trait::async_trait]
trait VlessDialer {
    type Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send;

    async fn dial(&self, dest: &VlessDest) -> anyhow::Result<Self::Stream>;
}

/// Complete one VLESS handshake and relay the payload to the dialed stream.
async fn serve_session<S, D>(mut stream: S, allowed: &[Uuid], dialer: &D) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    D: VlessDialer + Sync,
{
    let dest = vless::accept(&mut stream, allowed)
        .await
        .map_err(anyhow::Error::new)
        .map_err(|error| error.context("VLESS handshake failed"))?;
    let mut outbound = dialer
        .dial(&dest)
        .await
        .map_err(|error| error.context(format!("VLESS destination {dest:?} is unreachable")))?;
    let (to_overlay, from_overlay) = copy_bidirectional(&mut stream, &mut outbound)
        .await
        .map_err(anyhow::Error::new)
        .map_err(|error| error.context("VLESS relay failed"))?;
    tracing::debug!(
        ?dest,
        to_overlay,
        from_overlay,
        "a VLESS session finished"
    );
    Ok(())
}

struct VlessDataPlaneDialer<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    data_plane: Arc<DataPlaneRuntime<H>>,
    dns: Arc<dyn DnsResolver>,
    socket_context: SocketContext,
    source_addr: SocketAddr,
}

impl<H> VlessDataPlaneDialer<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    async fn resolve(&self, dest: &VlessDest) -> anyhow::Result<SocketAddr> {
        match &dest.addr {
            VlessAddr::Ip(address) => Ok(SocketAddr::new(*address, dest.port)),
            VlessAddr::Domain(domain) => {
                let address = self
                    .dns
                    .resolve(DnsQuery::new(domain.clone(), self.socket_context.clone()))
                    .await?
                    .into_iter()
                    // The TCP data plane only routes IPv4; prefer it when both exist.
                    .min_by_key(IpAddr::is_ipv6)
                    .ok_or_else(|| anyhow::anyhow!("cannot resolve VLESS domain {domain}"))?;
                Ok(SocketAddr::new(address, dest.port))
            }
        }
    }
}

#[async_trait::async_trait]
impl<H> VlessDialer for VlessDataPlaneDialer<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    type Stream = crate::gateway::dataplane::DataPlaneTcpStream;

    async fn dial(&self, dest: &VlessDest) -> anyhow::Result<Self::Stream> {
        let address = self.resolve(dest).await?;
        self.data_plane
            .connect_tcp(
                address,
                DataPlaneTcpConnectOptions::gateway(
                    CONNECT_TIMEOUT,
                    TcpSocketPurpose::Vless,
                    self.source_addr,
                ),
            )
            .await
            .map_err(|error: DataPlaneError| anyhow::Error::new(error))
    }
}

pub(crate) struct VlessGatewayAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    operation: Mutex<()>,
    started: AtomicBool,
    runtime_config: CoreRuntimeConfigStore,
    data_plane: Arc<DataPlaneRuntime<H>>,
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    socket_context: SocketContext,
    consumer_lease: Mutex<Option<DataPlaneConsumerLease>>,
    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl<H> VlessGatewayAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(crate) fn new(
        runtime_config: CoreRuntimeConfigStore,
        data_plane: Arc<DataPlaneRuntime<H>>,
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        socket_context: SocketContext,
    ) -> Arc<Self> {
        Arc::new(Self {
            operation: Mutex::new(()),
            started: AtomicBool::new(false),
            runtime_config,
            data_plane,
            host,
            dns,
            socket_context,
            consumer_lease: Mutex::new(None),
            tasks: Arc::new(std::sync::Mutex::new(JoinSet::new())),
        })
    }

    async fn start_inner(&self) -> anyhow::Result<()> {
        let Some(portal) = self.runtime_config.snapshot().services.gateway.vless.clone() else {
            return Ok(());
        };
        let options = TcpListenOptions::vless(portal.bind_addr);
        let bind = options
            .bind
            .clone()
            .with_context(self.socket_context.clone());
        let listener = self.host.bind_tcp(options.with_bind(bind)).await?;
        let consumer_lease = self.data_plane.acquire_consumer_lease()?;

        self.tasks.lock().unwrap().spawn(reap_joinset_background(
            Arc::downgrade(&self.tasks),
            "VLESS gateway adapter",
        ));
        let data_plane = self.data_plane.clone();
        let dns = self.dns.clone();
        let socket_context = self.socket_context.clone();
        let uuids = Arc::new(portal.uuids);
        let session_tasks = self.tasks.clone();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, source_addr)) => {
                        tracing::info!(?source_addr, "accepted a VLESS connection");
                        let dialer = VlessDataPlaneDialer {
                            data_plane: data_plane.clone(),
                            dns: dns.clone(),
                            socket_context: socket_context.clone(),
                            source_addr,
                        };
                        let uuids = uuids.clone();
                        session_tasks.lock().unwrap().spawn(async move {
                            if let Err(error) = serve_session(socket, &uuids, &dialer).await {
                                tracing::warn!(?error, "VLESS session failed");
                            }
                        });
                    }
                    Err(error) => tracing::error!(?error, "VLESS accept failed"),
                }
            }
        });
        self.consumer_lease.lock().await.replace(consumer_lease);
        Ok(())
    }

    pub(crate) async fn start(&self) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(error) = self.start_inner().await {
            self.stop_inner().await;
            return Err(error);
        }
        self.started.store(true, Ordering::Release);
        Ok(())
    }

    async fn stop_inner(&self) {
        self.started.store(false, Ordering::Release);
        self.consumer_lease.lock().await.take();
        let mut tasks = {
            let mut tasks = self.tasks.lock().unwrap();
            std::mem::replace(&mut *tasks, JoinSet::new())
        };
        tasks.shutdown().await;
    }

    pub(crate) async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_inner().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use uuid::Uuid;

    use super::*;

    struct FakeDialer {
        stream: StdMutex<Option<DuplexStream>>,
        dialed: StdMutex<Vec<SocketAddr>>,
    }

    impl FakeDialer {
        fn new(stream: DuplexStream) -> Self {
            Self {
                stream: StdMutex::new(Some(stream)),
                dialed: StdMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl VlessDialer for FakeDialer {
        type Stream = DuplexStream;

        async fn dial(&self, dest: &VlessDest) -> anyhow::Result<Self::Stream> {
            self.dialed.lock().unwrap().push(match &dest.addr {
                VlessAddr::Ip(address) => SocketAddr::new(*address, dest.port),
                VlessAddr::Domain(_) => unreachable!("the test dials an IP"),
            });
            self.stream
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| anyhow::anyhow!("dialed twice"))
        }
    }

    fn echo_dest() -> VlessDest {
        VlessDest {
            addr: VlessAddr::Ip("10.0.0.9".parse().unwrap()),
            port: 8080,
        }
    }

    #[tokio::test]
    async fn a_session_relays_to_the_dialed_destination() {
        let uuid = Uuid::new_v4();
        let (client_io, server_io) = duplex(4096);
        let (dial_io, mut echo_io) = duplex(4096);
        let echo = tokio::spawn(async move {
            let mut payload = [0u8; 5];
            echo_io.read_exact(&mut payload).await.unwrap();
            echo_io.write_all(&payload).await.unwrap();
        });
        let dialer = FakeDialer::new(dial_io);

        let server = tokio::spawn(async move {
            serve_session(server_io, &[uuid], &dialer).await.unwrap();
        });

        let mut client = vless::connect(client_io, &uuid, &echo_dest()).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello");

        drop(client);
        server.await.unwrap();
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn an_unknown_uuid_never_reaches_the_destination() {
        let uuid = Uuid::new_v4();
        let (client_io, server_io) = duplex(4096);
        let (dial_io, _echo_io) = duplex(4096);
        let dialer = Arc::new(FakeDialer::new(dial_io));

        let task_dialer = dialer.clone();
        let server = tokio::spawn(async move {
            serve_session(server_io, &[Uuid::new_v4()], task_dialer.as_ref()).await
        });

        let mut client = vless::connect(client_io, &uuid, &echo_dest()).await.unwrap();
        let error = server.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("VLESS handshake failed"));
        assert!(dialer.dialed.lock().unwrap().is_empty());

        // The client only sees the connection close without a response header.
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    }
}
