#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Context as _;
use async_trait::async_trait;
use dashmap::DashMap;
use quanta::Instant;
use rand::Rng as _;
use tokio::{sync::Semaphore, task::JoinSet};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::{P2pDisguiseMode, P2pPolicyFlags, PeerId},
    connectivity::{
        hole_punch::{
            HolePunchRpcRegistry, HolePunchTunnelSink,
            policy::{
                BackOff, inbound_punch_allowed, should_background_p2p_with_peer,
                should_try_p2p_with_peer,
            },
        },
        protocol::{
            ClientProtocolUpgrader, PUNCH_ROLE_PARAM, ServerProtocolUpgrade, ServerProtocolUpgrader,
        },
        stun::StunInfoProvider,
        transport::ConnectedTransport,
    },
    foundation::task::{
        ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager, reap_joinset_background,
    },
    peers::PeerConnectionOrigin,
    proto::{
        common::{NatType, PeerFeatureFlag, StunInfo},
        peer_rpc::{
            TcpHolePunchRequest, TcpHolePunchResponse, TcpHolePunchRpc, TcpHolePunchRpcServer,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{
            TcpBindOptions, TcpConnectOptions, TcpListenOptions, VirtualTcpListener,
            VirtualTcpListenerFactory, VirtualTcpSocketFactory,
        },
    },
};

pub trait TcpHolePunchHost: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

impl<T> TcpHolePunchHost for T where T: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpHolePunchAdmission {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPunchCandidate {
    pub peer_id: PeerId,
    pub tcp_nat_type: NatType,
    pub feature_flag: Option<PeerFeatureFlag>,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

/// Narrow peer-graph view required by the TCP hole-punch engine.
///
/// Implemented only by the sealed peer adapter in `super::peer_adapters`.
#[async_trait]
pub trait TcpHolePunchPeerSource: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;

    fn p2p_policy_flags(&self) -> P2pPolicyFlags;

    fn tcp_hole_punching_disabled(&self) -> bool;

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;

    async fn candidates(&self) -> Vec<TcpPunchCandidate>;

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static>;
}

#[derive(Debug, thiserror::Error)]
pub enum TcpHolePunchTransportError {
    #[error("TCP hole-punch protocol upgrade failed")]
    Upgrade(#[source] anyhow::Error),
    #[error("TCP hole-punch tunnel admission failed")]
    Admission(#[source] anyhow::Error),
}

#[async_trait]
pub trait TcpHolePunchTransportSink: Send + Sync + 'static {
    type ConnectedSocket;
    type AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: Self::ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError>;

    async fn add_accepted_transport(
        &self,
        socket: Self::AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError>;

    /// Whether punched connections can be wrapped in `scheme` on both roles.
    fn supports_scheme(&self, _scheme: &str) -> bool {
        false
    }
}

pub struct ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T> {
    client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
    server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
    tunnel_sink: Arc<T>,
}

impl<ConnectedSocket, AcceptedSocket, T>
    ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
{
    pub fn new(
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
        tunnel_sink: Arc<T>,
    ) -> Self {
        Self {
            client_protocol,
            server_protocol,
            tunnel_sink,
        }
    }
}

#[async_trait]
impl<ConnectedSocket, AcceptedSocket, T> TcpHolePunchTransportSink
    for ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
where
    ConnectedSocket: Send + 'static,
    AcceptedSocket: Send + 'static,
    T: HolePunchTunnelSink,
{
    type ConnectedSocket = ConnectedSocket;
    type AcceptedSocket = AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: ConnectedSocket,
        mut requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError> {
        // Simultaneous open leaves both ends with a "connected" socket, so a
        // wrapped transport takes its roles from the admission instead: the
        // server-admitted end acts as the TLS/WebSocket server.
        if admission == TcpHolePunchAdmission::Server && requested_url.scheme() != "tcp" {
            requested_url
                .query_pairs_mut()
                .append_pair(PUNCH_ROLE_PARAM, "server");
        }
        let tunnel = self
            .client_protocol
            .upgrade_client(ConnectedTransport::Tcp(socket), requested_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        match admission {
            TcpHolePunchAdmission::Client => {
                self.tunnel_sink
                    .add_client_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
            TcpHolePunchAdmission::Server => {
                self.tunnel_sink
                    .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
        }
        .map_err(TcpHolePunchTransportError::Admission)
    }

    async fn add_accepted_transport(
        &self,
        socket: AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError> {
        let upgrade = self
            .server_protocol
            .upgrade_tcp(socket, local_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        let ServerProtocolUpgrade::Tunnel(tunnel) = upgrade else {
            return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                "TCP hole-punch protocol returned a tunnel acceptor"
            )));
        };
        self.tunnel_sink
            .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
            .await
            .map_err(TcpHolePunchTransportError::Admission)
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        self.client_protocol.supports_scheme(scheme) && self.server_protocol.supports_scheme(scheme)
    }
}

type ConnectedTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type AcceptedTcpSocket<H> =
    <<H as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

pub(super) type TcpHolePunchTransportSinkFor<H> = dyn TcpHolePunchTransportSink<
        ConnectedSocket = ConnectedTcpSocket<H>,
        AcceptedSocket = AcceptedTcpSocket<H>,
    >;

fn bind_addr_for_port(port: u16, is_v6: bool) -> SocketAddr {
    if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }
}

pub async fn select_local_port<H>(
    host: &H,
    context: SocketContext,
    is_v6: bool,
) -> anyhow::Result<u16>
where
    H: VirtualTcpListenerFactory,
{
    let bind_addr = bind_addr_for_port(0, is_v6);
    tracing::trace!(?bind_addr, is_v6, "tcp hole punch select local port");
    let context = context.with_ip_version(if is_v6 { IpVersion::V6 } else { IpVersion::V4 });
    let listener = host
        .bind_tcp(
            TcpListenOptions::hole_punch(bind_addr).with_bind(
                TcpBindOptions::default()
                    .with_context(context)
                    .with_local_addr(Some(bind_addr)),
            ),
        )
        .await?;
    let port = listener.local_addr()?.port();
    tracing::debug!(?bind_addr, port, "tcp hole punch selected local port");
    Ok(port)
}

// TCP supports simultaneous connect, so both peers may dial from the mapped port.
pub async fn try_connect_to_remote<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<
                ConnectedSocket = <H as VirtualTcpSocketFactory>::Socket,
                AcceptedSocket = AcceptedSocket,
            >,
    >,
    remote_mapped_addr: SocketAddr,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
    scheme: &str,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    try_connect_to_remote_with_timeout(
        host,
        transport_sink,
        remote_mapped_addr,
        local_port,
        context,
        admission,
        max_attempts,
        Duration::from_secs(3),
        scheme,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_connect_to_remote_with_timeout<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<
                ConnectedSocket = <H as VirtualTcpSocketFactory>::Socket,
                AcceptedSocket = AcceptedSocket,
            >,
    >,
    remote_mapped_addr: SocketAddr,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
    connect_timeout: Duration,
    scheme: &str,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    tracing::info!(
        ?remote_mapped_addr,
        local_port,
        "tcp hole punch server start connect loop"
    );

    let bind_addr = bind_addr_for_port(local_port, remote_mapped_addr.is_ipv6());
    let context = context.with_ip_version(if remote_mapped_addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    });
    let requested_url: url::Url = format!("{scheme}://{remote_mapped_addr}").parse().unwrap();

    let start = crate::foundation::time::Instant::now();
    let mut attempts = 0_u32;
    while start.elapsed() < Duration::from_secs(10) && attempts < max_attempts {
        attempts = attempts.wrapping_add(1);
        let bind = TcpBindOptions::default()
            .with_context(context.clone())
            .with_local_addr(Some(bind_addr))
            .with_only_v6(true);
        let options =
            TcpConnectOptions::hole_punch(remote_mapped_addr, Some(bind_addr)).with_bind(bind);
        if let Ok(Ok(socket)) =
            crate::foundation::time::timeout(connect_timeout, host.connect_tcp(options)).await
        {
            let admission_result = transport_sink
                .add_connected_transport(socket, requested_url.clone(), admission)
                .await;
            match admission_result {
                Ok(()) => {}
                Err(TcpHolePunchTransportError::Upgrade(error)) => return Err(error),
                Err(TcpHolePunchTransportError::Admission(error)) => {
                    tracing::error!(
                        ?remote_mapped_addr,
                        local_port,
                        attempts,
                        ?error,
                        "tcp hole punch server connected and added client tunnel failed"
                    );
                    continue;
                }
            }

            tracing::info!(
                ?remote_mapped_addr,
                local_port,
                attempts,
                ?admission,
                "tcp hole punch server connected and added tunnel"
            );
            return Ok(());
        }
        tracing::trace!(
            ?remote_mapped_addr,
            local_port,
            attempts,
            "tcp hole punch server connect attempt failed"
        );
        let sleep_ms = rand::thread_rng().gen_range(10..100);
        crate::foundation::time::sleep(Duration::from_millis(sleep_ms)).await;
    }

    tracing::warn!(
        ?remote_mapped_addr,
        local_port,
        attempts,
        "tcp hole punch server connect loop timeout"
    );

    Err(anyhow::anyhow!(
        "tcp hole punch server connect loop timeout"
    ))
}

/// How far around a mapped port a predictable symmetric NAT is probed.
const PORT_PREDICTION_WINDOW: u32 = 24;
const PORT_PREDICTION_MAX_WINDOW: u32 = 64;
const PORT_PREDICTION_CONCURRENCY: usize = 16;
const PORT_PREDICTION_MAX_CANDIDATES: usize = 64;
const PORT_PREDICTION_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
/// Additional local ports a predictable symmetric listener dials from, so one
/// of the resulting mappings is more likely to land inside the peer's window.
const PORT_PREDICTION_EXTRA_LOCAL_PORTS: usize = 2;

/// Ports a predictable symmetric NAT is likely to hand out next, closest
/// first. Plain symmetric and cone NATs yield nothing.
pub(crate) fn predicted_ports(base: u16, nat_type: NatType, window: u32) -> Vec<u16> {
    let window = window.min(PORT_PREDICTION_MAX_WINDOW);
    (1..=window)
        .filter_map(|step| {
            let step = u16::try_from(step).ok()?;
            match nat_type {
                NatType::SymmetricEasyInc => base.checked_add(step),
                NatType::SymmetricEasyDec => base.checked_sub(step),
                _ => None,
            }
        })
        .filter(|port| *port != 0)
        .collect()
}

/// The exact mappings first, then predictions ordered by distance so the most
/// likely guesses are dialed before the long tail.
pub(crate) fn punch_candidates(
    mapped: &[SocketAddr],
    nat_type: NatType,
    window: u32,
) -> Vec<SocketAddr> {
    let mut candidates: Vec<SocketAddr> = Vec::new();
    let mut push = |addr: SocketAddr| {
        if candidates.len() < PORT_PREDICTION_MAX_CANDIDATES && !candidates.contains(&addr) {
            candidates.push(addr);
        }
    };
    for addr in mapped {
        push(*addr);
    }
    if window > 0 && is_predictable_tcp_nat(nat_type) {
        let predictions: Vec<Vec<u16>> = mapped
            .iter()
            .map(|addr| predicted_ports(addr.port(), nat_type, window))
            .collect();
        for step in 0..window.min(PORT_PREDICTION_MAX_WINDOW) as usize {
            for (addr, ports) in mapped.iter().zip(&predictions) {
                if let Some(port) = ports.get(step) {
                    push(SocketAddr::new(addr.ip(), *port));
                }
            }
        }
    }
    candidates
}

/// Dials every candidate concurrently from the same local port and keeps the
/// first tunnel that is admitted. `exact` leading candidates get the full
/// retry budget, predicted ones a single quick attempt.
#[allow(clippy::too_many_arguments)]
pub async fn try_connect_to_candidates<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<
                ConnectedSocket = <H as VirtualTcpSocketFactory>::Socket,
                AcceptedSocket = AcceptedSocket,
            >,
    >,
    candidates: Vec<SocketAddr>,
    exact: usize,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
    scheme: &str,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    if candidates.len() <= 1 {
        let Some(addr) = candidates.into_iter().next() else {
            anyhow::bail!("tcp hole punch has no candidate address");
        };
        return try_connect_to_remote(
            host,
            transport_sink,
            addr,
            local_port,
            context,
            admission,
            max_attempts,
            scheme,
        )
        .await;
    }

    tracing::info!(
        candidates = candidates.len(),
        exact,
        local_port,
        "tcp hole punch dialing predicted candidates"
    );
    let permits = Arc::new(Semaphore::new(PORT_PREDICTION_CONCURRENCY));
    let mut set = JoinSet::new();
    for (index, addr) in candidates.into_iter().enumerate() {
        let host = host.clone();
        let sink = transport_sink.clone();
        let context = context.clone();
        let permits = permits.clone();
        let is_exact = index < exact;
        let scheme = scheme.to_owned();
        set.spawn(async move {
            let _permit = permits.acquire_owned().await?;
            try_connect_to_remote_with_timeout(
                host,
                sink,
                addr,
                local_port,
                context,
                admission,
                if is_exact { max_attempts } else { 1 },
                if is_exact {
                    Duration::from_secs(3)
                } else {
                    PORT_PREDICTION_CONNECT_TIMEOUT
                },
                &scheme,
            )
            .await
        });
    }
    let mut last_error = anyhow::anyhow!("tcp hole punch has no candidate address");
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(())) => {
                set.abort_all();
                return Ok(());
            }
            Ok(Err(error)) => last_error = error,
            Err(_) => {}
        }
    }
    Err(last_error)
}

pub async fn accept_connections<L, ConnectedSocket>(
    listener: Arc<L>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = ConnectedSocket, AcceptedSocket = L::Socket>,
    >,
    dst_peer_id: PeerId,
    scheme: &str,
) -> anyhow::Result<()>
where
    L: VirtualTcpListener,
    ConnectedSocket: 'static,
{
    loop {
        match listener.accept().await {
            Ok((socket, _)) => {
                let local_url = format!("{scheme}://0.0.0.0:{}", listener.local_addr()?.port())
                    .parse()
                    .unwrap();
                if let Err(error) = transport_sink
                    .add_accepted_transport(socket, local_url)
                    .await
                {
                    tracing::error!(?error, "tcp hole punch transport admission error");
                    continue;
                }

                tracing::info!(
                    dst_peer_id,
                    "tcp hole punch initiator accepted and added server tunnel"
                );
            }
            Err(error) => {
                tracing::error!(?error, "tcp hole punch accept error");
            }
        }
    }
}

/// The wrapped transport a TCP hole punch can negotiate besides plain tcp.
pub const PUNCH_DISGUISE_SCHEME: &str = "wss";

/// The transport the connector asks for. Empty is plain tcp.
pub(crate) fn proposed_punch_scheme(mode: P2pDisguiseMode, supported: bool) -> &'static str {
    if supported && mode.proposes() {
        PUNCH_DISGUISE_SCHEME
    } else {
        ""
    }
}

/// The listener's answer to a proposal; `None` refuses the punch.
pub(crate) fn accepted_punch_scheme(
    mode: P2pDisguiseMode,
    proposal: &str,
    supported: bool,
) -> Option<&'static str> {
    if proposal == PUNCH_DISGUISE_SCHEME && supported && mode.allows_disguised() {
        return Some(PUNCH_DISGUISE_SCHEME);
    }
    mode.allows_plain().then_some("")
}

/// The scheme the connector ends up with once the listener answered.
pub(crate) fn final_punch_scheme(mode: P2pDisguiseMode, answer: &str) -> Option<&'static str> {
    if answer == PUNCH_DISGUISE_SCHEME {
        return Some(PUNCH_DISGUISE_SCHEME);
    }
    mode.allows_plain().then_some("")
}

/// `tcp` or the negotiated wrapped scheme, as used in URLs.
fn punch_url_scheme(negotiated: &str) -> &str {
    if negotiated.is_empty() { "tcp" } else { negotiated }
}

const BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);

fn fallback_listener_options(
    socket_context: SocketContext,
    bind_addr: std::net::SocketAddr,
) -> TcpListenOptions {
    let bind = TcpBindOptions::default()
        .with_context(socket_context.with_ip_version(IpVersion::V4))
        .with_local_addr(Some(bind_addr))
        .with_only_v6(true);
    TcpListenOptions::hole_punch(bind_addr).with_bind(bind)
}

struct TcpHolePunchBlacklist {
    entries: DashMap<PeerId, Instant>,
}

impl TcpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.entries.insert(peer_id, Instant::now());
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let active = self
            .entries
            .get(&peer_id)
            .is_some_and(|inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
        if !active {
            self.entries.remove(&peer_id);
        }
        active
    }

    fn cleanup(&self) {
        self.entries
            .retain(|_, inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
    }
}

fn handle_rpc_result<T>(
    result: Result<T, rpc_types::error::Error>,
    dst_peer_id: PeerId,
    blacklist: &TcpHolePunchBlacklist,
) -> Result<T, rpc_types::error::Error> {
    match result {
        Ok(result) => Ok(result),
        Err(error) => {
            if matches!(error, rpc_types::error::Error::InvalidServiceKey(_, _)) {
                blacklist.insert(dst_peer_id);
            }
            Err(error)
        }
    }
}

fn is_symmetric_tcp_nat(nat_type: NatType) -> bool {
    matches!(
        nat_type,
        NatType::Symmetric | NatType::SymmetricEasyInc | NatType::SymmetricEasyDec
    )
}

fn is_predictable_tcp_nat(nat_type: NatType) -> bool {
    matches!(
        nat_type,
        NatType::SymmetricEasyInc | NatType::SymmetricEasyDec
    )
}

/// The TCP NAT type, borrowing the UDP classification as an approximation
/// while the TCP probe has not produced a result yet.
fn tcp_punch_nat_type(info: &StunInfo) -> NatType {
    let tcp = NatType::try_from(info.tcp_nat_type).unwrap_or(NatType::Unknown);
    if tcp != NatType::Unknown {
        return tcp;
    }
    NatType::try_from(info.udp_nat_type).unwrap_or(NatType::Unknown)
}

/// Whether this side can start a punch: cone NATs always can, predictable
/// symmetric ones can because the peer probes the ports they are likely to use.
fn can_initiate_tcp_punch(nat_type: NatType) -> bool {
    nat_type != NatType::Unknown
        && (!is_symmetric_tcp_nat(nat_type) || is_predictable_tcp_nat(nat_type))
}

struct TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    disguise: P2pDisguiseMode,
    local_disable_p2p: Arc<dyn Fn() -> bool + Send + Sync>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    reaper: Mutex<Option<AbortOnDropHandle<()>>>,
    stopping: AtomicBool,
}

impl<H> TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
        disguise: P2pDisguiseMode,
        local_disable_p2p: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            stun,
            socket_context,
            transport_sink,
            disguise,
            local_disable_p2p,
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            reaper: Mutex::new(None),
            stopping: AtomicBool::new(true),
        })
    }

    fn start(&self) {
        let mut reaper = self.reaper.lock().unwrap();
        if reaper.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        {
            let _tasks = self.tasks.lock().unwrap();
            self.stopping.store(false, Ordering::Release);
        }
        reaper.replace(AbortOnDropHandle::new(tokio::spawn(
            reap_joinset_background(Arc::downgrade(&self.tasks), "tcp hole punch"),
        )));
    }

    fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    async fn stop(&self) {
        let reaper = self.reaper.lock().unwrap().take();
        if let Some(reaper) = reaper {
            reaper.abort();
            let _ = reaper.await;
        }
        let mut tasks = {
            let mut task_slot = self.tasks.lock().unwrap();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[async_trait]
impl<H> TcpHolePunchRpc for TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    type Controller = BaseController;

    #[tracing::instrument(skip(self), fields(a_mapped_addr = ?input.connector_mapped_addr), err)]
    async fn exchange_mapped_addr(
        &self,
        _controller: Self::Controller,
        input: TcpHolePunchRequest,
    ) -> rpc_types::error::Result<TcpHolePunchResponse> {
        if !inbound_punch_allowed((self.local_disable_p2p)(), input.connector_need_p2p) {
            tracing::debug!("tcp hole punch rpc refused: disable_p2p");
            return Err(anyhow::anyhow!("p2p is disabled on this node").into());
        }
        let local_nat_type = tcp_punch_nat_type(&self.stun.get_stun_info());
        tracing::debug!(?local_nat_type, "tcp hole punch rpc received");
        if local_nat_type == NatType::Unknown {
            tracing::warn!(?local_nat_type, "tcp hole punch rpc rejected (unknown)");
            return Err(anyhow::anyhow!("tcp nat type unknown not supported").into());
        }

        let remote_mapped_addr = input
            .connector_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("connector_mapped_addr is required"))?;
        let remote_mapped_addr: std::net::SocketAddr = remote_mapped_addr.into();
        let remote_ip = remote_mapped_addr.ip();
        if remote_ip.is_unspecified() || remote_ip.is_multicast() {
            tracing::warn!(
                ?remote_mapped_addr,
                "tcp hole punch rpc invalid connector addr"
            );
            return Err(anyhow::anyhow!("connector_mapped_addr is malformed").into());
        }

        let scheme = accepted_punch_scheme(
            self.disguise,
            &input.transport_scheme,
            self.transport_sink.supports_scheme(PUNCH_DISGUISE_SCHEME),
        )
        .ok_or_else(|| {
            anyhow::anyhow!("tcp hole punch refused: transport policy does not match the connector")
        })?;

        // Peers that predate the extension leave both fields at zero.
        let window = input
            .port_prediction_window
            .min(PORT_PREDICTION_MAX_WINDOW);
        let connector_nat_type =
            NatType::try_from(input.connector_nat_type).unwrap_or(NatType::Unknown);
        let remote_candidates = punch_candidates(&[remote_mapped_addr], connector_nat_type, window);

        let local_port = select_local_port(
            self.host.as_ref(),
            self.socket_context.clone(),
            remote_mapped_addr.is_ipv6(),
        )
        .await?;
        let local_mapped_addr = self
            .stun
            .get_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;

        // Behind a predictable symmetric NAT every local port maps somewhere
        // slightly different, so dial from a few of them and publish their
        // mappings: the connector probes a window around each.
        let mut extra_ports = Vec::new();
        if window > 0 && is_predictable_tcp_nat(local_nat_type) && !remote_mapped_addr.is_ipv6() {
            for _ in 0..PORT_PREDICTION_EXTRA_LOCAL_PORTS {
                let Ok(port) =
                    select_local_port(self.host.as_ref(), self.socket_context.clone(), false).await
                else {
                    continue;
                };
                if port == local_port || extra_ports.iter().any(|(known, _)| *known == port) {
                    continue;
                }
                if let Ok(mapped) = self.stun.get_tcp_port_mapping(port).await {
                    extra_ports.push((port, mapped));
                }
            }
        }

        tracing::info!(
            ?remote_mapped_addr,
            local_port,
            ?local_mapped_addr,
            "tcp hole punch rpc responding with listener mapped addr and start connecting"
        );

        let host = self.host.clone();
        let socket_context = self.socket_context.clone();
        let transport_sink = self.transport_sink.clone();
        let mut tasks = self.tasks.lock().unwrap();
        if self.stopping.load(Ordering::Acquire) {
            return Err(rpc_types::error::Error::Shutdown);
        }
        let exact = 1;
        let response_extra = extra_ports
            .iter()
            .map(|(_, mapped)| (*mapped).into())
            .collect();
        for port in std::iter::once(local_port).chain(extra_ports.iter().map(|(port, _)| *port)) {
            let host = host.clone();
            let transport_sink = transport_sink.clone();
            let socket_context = socket_context.clone();
            let candidates = remote_candidates.clone();
            let scheme = punch_url_scheme(scheme);
            tasks.spawn(async move {
                let _ = try_connect_to_candidates(
                    host,
                    transport_sink,
                    candidates,
                    exact,
                    port,
                    socket_context,
                    TcpHolePunchAdmission::Client,
                    5,
                    scheme,
                )
                .await;
            });
        }

        Ok(TcpHolePunchResponse {
            listener_mapped_addr: Some(local_mapped_addr.into()),
            listener_nat_type: local_nat_type as i32,
            port_prediction_window: window,
            extra_listener_mapped_addrs: response_extra,
            transport_scheme: scheme.to_owned(),
        })
    }
}

struct TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    blacklist: TcpHolePunchBlacklist,
}

impl<H, P> TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    async fn punch_as_initiator(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let mut backoff = BackOff::new(vec![1000, 1000, 4000, 8000]);

        loop {
            backoff.sleep_for_next_backoff().await;
            if self.do_punch_as_initiator(dst_peer_id).await.is_ok() {
                break;
            }

            if self.blacklist.contains(dst_peer_id) {
                tracing::warn!(
                    dst_peer_id,
                    "tcp hole punch initiator skipped (blacklisted)"
                );
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self), fields(dst_peer_id), err)]
    async fn do_punch_as_initiator(&self, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let local_nat_type = tcp_punch_nat_type(&self.stun.get_stun_info());
        tracing::debug!(?local_nat_type, "tcp hole punch initiator start");
        if !can_initiate_tcp_punch(local_nat_type) {
            tracing::debug!("tcp hole punch initiator skipped (symmetric)");
            return Ok(());
        }

        let local_port =
            select_local_port(self.host.as_ref(), self.socket_context.clone(), false).await?;
        let local_mapped_addr = self
            .stun
            .get_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;

        tracing::info!(
            dst_peer_id,
            local_port,
            ?local_mapped_addr,
            "tcp hole punch initiator got mapped addr, start rpc exchange"
        );

        let disguise = self.peer_source.p2p_policy_flags().disguise;
        let proposal = proposed_punch_scheme(
            disguise,
            self.transport_sink.supports_scheme(PUNCH_DISGUISE_SCHEME),
        );
        if disguise == P2pDisguiseMode::Only && proposal.is_empty() {
            self.blacklist.insert(dst_peer_id);
            anyhow::bail!("p2p_disguise_mode is only but wss is not available");
        }
        let rpc_stub = self.peer_source.rpc_stub(dst_peer_id);
        let response = rpc_stub
            .exchange_mapped_addr(
                BaseController {
                    timeout_ms: 6000,
                    ..Default::default()
                },
                TcpHolePunchRequest {
                    connector_mapped_addr: Some(local_mapped_addr.into()),
                    connector_nat_type: local_nat_type as i32,
                    port_prediction_window: PORT_PREDICTION_WINDOW,
                    transport_scheme: proposal.to_owned(),
                    connector_need_p2p: self.peer_source.p2p_policy_flags().need_p2p,
                },
            )
            .await;
        let response = handle_rpc_result(response, dst_peer_id, &self.blacklist)?;
        let Some(scheme) = final_punch_scheme(disguise, &response.transport_scheme) else {
            self.blacklist.insert(dst_peer_id);
            anyhow::bail!("tcp hole punch peer does not offer a disguised transport");
        };
        let scheme = punch_url_scheme(scheme);
        let remote_mapped_addr = response
            .listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("listener_mapped_addr is required"))?;
        let remote_mapped_addr: SocketAddr = remote_mapped_addr.into();
        let listener_nat_type =
            NatType::try_from(response.listener_nat_type).unwrap_or(NatType::Unknown);
        let mut mapped = vec![remote_mapped_addr];
        mapped.extend(
            response
                .extra_listener_mapped_addrs
                .into_iter()
                .map(SocketAddr::from),
        );
        let window = response.port_prediction_window.min(PORT_PREDICTION_MAX_WINDOW);
        let candidates = punch_candidates(&mapped, listener_nat_type, window);
        tracing::info!(
            dst_peer_id,
            ?remote_mapped_addr,
            ?listener_nat_type,
            candidates = candidates.len(),
            "tcp hole punch initiator rpc returned"
        );

        if try_connect_to_candidates(
            self.host.clone(),
            self.transport_sink.clone(),
            candidates,
            mapped.len(),
            local_port,
            self.socket_context.clone(),
            TcpHolePunchAdmission::Server,
            1,
            scheme,
        )
        .await
        .is_ok()
        {
            tracing::info!(
                dst_peer_id,
                local_port,
                ?remote_mapped_addr,
                "tcp hole punch initiator connected to remote mapped addr with simultaneous connection"
            );
            return Ok(());
        }

        tracing::debug!(
            dst_peer_id,
            local_port,
            ?remote_mapped_addr,
            "tcp hole punch initiator sent syn to remote mapped addr"
        );

        let bind_addr =
            std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), local_port);
        let listener = self
            .host
            .bind_tcp(fallback_listener_options(
                self.socket_context.clone(),
                bind_addr,
            ))
            .await?;
        tracing::info!(
            dst_peer_id,
            local_port,
            local_addr = ?listener.local_addr()?,
            "tcp hole punch initiator listening"
        );

        crate::foundation::time::timeout(
            Duration::from_secs(10),
            accept_connections(listener, self.transport_sink.clone(), dst_peer_id, scheme),
        )
        .await??;

        tracing::info!(
            dst_peer_id,
            "tcp hole punch initiator accepted and added server tunnel"
        );
        Ok(())
    }

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        let local_nat_type = tcp_punch_nat_type(&self.stun.get_stun_info());
        if !can_initiate_tcp_punch(local_nat_type) {
            tracing::trace!(
                ?local_nat_type,
                "tcp hole punch task collect skipped (symmetric)"
            );
            return Vec::new();
        }

        self.blacklist.cleanup();
        let policy = self.peer_source.p2p_policy_flags();
        let local_peer_id = self.peer_source.local_peer_id();
        let mut peers_to_connect = Vec::new();
        for candidate in self.peer_source.candidates().await {
            let static_allowed = should_background_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.lazy_p2p,
                policy.disable_p2p,
                policy.need_p2p,
            );
            let dynamic_allowed = should_try_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.disable_p2p,
                policy.need_p2p,
            ) && candidate.has_recent_traffic;
            if !static_allowed && !dynamic_allowed {
                continue;
            }

            let peer_id = candidate.peer_id;
            if peer_id == local_peer_id {
                tracing::trace!(peer_id, "tcp hole punch task collect skip self");
                continue;
            }
            if self.blacklist.contains(peer_id) {
                tracing::debug!(peer_id, "tcp hole punch task collect skip blacklisted");
                continue;
            }
            if candidate.has_direct_connection {
                tracing::trace!(peer_id, "tcp hole punch task collect skip already has peer");
                continue;
            }

            let peer_nat_type = candidate.tcp_nat_type;
            if peer_nat_type == NatType::Unknown {
                tracing::debug!(
                    peer_id,
                    ?peer_nat_type,
                    "tcp hole punch task collect skip peer unknown"
                );
                continue;
            }

            tracing::info!(
                peer_id,
                local_peer_id,
                ?local_nat_type,
                ?peer_nat_type,
                "tcp hole punch task collect add peer"
            );
            peers_to_connect.push(peer_id);
        }
        peers_to_connect
    }
}

struct TcpHolePunchPeerTaskLauncher<H, P>(Arc<TcpHolePunchConnectorData<H, P>>)
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource;

impl<H, P> Clone for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H, P> PeerTaskLauncher for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        self.0.collect_peers_need_task().await
    }

    async fn launch_task(
        &self,
        dst_peer_id: PeerId,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.punch_as_initiator(dst_peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    server: Arc<TcpHolePunchServer<H>>,
    client: PeerTaskManager<TcpHolePunchPeerTaskLauncher<H, P>>,
    peer_source: Arc<P>,
}

impl<H, P> TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    pub fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedTcpSocket<H>>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedTcpSocket<H>>>,
    ) -> Self {
        let transport_sink: Arc<TcpHolePunchTransportSinkFor<H>> =
            Arc::new(ProtocolTcpHolePunchTransportSink::new(
                client_protocol,
                server_protocol,
                peer_source.clone(),
            ));
        let data = Arc::new(TcpHolePunchConnectorData {
            host: host.clone(),
            stun: stun.clone(),
            socket_context: socket_context.clone(),
            peer_source: peer_source.clone(),
            transport_sink: transport_sink.clone(),
            blacklist: TcpHolePunchBlacklist::new(),
        });
        Self {
            server: TcpHolePunchServer::new(
                host,
                stun,
                socket_context,
                transport_sink,
                peer_source.p2p_policy_flags().disguise,
                {
                    let source = peer_source.clone();
                    Arc::new(move || source.p2p_policy_flags().disable_p2p)
                },
            ),
            client: PeerTaskManager::new_with_external_signal(
                TcpHolePunchPeerTaskLauncher(data),
                Some(peer_source.p2p_demand_notify()),
            ),
            peer_source,
        }
    }

    pub fn run(&self) {
        if self.peer_source.tcp_hole_punching_disabled() {
            tracing::debug!("tcp hole punch disabled by runtime configuration");
            return;
        }
        self.server.start();
        self.peer_source
            .register_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
        self.peer_source
            .unregister_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.server.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::tunnel::Tunnel;

    #[derive(Default)]
    struct MockProtocols {
        client_upgrades: AtomicUsize,
        server_upgrades: AtomicUsize,
        fail_client_upgrade: AtomicBool,
    }

    #[async_trait]
    impl ClientProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_client(
            &self,
            connected: ConnectedTransport<()>,
            _requested_url: url::Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            let ConnectedTransport::Tcp(()) = connected else {
                anyhow::bail!("expected TCP transport");
            };
            if self.fail_client_upgrade.load(Ordering::Relaxed) {
                anyhow::bail!("mock client upgrade failure");
            }
            self.client_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
        }
    }

    #[async_trait]
    impl ServerProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_tcp(
            &self,
            _socket: (),
            _local_url: url::Url,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            self.server_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(ServerProtocolUpgrade::Tunnel(
                crate::tunnel::ring::create_ring_tunnel_pair().0,
            ))
        }

        async fn upgrade_udp(
            &self,
            _session: crate::socket::udp::UdpSession,
            _local_url: url::Url,
            _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected UDP transport")
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: (),
            _local_url: url::Url,
            _remote_url: Option<url::Url>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected byte stream")
        }
    }

    #[derive(Default)]
    struct MockTunnelSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
        fail_client_admission: AtomicBool,
    }

    #[async_trait]
    impl HolePunchTunnelSink for MockTunnelSink {
        async fn add_client_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            if self.fail_client_admission.load(Ordering::Relaxed) {
                anyhow::bail!("mock client admission failure");
            }
            self.clients.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_server_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            self.servers.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn protocol_sink_upgrades_before_tcp_hole_punch_admission() {
        let protocols = Arc::new(MockProtocols::default());
        let tunnel_sink = Arc::new(MockTunnelSink::default());
        let sink = ProtocolTcpHolePunchTransportSink::new(
            protocols.clone(),
            protocols.clone(),
            tunnel_sink.clone(),
        );
        let url = url::Url::parse("tcp://198.51.100.1:11010").unwrap();

        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Client)
            .await
            .unwrap();
        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Server)
            .await
            .unwrap();
        sink.add_accepted_transport((), url).await.unwrap();

        assert_eq!(protocols.client_upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(protocols.server_upgrades.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.clients.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.servers.load(Ordering::Relaxed), 2);

        protocols.fail_client_upgrade.store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Upgrade(_))
        ));
        protocols
            .fail_client_upgrade
            .store(false, Ordering::Relaxed);
        tunnel_sink
            .fail_client_admission
            .store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Admission(_))
        ));
    }

    #[test]
    fn punch_transport_negotiation_follows_the_policy_matrix() {
        use P2pDisguiseMode::{Disabled, Off, Only, Prefer};

        // What the connector asks for.
        assert_eq!(proposed_punch_scheme(Prefer, true), "wss");
        assert_eq!(proposed_punch_scheme(Only, true), "wss");
        assert_eq!(proposed_punch_scheme(Off, true), "");
        assert_eq!(proposed_punch_scheme(Disabled, true), "");
        assert_eq!(proposed_punch_scheme(Prefer, false), "");

        // What the listener answers; None refuses the punch.
        for (mode, proposal, supported, expected) in [
            (Prefer, "wss", true, Some("wss")),
            (Off, "wss", true, Some("wss")),
            (Only, "wss", true, Some("wss")),
            (Disabled, "wss", true, Some("")),
            (Prefer, "wss", false, Some("")),
            (Prefer, "", true, Some("")),
            (Off, "", true, Some("")),
            (Only, "", true, None),
            (Only, "wss", false, None),
            (Only, "bogus", true, None),
            (Disabled, "", true, Some("")),
        ] {
            assert_eq!(
                accepted_punch_scheme(mode, proposal, supported),
                expected,
                "{mode:?} {proposal:?} {supported}"
            );
        }

        // What the connector does with the answer: an old peer answers "".
        assert_eq!(final_punch_scheme(Prefer, "wss"), Some("wss"));
        assert_eq!(final_punch_scheme(Prefer, ""), Some(""));
        assert_eq!(final_punch_scheme(Only, ""), None);
        assert_eq!(punch_url_scheme(""), "tcp");
        assert_eq!(punch_url_scheme("wss"), "wss");
    }

    #[test]
    fn bind_address_tracks_requested_family_and_port() {
        assert_eq!(
            bind_addr_for_port(1234, false),
            "0.0.0.0:1234".parse().unwrap()
        );
        assert_eq!(bind_addr_for_port(4321, true), "[::]:4321".parse().unwrap());
    }

    #[test]
    fn symmetric_tcp_nat_variants_are_ineligible_initiators() {
        assert!(is_symmetric_tcp_nat(NatType::Symmetric));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyInc));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyDec));
        assert!(!is_symmetric_tcp_nat(NatType::PortRestricted));
        assert!(!is_symmetric_tcp_nat(NatType::Unknown));
    }

    #[test]
    fn predicted_ports_follow_the_allocation_direction() {
        assert_eq!(
            predicted_ports(50000, NatType::SymmetricEasyInc, 3),
            vec![50001, 50002, 50003]
        );
        assert_eq!(
            predicted_ports(50000, NatType::SymmetricEasyDec, 3),
            vec![49999, 49998, 49997]
        );
        assert!(predicted_ports(50000, NatType::Symmetric, 3).is_empty());
        assert!(predicted_ports(50000, NatType::PortRestricted, 3).is_empty());
        assert!(predicted_ports(50000, NatType::SymmetricEasyInc, 0).is_empty());
    }

    #[test]
    fn predicted_ports_stay_inside_the_port_range() {
        assert_eq!(
            predicted_ports(65534, NatType::SymmetricEasyInc, 5),
            vec![65535]
        );
        assert_eq!(predicted_ports(2, NatType::SymmetricEasyDec, 5), vec![1]);
        assert_eq!(
            predicted_ports(50000, NatType::SymmetricEasyInc, 10_000).len(),
            PORT_PREDICTION_MAX_WINDOW as usize
        );
    }

    #[test]
    fn punch_candidates_list_exact_mappings_before_predictions() {
        let first: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        let second: SocketAddr = "203.0.113.5:51000".parse().unwrap();
        let candidates = punch_candidates(&[first, second], NatType::SymmetricEasyInc, 2);
        assert_eq!(
            candidates,
            vec![
                first,
                second,
                "203.0.113.5:50001".parse().unwrap(),
                "203.0.113.5:51001".parse().unwrap(),
                "203.0.113.5:50002".parse().unwrap(),
                "203.0.113.5:51002".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn punch_candidates_without_prediction_are_just_the_mappings() {
        let mapped: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        assert_eq!(
            punch_candidates(&[mapped], NatType::FullCone, 24),
            vec![mapped]
        );
        assert_eq!(
            punch_candidates(&[mapped], NatType::SymmetricEasyInc, 0),
            vec![mapped]
        );
        assert_eq!(
            punch_candidates(&[mapped, mapped], NatType::Symmetric, 24),
            vec![mapped]
        );
    }

    #[test]
    fn punch_candidates_are_capped() {
        let mapped: Vec<SocketAddr> = (0..8)
            .map(|index| format!("203.0.113.5:{}", 40000 + index * 1000).parse().unwrap())
            .collect();
        let candidates = punch_candidates(&mapped, NatType::SymmetricEasyInc, 64);
        assert_eq!(candidates.len(), PORT_PREDICTION_MAX_CANDIDATES);
        assert_eq!(&candidates[..mapped.len()], mapped.as_slice());
    }

    #[test]
    fn predictable_symmetric_nats_may_initiate_but_plain_ones_may_not() {
        assert!(can_initiate_tcp_punch(NatType::FullCone));
        assert!(can_initiate_tcp_punch(NatType::PortRestricted));
        assert!(can_initiate_tcp_punch(NatType::SymmetricEasyInc));
        assert!(can_initiate_tcp_punch(NatType::SymmetricEasyDec));
        assert!(!can_initiate_tcp_punch(NatType::Symmetric));
        assert!(!can_initiate_tcp_punch(NatType::Unknown));
    }

    #[test]
    fn tcp_nat_type_falls_back_to_the_udp_classification_while_unknown() {
        let info = StunInfo {
            tcp_nat_type: NatType::Unknown as i32,
            udp_nat_type: NatType::PortRestricted as i32,
            ..Default::default()
        };
        assert_eq!(tcp_punch_nat_type(&info), NatType::PortRestricted);
        let info = StunInfo {
            tcp_nat_type: NatType::FullCone as i32,
            udp_nat_type: NatType::Symmetric as i32,
            ..Default::default()
        };
        assert_eq!(tcp_punch_nat_type(&info), NatType::FullCone);
    }

    struct DialSocket(tokio::io::DuplexStream);

    impl tokio::io::AsyncRead for DialSocket {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for DialSocket {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl crate::socket::tcp::VirtualTcpSocket for DialSocket {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("0.0.0.0:1".parse().unwrap())
        }

        fn peer_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("0.0.0.0:2".parse().unwrap())
        }
    }

    /// Only the one port the "NAT" actually opened accepts a connection.
    struct OpenPortHost {
        open: SocketAddr,
        dialed: Mutex<Vec<SocketAddr>>,
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for OpenPortHost {
        type Socket = DialSocket;

        async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            self.dialed.lock().unwrap().push(options.remote_addr);
            if options.remote_addr == self.open {
                Ok(DialSocket(tokio::io::duplex(64).0))
            } else {
                anyhow::bail!("connection refused")
            }
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        connected: Mutex<Vec<url::Url>>,
    }

    #[async_trait]
    impl TcpHolePunchTransportSink for RecordingSink {
        type ConnectedSocket = DialSocket;
        type AcceptedSocket = ();

        async fn add_connected_transport(
            &self,
            _socket: DialSocket,
            requested_url: url::Url,
            _admission: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            self.connected.lock().unwrap().push(requested_url);
            Ok(())
        }

        async fn add_accepted_transport(
            &self,
            _socket: (),
            _local_url: url::Url,
        ) -> Result<(), TcpHolePunchTransportError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn dialing_predicted_candidates_finds_the_port_the_nat_opened() {
        let mapped: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        let open: SocketAddr = "203.0.113.5:50007".parse().unwrap();
        let host = Arc::new(OpenPortHost {
            open,
            dialed: Mutex::new(Vec::new()),
        });
        let sink = Arc::new(RecordingSink::default());
        let candidates = punch_candidates(&[mapped], NatType::SymmetricEasyInc, 24);

        try_connect_to_candidates(
            host.clone(),
            sink.clone(),
            candidates,
            1,
            40000,
            SocketContext::default(),
            TcpHolePunchAdmission::Server,
            1,
            "tcp",
        )
        .await
        .unwrap();

        assert_eq!(
            sink.connected.lock().unwrap().as_slice(),
            [url::Url::parse(&format!("tcp://{open}")).unwrap()]
        );
    }

    #[tokio::test]
    async fn dialing_fails_when_no_predicted_port_is_open() {
        let mapped: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        let host = Arc::new(OpenPortHost {
            open: "203.0.113.5:60000".parse().unwrap(),
            dialed: Mutex::new(Vec::new()),
        });
        let sink = Arc::new(RecordingSink::default());
        let candidates = punch_candidates(&[mapped], NatType::SymmetricEasyDec, 8);

        assert!(
            try_connect_to_candidates(
                host.clone(),
                sink.clone(),
                candidates,
                1,
                40000,
                SocketContext::default(),
                TcpHolePunchAdmission::Server,
                1,
                "tcp",
            )
            .await
            .is_err()
        );
        assert!(sink.connected.lock().unwrap().is_empty());
        assert!(host.dialed.lock().unwrap().len() >= 9);
    }

    #[test]
    fn blacklist_tracks_and_cleans_entries() {
        let blacklist = TcpHolePunchBlacklist::new();
        assert!(!blacklist.contains(7));
        blacklist.insert(7);
        assert!(blacklist.contains(7));
        blacklist.cleanup();
        assert!(blacklist.contains(7));
    }

    #[test]
    fn fallback_listener_normalizes_context_to_ipv4() {
        let bind_addr = "0.0.0.0:23333".parse().unwrap();
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(crate::socket::NetNamespace::new("test-netns")));

        let options = fallback_listener_options(context, bind_addr);

        assert_eq!(
            options.purpose,
            crate::socket::tcp::TcpListenPurpose::HolePunch
        );
        assert_eq!(options.bind.local_addr, Some(bind_addr));
        assert_eq!(options.bind.context.ip_version, IpVersion::V4);
        assert_eq!(options.bind.context.socket_mark, Some(0));
        assert_eq!(
            options
                .bind
                .context
                .netns
                .as_ref()
                .map(|netns| netns.token()),
            Some("test-netns")
        );
        assert!(options.bind.only_v6);
        assert_eq!(options.bind.reuse_addr, None);
        assert!(!options.bind.reuse_port);
    }
}
