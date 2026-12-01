use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use easytier_core::{
    connectivity::{
        protocol::{
            ClientProtocolUpgrader, PUNCH_ROLE_PARAM, ServerProtocolAdmission,
            ServerProtocolUpgrade, ServerProtocolUpgrader,
        },
        transport::ConnectedTransport,
    },
    socket::udp::UdpSession,
    tunnel::Tunnel,
};

use crate::{
    common::global_ctx::ArcGlobalCtx,
    socket::tcp::RuntimeTcpSocket,
    tunnel::{
        http3::{CONNECT_TIMEOUT, Http3AcceptedSession, accept_connected, upgrade_connected},
        websocket::WsDisguiseDefaults,
    },
};

use super::{ClientAdapter, ServerAdapter};

#[derive(Default)]
struct Http3Adapter {
    disguise: WsDisguiseDefaults,
}

pub(super) fn client_adapter(global_ctx: &ArcGlobalCtx) -> ClientAdapter {
    let flags = global_ctx.get_flags();
    let disguise = WsDisguiseDefaults::from_flags(&flags.sni, &flags.traffic_disguise)
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "ignoring invalid sni/traffic_disguise flags");
            WsDisguiseDefaults::default()
        });
    Arc::new(Http3Adapter { disguise })
}

pub(super) fn server_adapter(_global_ctx: &ArcGlobalCtx) -> ServerAdapter {
    Arc::new(Http3Adapter::default())
}

#[async_trait]
impl ClientProtocolUpgrader<RuntimeTcpSocket> for Http3Adapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "http3"
    }

    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        (scheme == "http3").then_some(CONNECT_TIMEOUT)
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<RuntimeTcpSocket>,
        requested_url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let ConnectedTransport::Udp(session) = connected else {
            anyhow::bail!("HTTP/3 protocol requires a UDP session");
        };
        // A punched session has no natural client: the end that accepted the
        // listener role answers the QUIC handshake instead.
        if requested_url
            .query_pairs()
            .any(|(key, value)| key == PUNCH_ROLE_PARAM && value == "server")
        {
            return Ok(accept_connected(session).await?);
        }
        Ok(upgrade_connected(session, requested_url, &self.disguise).await?)
    }
}

#[async_trait]
impl ServerProtocolUpgrader<RuntimeTcpSocket> for Http3Adapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "http3"
    }

    async fn upgrade_tcp(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("unsupported native TCP server protocol upgrader: http3")
    }

    async fn upgrade_udp(
        &self,
        session: UdpSession,
        local_url: url::Url,
        admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        let admission = admission
            .ok_or_else(|| anyhow::anyhow!("HTTP/3 server admission permit is missing"))?;
        Ok(ServerProtocolUpgrade::Acceptor(Box::new(
            Http3AcceptedSession::new(session, local_url, admission)?,
        )))
    }

    async fn upgrade_byte_stream(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
        _remote_url: Option<url::Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("unsupported native byte-stream server protocol upgrader: http3")
    }
}
