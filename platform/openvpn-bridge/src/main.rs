//! `fasttier-openvpn-bridge` — run an external openvpn server for a node.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Result, bail};
use cidr::Ipv4Cidr;
use clap::Parser;
use fasttier_openvpn_bridge::{Bridge, Config, Proto};

#[derive(Parser, Debug)]
#[command(
    about = "Run an openvpn server whose clients reach the networks an EasyTier node carries",
    version
)]
struct Args {
    /// The openvpn executable
    #[arg(long, env = "FASTTIER_OPENVPN", default_value = "openvpn")]
    openvpn: PathBuf,
    /// Directory holding ca.crt, server.crt, server.key and dh.pem
    #[arg(long, env = "FASTTIER_OPENVPN_PKI")]
    pki_dir: PathBuf,
    /// Address and port the server binds; the IP may be 0.0.0.0
    #[arg(long, env = "FASTTIER_OPENVPN_LISTEN", default_value = "0.0.0.0:1194")]
    listen: SocketAddr,
    /// Transport the server listens on
    #[arg(long, default_value = "udp", value_parser = ["udp", "tcp"])]
    proto: String,
    /// Address pool handed to OpenVPN clients
    #[arg(long, default_value = "10.8.0.0/24")]
    subnet: Ipv4Cidr,
    /// Overlay network pushed to clients; repeat or comma-separate
    #[arg(long = "route", value_delimiter = ',', num_args = 1..)]
    routes: Vec<Ipv4Cidr>,
    /// DNS server pushed to clients; repeat or comma-separate
    #[arg(long = "dns", value_delimiter = ',')]
    dns: Vec<std::net::Ipv4Addr>,
    /// Keep the generated server configuration here instead of the temp directory
    #[arg(long, env = "FASTTIER_OPENVPN_CONFIG")]
    config_out: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let proto = match args.proto.as_str() {
        "udp" => Proto::Udp,
        "tcp" => Proto::Tcp,
        other => bail!("unknown proto {other:?}"),
    };
    let config_path = args.config_out.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("fasttier-openvpn-{}.conf", args.listen.port()))
    });
    let config = Config {
        openvpn: args.openvpn,
        pki_dir: args.pki_dir,
        listen: args.listen,
        proto,
        subnet: args.subnet,
        routes: args.routes,
        dns: args.dns,
        config_path,
    };
    // Fail before spawning anything when the parameters cannot work.
    config.server_config()?;
    Bridge::new(config)
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
