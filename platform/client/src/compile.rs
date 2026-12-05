//! Compiles one network of a control-v2 map into an EasyTier instance config.
//!
//! The output is plain TOML in the format `easytier-core` already reads, so the
//! core needs no changes. Network ACLs are not compiled here.

use crate::types::NetworkMap;
use anyhow::{Context, Result, bail};
use easytier_core::config::{dns::compile_dns, toml::DnsConfig};
use serde::Serialize;
use std::net::Ipv4Addr;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    pub network_id: String,
    pub instance_id: Uuid,
    pub name: String,
    pub listen_port: u16,
    pub toml: String,
}

#[derive(Serialize)]
struct Doc {
    instance_name: String,
    instance_id: String,
    ipv4: String,
    listeners: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exit_nodes: Vec<String>,
    network_identity: Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<Flags>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    peer: Vec<PeerUri>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    proxy_network: Vec<Proxy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vless_portal: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    port_forward: Vec<Forward>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<DnsConfig>,
}

#[derive(Serialize)]
struct Forward {
    bind_addr: String,
    dst_addr: String,
    proto: String,
}

#[derive(Serialize)]
struct Identity {
    network_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_secret: Option<String>,
}

#[derive(Serialize)]
struct Flags {
    enable_exit_node: bool,
}

#[derive(Serialize)]
struct PeerUri {
    uri: String,
}

#[derive(Serialize)]
struct Proxy {
    cidr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mapped_cidr: Option<String>,
}

/// Stable instance id for a device in a network, so restarts keep the identity.
pub fn instance_id(device_id: &str, network_id: &str) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("fasttier:{device_id}:{network_id}").as_bytes())
}

/// The suffix a node appends to an endpoint it reports, naming the network the
/// listener belongs to. Every network gets its own listener, but the platform
/// stores endpoints per node.
pub fn tag_endpoint(uri: &str, network_id: &str) -> String {
    format!("{uri}#net={network_id}")
}

/// Returns the connectable URI if `endpoint` is meant for `network_id`.
fn endpoint_for(endpoint: &str, network_id: &str) -> Option<String> {
    let (uri, tag) = match endpoint.split_once("#net=") {
        Some((uri, tag)) => (uri, Some(tag)),
        None => (endpoint, None),
    };
    if tag.is_some_and(|tag| tag != network_id) {
        return None;
    }
    let uri = if uri.contains("://") {
        uri.to_string()
    } else {
        let (host, port) = uri.rsplit_once(':')?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return None;
        }
        format!("tcp://{uri}")
    };
    let (scheme, rest) = uri.split_once("://")?;
    let valid = !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+') && !rest.is_empty() && !rest.starts_with('/') && !uri.contains(char::is_whitespace);
    valid.then_some(uri)
}

fn prefix_length(cidr: &str) -> Result<u8> {
    let (addr, len) = cidr.split_once('/').with_context(|| format!("not a CIDR: {cidr}"))?;
    addr.parse::<Ipv4Addr>().with_context(|| format!("bad address in CIDR: {cidr}"))?;
    let len: u8 = len.parse().with_context(|| format!("bad prefix length in CIDR: {cidr}"))?;
    if len > 32 {
        bail!("bad prefix length in CIDR: {cidr}");
    }
    Ok(len)
}

fn compile_platform_dns(records: &serde_json::Value) -> Option<DnsConfig> {
    let records = records.as_array()?;
    if records.is_empty() {
        return None;
    }
    let input = serde_json::json!({ "zone": [{ "origin": "et.net.", "records": records }] });
    let result = serde_json::from_value::<DnsConfig>(input).map_err(anyhow::Error::from).and_then(|config| {
        compile_dns(&config)?;
        Ok(config)
    });
    match result {
        Ok(config) => Some(config),
        Err(error) => {
            tracing::warn!(%error, "platform DNS zone rejected; keeping the network available");
            None
        }
    }
}

pub fn compile(device_id: &str, net: &NetworkMap, listen_port: u16) -> Result<Compiled> {
    let ip: Ipv4Addr = net.ip.parse().with_context(|| format!("network {} has a bad device address {:?}", net.name, net.ip))?;
    let prefix = prefix_length(&net.cidr)?;
    if net.network_name.is_empty() {
        bail!("network {} carries no network name", net.name);
    }

    let mut proxy_network = Vec::new();
    let mut exit_nodes = Vec::new();
    let mut is_exit = false;
    for route in &net.routes {
        let Some(via) = route.via_node_id.as_deref() else { continue };
        match route.kind.as_str() {
            "static" if via == device_id => {
                prefix_length(&route.cidr)?;
                proxy_network.push(Proxy { cidr: route.cidr.clone(), mapped_cidr: None });
            }
            "subnet" if via == device_id => {
                let prefix = prefix_length(&route.cidr)?;
                if let Some(mapped) = &route.mapped_cidr
                    && prefix_length(mapped)? != prefix
                {
                    bail!("mapped range {mapped} does not have the prefix length of {}", route.cidr);
                }
                proxy_network.push(Proxy { cidr: route.cidr.clone(), mapped_cidr: route.mapped_cidr.clone() });
            }
            "exit" if via == device_id => is_exit = true,
            "exit" => {
                let chosen = std::iter::once(via).chain(route.backup_node_id.as_deref());
                for id in chosen {
                    if let Some(peer) = net.peers.iter().find(|p| p.id == id)
                        && peer.ip.parse::<Ipv4Addr>().is_ok()
                        && !exit_nodes.contains(&peer.ip)
                    {
                        exit_nodes.push(peer.ip.clone());
                    }
                }
            }
            _ => {}
        }
    }

    let mut peer = Vec::new();
    for p in &net.peers {
        for endpoint in &p.endpoints {
            match endpoint_for(endpoint, &net.id) {
                Some(uri) => {
                    if !peer.iter().any(|existing: &PeerUri| existing.uri == uri) {
                        peer.push(PeerUri { uri });
                    }
                }
                None => tracing::debug!(peer = %p.name, %endpoint, "endpoint not usable for this network"),
            }
        }
    }

    let mut port_forward = Vec::new();
    for f in &net.forwards {
        let target: Ipv4Addr = f.target_ip.parse().with_context(|| format!("forward target {:?} is not an IPv4 address", f.target_ip))?;
        if !matches!(f.proto.as_str(), "tcp" | "udp") {
            bail!("forward protocol {:?} is not supported", f.proto);
        }
        port_forward.push(Forward {
            bind_addr: format!("0.0.0.0:{}", f.public_port),
            dst_addr: format!("{target}:{}", f.target_port),
            proto: f.proto.clone(),
        });
    }

    let vless_portal = match &net.vless {
        Some(portal) if !portal.uuids.is_empty() => {
            if portal.port == 0 {
                bail!("network {} carries a VLESS portal without a port", net.name);
            }
            let uuids = portal
                .uuids
                .iter()
                .map(|uuid| {
                    Uuid::parse_str(uuid)
                        .map(|uuid| uuid.to_string())
                        .with_context(|| format!("network {} carries a bad VLESS UUID {uuid:?}", net.name))
                })
                .collect::<Result<Vec<_>>>()?;
            Some(format!("vless://0.0.0.0:{}?uuid={}", portal.port, uuids.join(",")))
        }
        _ => None,
    };

    let dns = compile_platform_dns(&net.dns);
    let doc = Doc {
        instance_name: net.name.clone(),
        instance_id: instance_id(device_id, &net.id).to_string(),
        ipv4: format!("{ip}/{prefix}"),
        listeners: vec![format!("tcp://0.0.0.0:{listen_port}"), format!("udp://0.0.0.0:{listen_port}")],
        exit_nodes,
        network_identity: Identity { network_name: net.network_name.clone(), network_secret: Some(net.network_secret.clone()).filter(|s| !s.is_empty()) },
        flags: is_exit.then_some(Flags { enable_exit_node: true }),
        peer,
        proxy_network,
        vless_portal,
        port_forward,
        dns,
    };
    Ok(Compiled {
        network_id: net.id.clone(),
        instance_id: instance_id(device_id, &net.id),
        name: net.name.clone(),
        listen_port,
        toml: toml::to_string(&doc).context("serialising instance config")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Peer, Route};
    use serde_json::Value;

    fn net() -> NetworkMap {
        NetworkMap {
            id: "net-1".into(),
            name: "Office".into(),
            cidr: "10.126.0.0/24".into(),
            ip: "10.126.0.5".into(),
            routes: vec![],
            network_name: "ft-abc".into(),
            network_secret: "s3cret".into(),
            peers: vec![Peer { id: "p1".into(), name: "hq".into(), ip: "10.126.0.2".into(), endpoints: vec!["tcp://1.2.3.4:11010#net=net-1".into(), "tcp://1.2.3.4:11011#net=other".into(), "5.6.7.8:11010".into(), "garbage".into()] }],
            forwards: vec![],
            vless: None,
            apps: vec![],
            plugins: vec![],
            jobs: vec![],
            acl: Value::Null,
            dns: Value::Null,
        }
    }

    fn parsed(c: &Compiled) -> toml::Table {
        c.toml.parse().expect("output is valid TOML")
    }

    #[test]
    fn identity_address_and_listeners() {
        let c = compile("dev", &net(), 11020).unwrap();
        let t = parsed(&c);
        assert_eq!(t["ipv4"].as_str(), Some("10.126.0.5/24"));
        assert_eq!(t["network_identity"]["network_name"].as_str(), Some("ft-abc"));
        assert_eq!(t["network_identity"]["network_secret"].as_str(), Some("s3cret"));
        assert_eq!(t["listeners"].as_array().unwrap().len(), 2);
        assert!(t["listeners"][0].as_str().unwrap().ends_with(":11020"));
        assert_eq!(c.instance_id, instance_id("dev", "net-1"));
        assert_ne!(instance_id("dev", "net-1"), instance_id("dev", "net-2"));
    }

    #[test]
    fn peers_are_filtered_by_network_tag() {
        let t = parsed(&compile("dev", &net(), 11020).unwrap());
        let uris: Vec<&str> = t["peer"].as_array().unwrap().iter().map(|p| p["uri"].as_str().unwrap()).collect();
        assert_eq!(uris, ["tcp://1.2.3.4:11010", "tcp://5.6.7.8:11010"]);
    }

    #[test]
    fn routes_become_proxy_and_exit_settings() {
        let mut n = net();
        n.routes = vec![
            Route { id: String::new(), generation: 0, cidr: "192.168.1.0/24".into(), mapped_cidr: Some("10.200.1.0/24".into()), kind: "subnet".into(), via_node_id: Some("dev".into()), backup_node_id: None },
            Route { id: String::new(), generation: 0, cidr: "192.168.9.0/24".into(), mapped_cidr: None, kind: "subnet".into(), via_node_id: Some("p1".into()), backup_node_id: None },
            Route { id: String::new(), generation: 0, cidr: "0.0.0.0/0".into(), mapped_cidr: None, kind: "exit".into(), via_node_id: Some("p1".into()), backup_node_id: None },
        ];
        let t = parsed(&compile("dev", &n, 11020).unwrap());
        let proxies = t["proxy_network"].as_array().unwrap();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0]["cidr"].as_str(), Some("192.168.1.0/24"));
        assert_eq!(proxies[0]["mapped_cidr"].as_str(), Some("10.200.1.0/24"));
        assert_eq!(t["exit_nodes"][0].as_str(), Some("10.126.0.2"));
        assert!(t.get("flags").is_none());

        n.routes = vec![Route { id: String::new(), generation: 0, cidr: "0.0.0.0/0".into(), mapped_cidr: None, kind: "exit".into(), via_node_id: Some("dev".into()), backup_node_id: None }];
        let t = parsed(&compile("dev", &n, 11020).unwrap());
        assert_eq!(t["flags"]["enable_exit_node"].as_bool(), Some(true));
        assert!(t.get("exit_nodes").is_none());
    }

    #[test]
    fn forwards_become_port_forward_entries() {
        let mut n = net();
        n.forwards = vec![
            crate::types::Forward { proto: "tcp".into(), public_port: 8443, target_ip: "10.126.0.9".into(), target_port: 443 },
            crate::types::Forward { proto: "udp".into(), public_port: 5353, target_ip: "10.126.0.9".into(), target_port: 53 },
        ];
        let t = parsed(&compile("dev", &n, 11020).unwrap());
        let f = t["port_forward"].as_array().unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0]["bind_addr"].as_str(), Some("0.0.0.0:8443"));
        assert_eq!(f[0]["dst_addr"].as_str(), Some("10.126.0.9:443"));
        assert_eq!(f[1]["proto"].as_str(), Some("udp"));

        n.forwards[0].proto = "sctp".into();
        assert!(compile("dev", &n, 11020).is_err());
        n.forwards[0].proto = "tcp".into();
        n.forwards[0].target_ip = "nope".into();
        assert!(compile("dev", &n, 11020).is_err());
    }

    #[test]
    fn a_vless_portal_becomes_a_listener_uri() {
        let mut n = net();
        n.vless = Some(crate::types::VlessPortal {
            port: 12080,
            uuids: vec!["0f8fad5b-d9cb-469f-a165-70867728950e".into(), "0f8fad5b-d9cb-469f-a165-70867728950f".into()],
        });
        let t = parsed(&compile("dev", &n, 11020).unwrap());
        assert_eq!(
            t["vless_portal"].as_str(),
            Some("vless://0.0.0.0:12080?uuid=0f8fad5b-d9cb-469f-a165-70867728950e,0f8fad5b-d9cb-469f-a165-70867728950f")
        );

        n.vless.as_mut().unwrap().uuids = vec!["not-a-uuid".into()];
        assert!(compile("dev", &n, 11020).is_err(), "a bad UUID must not reach the core config");

        n.vless = Some(crate::types::VlessPortal { port: 12080, uuids: vec![] });
        let t = parsed(&compile("dev", &n, 11020).unwrap());
        assert!(t.get("vless_portal").is_none(), "no terminals means no listener");
    }

    #[test]
    fn rejects_bad_input_and_escapes_values() {
        let mut n = net();
        n.ip = "not-an-ip".into();
        assert!(compile("dev", &n, 1).is_err());
        let mut n = net();
        n.cidr = "10.0.0.0/40".into();
        assert!(compile("dev", &n, 1).is_err());
        let mut n = net();
        n.network_secret = "a\"b\nc = 1".into();
        let t = parsed(&compile("dev", &n, 1).unwrap());
        assert_eq!(t["network_identity"]["network_secret"].as_str(), Some("a\"b\nc = 1"));
        assert!(t.get("c").is_none(), "injected text must not create new keys");
    }
}
