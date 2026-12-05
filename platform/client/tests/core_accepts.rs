//! The compiled TOML must load in the real EasyTier core, not just parse as TOML.

use easytier_core::config::toml::{ConfigLoader, TomlConfigLoader};
use fasttier_platform_client::{
    compile::compile,
    types::{Forward, NetworkMap, Peer, Route},
};
use serde_json::Value;

fn map(device: &str, routes: Vec<Route>) -> NetworkMap {
    NetworkMap {
        id: "net-1".into(),
        name: "Office".into(),
        cidr: "10.126.0.0/24".into(),
        ip: "10.126.0.5".into(),
        routes,
        network_name: "ft-abc".into(),
        network_secret: "s3cret \"quoted\"".into(),
        peers: vec![Peer { id: "exit-1".into(), name: "hq".into(), ip: "10.126.0.2".into(), endpoints: vec!["tcp://1.2.3.4:11010#net=net-1".into(), "udp://5.6.7.8:11010".into()] }],
        forwards: vec![],
        vless: None,
        apps: vec![],
        plugins: vec![],
        jobs: vec![],
        acl: Value::Null,
        dns: Value::Null,
    }
    .tap(|m| assert_eq!(m.peers.len(), 1, "{device}"))
}

trait Tap: Sized {
    fn tap(self, f: impl FnOnce(&Self)) -> Self {
        f(&self);
        self
    }
}
impl Tap for NetworkMap {}

fn route(kind: &str, cidr: &str, via: &str) -> Route {
    Route { id: String::new(), generation: 0, cidr: cidr.into(), mapped_cidr: None, kind: kind.into(), via_node_id: Some(via.into()), backup_node_id: None }
}

#[test]
fn core_loads_a_plain_member_config() {
    let compiled = compile("dev-1", &map("dev-1", vec![]), 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&compiled.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", compiled.toml));
    assert_eq!(cfg.get_ipv4().unwrap().to_string(), "10.126.0.5/24");
    assert_eq!(cfg.get_network_identity().network_name, "ft-abc");
    assert_eq!(cfg.get_network_identity().network_secret.as_deref(), Some("s3cret \"quoted\""));
    assert_eq!(cfg.get_listener_uris().len(), 2);
    assert_eq!(cfg.get_peers().len(), 2);
}

#[test]
fn core_loads_subnet_proxy_and_exit_configs() {
    let router = compile("dev-1", &map("dev-1", vec![route("subnet", "192.168.50.0/24", "dev-1"), route("exit", "0.0.0.0/0", "dev-1")]), 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&router.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", router.toml));
    assert_eq!(cfg.get_proxy_cidrs().len(), 1);
    assert!(cfg.get_flags().enable_exit_node);

    let client = compile("dev-2", &map("dev-2", vec![route("exit", "0.0.0.0/0", "exit-1")]), 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&client.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", client.toml));
    assert_eq!(cfg.get_exit_nodes().iter().map(|ip| ip.to_string()).collect::<Vec<_>>(), ["10.126.0.2"]);
}

#[test]
fn core_loads_a_mapped_subnet_proxy() {
    let mapped = Route {
        id: "mapped-route".into(),
        generation: 1,
        cidr: "192.168.50.0/24".into(),
        mapped_cidr: Some("10.200.50.0/24".into()),
        kind: "subnet".into(),
        via_node_id: Some("dev-1".into()),
        backup_node_id: None,
    };
    let compiled = compile("dev-1", &map("dev-1", vec![mapped]), 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&compiled.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", compiled.toml));
    let proxies = cfg.get_proxy_cidrs();
    assert_eq!(proxies.len(), 1);
    assert_eq!(proxies[0].cidr.to_string(), "192.168.50.0/24");
    let translated = proxies[0].mapped_cidr.as_ref().expect("the mapped range survived compilation");
    assert_eq!(translated.to_string(), "10.200.50.0/24");
}

#[test]
fn core_loads_platform_dns_and_keeps_network_up_on_invalid_input() {
    let mut network = map("dev-1", vec![]);
    network.dns = serde_json::json!([
        {"name": "nas", "type": "A", "value": "10.126.0.10", "ttl": 60},
        {"name": "files", "type": "CNAME", "value": "nas", "ttl": 60}
    ]);
    let compiled = compile("dev-1", &network, 11020).unwrap();
    let config = TomlConfigLoader::new_from_str(&compiled.toml).unwrap();
    let dns = config.get_dns().expect("platform DNS must reach Core");
    let zones = easytier_core::config::dns::compile_dns(&dns).unwrap();
    assert_eq!(zones.values().next().unwrap().records.len(), 2);

    network.dns[0]["value"] = serde_json::json!("invalid-address");
    let compiled = compile("dev-1", &network, 11020).unwrap();
    let config = TomlConfigLoader::new_from_str(&compiled.toml).unwrap();
    assert!(config.get_dns().is_none());
    assert_eq!(config.get_ipv4().unwrap().to_string(), "10.126.0.5/24");
}

#[test]
fn core_loads_a_vless_portal_for_terminals() {
    let mut m = map("dev-1", vec![]);
    m.vless = Some(fasttier_platform_client::types::VlessPortal {
        port: 12080,
        uuids: vec!["0f8fad5b-d9cb-469f-a165-70867728950e".into(), "0f8fad5b-d9cb-469f-a165-70867728950f".into()],
    });
    let compiled = compile("dev-1", &m, 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&compiled.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", compiled.toml));
    let portal = cfg.get_vless_portal().expect("the core reads the portal URL");
    assert_eq!(portal.host_str(), Some("0.0.0.0"));
    assert_eq!(portal.port(), Some(12080));
    assert_eq!(easytier_core::tunnel::vless::listener_uuids(&portal).unwrap().len(), 2);
}

#[test]
fn core_loads_port_forwards() {
    let mut m = map("dev-1", vec![]);
    m.forwards = vec![
        Forward { proto: "tcp".into(), public_port: 8443, target_ip: "10.126.0.9".into(), target_port: 443 },
        Forward { proto: "udp".into(), public_port: 5353, target_ip: "10.126.0.9".into(), target_port: 53 },
    ];
    let compiled = compile("dev-1", &m, 11020).unwrap();
    let cfg = TomlConfigLoader::new_from_str(&compiled.toml).unwrap_or_else(|e| panic!("{e:#}\n{}", compiled.toml));
    let forwards = cfg.get_port_forwards();
    assert_eq!(forwards.len(), 2);
    assert_eq!(forwards[0].bind_addr.to_string(), "0.0.0.0:8443");
    assert_eq!(forwards[0].dst_addr.to_string(), "10.126.0.9:443");
    assert_eq!(forwards[1].proto, "udp");
}
