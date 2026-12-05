//! Legacy easytier-web adapter (Rust backend only).
//!
//! Existing config servers keep their webhook contract: they POST
//! `validate-token` on every heartbeat, then receive managed network configs
//! through their internal API. This module maps that contract onto the
//! organisation model: the join key or device token names the tenant, the
//! legacy machine id becomes the node id, and the managed configs are the
//! node's networks compiled into `NetworkConfig` JSON.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde_json::{json, Value};
use std::{net::Ipv4Addr, time::Duration};
use uuid::Uuid;

use crate::{
    App,
    access::{audit, bump},
    billing::{enforce_quota, setting},
    control::join_device,
    p,
    util::*,
};

const PUSH_TIMEOUT: Duration = Duration::from_secs(5);

fn same_text(left: &str, right: &str) -> bool {
    left.len() == right.len() && left.bytes().zip(right.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// The shared secret the config server sends as `X-Internal-Auth`.
async fn authorize(app: &App, headers: &HeaderMap) -> Res<()> {
    let stored = setting(app, "legacy_webhook_secret").await?.unwrap_or_default();
    if stored.is_empty() {
        return Err(unauthorized("legacy_bridge_disabled"));
    }
    let supplied = headers.get("x-internal-auth").and_then(|value| value.to_str().ok()).unwrap_or_default();
    if !same_text(supplied, &stored) {
        return Err(unauthorized("invalid_webhook_secret"));
    }
    Ok(())
}

fn invalid() -> Out {
    ok(json!({ "valid": false, "pre_approved": false, "binding_version": 0, "config_revision": "" }))
}

fn accepted(revision: String) -> Out {
    ok(json!({ "valid": true, "pre_approved": true, "binding_version": 1, "config_revision": revision }))
}

fn string_list(value: &Value) -> Vec<String> {
    value.as_array().map(|list| list.iter().map(|item| item.as_str().map_or_else(|| item.to_string(), str::to_string)).collect()).unwrap_or_default()
}

fn text(body: &Value, key: &str, max: usize) -> String {
    body[key].as_str().unwrap_or_default().trim().chars().take(max).collect()
}

async fn org_revision(app: &App, org_id: &str) -> Res<i64> {
    Ok(first(&app.pool, "SELECT revision FROM organizations WHERE id = ?", p![org_id]).await?.map(|row| i(&row, "revision")).unwrap_or(0))
}

/// Records the legacy user id the config server assigned to the machine.
pub async fn node_connected(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    authorize(&app, &headers).await?;
    let b = body(&bytes);
    let Some(machine) = b["machine_id"].as_str().and_then(|value| Uuid::parse_str(value).ok()).map(|value| value.to_string()) else {
        return Err(bad("invalid_machine_id"));
    };
    let Some(legacy_user) = b["user_id"].as_i64().filter(|id| *id > 0) else {
        return Err(bad("invalid_user_id"));
    };
    let row = first(&app.pool, "SELECT * FROM legacy_devices WHERE machine_id = ?", p![&machine]).await?.ok_or_else(|| not_found("unknown_machine"))?;
    run(&app.pool, "UPDATE legacy_devices SET legacy_user_id = ?, updated_at = ? WHERE machine_id = ?", p![legacy_user, now(), &machine]).await?;
    run(&app.pool, "UPDATE nodes SET last_seen = ? WHERE id = ?", p![now(), s(&row, "node_id")]).await?;
    refresh(&app, &machine).await;
    Ok((StatusCode::NO_CONTENT, Json(Value::Null)))
}

/// The config server lost the machine; show the node offline straight away.
pub async fn node_disconnected(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    authorize(&app, &headers).await?;
    let b = body(&bytes);
    let Some(machine) = b["machine_id"].as_str().and_then(|value| Uuid::parse_str(value).ok()).map(|value| value.to_string()) else {
        return Err(bad("invalid_machine_id"));
    };
    if let Some(row) = first(&app.pool, "SELECT * FROM legacy_devices WHERE machine_id = ?", p![&machine]).await? {
        run(&app.pool, "UPDATE nodes SET last_seen = NULL WHERE id = ?", p![s(&row, "node_id")]).await?;
    }
    Ok((StatusCode::NO_CONTENT, Json(Value::Null)))
}

/// `validate-token` plus managed-config delivery.
pub async fn validate(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    authorize(&app, &headers).await?;
    let b = body(&bytes);
    let token = b["token"].as_str().unwrap_or_default().trim().to_string();
    let Some(machine) = b["machine_id"].as_str().and_then(|value| Uuid::parse_str(value).ok()).map(|value| value.to_string()) else {
        return invalid();
    };
    if token.is_empty() || token.chars().count() > 256 {
        return invalid();
    }
    let hostname = {
        let name = text(&b, "hostname", 100);
        if name.is_empty() { format!("legacy-{}", &machine[..8]) } else { name }
    };
    let instance = instance_base(&b);

    // Already bridged: the node row decides whether the machine may connect.
    if let Some(row) = first(&app.pool, "SELECT * FROM legacy_devices WHERE machine_id = ?", p![&machine]).await? {
        let Some(node) = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![s(&row, "node_id")]).await? else {
            return invalid();
        };
        if s(&node, "status") != "active" {
            return invalid();
        }
        run(&app.pool, "UPDATE nodes SET last_seen = ?, os = ?, version = ? WHERE id = ?", p![now(), text(&b, "os_type", 64), text(&b, "os_version", 64), s(&node, "id")]).await?;
        return accepted(sync(&app, &machine, &node, &b, &instance).await?);
    }

    // A platform device token names the node directly, which lets devices that
    // already speak control v2 fall back to a legacy config server.
    if let Some(node) = first(&app.pool, "SELECT * FROM nodes WHERE token_hash = ?", p![sha256_hex(&token)]).await? {
        if s(&node, "status") != "active" {
            return invalid();
        }
        bridge(&app, &machine, &node, &instance).await?;
        run(&app.pool, "UPDATE nodes SET last_seen = ? WHERE id = ?", p![now(), s(&node, "id")]).await?;
        return accepted(sync(&app, &machine, &node, &b, &instance).await?);
    }

    // First contact: the token is a join key.
    let Some(key) = first(&app.pool, "SELECT * FROM join_keys WHERE key_hash = ?", p![sha256_hex(&token)]).await? else {
        return invalid();
    };
    if key["expires_at"].as_i64().is_some_and(|t| t < now()) {
        return invalid();
    }
    if key["max_uses"].as_i64().is_some_and(|max| i(&key, "used_count") >= max) {
        return invalid();
    }
    let org_id = s(&key, "org_id").to_string();
    if let Some(existing) = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&machine]).await? {
        if s(&existing, "org_id") != org_id {
            return invalid();
        }
        run(&app.pool, "UPDATE nodes SET last_seen = ? WHERE id = ?", p![now(), &machine]).await?;
        bridge(&app, &machine, &existing, &instance).await?;
        return accepted(sync(&app, &machine, &existing, &b, &instance).await?);
    }
    enforce_quota(&app, &org_id, "nodes").await?;
    let synthetic = sha256_hex(&format!("legacy:{machine}"));
    run(
        &app.pool,
        "INSERT INTO nodes (id, org_id, owner_user_id, name, token_hash, public_key, hardware_id, status, os, version, tags, key_expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
        p![&machine, &org_id, Option::<String>::None, &hostname, &synthetic, "", &machine, "active", text(&b, "os_type", 64), text(&b, "os_version", 64), s(&key, "tags"), now()],
    )
    .await?;
    for network_id in string_list(&json_col(&key, "network_ids")) {
        if let Some(network) = first(&app.pool, "SELECT * FROM networks WHERE id = ? AND org_id = ?", p![&network_id, &org_id]).await? {
            join_device(&app, "node", &machine, &network, None).await?;
        }
    }
    run(&app.pool, "UPDATE join_keys SET used_count = used_count + 1 WHERE id = ?", p![s(&key, "id")]).await?;
    run(&app.pool, "UPDATE nodes SET last_seen = ? WHERE id = ?", p![now(), &machine]).await?;
    let node = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&machine]).await?.ok_or_else(|| bad("node_not_stored"))?;
    bridge(&app, &machine, &node, &instance).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), None, "legacy.enroll", "node", &machine, json!({ "hostname": hostname })).await?;
    crate::webhooks::emit(&app, &org_id, "node.enrolled", json!({ "device_id": machine, "name": hostname, "status": "active" }));
    accepted(sync(&app, &machine, &node, &b, &instance).await?)
}

async fn bridge(app: &App, machine: &str, node: &Value, instance: &str) -> Res<()> {
    run(
        &app.pool,
        "INSERT INTO legacy_devices (machine_id, node_id, org_id, legacy_user_id, instance_url, config_revision, updated_at) VALUES (?,?,?,'',?,?,?) ON CONFLICT(machine_id) DO UPDATE SET instance_url = excluded.instance_url, updated_at = excluded.updated_at",
        p![machine, s(node, "id"), s(node, "org_id"), instance, "", now()],
    )
    .await?;
    Ok(())
}

/// Push managed configs when the config server does not already hold the
/// current revision; return the revision the server should report as desired.
async fn sync(app: &App, machine: &str, node: &Value, b: &Value, instance: &str) -> Res<String> {
    let row = first(&app.pool, "SELECT * FROM legacy_devices WHERE machine_id = ?", p![machine]).await?;
    let Some(row) = row else { return Ok(String::new()) };
    let legacy_user = s(&row, "legacy_user_id").to_string();
    let base = if instance.is_empty() { s(&row, "instance_url").to_string() } else { instance.to_string() };
    let internal = setting(app, "legacy_internal_token").await?.unwrap_or_default();
    if legacy_user.is_empty() || base.is_empty() || internal.is_empty() {
        return Ok(String::new());
    }
    crate::control::reconcile_gateways(app, s(node, "org_id")).await?;
    let revision = format!("legacy-{}", org_revision(app, s(node, "org_id")).await?);
    let persisted = b["persisted_config_revision"].as_str().unwrap_or_default();
    if s(&row, "config_revision") == revision && persisted == revision {
        return Ok(revision);
    }
    let configs = managed_configs(app, s(node, "id")).await?;
    if push_configs(&base, &internal, &legacy_user, machine, &revision, configs).await.is_err() {
        return Ok(String::new());
    }
    run(&app.pool, "UPDATE legacy_devices SET config_revision = ?, instance_url = ?, updated_at = ? WHERE machine_id = ?", p![&revision, &base, now(), machine]).await?;
    Ok(revision)
}

/// Best effort after the config server reports where and who the machine is.
async fn refresh(app: &App, machine: &str) {
    let Ok(Some(row)) = first(&app.pool, "SELECT * FROM legacy_devices WHERE machine_id = ?", p![machine]).await else { return };
    let Ok(Some(node)) = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![s(&row, "node_id")]).await else { return };
    let base = s(&row, "instance_url").to_string();
    if base.is_empty() {
        return;
    }
    let Ok(internal) = setting(app, "legacy_internal_token").await else { return };
    let Some(internal) = internal.filter(|value| !value.is_empty()) else { return };
    if crate::control::reconcile_gateways(app, s(&node, "org_id")).await.is_err() { return; }
    let Ok(revision) = org_revision(app, s(&node, "org_id")).await else { return };
    let revision = format!("legacy-{revision}");
    let Ok(configs) = managed_configs(app, s(&node, "id")).await else { return };
    if push_configs(&base, &internal, s(&row, "legacy_user_id"), machine, &revision, configs).await.is_ok() {
        let _ = run(&app.pool, "UPDATE legacy_devices SET config_revision = ?, updated_at = ? WHERE machine_id = ?", p![&revision, now(), machine]).await;
    }
}

fn instance_base(b: &Value) -> String {
    let raw = b["web_instance_api_base_url"].as_str().unwrap_or_default().trim();
    let Ok(url) = url::Url::parse(raw) else { return String::new() };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || url.query().is_some() || url.fragment().is_some() {
        return String::new();
    }
    format!("{}://{}", url.scheme(), url.authority()).trim_end_matches('/').to_string()
}

async fn push_configs(base: &str, internal: &str, user: &str, machine: &str, revision: &str, configs: Vec<Value>) -> anyhow::Result<()> {
    if !user.chars().all(|c| c.is_ascii_digit()) || user.is_empty() {
        anyhow::bail!("legacy user id is not numeric");
    }
    let url = format!("{base}/api/internal/users/{user}/machines/{machine}/networks");
    let body = json!({
        "managed_network_configs": configs,
        "config_revision": revision,
        "expected_config_revision": Value::Null,
    });
    let response = reqwest::Client::builder().timeout(PUSH_TIMEOUT).build()?.put(url).header("X-Internal-Auth", internal).json(&body).send().await?;
    if !response.status().is_success() {
        anyhow::bail!("managed config push returned {}", response.status());
    }
    Ok(())
}

/// The node's networks in the core's own `NetworkConfig` shape, mirroring the
/// control-v2 compiler so both paths hand the core the same fields.
async fn managed_configs(app: &App, node_id: &str) -> Res<Vec<Value>> {
    let mut out = vec![];
    for network in all(
        &app.pool,
        "SELECT n.*, x.ip FROM node_networks x JOIN networks n ON n.id = x.network_id WHERE x.node_id = ? ORDER BY n.name",
        p![node_id],
    )
    .await?
    {
        let network_id = s(&network, "id").to_string();
        let cidr = s(&network, "cidr");
        let Some(prefix) = cidr.split_once('/').and_then(|(_, len)| len.parse::<u8>().ok()).filter(|len| *len <= 32) else { continue };
        let ip = s(&network, "ip");
        if ip.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let routes = all(
            &app.pool,
            "SELECT cidr, mapped_cidr, kind, via_node_id, backup_node_id FROM advertised_routes WHERE network_id = ?",
            p![&network_id],
        )
        .await?;
        let peers = all(
            &app.pool,
            "SELECT n.id, n.public_addrs, x.ip FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.network_id = ? AND n.id != ? AND n.status = 'active'",
            p![&network_id, node_id],
        )
        .await?;
        let mut proxy_network = vec![];
        let mut exit_nodes: Vec<String> = vec![];
        let mut is_exit = false;
        for route in &routes {
            let Some(via) = route["via_node_id"].as_str() else { continue };
            match route["kind"].as_str().unwrap_or_default() {
                "subnet" if via == node_id => {
                    if route["cidr"].as_str().is_some_and(|c| c.split_once('/').is_some_and(|(a, len)| a.parse::<Ipv4Addr>().is_ok() && len.parse::<u8>().is_ok_and(|len| len <= 32))) {
                        let mut proxy = json!({ "cidr": route["cidr"] });
                        if let Some(mapped) = route["mapped_cidr"].as_str() {
                            proxy["mapped_cidr"] = json!(mapped);
                        }
                        proxy_network.push(proxy);
                    }
                }
                "exit" if via == node_id => is_exit = true,
                "exit" => {
                    for id in std::iter::once(via).chain(route["backup_node_id"].as_str()) {
                        if let Some(peer) = peers.iter().find(|peer| s(peer, "id") == id) {
                            let address = s(peer, "ip").to_string();
                            if address.parse::<Ipv4Addr>().is_ok() && !exit_nodes.contains(&address) {
                                exit_nodes.push(address);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut peer_uris = vec![];
        for peer in &peers {
            for endpoint in string_list(&json_col(peer, "public_addrs")) {
                if let Some(uri) = peer_uri(&endpoint, &network_id)
                    && !peer_uris.iter().any(|existing| existing == &uri)
                {
                    peer_uris.push(uri);
                }
            }
        }
        let forwards = all(
            &app.pool,
            "SELECT proto, public_port, target_ip, target_port FROM port_forwards WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at",
            p![&network_id, node_id],
        )
        .await?;
        let mut port_forward = vec![];
        for forward in forwards {
            let proto = s(&forward, "proto");
            if !matches!(proto, "tcp" | "udp") {
                continue;
            }
            let target = s(&forward, "target_ip");
            if target.parse::<Ipv4Addr>().is_err() {
                continue;
            }
            port_forward.push(json!({
                "bind_addr": format!("0.0.0.0:{}", i(&forward, "public_port")),
                "dst_addr": format!("{target}:{}", i(&forward, "target_port")),
                "proto": proto,
            }));
        }
        let instance = Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("fasttier:{node_id}:{network_id}").as_bytes());
        let mut doc = json!({
            "instance_name": network["name"],
            "instance_id": instance.to_string(),
            "ipv4": format!("{ip}/{prefix}"),
            "network_identity": { "network_name": network["network_name"], "network_secret": network["network_secret"] },
            "peer": peer_uris.iter().map(|uri| json!({ "uri": uri })).collect::<Vec<_>>(),
            "proxy_network": proxy_network,
            "port_forward": port_forward,
            "exit_nodes": exit_nodes,
        });
        if is_exit {
            doc["flags"] = json!({ "enable_exit_node": true });
        }
        out.push(json!({ "instance_id": instance.to_string(), "network_config": doc }));
    }
    Ok(out)
}

/// Same endpoint rules as the control-v2 compiler: honour the `#net=` tag,
/// default the scheme to tcp, and drop anything that is not a usable URI.
fn peer_uri(endpoint: &str, network_id: &str) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "org-1";
    const NET: &str = "net-1";
    const NODE: &str = "11111111-1111-1111-1111-111111111111";
    const PEER: &str = "22222222-2222-2222-2222-222222222222";

    async fn seeded() -> App {
        let app = App { pool: crate::open(":memory:").await.unwrap(), backend: "rust" };
        run(&app.pool, "INSERT INTO organizations (id, slug, name, created_at) VALUES (?,?,?,?)", p![ORG, "acme", "Acme", now()]).await.unwrap();
        run(
            &app.pool,
            "INSERT INTO networks (id, org_id, name, cidr, topology, discovery, network_name, network_secret, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            p![NET, ORG, "Office", "10.9.0.0/24", "mesh", 1, "ft-net", "s3cret", now()],
        )
        .await
        .unwrap();
        for (id, name) in [(NODE, "edge"), (PEER, "hq")] {
            run(&app.pool, "INSERT INTO nodes (id, org_id, name, token_hash, status, created_at) VALUES (?,?,?,?,?,?)", p![id, ORG, name, format!("hash-{id}"), "active", now()]).await.unwrap();
        }
        run(&app.pool, "INSERT INTO node_networks (node_id, network_id, ip) VALUES (?,?,?)", p![NODE, NET, "10.9.0.5"]).await.unwrap();
        run(&app.pool, "INSERT INTO node_networks (node_id, network_id, ip) VALUES (?,?,?)", p![PEER, NET, "10.9.0.2"]).await.unwrap();
        run(&app.pool, "UPDATE nodes SET public_addrs = ? WHERE id = ?", p![json!(["tcp://198.51.100.7:11010#net=net-1", "tcp://198.51.100.7:11011#net=other"]).to_string(), PEER]).await.unwrap();
        run(&app.pool, "UPDATE nodes SET public_addrs = ? WHERE id = ?", p![json!(["tcp://198.51.100.9:11010"]).to_string(), NODE]).await.unwrap();
        app
    }

    #[tokio::test]
    async fn builds_core_configs_from_the_node_rows() {
        let app = seeded().await;
        run(&app.pool, "INSERT INTO routes (id, network_id, cidr, kind, via_node_id, approved, enabled, created_at) VALUES (?,?,?,?,?,?,?,?)", p!["r1", NET, "192.168.7.0/24", "subnet", NODE, 1, 1, now()]).await.unwrap();
        run(&app.pool, "INSERT INTO routes (id, network_id, cidr, kind, via_node_id, approved, enabled, created_at) VALUES (?,?,?,?,?,?,?,?)", p!["r2", NET, "0.0.0.0/0", "exit", PEER, 1, 1, now()]).await.unwrap();
        run(&app.pool, "INSERT INTO port_forwards (id, network_id, node_id, proto, public_port, target_ip, target_port, created_at) VALUES (?,?,?,?,?,?,?,?)", p!["f1", NET, NODE, "tcp", 8443, "10.9.0.9", 443, now()]).await.unwrap();

        let configs = managed_configs(&app, NODE).await.unwrap();
        assert_eq!(configs.len(), 1);
        let doc = &configs[0]["network_config"];
        assert_eq!(configs[0]["instance_id"], doc["instance_id"]);
        assert_eq!(doc["instance_name"], "Office");
        assert_eq!(doc["ipv4"], "10.9.0.5/24");
        assert_eq!(doc["network_identity"]["network_name"], "ft-net");
        assert_eq!(doc["network_identity"]["network_secret"], "s3cret");
        assert_eq!(doc["peer"], json!([{ "uri": "tcp://198.51.100.7:11010" }]));
        assert_eq!(doc["proxy_network"], json!([{ "cidr": "192.168.7.0/24" }]));
        run(&app.pool, "UPDATE routes SET mapped_cidr = ? WHERE id = ?", p!["10.201.7.0/24", "r1"]).await.unwrap();
        let mapped = managed_configs(&app, NODE).await.unwrap();
        assert_eq!(mapped[0]["network_config"]["proxy_network"], json!([{ "cidr": "192.168.7.0/24", "mapped_cidr": "10.201.7.0/24" }]));
        assert_eq!(doc["exit_nodes"], json!(["10.9.0.2"]));
        assert_eq!(doc["port_forward"], json!([{ "bind_addr": "0.0.0.0:8443", "dst_addr": "10.9.0.9:443", "proto": "tcp" }]));
        assert!(doc.get("flags").is_none(), "a node that is not an exit carries no flag");

        run(&app.pool, "UPDATE routes SET via_node_id = ? WHERE id = ?", p![NODE, "r2"]).await.unwrap();
        let doc = &managed_configs(&app, NODE).await.unwrap()[0]["network_config"];
        assert_eq!(doc["flags"], json!({ "enable_exit_node": true }));
        assert_eq!(doc["exit_nodes"], json!([]));
    }

    #[tokio::test]
    async fn pushes_the_revision_and_configs_over_the_internal_api() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let mut read = 0;
            loop {
                let n = socket.read(&mut buf[read..]).await.unwrap();
                if n == 0 {
                    break;
                }
                read += n;
                let text = String::from_utf8_lossy(&buf[..read]).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end]
                        .lines()
                        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|value| value.trim().parse::<usize>().ok()))
                        .unwrap_or(0);
                    if read >= end + 4 + length {
                        break;
                    }
                }
            }
            socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            String::from_utf8_lossy(&buf[..read]).to_string()
        });
        let base = format!("http://127.0.0.1:{port}");
        push_configs(&base, "internal-token", "42", NODE, "legacy-7", vec![json!({ "instance_id": "i", "network_config": {} })]).await.unwrap();
        let request = captured.await.unwrap();
        assert!(request.starts_with(&format!("PUT /api/internal/users/42/machines/{NODE}/networks HTTP/1.1")), "{request}");
        assert!(request.to_ascii_lowercase().contains("x-internal-auth: internal-token"), "{request}");
        assert!(request.contains("\"config_revision\":\"legacy-7\""), "{request}");
        assert!(request.contains("\"managed_network_configs\""), "{request}");
    }

    #[test]
    fn instance_base_keeps_only_an_http_origin() {
        assert_eq!(instance_base(&json!({ "web_instance_api_base_url": "https://web.example.com/" })), "https://web.example.com");
        assert_eq!(instance_base(&json!({ "web_instance_api_base_url": "http://127.0.0.1:8080" })), "http://127.0.0.1:8080");
        assert_eq!(instance_base(&json!({ "web_instance_api_base_url": "ftp://web.example.com" })), "");
        assert_eq!(instance_base(&json!({ "web_instance_api_base_url": "https://web.example.com/?a=1" })), "");
        assert_eq!(instance_base(&json!({ "web_instance_api_base_url": "not a url" })), "");
        assert_eq!(instance_base(&json!({})), "");
    }

    #[test]
    fn peer_uris_follow_the_network_tag() {
        assert_eq!(peer_uri("tcp://1.2.3.4:11010#net=net-1", "net-1").as_deref(), Some("tcp://1.2.3.4:11010"));
        assert_eq!(peer_uri("tcp://1.2.3.4:11010#net=net-2", "net-1"), None);
        assert_eq!(peer_uri("5.6.7.8:11010", "net-1").as_deref(), Some("tcp://5.6.7.8:11010"));
        assert_eq!(peer_uri("garbage", "net-1"), None);
        assert_eq!(peer_uri("tcp:///path", "net-1"), None);
    }

    #[test]
    fn secrets_compare_exactly() {
        assert!(same_text("abc", "abc"));
        assert!(!same_text("abc", "abd"));
        assert!(!same_text("abc", "ab"));
    }
}
