//! Control protocol v2: device enrollment, netmap and reports.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::sse::{Event, Sse},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures::Stream;
use rand::RngCore;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    time::{Duration, Instant},
};
use tokio::time::sleep;

use crate::{App, access::*, auth_orgs::authenticate, idempotency, limits, networks::get_network, p, util::*};

/// Longest a long-poll or event stream stays open; clients simply reconnect.
const MAX_WAIT: i64 = 25;
const WATCH_INTERVAL: Duration = Duration::from_millis(400);

pub(crate) async fn reconcile_gateways(app: &App, org_id: &str) -> Res<()> {
    run(&app.pool, "UPDATE subnet_gateway_choices SET chosen = chosen WHERE network_id IN (SELECT id FROM networks WHERE org_id = ?) AND chosen IS NOT (SELECT active_node_id FROM routes WHERE routes.id = subnet_gateway_choices.id)", p![org_id]).await?;
    Ok(())
}

async fn org_revision(app: &App, org_id: &str) -> Res<i64> {
    Ok(first(&app.pool, "SELECT revision FROM organizations WHERE id = ?", p![org_id]).await?.map(|o| i(&o, "revision")).unwrap_or(0))
}

/// Server-sent events: a cheap "something changed" signal. The client fetches
/// `/control/v2/map` when it sees a newer revision.
pub async fn events(State(app): State<App>, headers: HeaderMap) -> Res<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let device = device_auth(&app, &headers).await?;
    if s(&device.row, "status") == "disabled" {
        return Err(forbidden("device_disabled"));
    }
    let table = if device.kind == "node" { "nodes" } else { "terminals" };
    run(&app.pool, &format!("UPDATE {table} SET last_seen = ? WHERE id = ?"), p![now(), s(&device.row, "id")]).await?;
    let org_id = s(&device.row, "org_id").to_string();
    let last = org_revision(&app, &org_id).await?;
    let deadline = Instant::now() + Duration::from_secs(MAX_WAIT as u64);

    enum Phase {
        Hello,
        Watch,
        Done,
    }
    let stream = futures::stream::unfold((app, org_id, last, Phase::Hello), move |(app, org_id, mut last, phase)| async move {
        let event = |name: &str, revision: i64| Ok::<_, Infallible>(Event::default().event(name).data(json!({ "revision": revision }).to_string()));
        match phase {
            Phase::Hello => Some((event("hello", last), (app, org_id, last, Phase::Watch))),
            Phase::Done => None,
            Phase::Watch => loop {
                if Instant::now() >= deadline {
                    return Some((event("bye", last), (app, org_id, last, Phase::Done)));
                }
                sleep(WATCH_INTERVAL).await;
                let revision = org_revision(&app, &org_id).await.unwrap_or(last);
                if revision != last {
                    last = revision;
                    return Some((event("revision", revision), (app, org_id, last, Phase::Watch)));
                }
            },
        }
    });
    Ok(Sse::new(stream))
}

pub async fn join_device(app: &App, kind: &str, device_id: &str, network: &Value, preferred: Option<String>) -> Res<String> {
    let (table, column) = if kind == "node" { ("node_networks", "node_id") } else { ("terminal_networks", "terminal_id") };
    if let Some(existing) = first(&app.pool, &format!("SELECT ip FROM {table} WHERE {column} = ? AND network_id = ?"), p![device_id, s(network, "id")]).await? {
        return Ok(s(&existing, "ip").to_string());
    }
    let mut used: Vec<String> = vec![];
    for t in ["node_networks", "terminal_networks"] {
        for row in all(&app.pool, &format!("SELECT ip FROM {t} WHERE network_id = ?"), p![s(network, "id")]).await? {
            used.push(s(&row, "ip").to_string());
        }
    }
    let mut input = json!({ "cidr": network["cidr"], "used": used });
    if let Some(preferred) = preferred {
        input["preferred"] = json!(preferred);
    }
    let ip = call_domain("ipam.allocate", input)?["ip"].as_str().unwrap_or_default().to_string();
    run(&app.pool, &format!("INSERT INTO {table} ({column}, network_id, ip) VALUES (?,?,?)"), p![device_id, s(network, "id"), &ip]).await?;
    Ok(ip)
}

pub(crate) fn is_online(device: &Value) -> bool {
    device["last_seen"].as_i64().is_some_and(|t| t > now() - ONLINE_WINDOW)
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string)).collect()).unwrap_or_default()
}

pub async fn enroll(State(app): State<App>, bytes: Bytes) -> Out {
    let b = body(&bytes);
    let kind = str_req(&b, "kind", 16)?;
    let method = str_req(&b, "method", 32)?;
    if kind != "node" && kind != "terminal" {
        return Err(bad("invalid_kind"));
    }
    let generate_key = b["generate_key"].as_bool() == Some(true);
    if generate_key && kind != "terminal" {
        return Err(bad("generate_key_terminals_only"));
    }
    let name = str_opt(&b, "name", 100)?.unwrap_or_else(|| kind.clone());
    let mut public_key = str_opt(&b, "public_key", 256)?.unwrap_or_default();
    let mut wg_private_key: Option<String> = None;
    if generate_key {
        if !public_key.is_empty() {
            return Err(bad("invalid_request").msg("public_key and generate_key are mutually exclusive".to_string()));
        }
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let pair = call_domain("wg.keypair", json!({ "seed": STANDARD.encode(seed) }))?;
        wg_private_key = pair["private_key"].as_str().map(str::to_string);
        public_key = pair["public_key"].as_str().unwrap_or_default().to_string();
    }
    let token = format!("ftd_{}", random_token(32));
    let token_hash = sha256_hex(&token);

    let org: Value;
    let mut owner: Option<Value> = None;
    let mut status = "active";
    let mut join_key: Option<Value> = None;
    let mut network_ids: Vec<String> = vec![];

    match method.as_str() {
        "join_key" => {
            if kind != "node" {
                return Err(bad("join_key_nodes_only"));
            }
            let key = first(&app.pool, "SELECT * FROM join_keys WHERE key_hash = ?", p![sha256_hex(&str_req(&b, "join_key", 256)?)]).await?.ok_or_else(|| unauthorized("invalid_join_key"))?;
            if key["expires_at"].as_i64().is_some_and(|t| t < now()) {
                return Err(unauthorized("join_key_expired"));
            }
            if key["max_uses"].as_i64().is_some_and(|m| i(&key, "used_count") >= m) {
                return Err(unauthorized("join_key_exhausted"));
            }
            org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![s(&key, "org_id")]).await?.unwrap();
            network_ids = string_list(&json_col(&key, "network_ids"));
            join_key = Some(key);
        }
        "user_login" | "replace" => {
            let user = authenticate(&app, &str_req(&b, "identifier", 256)?, &str_req(&b, "password", 256)?).await?;
            org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![str_req(&b, "org_id", 64)?]).await?.ok_or_else(|| not_found("org_not_found"))?;
            let role = effective_role(&app, s(&org, "id"), &user).await?.ok_or_else(|| forbidden("not_a_member"))?;
            if method == "user_login" {
                let privileged = NETWORK.contains(&role.as_str());
                if kind == "node" && i(&org, "self_enroll") == 0 && !privileged {
                    return Err(forbidden("self_enroll_disabled"));
                }
                if kind == "terminal" {
                    let count = i(&first(&app.pool, "SELECT COUNT(*) AS n FROM terminals WHERE org_id = ? AND user_id = ? AND (expires_at IS NULL OR expires_at > ?)", p![s(&org, "id"), s(&user, "id"), now()]).await?.unwrap(), "n");
                    if count >= i(&org, "max_terminals_per_user") {
                        return Err(forbidden("terminal_quota_exceeded"));
                    }
                }
            }
            owner = Some(user);
        }
        "pending" => {
            if kind != "node" {
                return Err(bad("pending_nodes_only"));
            }
            org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![str_req(&b, "org_id", 64)?]).await?.ok_or_else(|| not_found("org_not_found"))?;
            if i(&org, "allow_pending") == 0 {
                return Err(forbidden("pending_disabled"));
            }
            status = "pending";
        }
        _ => return Err(bad("invalid_method")),
    }
    let org_id = s(&org, "id").to_string();
    let key_days = i(&org, "device_key_days");
    let key_expires_at = (key_days > 0).then(|| now() + key_days * 86_400);
    let device_expires_at = join_key
        .as_ref()
        .and_then(|key| key["device_ttl"].as_i64())
        .filter(|ttl| (1..=crate::devices::MAX_DEVICE_TTL).contains(ttl))
        .map(|ttl| now() + ttl);

    if method == "replace" {
        let owner = owner.as_ref().unwrap();
        let device_id = str_req(&b, "device_id", 64)?;
        let table = if kind == "node" { "nodes" } else { "terminals" };
        let target = first(&app.pool, &format!("SELECT * FROM {table} WHERE id = ? AND org_id = ?"), p![&device_id, &org_id]).await?.ok_or_else(|| not_found("device_not_found"))?;
        let owner_id = if kind == "node" { target["owner_user_id"].as_str() } else { target["user_id"].as_str() };
        let role = effective_role(&app, &org_id, owner).await?.ok_or_else(|| forbidden("not_a_member"))?;
        if owner_id != Some(s(owner, "id")) && !NETWORK.contains(&role.as_str()) {
            return Err(forbidden("not_device_owner"));
        }
        if is_online(&target) {
            return Err(conflict("device_online"));
        }
        run(&app.pool, &format!("UPDATE {table} SET token_hash = ?, public_key = ?, last_seen = NULL, key_expires_at = ? WHERE id = ?"), p![&token_hash, &public_key, key_expires_at, &device_id]).await?;
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), Some(s(owner, "id")), "device.replace", &kind, &device_id, json!({})).await?;
        return ok(json!({ "device_id": device_id, "kind": kind, "org_id": org_id, "status": target["status"], "device_token": token, "key_expires_at": key_expires_at }));
    }

    crate::devices::sweep_expired(&app).await?;
    crate::billing::enforce_quota(&app, &org_id, if kind == "node" { "nodes" } else { "terminals" }).await?;
    let id = uuid();
    if kind == "node" {
        let tags = join_key.as_ref().map(|k| s(k, "tags").to_string()).unwrap_or_else(|| "[]".into());
        run(
            &app.pool,
            "INSERT INTO nodes (id, org_id, owner_user_id, name, token_hash, public_key, hardware_id, status, os, version, tags, key_expires_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            p![&id, &org_id, owner.as_ref().map(|u| s(u, "id").to_string()), &name, &token_hash, &public_key, str_opt(&b, "hardware_id", 256)?.unwrap_or_default(), status, str_opt(&b, "os", 256)?.unwrap_or_default(), str_opt(&b, "version", 256)?.unwrap_or_default(), tags, key_expires_at, device_expires_at, now()],
        )
        .await?;
        if let Some(key) = &join_key {
            run(&app.pool, "UPDATE join_keys SET used_count = used_count + 1 WHERE id = ?", p![s(key, "id")]).await?;
        }
        for network_id in &network_ids {
            if let Some(network) = first(&app.pool, "SELECT * FROM networks WHERE id = ? AND org_id = ?", p![network_id, &org_id]).await? {
                join_device(&app, "node", &id, &network, None).await?;
            }
        }
    } else {
        let owner = owner.as_ref().unwrap();
        run(
            &app.pool,
            "INSERT INTO terminals (id, user_id, org_id, name, token_hash, public_key, protocol, status, key_expires_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            p![&id, s(owner, "id"), &org_id, &name, &token_hash, &public_key, "wireguard", status, key_expires_at, Option::<i64>::None, now()],
        )
        .await?;
        let requested = b["network_ids"].is_array().then(|| string_list(&b["network_ids"]));
        for network in all(&app.pool, "SELECT * FROM networks WHERE org_id = ?", p![&org_id]).await? {
            if requested.as_ref().is_some_and(|r| !r.iter().any(|x| x == s(&network, "id"))) {
                continue;
            }
            join_device(&app, "terminal", &id, &network, None).await?;
        }
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), owner.as_ref().map(|u| s(u, "id")), "device.enroll", &kind, &id, json!({ "method": method })).await?;
    if status == "active" {
        let event = if kind == "node" { "node.enrolled" } else { "terminal.enrolled" };
        crate::webhooks::emit(&app, &org_id, event, json!({ "device_id": &id, "name": &name, "status": status }));
    }
    let mut issued = json!({ "device_id": id, "kind": kind, "org_id": org_id, "status": status, "device_token": token, "key_expires_at": key_expires_at, "expires_at": device_expires_at });
    if let Some(private_key) = wg_private_key {
        issued["wg_config"] = if status == "active" { render_wg_config(&app, &json!({ "id": id, "org_id": org_id, "node_id": null }), &private_key).await?.map_or(Value::Null, Value::String) } else { Value::Null };
        issued["wg_private_key"] = json!(private_key);
    }
    created(issued)
}

/// Stable VLESS credential for a terminal: the same id always yields the same
/// UUID, so neither the terminal nor the node needs it stored.
fn vless_uuid(terminal_id: &str) -> String {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("fasttier:vless:{terminal_id}").as_bytes(),
    )
    .to_string()
}

/// The host part of a reported public address (`tcp://203.0.113.5:11010`).
fn host_of_public_addr(addr: &str) -> Option<String> {
    let rest = addr.split_once("://").map_or(addr, |(_, rest)| rest);
    let rest = rest.split('/').next()?;
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => rest.rsplit_once(':').map_or(rest, |(host, _)| host),
    };
    (!host.is_empty()).then(|| host.to_string())
}

/// Escape a VLESS link fragment the way both backends do, so links match.
fn uri_fragment(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A WireGuard client config for a terminal, or `None` while no suitable node can serve it.
async fn render_wg_config(app: &App, terminal: &Value, private_key: &str) -> Res<Option<String>> {
    let Some(node_id) = schedule_terminal_for(app, terminal, true).await? else { return Ok(None) };
    let Some(node) = first(&app.pool, "SELECT public_key, public_addrs, wg_port FROM nodes WHERE id = ?", p![&node_id]).await? else { return Ok(None) };
    if s(&node, "public_key").is_empty() {
        return Ok(None);
    }
    let joined = all(
        &app.pool,
        "SELECT n.id, n.cidr, x.ip FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name",
        p![s(terminal, "id")],
    )
    .await?;
    if joined.is_empty() {
        return Ok(None);
    }
    let mut allowed: Vec<String> = vec![];
    let marks = joined.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let values: Vec<P> = joined.iter().map(|n| P::from(s(n, "id"))).collect();
    let routes = all(&app.pool, &format!("SELECT COALESCE(mapped_cidr, cidr) AS cidr FROM advertised_routes WHERE network_id IN ({marks}) ORDER BY created_at"), values).await?;
    for cidr in joined.iter().map(|n| s(n, "cidr")).chain(routes.iter().map(|r| s(r, "cidr"))) {
        if !allowed.iter().any(|a| a == cidr) {
            allowed.push(cidr.to_string());
        }
    }
    let endpoints = string_list(&json_col(&node, "public_addrs"));
    let out = call_domain(
        "wg.config",
        json!({
            "private_key": private_key,
            "addresses": joined.iter().map(|n| format!("{}/32", s(n, "ip"))).collect::<Vec<_>>(),
            "peer": { "public_key": node["public_key"], "endpoint_addr": endpoints.first(), "port": node["wg_port"], "allowed_ips": allowed, "keepalive": 25 },
        }),
    )?;
    Ok(out["config"].as_str().map(str::to_string))
}

pub async fn wg_config(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "terminal" {
        return Err(forbidden("terminals_only"));
    }
    if s(&device.row, "status") != "active" {
        return Err(forbidden("device_not_active"));
    }
    let b = body(&bytes);
    let private_key = str_req(&b, "private_key", 64)?;
    let derived = call_domain("wg.public_key", json!({ "private_key": private_key }))?;
    if derived["public_key"].as_str() != Some(s(&device.row, "public_key")) {
        return Err(bad("key_mismatch"));
    }
    match render_wg_config(&app, &device.row, &private_key).await? {
        Some(config) => ok(json!({ "config": config })),
        None => Err(conflict("no_node_available")),
    }
}

/// VLESS links for a terminal: one per network the serving node also carries.
/// The node orders its own networks by name, and the platform hands out the
/// same order, so both sides agree on which port serves which network.
pub async fn vless_config(State(app): State<App>, headers: HeaderMap) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "terminal" {
        return Err(forbidden("terminals_only"));
    }
    if s(&device.row, "status") != "active" {
        return Err(forbidden("device_not_active"));
    }
    let Some(node_id) = schedule_terminal(&app, &device.row).await? else {
        return Err(conflict("no_node_available"));
    };
    let Some(node) = first(&app.pool, "SELECT id, name, public_addrs, vless_port FROM nodes WHERE id = ?", p![&node_id]).await? else {
        return Err(conflict("no_node_available"));
    };
    let Some(base) = node["vless_port"].as_i64() else {
        return Err(conflict("no_node_available"));
    };
    let Some(host) = string_list(&json_col(&node, "public_addrs")).iter().find_map(|addr| host_of_public_addr(addr)) else {
        return Err(conflict("no_node_available"));
    };
    let serving = all(
        &app.pool,
        "SELECT n.id, n.name FROM node_networks x JOIN networks n ON n.id = x.network_id WHERE x.node_id = ? ORDER BY n.name",
        p![&node_id],
    )
    .await?;
    let joined = all(
        &app.pool,
        "SELECT n.id, n.name FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name",
        p![s(&device.row, "id")],
    )
    .await?;
    let uuid = vless_uuid(s(&device.row, "id"));
    let mut links = vec![];
    for network in &joined {
        let Some(index) = serving.iter().position(|n| s(n, "id") == s(network, "id")) else {
            continue;
        };
        let port = base + index as i64;
        if !(1..=65535).contains(&port) {
            continue;
        }
        links.push(json!({
            "network_id": network["id"], "network": network["name"], "node_id": node["id"],
            "host": host, "port": port,
            "uri": format!("vless://{uuid}@{host}:{port}?encryption=none&type=tcp#{}", uri_fragment(s(network, "name"))),
        }));
    }
    if links.is_empty() {
        return Err(conflict("no_node_available"));
    }
    ok(json!({ "uuid": uuid, "links": links }))
}

/// A node adds itself to a network of its own organisation, for
/// `easytier-cli platform network join`.
pub async fn self_join(State(app): State<App>, headers: HeaderMap, Path(network): Path<String>, bytes: Bytes) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "node" {
        return Err(forbidden("nodes_only"));
    }
    if s(&device.row, "status") != "active" {
        return Err(forbidden("device_not_active"));
    }
    let org_id = s(&device.row, "org_id").to_string();
    let network = get_network(&app, &org_id, &network).await?;
    let b = body(&bytes);
    idempotency::once(&app, &device, &headers, || async {
        let ip = join_device(&app, "node", s(&device.row, "id"), &network, str_opt(&b, "ip", 64)?).await?;
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), None, "node.self_join", "node", s(&device.row, "id"), json!({ "network": network["id"], "ip": ip })).await?;
        created(json!({ "ip": ip }))
    })
    .await
}

/// A node removes itself from a network, for `easytier-cli platform network leave`.
pub async fn self_leave(State(app): State<App>, headers: HeaderMap, Path(network): Path<String>) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "node" {
        return Err(forbidden("nodes_only"));
    }
    let org_id = s(&device.row, "org_id").to_string();
    let network = get_network(&app, &org_id, &network).await?;
    idempotency::once(&app, &device, &headers, || async {
        if run(&app.pool, "DELETE FROM node_networks WHERE node_id = ? AND network_id = ?", p![s(&device.row, "id"), s(&network, "id")]).await? == 0 {
            return Err(not_found("not_member"));
        }
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), None, "node.self_leave", "node", s(&device.row, "id"), json!({ "network": network["id"] })).await?;
        ok(json!({ "ok": true }))
    })
    .await
}

pub(crate) struct Device {
    pub(crate) kind: &'static str,
    pub(crate) row: Value,
}

pub(crate) async fn device_auth(app: &App, headers: &HeaderMap) -> Res<Device> {
    let token = bearer(headers).ok_or_else(|| unauthorized("unauthorized"))?;
    let hash = sha256_hex(&token);
    if let Some(row) = first(&app.pool, "SELECT * FROM nodes WHERE token_hash = ?", p![&hash]).await? {
        ensure_key_alive(&row)?;
        ensure_not_expired(app, "nodes", "node", &row).await?;
        return Ok(Device { kind: "node", row });
    }
    if let Some(row) = first(&app.pool, "SELECT * FROM effective_terminals WHERE token_hash = ?", p![&hash]).await? {
        ensure_key_alive(&row)?;
        ensure_not_expired(app, "terminals", "terminal", &row).await?;
        return Ok(Device { kind: "terminal", row });
    }
    Err(unauthorized("unauthorized"))
}

/// A temporary device whose lifetime ran out is removed and its token refused.
async fn ensure_not_expired(app: &App, table: &str, kind: &str, row: &Value) -> Res<()> {
    if !row["expires_at"].as_i64().is_some_and(|expires| expires <= now()) {
        return Ok(());
    }
    let org_id = s(row, "org_id").to_string();
    run(&app.pool, &format!("DELETE FROM {table} WHERE id = ?"), p![s(row, "id")]).await?;
    bump(app, &org_id).await?;
    audit(app, Some(&org_id), None, "device.expire", kind, s(row, "id"), json!({ "reason": "temporary" })).await?;
    Err(unauthorized("device_expired"))
}

/// A device whose key lifetime ran out must enrol or be rotated again.
fn ensure_key_alive(row: &Value) -> Res<()> {
    if row["key_expires_at"].as_i64().is_some_and(|expires| expires <= now()) {
        return Err(unauthorized("device_key_expired"));
    }
    Ok(())
}

async fn schedule_terminal(app: &App, terminal: &Value) -> Res<Option<String>> {
    schedule_terminal_for(app, terminal, false).await
}

async fn schedule_terminal_for(app: &App, terminal: &Value, wireguard: bool) -> Res<Option<String>> {
    let mut sql = String::from("SELECT n.*, (SELECT COUNT(*) FROM terminals t WHERE t.node_id = n.id) AS terminals FROM nodes n WHERE n.org_id = ? AND n.status = 'active' AND (n.expires_at IS NULL OR n.expires_at > ?)");
    let mut params = p![s(terminal, "org_id"), now()];
    if wireguard {
        sql.push_str(" AND n.allow_terminal = 1 AND trim(n.public_key) <> ''
            AND EXISTS (SELECT 1 FROM terminal_networks WHERE terminal_id = ?)
            AND NOT EXISTS (SELECT 1 FROM terminal_networks t WHERE t.terminal_id = ?
                AND NOT EXISTS (SELECT 1 FROM node_networks m WHERE m.node_id = n.id AND m.network_id = t.network_id))");
        params.extend(p![s(terminal, "id"), s(terminal, "id")]);
    }
    let nodes = all(&app.pool, &sql, params).await?;
    let current = terminal["node_id"].as_str();
    if let Some(current) = current {
        if nodes.iter().any(|n| s(n, "id") == current && is_online(n)) {
            return Ok(Some(current.to_string()));
        }
    }
    let candidates: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let mut count = i(n, "terminals");
            if Some(s(n, "id")) == current {
                count = (count - 1).max(0);
            }
            json!({
                "id": n["id"], "online": is_online(n), "allow_terminal": i(n, "allow_terminal") != 0, "load": n["load"],
                "terminals": count, "max_terminals": n["max_terminals"], "lat": n["lat"], "lon": n["lon"],
            })
        })
        .collect();
    let picked = call_domain("scheduler.pick", json!({ "strategy": { "kind": "least_loaded" }, "nodes": candidates }))?;
    let picked = picked.as_str().map(str::to_string);
    if picked.as_deref() != current {
        run(&app.pool, "UPDATE terminals SET node_id = ? WHERE id = ?", p![picked.clone(), s(terminal, "id")]).await?;
        bump(app, s(terminal, "org_id")).await?;
    }
    Ok(picked)
}

pub async fn map(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    let device = device_auth(&app, &headers).await?;
    let table = if device.kind == "node" { "nodes" } else { "terminals" };
    let d = &device.row;
    run(&app.pool, &format!("UPDATE {table} SET last_seen = ? WHERE id = ?"), p![now(), s(d, "id")]).await?;
    match s(d, "status") {
        "pending" => return ok(json!({ "status": "pending" })),
        "disabled" => return Err(forbidden("device_disabled")),
        _ => {}
    }
    let org_id = s(d, "org_id").to_string();
    let since: i64 = q.get("since").and_then(|v| v.parse().ok()).unwrap_or(0);
    let wait = q.get("wait").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0).clamp(0, MAX_WAIT);
    if since != 0 && wait > 0 && since == org_revision(&app, &org_id).await? {
        // Long-poll: hold the request until the revision moves or the window closes.
        let deadline = Instant::now() + Duration::from_secs(wait as u64);
        while Instant::now() < deadline && since == org_revision(&app, &org_id).await? {
            sleep(WATCH_INTERVAL).await;
        }
    }
    let node_id = if device.kind == "terminal" { schedule_terminal(&app, d).await? } else { None };
    reconcile_gateways(&app, &org_id).await?;
    let revision = org_revision(&app, &org_id).await?;
    if since != 0 && since == revision {
        return ok(json!({ "changed": false, "revision": revision }));
    }
    let joined_sql = if device.kind == "node" {
        "SELECT n.*, x.ip FROM node_networks x JOIN networks n ON n.id = x.network_id WHERE x.node_id = ? ORDER BY n.name"
    } else {
        "SELECT n.*, x.ip FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name"
    };
    let mut networks = vec![];
    for (vless_index, network) in all(&app.pool, joined_sql, p![s(d, "id")])
        .await?
        .into_iter()
        .enumerate()
    {
        let nid = s(&network, "id").to_string();
        let acl = first(&app.pool, "SELECT * FROM acl_policies WHERE network_id = ?", p![&nid]).await?.unwrap();
        let routes = all(&app.pool, "SELECT id, generation, cidr, mapped_cidr, kind, via_node_id, backup_node_id FROM advertised_routes WHERE network_id = ?", p![&nid]).await?;
        let dns = all(&app.pool, "SELECT name, type, value, ttl FROM dns_records WHERE network_id = ?", p![&nid]).await?;
        let mut entry = json!({
            "id": nid, "name": network["name"], "cidr": network["cidr"], "ip": network["ip"],
            "discovery": i(&network, "discovery") != 0, "routes": routes, "dns": dns,
            "acl": { "default_action": acl["default_action"], "rules": json_col(&acl, "rules") },
        });
        if device.kind == "node" {
            entry["network_name"] = network["network_name"].clone();
            entry["network_secret"] = network["network_secret"].clone();
            let peers = all(
                &app.pool,
                "SELECT n.id, n.name, n.public_addrs, x.ip FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.network_id = ? AND n.id != ? AND n.status = 'active' AND (n.expires_at IS NULL OR n.expires_at > ?)",
                p![&nid, s(d, "id"), now()],
            )
            .await?;
            entry["peers"] = json!(peers.iter().map(|p| json!({ "id": p["id"], "name": p["name"], "ip": p["ip"], "endpoints": json_col(p, "public_addrs") })).collect::<Vec<_>>());
            let terminals = all(
                &app.pool,
                "SELECT t.id, t.name, t.public_key, x.ip FROM terminal_networks x JOIN effective_terminals t ON t.id = x.terminal_id WHERE x.network_id = ? AND t.node_id = ? AND t.status = 'active' AND (t.expires_at IS NULL OR t.expires_at > ?)",
                p![&nid, s(d, "id"), now()],
            )
            .await?;
            entry["terminals"] = json!(terminals);
            // One portal per joined network, so each instance binds its own port:
            // the node's reported port plus the network's position by name.
            if let Some(base) = d["vless_port"].as_i64() {
                let port = base + vless_index as i64;
                if (1..=65535).contains(&port) {
                    entry["vless"] = json!({
                        "port": port,
                        "uuids": terminals.iter().map(|t| vless_uuid(s(t, "id"))).collect::<Vec<_>>(),
                    });
                }
            }
            entry["forwards"] = json!(
                all(
                    &app.pool,
                    "SELECT proto, public_port, target_ip, target_port FROM port_forwards WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at",
                    p![&nid, s(d, "id")],
                )
                .await?
            );
            entry["plugins"] = json!(
                all(&app.pool, "SELECT id, kind, name, config FROM plugins WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at", p![&nid, s(d, "id")])
                    .await?
                    .into_iter()
                    .map(|r| json!({ "id": r["id"], "kind": r["kind"], "name": r["name"], "config": json_col(&r, "config") }))
                    .collect::<Vec<_>>()
            );
            entry["jobs"] = json!(
                all(
                    &app.pool,
                    "SELECT j.id, j.action, p.kind, p.config FROM plugin_jobs j JOIN plugins p ON p.id = j.plugin_id WHERE p.node_id = ? AND p.network_id = ? AND j.status = 'pending' ORDER BY j.created_at",
                    p![s(d, "id"), &nid],
                )
                .await?
                .into_iter()
                .map(|r| json!({ "id": r["id"], "action": r["action"], "kind": r["kind"], "config": json_col(&r, "config") }))
                .collect::<Vec<_>>()
            );
            let mut apps = vec![];
            for r in all(
                &app.pool,
                "SELECT id, host, scheme, target_ip, target_port, require, roles, emails, email_domains FROM gateway_apps WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at",
                p![&nid, s(d, "id")],
            )
            .await?
            {
                let grants = all(&app.pool, "SELECT email, expires_at FROM access_grants WHERE app_id = ? AND expires_at > ?", p![s(&r, "id"), now()]).await?;
                apps.push(json!({
                    "id": r["id"], "host": r["host"], "scheme": r["scheme"], "target_ip": r["target_ip"], "target_port": r["target_port"],
                    "policy": {
                        "require": r["require"], "roles": json_col(&r, "roles"), "emails": json_col(&r, "emails"),
                        "email_domains": json_col(&r, "email_domains"), "grants": grants,
                    },
                }));
            }
            entry["apps"] = json!(apps);
        }
        networks.push(entry);
    }
    let mut response = json!({
        "changed": true, "revision": revision, "kind": device.kind,
        "device": { "id": d["id"], "name": d["name"], "org_id": d["org_id"] }, "networks": networks,
        "limit": limits::verdict_for(&app, device.kind, d).await?,
    });
    if device.kind == "terminal" {
        response["node"] = match node_id {
            Some(id) => {
                let n = first(&app.pool, "SELECT id, name, public_key, public_addrs, wg_port FROM nodes WHERE id = ?", p![&id]).await?.unwrap();
                json!({ "id": n["id"], "name": n["name"], "public_key": n["public_key"], "endpoints": json_col(&n, "public_addrs"), "wg_port": n["wg_port"] })
            }
            None => Value::Null,
        };
        response["upgrade"] = Value::Null;
        response["ssh"] = json!([]);
    } else {
        // A queued upgrade is sent until the node reports back, so a restart keeps staging it.
        response["upgrade"] = match (d["upgrade_version"].as_str(), d["upgrade_status"].as_str()) {
            (Some(version), Some("pending")) => json!({ "version": version, "url": d["upgrade_url"], "sha256": d["upgrade_sha256"] }),
            _ => Value::Null,
        };
        // Pending SSH sessions stay here until the node produces its first output.
        let requests = all(
                &app.pool,
                "SELECT id, target, title, mode FROM ssh_sessions WHERE device_id = ? AND status = 'pending' AND (mode='manager' OR (? AND id IN (SELECT id FROM authorized_local_ssh_sessions))) ORDER BY created_at",
                p![s(d, "id"), (q.get("local_ssh_ready").map(String::as_str) == Some("true")) as i64],
            )
            .await?;
        response["ssh"] = json!(requests.into_iter().map(|r| if r["mode"] == "member_local" {
            json!({"id": r["id"], "mode": "member_local", "title": r["title"]})
        } else { json!({"id": r["id"], "target": r["target"], "title": r["title"]}) }).collect::<Vec<_>>());
    }
    ok(response)
}

/// The machine-readable control protocol specification, served by both backends.
pub async fn openapi() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        include_str!("../../spec/control-v2.json"),
    )
        .into_response()
}

pub async fn report(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let device = device_auth(&app, &headers).await?;
    let b = body(&bytes);
    let health = health_of(&b)?;
    if let Some(receipts) = b.get("route_receipts") {
        let rows = receipts.as_array().ok_or_else(|| bad("invalid_route_receipts"))?;
        if rows.len() > 64 || rows.iter().any(|r| !matches!(r["status"].as_str(), Some("applied" | "failed")) || !r["generation"].as_i64().is_some_and(|n| (1..=9007199254740991).contains(&n)) || !r["id"].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 64)) {
            return Err(bad("invalid_route_receipts"));
        }
    }
    idempotency::once(&app, &device, &headers, || async {
        let d = &device.row;
        if device.kind == "node" {
            for receipt in b["route_receipts"].as_array().into_iter().flatten() {
                run(&app.pool, "UPDATE routes SET receipt_status = ?, receipt_generation = generation, receipt_at = ? WHERE id = ? AND generation = ? AND kind = 'subnet' AND enabled = 1 AND approved = 1 AND EXISTS (SELECT 1 FROM advertised_routes a JOIN nodes n ON n.id = a.via_node_id WHERE a.id = routes.id AND n.status = 'active' AND a.via_node_id = ?) AND (backup_node_id IS NULL OR active_node_id = (SELECT chosen FROM subnet_gateway_choices WHERE id = routes.id))", p![s(receipt, "status"), now(), s(receipt, "id"), i(receipt, "generation"), s(d, "id")]).await?;
            }
            let mut sets = vec!["last_seen = ?"];
            let mut values: Vec<P> = vec![now().into()];
            sets.push("local_ssh_ready = ?");
            values.push(i64::from(b["local_ssh_ready"].as_bool() == Some(true)).into());
            if let Some(load) = b["load"].as_f64().filter(|l| (0.0..=1.0).contains(l)) {
                sets.push("load = ?");
                values.push(load.into());
            }
            let mut addrs_changed = false;
            if b["public_addrs"].is_array() {
                let addrs = json!(string_list(&b["public_addrs"])).to_string();
                addrs_changed = addrs != s(d, "public_addrs");
                sets.push("public_addrs = ?");
                values.push(addrs.into());
            }
            for (key, sql, max) in [("version", "version = ?", 64), ("os", "os = ?", 64)] {
                if let Some(v) = b[key].as_str() {
                    sets.push(sql);
                    values.push(v.chars().take(max).collect::<String>().into());
                }
            }
            for (key, sql) in [("lat", "lat = ?"), ("lon", "lon = ?")] {
                if let Some(v) = b[key].as_f64() {
                    sets.push(sql);
                    values.push(v.into());
                }
            }
            let mut wg_changed = false;
            if let Some(key) = b["public_key"].as_str().filter(|k| k.chars().count() <= 256 && *k != s(d, "public_key")) {
                sets.push("public_key = ?");
                values.push(key.into());
                wg_changed = true;
            }
            if let Some(port) = b["wg_port"].as_i64().filter(|p| (1..=65535).contains(p) && *p != i(d, "wg_port")) {
                sets.push("wg_port = ?");
                values.push(port.into());
                wg_changed = true;
            }
            let mut vless_changed = false;
            if let Some(port) = b["vless_port"].as_i64().filter(|p| (1..=65535).contains(p) && d["vless_port"].as_i64() != Some(*p)) {
                sets.push("vless_port = ?");
                values.push(port.into());
                vless_changed = true;
            }
            if let Some(snapshot) = &health {
                sets.push("health = ?");
                sets.push("health_at = ?");
                values.push(snapshot.to_string().into());
                values.push(now().into());
            }
            let mut upgrade_changed = false;
            if let Some(upgrade) = b["upgrade"].as_object() {
                let version = upgrade.get("version").and_then(Value::as_str).unwrap_or_default();
                let status = upgrade.get("status").and_then(Value::as_str).unwrap_or_default();
                // Only the build the platform queued may change its status; a stale report is ignored.
                if ["downloaded", "failed"].contains(&status) && d["upgrade_version"].as_str() == Some(version) {
                    let detail = upgrade.get("detail").and_then(Value::as_str).unwrap_or_default().chars().take(500).collect::<String>();
                    sets.push("upgrade_status = ?");
                    sets.push("upgrade_detail = ?");
                    sets.push("upgrade_reported_at = ?");
                    values.push(status.into());
                    values.push(detail.into());
                    values.push(now().into());
                    upgrade_changed = true;
                }
            }
            values.push(s(d, "id").into());
            run(&app.pool, &format!("UPDATE nodes SET {} WHERE id = ?", sets.join(", ")), values).await?;
            if addrs_changed || wg_changed || vless_changed || upgrade_changed {
                bump(&app, s(d, "org_id")).await?;
            }
        } else {
            let mut sets = vec!["last_seen = ?"];
            let mut values: Vec<P> = vec![now().into()];
            if let Some(snapshot) = &health {
                sets.push("health = ?");
                sets.push("health_at = ?");
                values.push(snapshot.to_string().into());
                values.push(now().into());
            }
            values.push(s(d, "id").into());
            run(&app.pool, &format!("UPDATE terminals SET {} WHERE id = ?", sets.join(", ")), values).await?;
        }
        let org = first(&app.pool, "SELECT revision FROM organizations WHERE id = ?", p![s(d, "org_id")]).await?.unwrap();
        limits::credit_usage(&app, device.kind, d, &b).await?;
        let limit = limits::verdict_for(&app, device.kind, d).await?;
        ok(json!({ "ok": true, "revision": org["revision"], "limit": limit }))
    })
    .await
}

/// A self-reported health snapshot; unknown fields are dropped, wrong types rejected.
fn health_of(b: &Value) -> Res<Option<Value>> {
    let Some(health) = b.get("health") else { return Ok(None) };
    if health.is_null() {
        return Ok(None);
    }
    let fields = health.as_object().ok_or_else(|| bad("invalid_health"))?;
    let mut snapshot = serde_json::Map::new();
    for (key, value) in fields {
        match key.as_str() {
            "disk_encrypted" | "firewall" => {
                let flag = value.as_bool().ok_or_else(|| bad("invalid_health"))?;
                snapshot.insert(key.clone(), json!(flag));
            }
            "os_version" | "agent_version" => {
                let text = value.as_str().ok_or_else(|| bad("invalid_health"))?;
                snapshot.insert(key.clone(), json!(text.chars().take(64).collect::<String>()));
            }
            "uptime" => {
                let seconds = value.as_i64().filter(|n| (0..=1_000_000_000).contains(n)).ok_or_else(|| bad("invalid_health"))?;
                snapshot.insert(key.clone(), json!(seconds));
            }
            _ => {}
        }
    }
    Ok(Some(Value::Object(snapshot)))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_credentials_links_and_hosts_are_stable() {
        assert_eq!(vless_uuid("t-1"), "475ee381-dfe4-5669-aa6d-46d8e2c3f825");
        assert_eq!(vless_uuid("t-1"), vless_uuid("t-1"));
        assert_ne!(vless_uuid("t-1"), vless_uuid("t-2"));

        assert_eq!(host_of_public_addr("udp://203.0.113.5:11010").as_deref(), Some("203.0.113.5"));
        assert_eq!(host_of_public_addr("edge.example.com:11010").as_deref(), Some("edge.example.com"));
        assert_eq!(host_of_public_addr("tcp://[2001:db8::1]:11010").as_deref(), Some("2001:db8::1"));
        assert_eq!(host_of_public_addr("tcp://"), None);

        assert_eq!(uri_fragment("lab"), "lab");
        assert_eq!(uri_fragment("R&D lab"), "R%26D%20lab");
    }

    #[test]
    fn health_snapshots_keep_known_fields_and_drop_the_rest() {
        let snapshot = health_of(&json!({ "health": { "disk_encrypted": false, "firewall": true, "os_version": "Ubuntu 24.04", "uptime": 60, "vendor": "acme" } })).unwrap().unwrap();
        assert_eq!(snapshot, json!({ "disk_encrypted": false, "firewall": true, "os_version": "Ubuntu 24.04", "uptime": 60 }));
        assert_eq!(health_of(&json!({})).unwrap(), None);
        assert_eq!(health_of(&json!({ "health": null })).unwrap(), None);
        assert_eq!(health_of(&json!({ "health": {} })).unwrap(), Some(json!({})));
    }

    #[test]
    fn health_snapshots_reject_wrong_types() {
        for bad_health in [
            json!([]),
            json!({ "disk_encrypted": "yes" }),
            json!({ "firewall": 1 }),
            json!({ "os_version": 5 }),
            json!({ "agent_version": [] }),
            json!({ "uptime": -1 }),
            json!({ "uptime": 1.5 }),
        ] {
            assert!(health_of(&json!({ "health": bad_health })).is_err(), "{bad_health}");
        }
    }
}
