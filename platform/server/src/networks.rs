use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

use crate::{App, access::*, p, util::*};

fn view(n: &Value) -> Value {
    json!({
        "id": n["id"], "org_id": n["org_id"], "name": n["name"], "cidr": n["cidr"], "topology": n["topology"],
        "discovery": i(n, "discovery") != 0, "created_at": n["created_at"],
    })
}

pub async fn get_network(app: &App, org_id: &str, id: &str) -> Res<Value> {
    first(&app.pool, "SELECT * FROM networks WHERE id = ? AND org_id = ?", p![id, org_id]).await?.ok_or_else(|| not_found("network_not_found"))
}

const TOPOLOGIES: &[&str] = &["mesh", "hub_spoke", "custom"];

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(&app.pool, "SELECT * FROM networks WHERE org_id = ? ORDER BY name", p![s(&a.org, "id")]).await?;
    ok(json!({ "networks": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn create(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let b = body(&bytes);
    let name = str_req(&b, "name", 64)?;
    let cidr = str_req(&b, "cidr", 256)?;
    let topology = str_opt(&b, "topology", 32)?.unwrap_or_else(|| "mesh".into());
    if !TOPOLOGIES.contains(&topology.as_str()) {
        return Err(bad("invalid_topology"));
    }
    let org_id = s(&a.org, "id").to_string();
    let existing: Vec<String> = all(&app.pool, "SELECT cidr FROM networks WHERE org_id = ?", p![&org_id]).await?.iter().map(|n| s(n, "cidr").to_string()).collect();
    let overlaps = call_domain("ipam.overlaps", json!({ "cidr": cidr, "others": existing }))?;
    if overlaps.as_array().is_some_and(|a| !a.is_empty()) {
        let list: Vec<&str> = overlaps.as_array().unwrap().iter().filter_map(Value::as_str).collect();
        return Err(bad("cidr_overlap").msg(format!("overlaps {}", list.join(", "))));
    }
    if exists(&app.pool, "SELECT 1 FROM networks WHERE org_id = ? AND name = ?", p![&org_id, &name]).await? {
        return Err(conflict("name_taken"));
    }
    crate::billing::enforce_quota(&app, &org_id, "networks").await?;
    let id = uuid();
    batch(
        &app.pool,
        vec![
            (
                "INSERT INTO networks (id, org_id, name, cidr, topology, discovery, network_name, network_secret, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                p![&id, &org_id, &name, &cidr, &topology, flag(&b, "discovery")?.unwrap_or(1), format!("ft-{}", &id[..8]), random_token(18), now()],
            ),
            ("INSERT INTO acl_policies (network_id, updated_at) VALUES (?,?)", p![&id, now()]),
        ],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "network.create", "network", &id, json!({ "name": name, "cidr": cidr })).await?;
    let n = first(&app.pool, "SELECT * FROM networks WHERE id = ?", p![&id]).await?.unwrap();
    created(view(&n))
}

pub async fn get_one(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let n = get_network(&app, s(&a.org, "id"), &id).await?;
    let mut members = all(&app.pool, "SELECT n.id, n.name, 'node' AS kind, nn.ip FROM node_networks nn JOIN nodes n ON n.id = nn.node_id WHERE nn.network_id = ?", p![&id]).await?;
    members.extend(all(&app.pool, "SELECT t.id, t.name, 'terminal' AS kind, tn.ip FROM terminal_networks tn JOIN terminals t ON t.id = tn.terminal_id WHERE tn.network_id = ?", p![&id]).await?);
    let mut out = view(&n);
    out["members"] = json!(members);
    ok(out)
}

pub async fn update(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let mut sets: Vec<&str> = vec![];
    let mut values: Vec<P> = vec![];
    if let Some(name) = str_opt(&b, "name", 64)? {
        sets.push("name = ?");
        values.push(name.into());
    }
    if let Some(topology) = str_opt(&b, "topology", 32)? {
        if !TOPOLOGIES.contains(&topology.as_str()) {
            return Err(bad("invalid_topology"));
        }
        sets.push("topology = ?");
        values.push(topology.into());
    }
    if let Some(v) = flag(&b, "discovery")? {
        sets.push("discovery = ?");
        values.push(v.into());
    }
    if !sets.is_empty() {
        values.push(id.clone().into());
        run(&app.pool, &format!("UPDATE networks SET {} WHERE id = ?", sets.join(", ")), values).await?;
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), Some(s(&a.user, "id")), "network.update", "network", &id, b.clone()).await?;
    }
    let n = first(&app.pool, "SELECT * FROM networks WHERE id = ?", p![&id]).await?.unwrap();
    ok(view(&n))
}

pub async fn remove(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    run(&app.pool, "DELETE FROM networks WHERE id = ?", p![&id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "network.delete", "network", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ------------------------------------------------------------------- ACL

pub async fn get_acl(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    let acl = first(&app.pool, "SELECT * FROM acl_policies WHERE network_id = ?", p![&id]).await?.unwrap();
    ok(json!({ "default_action": acl["default_action"], "rules": json_col(&acl, "rules") }))
}

pub async fn put_acl(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let default_action = str_opt(&b, "default_action", 16)?.unwrap_or_else(|| "allow".into());
    if !["allow", "deny"].contains(&default_action.as_str()) {
        return Err(bad("invalid_action"));
    }
    if !b["rules"].is_array() {
        return Err(bad("invalid_request").msg("rules must be an array"));
    }
    // The domain crate validates the rule shape by dry-running an evaluation.
    call_domain("acl.evaluate", json!({ "default_action": default_action, "rules": b["rules"], "subject": {}, "target": { "ip": "0.0.0.0" }, "now": now() }))?;
    run(&app.pool, "UPDATE acl_policies SET default_action = ?, rules = ?, updated_at = ? WHERE network_id = ?", p![&default_action, b["rules"].to_string(), now(), &id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "acl.update", "network", &id, json!({})).await?;
    ok(json!({ "default_action": default_action, "rules": b["rules"] }))
}

pub async fn test_acl(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    let b = body(&bytes);
    let acl = first(&app.pool, "SELECT * FROM acl_policies WHERE network_id = ?", p![&id]).await?.unwrap();
    let subject = if b["subject"].is_object() { b["subject"].clone() } else { json!({}) };
    let target = if b["target"].is_object() { b["target"].clone() } else { json!({ "ip": "0.0.0.0" }) };
    let at = b["now"].as_i64().unwrap_or_else(now);
    ok(call_domain("acl.evaluate", json!({ "default_action": acl["default_action"], "rules": json_col(&acl, "rules"), "subject": subject, "target": target, "now": at }))?)
}

// ---------------------------------------------------------------- routes

pub async fn list_routes(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    crate::control::reconcile_gateways(&app, s(&a.org, "id")).await?;
    let rows = all(&app.pool, "SELECT r.*, a.via_node_id AS forwarding_node_id FROM routes r LEFT JOIN advertised_routes a ON a.id = r.id WHERE r.network_id = ? ORDER BY r.created_at", p![&id]).await?;
    let routes: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            r["approved"] = json!(i(&r, "approved") != 0);
            r["enabled"] = json!(i(&r, "enabled") != 0);
            r
        })
        .collect();
    ok(json!({ "routes": routes }))
}

/// Validates a 1:1 remap for a subnet route and returns its canonical range.
///
/// The core translates the real range onto the mapped one, so both must have
/// the same prefix length and the mapped range must not collide with the
/// virtual network, the real range or any other route's ranges.
async fn mapped_range(app: &App, network: &Value, network_id: &str, cidr: &str, mapped: &str) -> Res<String> {
    let real = call_domain("ipam.normalise", json!({ "cidr": cidr }))?;
    let translated = call_domain("ipam.normalise", json!({ "cidr": mapped }))
        .map_err(|_| bad("invalid_mapped_cidr").msg("the mapped range is not a valid CIDR"))?;
    if real["prefix"] != translated["prefix"] {
        return Err(bad("invalid_mapped_cidr").msg("the mapped range must have the same prefix length as the route"));
    }
    let canonical = translated["cidr"].as_str().unwrap_or(mapped).to_string();
    let mut used = vec![s(network, "cidr").to_string(), real["cidr"].as_str().unwrap_or(cidr).to_string()];
    for r in all(&app.pool, "SELECT cidr, mapped_cidr FROM routes WHERE network_id = ? AND (enabled = 1 OR mapped_cidr IS NOT NULL)", p![network_id]).await? {
        used.push(s(&r, "cidr").to_string());
        if let Some(existing) = r["mapped_cidr"].as_str() {
            used.push(existing.to_string());
        }
    }
    let clash = call_domain("ipam.overlaps", json!({ "cidr": canonical, "others": used }))?;
    if clash.as_array().is_some_and(|a| !a.is_empty()) {
        return Err(bad("mapped_cidr_overlaps").msg("the mapped range overlaps the network or another route"));
    }
    Ok(canonical)
}

async fn require_route_membership(app: &App, network_id: &str, node_id: &str) -> Res<()> {
    if !exists(&app.pool, "SELECT 1 FROM node_networks WHERE node_id = ? AND network_id = ?", p![node_id, network_id]).await? {
        return Err(bad("node_not_in_network").msg(node_id));
    }
    Ok(())
}

pub async fn create_route(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let network = get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let kind = str_opt(&b, "kind", 16)?.unwrap_or_else(|| "subnet".into());
    if !["subnet", "exit", "static"].contains(&kind.as_str()) {
        return Err(bad("invalid_kind"));
    }
    let cidr = if kind == "exit" { "0.0.0.0/0".to_string() } else { str_req(&b, "cidr", 256)? };
    let mapped = str_opt(&b, "mapped_cidr", 256)?.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
    if mapped.is_some() && kind != "subnet" {
        return Err(bad("invalid_mapped_cidr").msg("only subnet routes can be remapped"));
    }
    let via = str_req(&b, "via_node_id", 64)?;
    let backup = str_opt(&b, "backup_node_id", 64)?;
    if kind == "subnet" && backup.as_ref() == Some(&via) { return Err(bad("duplicate_gateway")); }
    for node_id in std::iter::once(&via).chain(backup.iter()) {
        if !exists(&app.pool, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", p![node_id, &org_id]).await? {
            return Err(bad("node_not_found").msg(node_id.clone()));
        }
        if matches!(kind.as_str(), "subnet" | "static") {
            require_route_membership(&app, &id, node_id).await?;
        }
    }
    if kind != "exit" {
        let clash = call_domain("ipam.overlaps", json!({ "cidr": cidr, "others": [network["cidr"]] }))?;
        if clash.as_array().is_some_and(|a| !a.is_empty()) {
            return Err(bad("route_overlaps_network").msg("route overlaps the virtual network range"));
        }
    }
    let mapped = match &mapped {
        Some(mapped) => Some(mapped_range(&app, &network, &id, &cidr, mapped).await?),
        None => None,
    };
    let route_id = uuid();
    run(
        &app.pool,
        "INSERT INTO routes (id, network_id, cidr, mapped_cidr, kind, via_node_id, backup_node_id, approved, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        p![&route_id, &id, &cidr, mapped.as_ref(), &kind, &via, backup, flag(&b, "approved")?.unwrap_or(0), now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "route.create", "route", &route_id, json!({ "cidr": cidr, "mapped_cidr": &mapped, "kind": kind })).await?;
    created(json!({ "id": route_id, "mapped_cidr": &mapped }))
}

pub async fn approve_route(State(app): State<App>, headers: HeaderMap, Path((org, id, rid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let route = first(&app.pool, "SELECT kind, via_node_id, backup_node_id FROM routes WHERE id = ? AND network_id = ?", p![&rid, &id])
        .await?.ok_or_else(|| not_found("not_found"))?;
    if matches!(s(&route, "kind"), "subnet" | "static") {
        for field in ["via_node_id", "backup_node_id"] {
            if let Some(node_id) = route[field].as_str() {
                require_route_membership(&app, &id, node_id).await?;
            }
        }
    }
    if run(&app.pool, "UPDATE routes SET approved = 1 WHERE id = ? AND network_id = ?", p![&rid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "route.approve", "route", &rid, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn set_route_enabled(State(app): State<App>, headers: HeaderMap, Path((org, id, rid)): Path<(String, String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id");
    get_network(&app, org_id, &id).await?;
    let enabled = body(&bytes)["enabled"].as_bool().ok_or_else(|| bad("invalid_request").msg("enabled"))?;
    if run(&app.pool, "UPDATE routes SET enabled = ? WHERE id = ? AND network_id = ?", p![i64::from(enabled), &rid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, org_id).await?;
    audit(&app, Some(org_id), Some(s(&a.user, "id")), "route.update", "route", &rid, json!({ "enabled": enabled })).await?;
    ok(json!({ "ok": true }))
}

// ---------------------------------------------------------- port forwards

fn port_field(b: &Value, key: &str) -> Res<i64> {
    b[key].as_i64().filter(|n| (1..=65535).contains(n)).ok_or_else(|| bad("invalid_request").msg(key))
}

/// The target must be reachable through the virtual network: inside its range or an approved route.
pub async fn ensure_reachable(app: &App, network: &Value, network_id: &str, target_ip: &str) -> Res<()> {
    let mut reachable = vec![s(network, "cidr").to_string()];
    for r in all(&app.pool, "SELECT cidr, mapped_cidr FROM routes WHERE network_id = ? AND approved = 1 AND enabled = 1 AND kind != 'exit'", p![network_id]).await? {
        reachable.push(s(&r, "cidr").to_string());
        if let Some(mapped) = r["mapped_cidr"].as_str() {
            reachable.push(mapped.to_string());
        }
    }
    let hits = call_domain("ipam.overlaps", json!({ "cidr": format!("{target_ip}/32"), "others": reachable }))?;
    if hits.as_array().is_none_or(|a| a.is_empty()) {
        return Err(bad("target_unreachable").msg("target is outside the virtual network and its approved routes"));
    }
    Ok(())
}

pub async fn list_forwards(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    let rows = all(&app.pool, "SELECT * FROM port_forwards WHERE network_id = ? ORDER BY created_at", p![&id]).await?;
    let forwards: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            r["enabled"] = json!(i(&r, "enabled") != 0);
            r
        })
        .collect();
    ok(json!({ "forwards": forwards }))
}

pub async fn create_forward(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let network = get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let proto = str_opt(&b, "proto", 8)?.unwrap_or_else(|| "tcp".into());
    if !["tcp", "udp"].contains(&proto.as_str()) {
        return Err(bad("invalid_proto"));
    }
    let node_id = str_req(&b, "node_id", 64)?;
    let public_port = port_field(&b, "public_port")?;
    let target_port = port_field(&b, "target_port")?;
    let target_ip = str_req(&b, "target_ip", 64)?;
    let label = str_opt(&b, "label", 120)?.unwrap_or_default();
    if !exists(&app.pool, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", p![&node_id, &id, &org_id]).await? {
        return Err(bad("node_not_in_network"));
    }
    ensure_reachable(&app, &network, &id, &target_ip).await?;
    if exists(&app.pool, "SELECT 1 FROM port_forwards WHERE node_id = ? AND proto = ? AND public_port = ?", p![&node_id, &proto, public_port]).await? {
        return Err(conflict("port_in_use"));
    }
    let forward_id = uuid();
    run(
        &app.pool,
        "INSERT INTO port_forwards (id, network_id, node_id, proto, public_port, target_ip, target_port, label, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        p![&forward_id, &id, &node_id, &proto, public_port, &target_ip, target_port, &label, now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "forward.create", "port_forward", &forward_id, json!({ "proto": proto, "public_port": public_port })).await?;
    created(json!({ "id": forward_id }))
}

pub async fn delete_forward(State(app): State<App>, headers: HeaderMap, Path((org, id, fid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM port_forwards WHERE id = ? AND network_id = ?", p![&fid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "forward.delete", "port_forward", &fid, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn delete_route(State(app): State<App>, headers: HeaderMap, Path((org, id, rid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM routes WHERE id = ? AND network_id = ?", p![&rid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "route.delete", "route", &rid, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ------------------------------------------------------------------- DNS

const DNS_TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "SRV", "MX"];

fn valid_dns_name(name: &str) -> bool {
    if name == "@" {
        return true;
    }
    let bytes = name.as_bytes();
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'*';
    let inner = |c: u8| edge(c) || c == b'.' || c == b'-';
    !bytes.is_empty() && edge(bytes[0]) && edge(bytes[bytes.len() - 1]) && bytes.iter().all(|c| inner(*c))
}

pub async fn list_dns(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    ok(json!({ "records": all(&app.pool, "SELECT id, name, type, value, ttl FROM dns_records WHERE network_id = ? ORDER BY name, type", p![&id]).await? }))
}

pub async fn create_dns(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let name = str_req(&b, "name", 253)?.to_lowercase();
    let kind = str_req(&b, "type", 16)?.to_uppercase();
    let value = str_req(&b, "value", 512)?;
    if !DNS_TYPES.contains(&kind.as_str()) {
        return Err(bad("invalid_dns_type"));
    }
    if !valid_dns_name(&name) {
        return Err(bad("invalid_dns_name"));
    }
    if kind == "A" {
        call_domain("ipam.overlaps", json!({ "cidr": format!("{value}/32"), "others": [] }))?;
    }
    let ttl = if b["ttl"].is_null() { 60 } else { b["ttl"].as_i64().filter(|n| (1..=86400).contains(n)).ok_or_else(|| bad("invalid_ttl"))? };
    if exists(&app.pool, "SELECT 1 FROM dns_records WHERE network_id = ? AND name = ? AND type = ? AND value = ?", p![&id, &name, &kind, &value]).await? {
        return Err(conflict("record_exists"));
    }
    let record_id = uuid();
    run(&app.pool, "INSERT INTO dns_records (id, network_id, name, type, value, ttl) VALUES (?,?,?,?,?,?)", p![&record_id, &id, &name, &kind, &value, ttl]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "dns.create", "dns", &record_id, json!({ "name": name, "type": kind, "value": value })).await?;
    created(json!({ "id": record_id }))
}

pub async fn delete_dns(State(app): State<App>, headers: HeaderMap, Path((org, id, rid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM dns_records WHERE id = ? AND network_id = ?", p![&rid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "dns.delete", "dns", &rid, json!({})).await?;
    ok(json!({ "ok": true }))
}
