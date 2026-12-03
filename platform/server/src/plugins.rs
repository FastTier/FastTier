//! Plugins: small actions a node runs on the platform's behalf. The first kind,
//! `wol`, wakes a machine on the node's LAN with a magic packet.
//!
//! The console queues a job; the node receives it in its network map and posts
//! the outcome to `/control/v2/jobs/{id}`.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

use crate::{App, access::*, control::device_auth, networks::get_network, p, util::*};

const KINDS: &[&str] = &["wol"];
const ACTIONS: &[&str] = &["wake"];

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"], "network_id": row["network_id"], "node_id": row["node_id"], "kind": row["kind"],
        "name": row["name"], "config": json_col(row, "config"), "enabled": i(row, "enabled") != 0,
        "created_at": row["created_at"],
    })
}

/// A MAC address as twelve hex digits, whatever the separators.
pub fn mac(text: &str) -> Option<String> {
    let digits: String = text.chars().filter(|c| *c != ':' && *c != '-' && *c != '.').collect();
    (digits.len() == 12 && digits.chars().all(|c| c.is_ascii_hexdigit())).then(|| digits.to_ascii_lowercase())
}

fn config_of(kind: &str, b: &Value) -> Res<Value> {
    if kind != "wol" {
        return Err(bad("invalid_kind"));
    }
    let mac = mac(str_req(b, "mac", 64)?.as_str()).ok_or_else(|| bad("invalid_mac"))?;
    let broadcast = str_opt(b, "broadcast", 64)?.unwrap_or_else(|| "255.255.255.255".into());
    if broadcast.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(bad("invalid_request").msg("broadcast must be an IPv4 address"));
    }
    let port = b["port"].as_i64().unwrap_or(9);
    if !(1..=65535).contains(&port) {
        return Err(bad("invalid_request").msg("port"));
    }
    Ok(json!({ "mac": mac, "broadcast": broadcast, "port": port }))
}

pub async fn list_plugins(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    let rows = all(&app.pool, "SELECT * FROM plugins WHERE network_id = ? ORDER BY created_at", p![&id]).await?;
    ok(json!({ "plugins": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn create_plugin(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let kind = str_req(&b, "kind", 32)?;
    if !KINDS.contains(&kind.as_str()) {
        return Err(bad("invalid_kind"));
    }
    let name = str_req(&b, "name", 120)?;
    let node_id = str_req(&b, "node_id", 64)?;
    if !exists(&app.pool, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", p![&node_id, &id, &org_id]).await? {
        return Err(bad("node_not_in_network"));
    }
    let config = config_of(&kind, &b["config"])?;
    if exists(&app.pool, "SELECT 1 FROM plugins WHERE network_id = ? AND name = ?", p![&id, &name]).await? {
        return Err(conflict("name_in_use"));
    }
    let plugin_id = uuid();
    run(
        &app.pool,
        "INSERT INTO plugins (id, org_id, network_id, node_id, kind, name, config, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![&plugin_id, &org_id, &id, &node_id, &kind, &name, config.to_string(), now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "plugin.create", "plugin", &plugin_id, json!({ "kind": kind, "name": name })).await?;
    created(json!({ "id": plugin_id }))
}

pub async fn patch_plugin(State(app): State<App>, headers: HeaderMap, Path((org, id, pid)): Path<(String, String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let row = first(&app.pool, "SELECT * FROM plugins WHERE id = ? AND network_id = ?", p![&pid, &id]).await?.ok_or_else(|| not_found("not_found"))?;
    let b = body(&bytes);
    let name = str_opt(&b, "name", 120)?.unwrap_or_else(|| s(&row, "name").to_string());
    let enabled = flag(&b, "enabled")?.unwrap_or_else(|| i(&row, "enabled"));
    run(&app.pool, "UPDATE plugins SET name = ?, enabled = ? WHERE id = ?", p![&name, enabled, &pid]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "plugin.update", "plugin", &pid, json!({ "name": name, "enabled": enabled != 0 })).await?;
    ok(json!({ "ok": true }))
}

pub async fn delete_plugin(State(app): State<App>, headers: HeaderMap, Path((org, id, pid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM plugins WHERE id = ? AND network_id = ?", p![&pid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    run(&app.pool, "DELETE FROM plugin_jobs WHERE plugin_id = ? AND status = 'pending'", p![&pid]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "plugin.delete", "plugin", &pid, json!({})).await?;
    ok(json!({ "ok": true }))
}

/// Queues an action for the node that hosts the plugin.
pub async fn run_plugin(State(app): State<App>, headers: HeaderMap, Path((org, id, pid)): Path<(String, String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let row = first(&app.pool, "SELECT * FROM plugins WHERE id = ? AND network_id = ?", p![&pid, &id]).await?.ok_or_else(|| not_found("not_found"))?;
    if i(&row, "enabled") == 0 {
        return Err(bad("plugin_disabled"));
    }
    let b = body(&bytes);
    let action = str_opt(&b, "action", 32)?.unwrap_or_else(|| if s(&row, "kind") == "wol" { "wake".into() } else { "run".into() });
    if !ACTIONS.contains(&action.as_str()) {
        return Err(bad("invalid_action"));
    }
    let job_id = uuid();
    run(
        &app.pool,
        "INSERT INTO plugin_jobs (id, org_id, plugin_id, action, status, created_at) VALUES (?,?,?,?,'pending',?)",
        p![&job_id, &org_id, &pid, &action, now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "plugin.run", "plugin", &pid, json!({ "action": action, "job": job_id })).await?;
    ok(json!({ "id": job_id, "status": "pending" }))
}

/// The node reports the outcome of a job.
pub async fn finish_job(State(app): State<App>, headers: HeaderMap, Path(jid): Path<String>, bytes: Bytes) -> Out {
    let device = device_auth(&app, &headers).await?;
    let b = body(&bytes);
    let status = str_req(&b, "status", 16)?;
    if !["done", "failed"].contains(&status.as_str()) {
        return Err(bad("invalid_status"));
    }
    let detail = str_opt(&b, "detail", 500)?.unwrap_or_default();
    let row = first(
        &app.pool,
        "SELECT j.id, p.node_id FROM plugin_jobs j JOIN plugins p ON p.id = j.plugin_id WHERE j.id = ?",
        p![&jid],
    )
    .await?
    .ok_or_else(|| not_found("job_not_found"))?;
    if s(&row, "node_id") != s(&device.row, "id") {
        return Err(forbidden("not_job_owner"));
    }
    if run(&app.pool, "UPDATE plugin_jobs SET status = ?, detail = ?, finished_at = ? WHERE id = ? AND status = 'pending'", p![&status, &detail, now(), &jid]).await? == 0 {
        return Err(conflict("job_finished"));
    }
    ok(json!({ "ok": true }))
}
