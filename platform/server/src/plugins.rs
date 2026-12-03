//! Plugins: small actions a node runs on the platform's behalf. `wol` wakes a
//! machine on the node's LAN, `printer` shares a LAN printer with DNS-SD
//! records, and `desktop` opens an RDP or VNC session.
//!
//! The console queues a job; the node receives it in its network map and posts
//! the outcome to `/control/v2/jobs/{id}`.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use fasttier_platform_domain::plugins::{KINDS, action_allowed, default_action};
use serde_json::{Value, json};

use crate::{App, access::*, control::device_auth, idempotency, networks::get_network, p, util::*};

fn view(row: &Value) -> Value {
    let config = json_col(row, "config");
    let (mut dns_sd, mut desktop) = (Value::Null, Value::Null);
    match s(row, "kind") {
        "printer" => {
            if let Some(name) = config["display_name"].as_str() {
                let request = json!({
                    "name": name, "protocol": config["protocol"], "host": config["host"], "port": config["port"],
                });
                dns_sd = call_domain("plugins.dns_sd", request).unwrap_or(Value::Null);
            }
        }
        "desktop" => {
            let request = json!({ "protocol": config["protocol"], "host": config["host"], "port": config["port"] });
            desktop = call_domain("plugins.desktop", request).unwrap_or(Value::Null);
        }
        _ => {}
    }
    json!({
        "id": row["id"], "network_id": row["network_id"], "node_id": row["node_id"], "kind": row["kind"],
        "name": row["name"], "config": config, "enabled": i(row, "enabled") != 0,
        "created_at": row["created_at"], "dns_sd": dns_sd, "desktop": desktop,
    })
}

/// Validates and normalises the config through the shared domain rules.
fn config_of(kind: &str, name: &str, config: &Value) -> Res<Value> {
    let request = json!({ "kind": kind, "name": name, "config": config });
    let out: Value = serde_json::from_str(&fasttier_platform_domain::dispatch("plugins.config", &request.to_string()))
        .map_err(|_| bad("invalid_request"))?;
    match out.get("error").and_then(Value::as_str) {
        None => Ok(out["ok"].clone()),
        Some(error) => {
            let (code, message) = error.split_once(": ").unwrap_or((error, error));
            Err(bad(code).msg(message))
        }
    }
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
    let config = config_of(&kind, &name, &b["config"])?;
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
    let kind = s(&row, "kind");
    let action = str_opt(&b, "action", 32)?.unwrap_or_else(|| default_action(kind).unwrap_or("run").to_string());
    if !action_allowed(kind, &action) {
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
    crate::webhooks::emit(&app, &org_id, "plugin.run", json!({ "plugin": pid, "action": action, "job": job_id }));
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
    idempotency::once(&app, &device, &headers, || async {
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
    })
    .await
}
