use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

use crate::{App, access::*, control::join_device, networks::get_network, p, util::*};

/// Longest lifetime a join key may give a temporary device: thirty days.
pub const MAX_DEVICE_TTL: i64 = 30 * 86_400;

/// Removes devices whose temporary lifetime ran out, releasing their addresses.
/// Returns the number of nodes and terminals removed.
pub(crate) async fn sweep_expired(app: &App) -> Res<(u64, u64)> {
    let at = now();
    let mut expired = (0, 0);
    for (index, (table, kind)) in [("nodes", "node"), ("terminals", "terminal")].into_iter().enumerate() {
        let rows = all(&app.pool, &format!("SELECT id, org_id FROM {table} WHERE expires_at IS NOT NULL AND expires_at <= ?"), p![at]).await?;
        let mut orgs: Vec<String> = vec![];
        for row in &rows {
            let org_id = s(row, "org_id").to_string();
            audit(app, Some(&org_id), None, "device.expire", kind, s(row, "id"), json!({ "reason": "temporary" })).await?;
            if !orgs.contains(&org_id) {
                orgs.push(org_id);
            }
        }
        let removed = run(&app.pool, &format!("DELETE FROM {table} WHERE expires_at IS NOT NULL AND expires_at <= ?"), p![at]).await?;
        for org_id in orgs {
            bump(app, &org_id).await?;
        }
        if index == 0 {
            expired.0 = removed;
        } else {
            expired.1 = removed;
        }
    }
    Ok(expired)
}

/// `null` or `0` clears a device lifetime; a positive number of seconds sets it.
fn expiry(value: &Value) -> Res<P> {
    match value {
        Value::Null => Ok(P::N),
        v => match v.as_i64() {
            Some(0) => Ok(P::N),
            Some(secs) if (1..=MAX_DEVICE_TTL).contains(&secs) => Ok(P::I(now() + secs)),
            _ => Err(bad("invalid_request").msg("expires_in")),
        },
    }
}

pub async fn list_keys(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let rows = all(
        &app.pool,
        "SELECT id, label, network_ids, tags, max_uses, used_count, expires_at, device_ttl, created_at FROM join_keys WHERE org_id = ? ORDER BY created_at DESC",
        p![s(&a.org, "id")],
    )
    .await?;
    let keys: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            r["network_ids"] = json_col(&r, "network_ids");
            r["tags"] = json_col(&r, "tags");
            r
        })
        .collect();
    ok(json!({ "keys": keys }))
}

pub async fn create_key(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let b = body(&bytes);
    let network_ids: Vec<String> = b["network_ids"].as_array().map(|a| a.iter().map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string)).collect()).unwrap_or_default();
    for id in &network_ids {
        get_network(&app, &org_id, id).await?;
    }
    let tags: Vec<String> = b["tags"].as_array().map(|a| a.iter().map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string)).collect()).unwrap_or_default();
    let max_uses = if b["max_uses"].is_null() { P::N } else { P::I(b["max_uses"].as_i64().filter(|n| *n >= 1).ok_or_else(|| bad("invalid_request").msg("max_uses"))?) };
    let expires_at = match b["expires_in"].as_i64().filter(|n| *n != 0) {
        Some(secs) => P::I(now() + secs),
        None => P::N,
    };
    let device_ttl = match b["device_ttl"].as_i64().filter(|n| *n != 0) {
        Some(secs) if (1..=MAX_DEVICE_TTL).contains(&secs) => P::I(secs),
        Some(_) => return Err(bad("invalid_request").msg("device_ttl")),
        None => P::N,
    };
    let key = format!("ftk_{}", random_token(24));
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO join_keys (id, org_id, key_hash, label, network_ids, tags, max_uses, expires_at, device_ttl, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        vec![
            id.clone().into(), org_id.clone().into(), sha256_hex(&key).into(), str_opt(&b, "label", 256)?.unwrap_or_default().into(),
            json!(network_ids).to_string().into(), json!(tags).to_string().into(), max_uses, expires_at, device_ttl, s(&a.user, "id").into(), now().into(),
        ],
    )
    .await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "joinkey.create", "join_key", &id, json!({})).await?;
    created(json!({ "id": id, "key": key }))
}

pub async fn delete_key(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    if run(&app.pool, "DELETE FROM join_keys WHERE id = ? AND org_id = ?", p![&id, s(&a.org, "id")]).await? == 0 {
        return Err(not_found("not_found"));
    }
    audit(&app, Some(s(&a.org, "id")), Some(s(&a.user, "id")), "joinkey.delete", "join_key", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ----------------------------------------------------------------- nodes

pub fn node_view(n: &Value) -> Value {
    let online = n["last_seen"].as_i64().is_some_and(|t| t > now() - ONLINE_WINDOW);
    let health = health_view(n);
    json!({
        "id": n["id"], "org_id": n["org_id"], "owner_user_id": n["owner_user_id"], "name": n["name"], "status": n["status"],
        "local_ssh": i(n,"local_ssh_allowed") == 1, "local_ssh_allowed": i(n,"local_ssh_allowed") == 1, "local_ssh_ready": i(n,"local_ssh_ready") == 1,
        "online": online, "last_seen": n["last_seen"], "os": n["os"], "version": n["version"],
        "alerted": !n["alert_at"].is_null(),
        "public_addrs": json_col(n, "public_addrs"), "tags": json_col(n, "tags"),
        "allow_relay": i(n, "allow_relay") != 0, "allow_terminal": i(n, "allow_terminal") != 0,
        "max_terminals": n["max_terminals"], "load": n["load"], "wg_port": n["wg_port"], "vless_port": n["vless_port"],
        "key_expires_at": n["key_expires_at"], "expires_at": n["expires_at"],
        "health": health, "health_at": n["health_at"], "warnings": health_warnings(&health),
        "upgrade": upgrade_view(n),
    })
}

/// The queued upgrade, or `null` when this node has none.
fn upgrade_view(n: &Value) -> Value {
    match n["upgrade_version"].as_str() {
        Some(version) => json!({
            "version": version,
            "url": n["upgrade_url"],
            "sha256": n["upgrade_sha256"],
            "status": n["upgrade_status"],
            "detail": n["upgrade_detail"],
            "requested_at": n["upgrade_requested_at"],
            "reported_at": n["upgrade_reported_at"],
        }),
        None => Value::Null,
    }
}

fn health_view(row: &Value) -> Value {
    match row["health"].as_str() {
        Some(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        None => Value::Null,
    }
}

/// Only signals the device explicitly reported as bad; silence is not a warning.
fn health_warnings(health: &Value) -> Vec<&'static str> {
    let mut out = vec![];
    if health["disk_encrypted"].as_bool() == Some(false) {
        out.push("disk_not_encrypted");
    }
    if health["firewall"].as_bool() == Some(false) {
        out.push("firewall_off");
    }
    out
}

async fn get_node(app: &App, org_id: &str, id: &str) -> Res<Value> {
    first(&app.pool, "SELECT * FROM nodes WHERE id = ? AND org_id = ?", p![id, org_id]).await?.ok_or_else(|| not_found("node_not_found"))
}

pub async fn list_nodes(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    sweep_expired(&app).await?;
    let rows = all(&app.pool, "SELECT nodes.*, EXISTS (SELECT 1 FROM member_local_ssh_grants g WHERE g.org_id=nodes.org_id AND g.device_id=nodes.id AND g.user_id=?) AS local_ssh_allowed FROM nodes WHERE org_id = ? AND (? OR owner_user_id = ? OR id IN (SELECT device_id FROM member_device_reads WHERE org_id=? AND user_id=?)) ORDER BY created_at", p![s(&a.user,"id"), &org, NETWORK.contains(&a.role.as_str()) as i64, s(&a.user,"id"), &org, s(&a.user,"id")]).await?;
    ok(json!({ "nodes": rows.iter().map(node_view).collect::<Vec<_>>() }))
}

pub async fn patch_node(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_node(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let mut sets: Vec<&str> = vec![];
    let mut values: Vec<P> = vec![];
    if let Some(name) = str_opt(&b, "name", 100)? {
        sets.push("name = ?");
        values.push(name.into());
    }
    if let Some(status) = str_opt(&b, "status", 16)? {
        if !["active", "disabled"].contains(&status.as_str()) {
            return Err(bad("invalid_status"));
        }
        sets.push("status = ?");
        values.push(status.into());
    }
    for (key, sql) in [("allow_relay", "allow_relay = ?"), ("allow_terminal", "allow_terminal = ?")] {
        if let Some(v) = flag(&b, key)? {
            sets.push(sql);
            values.push(v.into());
        }
    }
    if !b["max_terminals"].is_null() || b.get("max_terminals").is_some() {
        match &b["max_terminals"] {
            Value::Null => values.push(P::N),
            v => values.push(P::I(v.as_i64().filter(|n| *n >= 0).ok_or_else(|| bad("invalid_request").msg("max_terminals"))?)),
        }
        sets.push("max_terminals = ?");
    }
    if b.get("wg_port").is_some() {
        let port = b["wg_port"].as_i64().filter(|n| (1..=65535).contains(n)).ok_or_else(|| bad("invalid_request").msg("wg_port"))?;
        sets.push("wg_port = ?");
        values.push(P::I(port));
    }
    if let Some(value) = b.get("vless_port") {
        // null turns the VLESS portal off for this node.
        let port = match value {
            Value::Null => P::N,
            v => P::I(v.as_i64().filter(|n| (1..=65535).contains(n)).ok_or_else(|| bad("invalid_request").msg("vless_port"))?),
        };
        sets.push("vless_port = ?");
        values.push(port);
    }
    if let Some(tags) = b["tags"].as_array() {
        let tags: Vec<String> = tags.iter().map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string)).collect();
        sets.push("tags = ?");
        values.push(json!(tags).to_string().into());
    }
    if b.get("expires_in").is_some() {
        values.push(expiry(&b["expires_in"])?);
        sets.push("expires_at = ?");
    }
    if !sets.is_empty() {
        values.push(id.clone().into());
        run(&app.pool, &format!("UPDATE nodes SET {} WHERE id = ?", sets.join(", ")), values).await?;
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.update", "node", &id, b.clone()).await?;
    }
    let n = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&id]).await?.unwrap();
    ok(node_view(&n))
}

/// Queues a binary for one node. The node downloads and verifies it; the
/// platform never sees the build, only the checksum it must match.
pub async fn request_upgrade(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_node(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let version = str_req(&b, "version", 64)?;
    if version.chars().any(char::is_whitespace) {
        return Err(bad("invalid_version"));
    }
    let url = str_req(&b, "url", 2048)?;
    let parsed = url::Url::parse(&url).map_err(|_| bad("invalid_download_url"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(bad("invalid_download_url"));
    }
    let sha256 = str_req(&b, "sha256", 64)?;
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad("invalid_sha256"));
    }
    run(
        &app.pool,
        "UPDATE nodes SET upgrade_version = ?, upgrade_url = ?, upgrade_sha256 = ?, upgrade_status = 'pending', upgrade_detail = NULL, upgrade_requested_at = ?, upgrade_reported_at = NULL WHERE id = ?",
        p![&version, &url, sha256.to_ascii_lowercase(), now(), &id],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.upgrade", "node", &id, json!({ "version": version, "url": url })).await?;
    let n = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&id]).await?.unwrap();
    ok(node_view(&n))
}

pub async fn cancel_upgrade(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let n = get_node(&app, &org_id, &id).await?;
    if n["upgrade_version"].is_null() {
        return Err(not_found("upgrade_not_found"));
    }
    run(
        &app.pool,
        "UPDATE nodes SET upgrade_version = NULL, upgrade_url = NULL, upgrade_sha256 = NULL, upgrade_status = NULL, upgrade_detail = NULL, upgrade_requested_at = NULL, upgrade_reported_at = NULL WHERE id = ?",
        p![&id],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.upgrade.cancel", "node", &id, json!({ "version": n["upgrade_version"] })).await?;
    let n = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&id]).await?.unwrap();
    ok(node_view(&n))
}

pub async fn delete_node(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_node(&app, &org_id, &id).await?;
    run(&app.pool, "DELETE FROM nodes WHERE id = ?", p![&id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.delete", "node", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn approve_node(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let node = get_node(&app, &org_id, &id).await?;
    if s(&node, "status") != "pending" {
        return Err(bad("not_pending"));
    }
    let b = body(&bytes);
    let owner = str_opt(&b, "owner_user_id", 64)?;
    if let Some(owner) = &owner {
        if !exists(&app.pool, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, owner]).await? {
            return Err(bad("owner_not_member"));
        }
    }
    let mut networks = Vec::new();
    if let Some(ids) = b["network_ids"].as_array() {
        for network_id in ids {
            networks.push(get_network(&app, &org_id, network_id.as_str().unwrap_or("")).await?);
        }
    }
    for network in &networks {
        join_device(&app, "node", &id, network, None).await?;
    }
    run(&app.pool, "UPDATE nodes SET status = 'active', owner_user_id = ? WHERE id = ?", p![owner.clone(), &id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.approve", "node", &id, json!({ "owner": owner })).await?;
    crate::webhooks::emit(&app, &org_id, "node.enrolled", json!({ "device_id": &id, "name": s(&node, "name"), "status": "active", "approved": true }));
    let n = first(&app.pool, "SELECT * FROM nodes WHERE id = ?", p![&id]).await?.unwrap();
    ok(node_view(&n))
}

pub async fn join_node(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_node(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let network = get_network(&app, &org_id, &str_req(&b, "network_id", 64)?).await?;
    let ip = join_device(&app, "node", &id, &network, str_opt(&b, "ip", 64)?).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.join", "node", &id, json!({ "network": network["id"], "ip": ip })).await?;
    created(json!({ "ip": ip }))
}

pub async fn leave_node(State(app): State<App>, headers: HeaderMap, Path((org, id, network)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_node(&app, &org_id, &id).await?;
    run(&app.pool, "DELETE FROM node_networks WHERE node_id = ? AND network_id = ?", p![&id, &network]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node.leave", "node", &id, json!({ "network": network })).await?;
    ok(json!({ "ok": true }))
}

// ------------------------------------------------------------- terminals

fn terminal_view(t: &Value) -> Value {
    let health = health_view(t);
    json!({
        "id": t["id"], "user_id": t["user_id"], "org_id": t["org_id"], "name": t["name"], "protocol": t["protocol"],
        "node_id": t["node_id"], "status": t["status"], "last_seen": t["last_seen"],
        "alerted": !t["alert_at"].is_null(),
        "key_expires_at": t["key_expires_at"], "expires_at": t["expires_at"],
        "health": health, "health_at": t["health_at"], "warnings": health_warnings(&health),
    })
}

pub async fn list_terminals(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    sweep_expired(&app).await?;
    let rows = if NETWORK.contains(&a.role.as_str()) {
        all(&app.pool, "SELECT * FROM terminals WHERE org_id = ? ORDER BY created_at", p![&org_id]).await?
    } else {
        all(&app.pool, "SELECT * FROM terminals WHERE org_id = ? AND user_id = ? ORDER BY created_at", p![&org_id, s(&a.user, "id")]).await?
    };
    ok(json!({ "terminals": rows.iter().map(terminal_view).collect::<Vec<_>>() }))
}

async fn terminal_for(app: &App, a: &Access, id: &str) -> Res<Value> {
    let t = first(&app.pool, "SELECT * FROM terminals WHERE id = ? AND org_id = ?", p![id, s(&a.org, "id")]).await?.ok_or_else(|| not_found("terminal_not_found"))?;
    if !NETWORK.contains(&a.role.as_str()) && s(&t, "user_id") != s(&a.user, "id") {
        return Err(forbidden("forbidden"));
    }
    Ok(t)
}

pub async fn patch_terminal(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    terminal_for(&app, &a, &id).await?;
    let manager = NETWORK.contains(&a.role.as_str());
    let b = body(&bytes);
    let mut sets: Vec<&str> = vec![];
    let mut values: Vec<P> = vec![];
    if let Some(name) = str_opt(&b, "name", 100)? {
        sets.push("name = ?");
        values.push(name.into());
    }
    if let Some(status) = str_opt(&b, "status", 16)? {
        if !["active", "disabled"].contains(&status.as_str()) {
            return Err(bad("invalid_status"));
        }
        if !manager {
            return Err(forbidden("forbidden"));
        }
        sets.push("status = ?");
        values.push(status.into());
    }
    if b.get("node_id").is_some() {
        if !manager {
            return Err(forbidden("forbidden"));
        }
        match &b["node_id"] {
            Value::Null => values.push(P::N),
            v => {
                let node_id = v.as_str().unwrap_or("").to_string();
                get_node(&app, &org_id, &node_id).await?;
                values.push(node_id.into());
            }
        }
        sets.push("node_id = ?");
    }
    if b.get("expires_in").is_some() {
        if !manager {
            return Err(forbidden("forbidden"));
        }
        values.push(expiry(&b["expires_in"])?);
        sets.push("expires_at = ?");
    }
    if !sets.is_empty() {
        values.push(id.clone().into());
        run(&app.pool, &format!("UPDATE terminals SET {} WHERE id = ?", sets.join(", ")), values).await?;
        bump(&app, &org_id).await?;
        audit(&app, Some(&org_id), Some(s(&a.user, "id")), "terminal.update", "terminal", &id, b.clone()).await?;
    }
    let t = first(&app.pool, "SELECT * FROM terminals WHERE id = ?", p![&id]).await?.unwrap();
    ok(terminal_view(&t))
}

pub async fn delete_terminal(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    terminal_for(&app, &a, &id).await?;
    run(&app.pool, "DELETE FROM terminals WHERE id = ?", p![&id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "terminal.delete", "terminal", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ------------------------------------------------------------- key rotation

/// `expires_in` (seconds) wins; otherwise the organisation's lifetime applies.
fn requested_expiry(a: &Access, b: &Value) -> Res<Option<i64>> {
    if b["expires_in"].is_null() {
        let days = i(&a.org, "device_key_days");
        return Ok((days > 0).then(|| now() + days * 86_400));
    }
    let seconds = b["expires_in"].as_i64().filter(|n| (1..=31_536_000).contains(n)).ok_or_else(|| bad("invalid_request").msg("expires_in"))?;
    Ok(Some(now() + seconds))
}

async fn reissue(app: &App, a: &Access, kind: &str, id: &str, expires_at: Option<i64>) -> Res<String> {
    let token = format!("ftd_{}", random_token(32));
    let table = if kind == "node" { "nodes" } else { "terminals" };
    run(&app.pool, &format!("UPDATE {table} SET token_hash = ?, key_expires_at = ? WHERE id = ?"), p![sha256_hex(&token), expires_at, id]).await?;
    bump(app, s(&a.org, "id")).await?;
    audit(app, Some(s(&a.org, "id")), Some(s(&a.user, "id")), "device.rotate", kind, id, json!({ "expires_at": expires_at })).await?;
    Ok(token)
}

pub async fn rotate_node(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let node = get_node(&app, s(&a.org, "id"), &id).await?;
    if !NETWORK.contains(&a.role.as_str()) && node["owner_user_id"].as_str() != Some(s(&a.user, "id")) {
        return Err(forbidden("forbidden"));
    }
    let expires_at = requested_expiry(&a, &body(&bytes))?;
    let token = reissue(&app, &a, "node", &id, expires_at).await?;
    ok(json!({ "device_token": token, "key_expires_at": expires_at }))
}

pub async fn rotate_terminal(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    terminal_for(&app, &a, &id).await?;
    let expires_at = requested_expiry(&a, &body(&bytes))?;
    let token = reissue(&app, &a, "terminal", &id, expires_at).await?;
    ok(json!({ "device_token": token, "key_expires_at": expires_at }))
}
