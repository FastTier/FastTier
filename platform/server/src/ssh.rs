//! Browser SSH: a manager opens a session on a node, the node records every
//! chunk, and the console replays it. The node's agent runs the actual ssh
//! client; this module only stores and relays the byte stream.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use crate::{
    App,
    access::{NETWORK, audit, bump, ctx, org_access},
    control::{device_auth, is_online},
    p,
    util::*,
};

/// Largest single chunk a side may append (before base64 encoding).
const MAX_CHUNK: usize = 16 * 1024;
/// Largest recording per direction; older sessions must be deleted first.
const MAX_SESSION_BYTES: i64 = 4 * 1024 * 1024;
/// Chunks returned per poll so a long recording cannot dwarf one response.
const READ_LIMIT: i64 = 200;

fn session_view(row: &Value) -> Value {
    let user = ["user_display_name", "user_email", "user_username"]
        .iter()
        .find_map(|key| row[*key].as_str().filter(|text| !text.is_empty()))
        .map(str::to_string);
    json!({
        "id": row["id"], "org_id": row["org_id"], "device_id": row["device_id"],
        "device_name": row["device_name"],
        "user_id": row["user_id"], "user": user,
        "mode": row["mode"], "target": row["target"], "title": row["title"], "status": row["status"],
        "exit_code": row["exit_code"],
        "output_bytes": row["output_bytes"], "input_bytes": row["input_bytes"],
        "created_at": row["created_at"], "opened_at": row["opened_at"], "closed_at": row["closed_at"],
    })
}

async fn find_session(app: &App, org_id: &str, id: &str) -> Res<Value> {
    first(
        &app.pool,
        "SELECT x.*, n.name AS device_name, u.display_name AS user_display_name, u.email AS user_email, u.username AS user_username \
         FROM ssh_sessions x LEFT JOIN nodes n ON n.id = x.device_id LEFT JOIN users u ON u.id = x.user_id \
         WHERE x.id = ? AND x.org_id = ?",
        p![id, org_id],
    )
    .await?
    .ok_or_else(|| not_found("session_not_found"))
}

async fn visible_session(app: &App, a: &crate::access::Access, id: &str) -> Res<Value> {
    let row = find_session(app, s(&a.org, "id"), id).await?;
    if !NETWORK.contains(&a.role.as_str()) && (row["user_id"] != a.user["id"] || first(&app.pool,
        "SELECT id FROM authorized_local_ssh_sessions WHERE id=?", p![id]).await?.is_none()) {
        return Err(not_found("session_not_found"));
    }
    Ok(row)
}

async fn find_device_session(app: &App, device_id: &str, id: &str) -> Res<Value> {
    first(&app.pool, "SELECT * FROM ssh_sessions WHERE id = ? AND device_id = ? AND (mode='manager' OR status='closed' OR id IN (SELECT id FROM authorized_local_ssh_sessions))", p![id, device_id])
        .await?
        .ok_or_else(|| not_found("session_not_found"))
}

/// `[user@]host[:port]`, host being a DNS name or IPv4 address.
fn valid_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 200 || target.starts_with('-') {
        return false;
    }
    let (user, host_port) = match target.rsplit_once('@') {
        Some((user, host_port)) => (Some(user), host_port),
        None => (None, target),
    };
    if let Some(user) = user {
        if user.is_empty()
            || user.len() > 64
            || !user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    let host = match host_port.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') || port.parse::<u16>().map_or(true, |port| port == 0) {
                return false;
            }
            host
        }
        None => host_port,
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !host.starts_with('.')
        && !host.ends_with('.')
}

fn target_of(b: &Value) -> Res<String> {
    let target = str_req(b, "target", 200)?;
    if !valid_target(&target) {
        return Err(bad("invalid_target"));
    }
    Ok(target)
}

/// Validate and return the base64 payload unchanged; `required` rejects empty.
fn chunk_of(b: &Value, required: bool) -> Res<(String, usize)> {
    let data = b["data"].as_str().unwrap_or_default();
    let bytes = STANDARD.decode(data).map_err(|_| bad("invalid_chunk"))?;
    if required && bytes.is_empty() {
        return Err(bad("empty_chunk"));
    }
    if bytes.len() > MAX_CHUNK {
        return Err(bad("chunk_too_large"));
    }
    Ok((data.to_string(), bytes.len()))
}

async fn append(app: &App, session: &Value, direction: &str, data: &str, size: usize) -> Res<i64> {
    let bytes_key = if direction == "output" { "output_bytes" } else { "input_bytes" };
    let used = i(session, bytes_key);
    if used + size as i64 > MAX_SESSION_BYTES {
        return Err(conflict("session_too_large"));
    }
    let id = s(session, "id");
    let seq: i64 = first(
        &app.pool,
        "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM ssh_chunks WHERE session_id = ? AND direction = ?",
        p![id, direction],
    )
    .await?
    .map(|row| i(&row, "next"))
    .unwrap_or(1);
    let inserted = run(
        &app.pool,
        "INSERT INTO ssh_chunks (session_id, direction, seq, data, created_at) SELECT ?,?,?,?,? FROM ssh_sessions WHERE id=? AND status<>'closed' AND (mode='manager' OR (claimed=1 AND id IN (SELECT id FROM authorized_local_ssh_sessions)))",
        p![id, direction, seq, data, now(), id],
    ).await?;
    if inserted == 0 { return Err(conflict("session_closed")); }
    run(
        &app.pool,
        &format!("UPDATE ssh_sessions SET {bytes_key} = {bytes_key} + ? WHERE id = ?"),
        p![size as i64, id],
    )
    .await?;
    Ok(seq)
}

pub async fn start(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let b = body(&bytes);
    let local = b["mode"] == "member_local";
    let a = org_access(&app, &c, &org, if local { None } else { Some(NETWORK) }).await?;
    let org_id = s(&a.org, "id").to_string();
    let device_id = str_req(&b, "device_id", 64)?;
    let mode = if local { "member_local" } else { "manager" };
    let target = if local {
        if b.as_object().unwrap().keys().any(|k| k != "mode" && k != "device_id") { return Err(bad("invalid_local_ssh_request")); }
        if first(&app.pool, "SELECT 1 FROM member_local_ssh_grants WHERE org_id=? AND device_id=? AND user_id=?", p![&org_id, &device_id, s(&a.user,"id")]).await?.is_none() { return Err(forbidden("local_ssh_forbidden")); }
        "127.0.0.1".into()
    } else {
        if b.get("mode").is_some() && b["mode"] != "manager" { return Err(bad("invalid_ssh_mode")); }
        target_of(&b)?
    };
    let title = str_opt(&b, "title", 100)?.unwrap_or_default();
    let Some(node) = first(&app.pool, "SELECT * FROM nodes WHERE id = ? AND org_id = ?", p![&device_id, &org_id]).await? else {
        return Err(not_found("node_not_found"));
    };
    if s(&node, "status") != "active" || !is_online(&node) {
        return Err(conflict("device_offline"));
    }
    if local && i(&node, "local_ssh_ready") != 1 { return Err(conflict("local_ssh_unavailable")); }
    let id = uuid();
    let inserted = run(
        &app.pool,
        "INSERT INTO ssh_sessions (id, org_id, device_id, user_id, target, title, status, created_at, mode) SELECT ?,?,?,?,?,?, 'pending', ?,? WHERE ?='manager' OR EXISTS (SELECT 1 FROM ready_local_ssh_grants WHERE org_id=? AND device_id=? AND user_id=?)",
        p![&id, &org_id, &device_id, s(&a.user, "id"), &target, &title, now(), mode, mode, &org_id, &device_id, s(&a.user,"id")],
    ).await?;
    if inserted == 0 { return Err(forbidden("local_ssh_forbidden")); }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "ssh.session.start", "ssh_session", &id, json!({ "device_id": device_id, "target": target })).await?;
    let row = find_session(&app, &org_id, &id).await?;
    created(session_view(&row))
}

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(
        &app.pool,
        "SELECT x.*, n.name AS device_name, u.display_name AS user_display_name, u.email AS user_email, u.username AS user_username \
         FROM ssh_sessions x LEFT JOIN nodes n ON n.id = x.device_id LEFT JOIN users u ON u.id = x.user_id \
         WHERE x.org_id = ? AND (? OR (x.user_id=? AND x.id IN (SELECT id FROM authorized_local_ssh_sessions))) ORDER BY x.created_at DESC LIMIT 200",
        p![s(&a.org, "id"), NETWORK.contains(&a.role.as_str()) as i64, s(&a.user,"id")],
    )
    .await?;
    ok(json!({ "sessions": rows.iter().map(session_view).collect::<Vec<_>>() }))
}

pub async fn get_one(
    State(app): State<App>,
    headers: HeaderMap,
    Path((org, id)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let session = visible_session(&app, &a, &id).await?;
    let cursor = |key: &str| q.get(key).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0).max(0);
    let mut streams = Vec::with_capacity(2);
    for (direction, key) in [("output", "after_output"), ("input", "after_input")] {
        streams.push(
            all(
                &app.pool,
                "SELECT seq, data FROM ssh_chunks WHERE session_id = ? AND direction = ? AND seq > ? AND (? OR session_id IN (SELECT id FROM authorized_local_ssh_sessions)) ORDER BY seq LIMIT ?",
                p![&id, direction, cursor(key), NETWORK.contains(&a.role.as_str()) as i64, READ_LIMIT],
            )
            .await?,
        );
    }
    ok(json!({ "session": session_view(&session), "output": streams[0], "input": streams[1] }))
}

pub async fn input(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let session = visible_session(&app, &a, &id).await?;
    if s(&session, "status") != "open" {
        return Err(conflict("session_not_open"));
    }
    let b = body(&bytes);
    let (data, size) = chunk_of(&b, true)?;
    let seq = append(&app, &session, "input", &data, size).await?;
    ok(json!({ "seq": seq }))
}

pub async fn close(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let session = visible_session(&app, &a, &id).await?;
    if s(&session, "status") != "closed" {
        run(&app.pool, "UPDATE ssh_sessions SET status = 'closed', closed_at = ? WHERE id = ?", p![now(), &id]).await?;
        audit(&app, Some(&org_id), Some(s(&a.user, "id")), "ssh.session.close", "ssh_session", &id, json!({})).await?;
    }
    let row = find_session(&app, &org_id, &id).await?;
    ok(session_view(&row))
}

pub async fn delete(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    find_session(&app, &org_id, &id).await?;
    run(&app.pool, "DELETE FROM ssh_chunks WHERE session_id = ?", p![&id]).await?;
    run(&app.pool, "DELETE FROM ssh_sessions WHERE id = ? AND org_id = ?", p![&id, &org_id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "ssh.session.delete", "ssh_session", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

/// A node appends output, or closes the session with its exit code.
pub async fn device_output(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, bytes: Bytes) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "node" {
        return Err(forbidden("nodes_only"));
    }
    let session = find_device_session(&app, s(&device.row, "id"), &id).await?;
    if s(&session, "status") == "closed" {
        return Err(conflict("session_closed"));
    }
    if session["mode"] == "member_local" && i(&session,"claimed") != 1 { return Err(conflict("session_not_claimed")); }
    let b = body(&bytes);
    let final_chunk = b["final"].as_bool().unwrap_or(false);
    let (data, size) = chunk_of(&b, false)?;
    let mut seq = Value::Null;
    if !data.is_empty() {
        seq = json!(append(&app, &session, "output", &data, size).await?);
    }
    let mut sets = vec![];
    let mut values: Vec<P> = vec![];
    if s(&session, "status") == "pending" {
        sets.push("status = 'open'");
        sets.push("opened_at = ?");
        values.push(now().into());
    }
    if final_chunk {
        sets.push("status = 'closed'");
        sets.push("closed_at = ?");
        values.push(now().into());
        if let Some(code) = b["exit_code"].as_i64() {
            sets.push("exit_code = ?");
            values.push(code.into());
        }
    }
    if !sets.is_empty() {
        values.push(id.clone().into());
        run(&app.pool, &format!("UPDATE ssh_sessions SET {} WHERE id = ?", sets.join(", ")), values).await?;
    }
    let row = find_device_session(&app, s(&device.row, "id"), &id).await?;
    ok(json!({ "ok": true, "seq": seq, "status": row["status"] }))
}

/// A node polls for keystrokes the manager typed.
pub async fn device_input(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Out {
    let device = device_auth(&app, &headers).await?;
    if device.kind != "node" {
        return Err(forbidden("nodes_only"));
    }
    run(&app.pool, "UPDATE ssh_sessions SET claimed=1 WHERE id=? AND device_id=? AND claimed=0 AND status='pending' AND id IN (SELECT id FROM authorized_local_ssh_sessions)", p![&id,s(&device.row,"id")]).await?;
    let session = find_device_session(&app, s(&device.row, "id"), &id).await?;
    let after = q.get("after").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0).max(0);
    let chunks = all(
        &app.pool,
        "SELECT seq, data FROM ssh_chunks WHERE session_id = ? AND direction = 'input' AND seq > ? AND EXISTS (SELECT 1 FROM ssh_sessions s WHERE s.id = ssh_chunks.session_id AND s.status = 'open') ORDER BY seq LIMIT ?",
        p![&id, after, READ_LIMIT],
    )
    .await?;
    ok(json!({ "input": chunks, "status": session["status"] }))
}
