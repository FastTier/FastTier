//! Traffic and bandwidth limits, usage accounting and per-device verdicts.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

use crate::{App, access::*, p, util::*};

const SCOPE_KINDS: &[&str] = &["org", "network", "node", "terminal", "user"];
const MAX_COUNT: i64 = 1 << 50;

fn count(b: &Value, key: &str) -> Res<Option<i64>> {
    match &b[key] {
        Value::Null => Ok(None),
        v => match v.as_i64() {
            Some(n) if (0..=MAX_COUNT).contains(&n) => Ok(Some(n)),
            _ => Err(bad("invalid_request").msg(format!("{key} must be a non-negative integer"))),
        },
    }
}

fn column(v: &Value, key: &str, fallback: Value) -> Value {
    serde_json::from_str(s(v, key)).unwrap_or(fallback)
}

fn cycle_of(policy: &Value) -> Value {
    column(policy, "cycle", json!({ "kind": "never" }))
}

fn on_exceed_of(policy: &Value) -> Value {
    column(policy, "on_exceed", json!({ "kind": "block" }))
}

fn period_of(policy: &Value) -> Res<Value> {
    call_domain("limits.period", json!({ "cycle": cycle_of(policy), "now": now() }))
}

async fn usage_of(app: &App, policy: &Value) -> Res<(i64, Value)> {
    let period = period_of(policy)?;
    let start = period["start"].as_i64().unwrap_or(0);
    let bucket = first(
        &app.pool,
        "SELECT up_bytes, down_bytes FROM usage_buckets WHERE policy_id = ? AND period_start = ?",
        p![s(policy, "id"), start],
    )
    .await?;
    Ok((bucket.map(|b| i(&b, "up_bytes") + i(&b, "down_bytes")).unwrap_or(0), period))
}

async fn policy_view(app: &App, policy: &Value) -> Res<Value> {
    let (used, period) = usage_of(app, policy).await?;
    Ok(json!({
        "id": policy["id"], "scope_kind": policy["scope_kind"], "scope_id": policy["scope_id"],
        "traffic_bytes": policy["traffic_bytes"], "bandwidth_up_bps": policy["bandwidth_up_bps"],
        "bandwidth_down_bps": policy["bandwidth_down_bps"],
        "cycle": cycle_of(policy), "on_exceed": on_exceed_of(policy),
        "used_bytes": used, "period": period,
        "created_at": policy["created_at"], "updated_at": policy["updated_at"],
    }))
}

fn user_of<'a>(kind: &str, device: &'a Value) -> Option<&'a str> {
    device[if kind == "node" { "owner_user_id" } else { "user_id" }].as_str()
}

async fn device_scopes(app: &App, kind: &str, device: &Value) -> Res<HashSet<String>> {
    let mut scopes = HashSet::new();
    scopes.insert(format!("org:{}", s(device, "org_id")));
    scopes.insert(format!("{kind}:{}", s(device, "id")));
    if let Some(user) = user_of(kind, device) {
        scopes.insert(format!("user:{user}"));
    }
    let sql = if kind == "node" {
        "SELECT network_id FROM node_networks WHERE node_id = ?"
    } else {
        "SELECT network_id FROM terminal_networks WHERE terminal_id = ?"
    };
    for row in all(&app.pool, sql, p![s(device, "id")]).await? {
        scopes.insert(format!("network:{}", s(&row, "network_id")));
    }
    Ok(scopes)
}

/// The strictest verdict across every scope that applies to the device.
pub async fn verdict_for(app: &App, kind: &str, device: &Value) -> Res<Value> {
    let scopes = device_scopes(app, kind, device).await?;
    let policies = all(&app.pool, "SELECT * FROM limit_policies WHERE org_id = ?", p![s(device, "org_id")]).await?;
    let mut input = vec![];
    for policy in &policies {
        let scope = format!("{}:{}", s(policy, "scope_kind"), s(policy, "scope_id"));
        if !scopes.contains(&scope) {
            continue;
        }
        let (used, _) = usage_of(app, policy).await?;
        input.push(json!({
            "scope": scope, "traffic_bytes": policy["traffic_bytes"],
            "bandwidth_up_bps": policy["bandwidth_up_bps"], "bandwidth_down_bps": policy["bandwidth_down_bps"],
            "cycle": cycle_of(policy), "on_exceed": on_exceed_of(policy), "used_bytes": used,
        }));
    }
    if crate::billing::enforcing(app).await? {
        let cap = crate::billing::entitlements_of(app, s(device, "org_id")).await?["bandwidth_bps"].clone();
        if let Some(cap) = cap.as_i64().filter(|c| *c > 0) {
            input.push(json!({
                "scope": format!("plan:{}", s(device, "org_id")), "bandwidth_up_bps": cap, "bandwidth_down_bps": cap,
                "cycle": { "kind": "never" }, "on_exceed": { "kind": "block" }, "used_bytes": 0,
            }));
        }
    }
    call_domain("limits.evaluate", json!({ "policies": input }))
}

/// Adds a device's reported traffic to lifetime totals and to every matching policy bucket.
pub async fn credit_usage(app: &App, kind: &str, device: &Value, body: &Value) -> Res<()> {
    let usage = &body["usage"];
    if !usage.is_object() {
        return Ok(());
    }
    let delta = |v: &Value| -> Res<(i64, i64)> { Ok((count(v, "up")?.unwrap_or(0), count(v, "down")?.unwrap_or(0))) };
    let org_id = s(device, "org_id").to_string();
    let (up, down) = delta(usage)?;
    let mut entries: Vec<(String, String, i64, i64)> = vec![
        ("org".into(), org_id.clone(), up, down),
        (kind.into(), s(device, "id").into(), up, down),
    ];
    if let Some(user) = user_of(kind, device) {
        entries.push(("user".into(), user.into(), up, down));
    }
    if let Some(networks) = usage["networks"].as_object() {
        let scopes = device_scopes(app, kind, device).await?;
        for (network_id, value) in networks {
            if !scopes.contains(&format!("network:{network_id}")) {
                continue;
            }
            let (n_up, n_down) = delta(value)?;
            entries.push(("network".into(), network_id.clone(), n_up, n_down));
        }
    }
    let policies = all(&app.pool, "SELECT * FROM limit_policies WHERE org_id = ?", p![&org_id]).await?;
    let hour = now() / 3600 * 3600;
    for (scope_kind, scope_id, add_up, add_down) in entries {
        if add_up + add_down == 0 {
            continue;
        }
        run(
            &app.pool,
            "INSERT INTO usage_totals (org_id, scope_kind, scope_id, up_bytes, down_bytes, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(scope_kind, scope_id) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes, updated_at = excluded.updated_at",
            p![&org_id, &scope_kind, &scope_id, add_up, add_down, now()],
        )
        .await?;
        run(
            &app.pool,
            "INSERT INTO traffic_hourly (org_id, scope_kind, scope_id, hour, up_bytes, down_bytes) VALUES (?,?,?,?,?,?) ON CONFLICT(scope_kind, scope_id, hour) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes",
            p![&org_id, &scope_kind, &scope_id, hour, add_up, add_down],
        )
        .await?;
        for policy in policies.iter().filter(|x| s(x, "scope_kind") == scope_kind && s(x, "scope_id") == scope_id) {
            let start = period_of(policy)?["start"].as_i64().unwrap_or(0);
            run(
                &app.pool,
                "INSERT INTO usage_buckets (policy_id, period_start, up_bytes, down_bytes) VALUES (?,?,?,?) ON CONFLICT(policy_id, period_start) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes",
                p![s(policy, "id"), start, add_up, add_down],
            )
            .await?;
        }
    }
    Ok(())
}

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let rows = all(&app.pool, "SELECT * FROM limit_policies WHERE org_id = ? ORDER BY scope_kind, created_at", p![s(&a.org, "id")]).await?;
    let mut policies = vec![];
    for row in &rows {
        policies.push(policy_view(&app, row).await?);
    }
    ok(json!({ "policies": policies }))
}

pub async fn put(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let org_id = s(&a.org, "id").to_string();
    let b = body(&bytes);
    let scope_kind = str_req(&b, "scope_kind", 32)?;
    if !SCOPE_KINDS.contains(&scope_kind.as_str()) {
        return Err(bad("invalid_scope"));
    }
    let scope_id = if scope_kind == "org" { org_id.clone() } else { str_req(&b, "scope_id", 256)? };
    let exists_sql = match scope_kind.as_str() {
        "network" => Some("SELECT id FROM networks WHERE id = ? AND org_id = ?"),
        "node" => Some("SELECT id FROM nodes WHERE id = ? AND org_id = ?"),
        "terminal" => Some("SELECT id FROM terminals WHERE id = ? AND org_id = ?"),
        "user" => Some("SELECT user_id AS id FROM org_members WHERE user_id = ? AND org_id = ?"),
        _ => None,
    };
    if let Some(sql) = exists_sql {
        if !exists(&app.pool, sql, p![&scope_id, &org_id]).await? {
            return Err(not_found("scope_not_found"));
        }
    }

    let traffic = count(&b, "traffic_bytes")?;
    let up = count(&b, "bandwidth_up_bps")?;
    let down = count(&b, "bandwidth_down_bps")?;
    if traffic.is_none() && up.is_none() && down.is_none() {
        return Err(bad("invalid_request").msg("at least one limit is required"));
    }
    let cycle = if b["cycle"].is_null() { json!({ "kind": "never" }) } else { b["cycle"].clone() };
    call_domain("limits.period", json!({ "cycle": cycle, "now": now() }))?;
    let exceed = if b["on_exceed"].is_null() { json!({ "kind": "block" }) } else { b["on_exceed"].clone() };
    let on_exceed = match exceed["kind"].as_str() {
        Some("block") => json!({ "kind": "block" }),
        Some("throttle") => {
            let rate = exceed["rate_bps"].as_i64().filter(|r| *r > 0 && *r <= MAX_COUNT).ok_or_else(|| bad("invalid_request").msg("on_exceed"))?;
            json!({ "kind": "throttle", "rate_bps": rate })
        }
        _ => return Err(bad("invalid_request").msg("on_exceed")),
    };

    let existing = first(
        &app.pool,
        "SELECT id FROM limit_policies WHERE org_id = ? AND scope_kind = ? AND scope_id = ?",
        p![&org_id, &scope_kind, &scope_id],
    )
    .await?;
    let id = existing.as_ref().map(|e| s(e, "id").to_string()).unwrap_or_else(uuid);
    if existing.is_some() {
        run(
            &app.pool,
            "UPDATE limit_policies SET traffic_bytes = ?, bandwidth_up_bps = ?, bandwidth_down_bps = ?, cycle = ?, on_exceed = ?, updated_at = ? WHERE id = ?",
            p![traffic, up, down, cycle.to_string(), on_exceed.to_string(), now(), &id],
        )
        .await?;
    } else {
        run(
            &app.pool,
            "INSERT INTO limit_policies (id, org_id, scope_kind, scope_id, traffic_bytes, bandwidth_up_bps, bandwidth_down_bps, cycle, on_exceed, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            p![&id, &org_id, &scope_kind, &scope_id, traffic, up, down, cycle.to_string(), on_exceed.to_string(), now(), now()],
        )
        .await?;
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), if existing.is_some() { "limit.update" } else { "limit.create" }, &scope_kind, &scope_id, json!({})).await?;
    let row = first(&app.pool, "SELECT * FROM limit_policies WHERE id = ?", p![&id]).await?.unwrap();
    let view = policy_view(&app, &row).await?;
    if existing.is_some() { ok(view) } else { created(view) }
}

pub async fn delete(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let org_id = s(&a.org, "id").to_string();
    let policy = first(&app.pool, "SELECT * FROM limit_policies WHERE id = ? AND org_id = ?", p![&id, &org_id]).await?.ok_or_else(|| not_found("not_found"))?;
    run(&app.pool, "DELETE FROM usage_buckets WHERE policy_id = ?", p![&id]).await?;
    run(&app.pool, "DELETE FROM limit_policies WHERE id = ?", p![&id]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "limit.delete", s(&policy, "scope_kind"), s(&policy, "scope_id"), json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn usage(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let totals = all(
        &app.pool,
        "SELECT scope_kind, scope_id, up_bytes, down_bytes, updated_at FROM usage_totals WHERE org_id = ? ORDER BY scope_kind, scope_id",
        p![s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "totals": totals }))
}

/// Hourly traffic for the last `hours` (1–168) hours, zero-filled, plus top talkers.
pub async fn traffic(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, Query(query): Query<HashMap<String, String>>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let hours = match query.get("hours") {
        None => 24,
        Some(value) => value.parse::<i64>().map_err(|_| bad("invalid_request").msg("hours must be between 1 and 168"))?,
    };
    if !(1..=168).contains(&hours) {
        return Err(bad("invalid_request").msg("hours must be between 1 and 168"));
    }
    let to = now() / 3600 * 3600;
    let from = to - (hours - 1) * 3600;
    let rows = all(
        &app.pool,
        "SELECT hour, SUM(up_bytes) AS up_bytes, SUM(down_bytes) AS down_bytes FROM traffic_hourly WHERE org_id = ? AND scope_kind = 'org' AND hour >= ? GROUP BY hour ORDER BY hour",
        p![&org_id, from],
    )
    .await?;
    let buckets: HashMap<i64, (i64, i64)> = rows.iter().map(|row| (i(&row, "hour"), (i(&row, "up_bytes"), i(&row, "down_bytes")))).collect();
    let mut series = vec![];
    let (mut total_up, mut total_down) = (0, 0);
    for hour in (from..=to).step_by(3600) {
        let (up, down) = buckets.get(&hour).copied().unwrap_or((0, 0));
        total_up += up;
        total_down += down;
        series.push(json!({ "hour": hour, "up_bytes": up, "down_bytes": down }));
    }
    let mut top = serde_json::Map::new();
    for kind in ["network", "node", "terminal"] {
        let rows = all(
            &app.pool,
            "SELECT scope_id, SUM(up_bytes) AS up_bytes, SUM(down_bytes) AS down_bytes FROM traffic_hourly WHERE org_id = ? AND scope_kind = ? AND hour >= ? GROUP BY scope_id ORDER BY SUM(up_bytes) + SUM(down_bytes) DESC LIMIT 10",
            p![&org_id, kind, from],
        )
        .await?;
        let list: Vec<Value> = rows.iter().map(|row| json!({
            "id": s(row, "scope_id"), "up_bytes": i(row, "up_bytes"), "down_bytes": i(row, "down_bytes"),
        })).collect();
        top.insert(kind.to_string(), json!(list));
    }
    ok(json!({
        "hours": hours, "from": from, "to": to,
        "total": { "up_bytes": total_up, "down_bytes": total_down },
        "series": series, "top": top,
    }))
}
