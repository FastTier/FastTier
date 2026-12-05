//! Access gateway: hostnames served by an edge node, with platform sign-in
//! checked through JWTs that the gateway verifies against the platform JWKS.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use serde_json::{Value, json};

use crate::{App, access::*, networks::{ensure_reachable, get_network}, p, util::*};

const REQUIRE: &[&str] = &["public", "login", "org", "rules"];
const SIGNING_KEY: &str = "gateway_signing_key";
/// Lifetime of a grant; the browser silently asks for a new one afterwards.
const GRANT_TTL: i64 = 3600;

async fn signing_key(app: &App) -> Res<(String, Value)> {
    let read = || first(&app.pool, "SELECT value FROM settings WHERE key = ?", p![SIGNING_KEY]);
    let private_key = match read().await? {
        Some(row) => s(&row, "value").to_string(),
        None => {
            let mut seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut seed);
            run(&app.pool, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", p![SIGNING_KEY, STANDARD.encode(seed)]).await?;
            s(&read().await?.ok_or_else(|| bad("internal"))?, "value").to_string()
        }
    };
    let pair = call_domain("jwt.keypair", json!({ "seed": private_key }))?;
    Ok((private_key, pair))
}

pub async fn jwks(State(app): State<App>) -> Out {
    let (_, pair) = signing_key(&app).await?;
    ok(call_domain("jwt.jwks", json!({ "keys": [{ "kid": pair["kid"], "x": pair["public_key"] }] }))?)
}

fn list(b: &Value, key: &str, allowed: Option<&[&str]>) -> Res<Vec<String>> {
    let items = match &b[key] {
        Value::Null => return Ok(vec![]),
        Value::Array(items) if items.len() <= 50 => items,
        _ => return Err(bad("invalid_request").msg(format!("{key} must be a list of at most 50 strings"))),
    };
    let mut out = Vec::new();
    for item in items {
        let text = item.as_str().map(str::trim).filter(|t| !t.is_empty() && t.len() <= 120).ok_or_else(|| bad("invalid_request").msg(key))?;
        if allowed.is_some_and(|a| !a.contains(&text)) {
            return Err(bad("invalid_request").msg(format!("{key}: unknown value {text}")));
        }
        out.push(text.to_string());
    }
    Ok(out)
}

struct Policy {
    require: String,
    roles: Vec<String>,
    emails: Vec<String>,
    email_domains: Vec<String>,
}

fn policy_of(b: &Value) -> Res<Policy> {
    let require = str_opt(b, "require", 16)?.unwrap_or_else(|| "public".into());
    if !REQUIRE.contains(&require.as_str()) {
        return Err(bad("invalid_request").msg("require"));
    }
    Ok(Policy { require, roles: list(b, "roles", Some(ROLES))?, emails: list(b, "emails", None)?, email_domains: list(b, "email_domains", None)? })
}

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"], "network_id": row["network_id"], "node_id": row["node_id"], "host": row["host"], "scheme": row["scheme"],
        "target_ip": row["target_ip"], "target_port": row["target_port"], "label": row["label"],
        "policy": { "require": row["require"], "roles": json_col(row, "roles"), "emails": json_col(row, "emails"), "email_domains": json_col(row, "email_domains") },
        "enabled": i(row, "enabled") != 0, "created_at": row["created_at"],
    })
}

pub async fn list_apps(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    get_network(&app, s(&a.org, "id"), &id).await?;
    let rows = all(&app.pool, "SELECT * FROM gateway_apps WHERE network_id = ? ORDER BY created_at", p![&id]).await?;
    ok(json!({ "apps": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn create_app(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let network = get_network(&app, &org_id, &id).await?;
    let b = body(&bytes);
    let host = call_domain("access.host", json!({ "host": str_req(&b, "host", 253)? }))?.get("host").and_then(Value::as_str).unwrap_or_default().to_string();
    let scheme = str_opt(&b, "scheme", 8)?.unwrap_or_else(|| "http".into());
    if !["http", "https"].contains(&scheme.as_str()) {
        return Err(bad("invalid_request").msg("scheme"));
    }
    let node_id = str_req(&b, "node_id", 64)?;
    let target_ip = str_req(&b, "target_ip", 64)?;
    let target_port = b["target_port"].as_i64().filter(|n| (1..=65535).contains(n)).ok_or_else(|| bad("invalid_request").msg("target_port"))?;
    let label = str_opt(&b, "label", 120)?.unwrap_or_default();
    let policy = policy_of(&b["policy"])?;
    if !exists(&app.pool, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", p![&node_id, &id, &org_id]).await? {
        return Err(bad("node_not_in_network"));
    }
    ensure_reachable(&app, &network, &id, &target_ip).await?;
    if exists(&app.pool, "SELECT 1 FROM gateway_apps WHERE host = ?", p![&host]).await? {
        return Err(conflict("host_in_use"));
    }
    let app_id = uuid();
    run(
        &app.pool,
        "INSERT INTO gateway_apps (id, org_id, network_id, node_id, host, scheme, target_ip, target_port, label, require, roles, emails, email_domains, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        p![&app_id, &org_id, &id, &node_id, &host, &scheme, &target_ip, target_port, &label, &policy.require, json!(policy.roles).to_string(), json!(policy.emails).to_string(), json!(policy.email_domains).to_string(), now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "app.create", "gateway_app", &app_id, json!({ "host": host, "require": policy.require })).await?;
    created(json!({ "id": app_id }))
}

pub async fn patch_app(State(app): State<App>, headers: HeaderMap, Path((org, id, aid)): Path<(String, String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let row = first(&app.pool, "SELECT * FROM gateway_apps WHERE id = ? AND network_id = ?", p![&aid, &id]).await?.ok_or_else(|| not_found("not_found"))?;
    let b = body(&bytes);
    let label = str_opt(&b, "label", 120)?.unwrap_or_else(|| s(&row, "label").to_string());
    let enabled = flag(&b, "enabled")?.unwrap_or_else(|| i(&row, "enabled"));
    let policy = if b["policy"].is_object() {
        policy_of(&b["policy"])?
    } else {
        Policy {
            require: s(&row, "require").to_string(),
            roles: serde_json::from_value(json_col(&row, "roles")).unwrap_or_default(),
            emails: serde_json::from_value(json_col(&row, "emails")).unwrap_or_default(),
            email_domains: serde_json::from_value(json_col(&row, "email_domains")).unwrap_or_default(),
        }
    };
    run(
        &app.pool,
        "UPDATE gateway_apps SET label = ?, enabled = ?, require = ?, roles = ?, emails = ?, email_domains = ? WHERE id = ?",
        p![&label, enabled, &policy.require, json!(policy.roles).to_string(), json!(policy.emails).to_string(), json!(policy.email_domains).to_string(), &aid],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "app.update", "gateway_app", &aid, json!({ "require": policy.require, "enabled": enabled != 0 })).await?;
    ok(json!({ "ok": true }))
}

pub async fn delete_app(State(app): State<App>, headers: HeaderMap, Path((org, id, aid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM gateway_apps WHERE id = ? AND network_id = ?", p![&aid, &id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    run(&app.pool, "DELETE FROM access_grants WHERE app_id = ?", p![&aid]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "app.delete", "gateway_app", &aid, json!({})).await?;
    ok(json!({ "ok": true }))
}

fn email_ok(email: &str) -> bool {
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else { return false };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !email.contains(char::is_whitespace)
        && email.len() <= 254
}

fn grant_view(row: &Value) -> Value {
    json!({ "id": row["id"], "email": row["email"], "expires_at": row["expires_at"], "created_at": row["created_at"] })
}

/// Time-boxed access for one email address, also delivered in the network map
/// so the gateway can admit it without calling back.
pub async fn list_grants(State(app): State<App>, headers: HeaderMap, Path((org, id, aid)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    let rows = all(
        &app.pool,
        "SELECT * FROM access_grants WHERE app_id = ? AND org_id = ? AND expires_at > ? ORDER BY expires_at",
        p![&aid, &org_id, now()],
    )
    .await?;
    ok(json!({ "grants": rows.iter().map(grant_view).collect::<Vec<_>>() }))
}

pub async fn create_grant(State(app): State<App>, headers: HeaderMap, Path((org, id, aid)): Path<(String, String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if !exists(&app.pool, "SELECT 1 FROM gateway_apps WHERE id = ? AND network_id = ?", p![&aid, &id]).await? {
        return Err(not_found("not_found"));
    }
    let b = body(&bytes);
    let email = str_req(&b, "email", 254)?.to_lowercase();
    if !email_ok(&email) {
        return Err(bad("invalid_email"));
    }
    let hours = b["hours"].as_i64().filter(|h| (1..=720).contains(h)).ok_or_else(|| bad("invalid_request").msg("hours"))?;
    let expires_at = now() + hours * 3600;
    let grant_id = uuid();
    run(&app.pool, "DELETE FROM access_grants WHERE app_id = ? AND email = ?", p![&aid, &email]).await?;
    run(
        &app.pool,
        "INSERT INTO access_grants (id, org_id, app_id, email, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
        p![&grant_id, &org_id, &aid, &email, expires_at, s(&a.user, "id"), now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "app.grant", "gateway_app", &aid, json!({ "email": email, "expires_at": expires_at })).await?;
    crate::webhooks::emit(&app, &org_id, "app.grant", json!({ "app": aid, "email": email, "expires_at": expires_at }));
    created(json!({ "id": grant_id, "email": email, "expires_at": expires_at }))
}

pub async fn delete_grant(State(app): State<App>, headers: HeaderMap, Path((org, id, aid, gid)): Path<(String, String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    get_network(&app, &org_id, &id).await?;
    if run(&app.pool, "DELETE FROM access_grants WHERE id = ? AND app_id = ? AND org_id = ?", p![&gid, &aid, &org_id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "app.ungrant", "gateway_app", &aid, json!({ "grant": gid })).await?;
    ok(json!({ "ok": true }))
}

/// Issues a short-lived token proving the signed-in user may open `host`.
pub async fn grant(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let b = body(&bytes);
    let host = call_domain("access.host", json!({ "host": str_req(&b, "host", 253)? }))?.get("host").and_then(Value::as_str).unwrap_or_default().to_string();
    let row = first(&app.pool, "SELECT * FROM gateway_apps WHERE host = ? AND enabled = 1", p![&host]).await?.ok_or_else(|| not_found("app_not_found"))?;
    if s(&row, "require") == "public" {
        return Err(bad("app_is_public"));
    }
    let membership = first(&app.pool, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", p![s(&row, "org_id"), s(&user, "id")]).await?;
    if membership.as_ref().is_some_and(|m| s(m, "status") == "suspended") {
        return Err(forbidden("access_denied"));
    }
    let role = membership.map(|m| s(&m, "role").to_string());
    let grants = all(&app.pool, "SELECT email, expires_at FROM access_grants WHERE app_id = ? AND expires_at > ?", p![s(&row, "id"), now()]).await?;
    let decision = call_domain(
        "access.evaluate",
        json!({
            "policy": {
                "require": row["require"], "roles": json_col(&row, "roles"), "emails": json_col(&row, "emails"),
                "email_domains": json_col(&row, "email_domains"), "grants": grants,
            },
            "subject": { "email": user["email"], "role": role },
            "now": now(),
        }),
    )?;
    if decision["allow"] != true {
        return Err(forbidden("access_denied").msg(decision["reason"].as_str().unwrap_or("denied")));
    }
    let (private_key, _) = signing_key(&app).await?;
    let issued = now();
    let token = call_domain(
        "jwt.sign",
        json!({
            "private_key": private_key,
            "claims": { "iss": "fasttier", "sub": user["id"], "email": user["email"], "aud": host, "org": row["org_id"], "role": role, "iat": issued, "exp": issued + GRANT_TTL },
        }),
    )?;
    ok(json!({ "token": token["token"], "expires_at": issued + GRANT_TTL }))
}
