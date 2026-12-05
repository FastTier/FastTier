use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::{
    App, p,
    util::*,
};

pub const ROLES: &[&str] = &["owner", "admin", "network_admin", "billing_admin", "auditor", "member"];
pub const MANAGE: &[&str] = &["owner", "admin"];
pub const NETWORK: &[&str] = &["owner", "admin", "network_admin"];
pub const AUDIT: &[&str] = &["owner", "admin", "auditor"];

pub struct Ctx {
    pub user: Option<Value>,
    pub session: Option<String>,
}

impl Ctx {
    pub fn user(&self) -> Res<&Value> {
        self.user.as_ref().ok_or_else(|| unauthorized("unauthorized"))
    }
}

pub async fn ctx(app: &App, headers: &HeaderMap) -> Res<Ctx> {
    let Some(token) = bearer(headers) else {
        return Ok(Ctx { user: None, session: None });
    };
    let hash = sha256_hex(&token);
    let user = first(
        &app.pool,
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'active'",
        p![&hash, now()],
    )
    .await?;
    if let Some(user) = user {
        return Ok(Ctx { user: Some(user), session: Some(hash) });
    }
    // A personal API token authenticates like a session but cannot be logged out.
    let tagged = first(
        &app.pool,
        "SELECT u.* FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?) AND u.status = 'active'",
        p![&hash, now()],
    )
    .await?;
    if tagged.is_some() {
        run(&app.pool, "UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?", p![now(), &hash]).await?;
    }
    Ok(match tagged {
        Some(user) => Ctx { user: Some(user), session: None },
        None => Ctx { user: None, session: None },
    })
}

pub struct Access {
    pub user: Value,
    pub org: Value,
    pub role: String,
}

pub async fn effective_role(app: &App, org_id: &str, user: &Value) -> Res<Option<String>> {
    let member = first(&app.pool, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", p![org_id, s(user, "id")]).await?;
    if member.as_ref().is_some_and(|m| s(m, "status") == "suspended") { return Ok(None); }
    if i(user, "is_super_admin") != 0 { return Ok(Some("owner".into())); }
    Ok(member.map(|m| s(&m, "role").to_string()))
}

pub async fn org_access(app: &App, ctx: &Ctx, org_id: &str, allowed: Option<&[&str]>) -> Res<Access> {
    let user = ctx.user()?.clone();
    let org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![org_id])
        .await?
        .ok_or_else(|| not_found("org_not_found"))?;
    let role = effective_role(app, org_id, &user).await?.ok_or_else(|| not_found("org_not_found"))?;
    if let Some(allowed) = allowed {
        if !allowed.contains(&role.as_str()) {
            return Err(forbidden("forbidden"));
        }
    }
    Ok(Access { user, org, role })
}

pub async fn audit(app: &App, org: Option<&str>, actor: Option<&str>, action: &str, kind: &str, id: &str, detail: Value) -> Res<()> {
    run(
        &app.pool,
        "INSERT INTO audit_logs (id, org_id, actor_user_id, action, target_kind, target_id, detail, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![uuid(), org, actor, action, kind, id, detail.to_string(), now()],
    )
    .await?;
    Ok(())
}

pub async fn bump(app: &App, org_id: &str) -> Res<()> {
    run(&app.pool, "UPDATE organizations SET revision = revision + 1 WHERE id = ?", p![org_id]).await?;
    Ok(())
}

pub fn org_view(o: &Value) -> Value {
    json!({
        "id": o["id"], "slug": o["slug"], "name": o["name"],
        "hidden": i(o, "hidden") != 0,
        "self_enroll": i(o, "self_enroll") != 0,
        "allow_pending": i(o, "allow_pending") != 0,
        "max_terminals_per_user": o["max_terminals_per_user"],
        "device_key_days": o["device_key_days"],
        "revision": o["revision"],
    })
}

pub fn public_user(u: &Value) -> Value {
    json!({
        "id": u["id"], "email": u["email"], "username": u["username"], "phone": u["phone"],
        "display_name": u["display_name"],
        "is_super_admin": i(u, "is_super_admin") != 0,
        "locale": u["locale"],
        "totp_enabled": i(u, "totp_enabled") != 0,
    })
}
