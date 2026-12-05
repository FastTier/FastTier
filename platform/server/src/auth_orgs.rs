use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::{
    App,
    access::*,
    p,
    util::*,
};

/// When a captcha provider is configured, registration and sign-in need a token
/// the provider accepts; the provider is asked server-side, never the browser.
async fn require_captcha(app: &App, b: &Value) -> Res<()> {
    if crate::account::setting(app, "captcha_provider").await.as_deref() != Some("turnstile") {
        return Ok(());
    }
    let token = str_opt(b, "captcha_token", 2048)?.ok_or_else(|| bad("invalid_captcha"))?;
    let secret = crate::account::setting(app, "turnstile_secret").await.ok_or_else(|| bad("captcha_unavailable"))?;
    let url = crate::account::setting(app, "turnstile_verify_url")
        .await
        .unwrap_or_else(|| "https://challenges.cloudflare.com/turnstile/v0/siteverify".into());
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build().map_err(|_| bad("captcha_unavailable"))?;
    let form = format!("secret={}&response={}", percent_encode(&secret), percent_encode(&token));
    let response = client
        .post(&url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|_| bad("captcha_unavailable"))?;
    let result: Value = response.json().await.map_err(|_| bad("captcha_unavailable"))?;
    if result["success"].as_bool() != Some(true) {
        return Err(bad("invalid_captcha"));
    }
    Ok(())
}

pub async fn captcha_meta(State(app): State<App>) -> Out {
    let site_key = crate::account::setting(&app, "turnstile_site_key").await.unwrap_or_default();
    let script_url = crate::account::setting(&app, "turnstile_script_url").await.unwrap_or_default();
    let enabled = crate::account::setting(&app, "captcha_provider").await.as_deref() == Some("turnstile") && !site_key.is_empty();
    ok(json!({ "enabled": enabled, "site_key": site_key, "script_url": script_url }))
}

pub async fn register(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let b = body(&bytes);
    require_captcha(&app, &b).await?;
    let email = str_opt(&b, "email", 256)?.map(|e| e.to_lowercase());
    let username = str_opt(&b, "username", 64)?.map(|u| u.to_lowercase());
    let password = str_req(&b, "password", 256)?;
    if email.is_none() && username.is_none() {
        return Err(bad("invalid_request").msg("email or username is required"));
    }
    if let Some(email) = &email {
        if !crate::account::is_email(email) {
            return Err(bad("invalid_email"));
        }
    }
    if let Some(username) = &username {
        let valid = (3..=64).contains(&username.len())
            && username.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
        if !valid {
            return Err(bad("invalid_username"));
        }
    }
    if password.chars().count() < 8 {
        return Err(bad("weak_password").msg("password must be at least 8 characters"));
    }

    let total = i(&first(&app.pool, "SELECT COUNT(*) AS n FROM users", p![]).await?.unwrap(), "n");
    let policy = first(&app.pool, "SELECT value FROM settings WHERE key = 'registration'", p![])
        .await?
        .map(|v| s(&v, "value").to_string())
        .unwrap_or_else(|| "open".into());
    let invite = match str_opt(&b, "invite_code", 256)? {
        Some(code) => Some(usable_invite(&app, &code).await?),
        None => None,
    };
    if total > 0 && policy == "closed" {
        return Err(forbidden("registration_closed"));
    }
    if total > 0 && policy == "invite_only" && invite.is_none() {
        return Err(forbidden("invite_required"));
    }
    if let Some(email) = &email {
        if exists(&app.pool, "SELECT 1 FROM users WHERE email = ?", p![email]).await? {
            return Err(conflict("email_taken"));
        }
    }
    if let Some(username) = &username {
        if exists(&app.pool, "SELECT 1 FROM users WHERE username = ?", p![username]).await? {
            return Err(conflict("username_taken"));
        }
    }

    let id = uuid();
    let display = str_opt(&b, "display_name", 256)?.or_else(|| username.clone()).or_else(|| email.clone()).unwrap_or_default();
    run(
        &app.pool,
        "INSERT INTO users (id, email, username, password_hash, display_name, is_super_admin, created_at) VALUES (?,?,?,?,?,?,?)",
        p![&id, email, username, hash_password(&password), display, if total == 0 { 1 } else { 0 }, now()],
    )
    .await?;
    if let Some(invite) = &invite {
        consume_invite(&app, invite, &id).await?;
    }
    let user = first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await?.unwrap();
    let token = create_session(&app, &id, &headers).await?;
    created(json!({ "token": token, "user": public_user(&user) }))
}

pub(crate) async fn create_session(app: &App, user_id: &str, headers: &HeaderMap) -> Res<String> {
    let token = random_token(32);
    let agent: String = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(200).collect();
    run(
        &app.pool,
        "INSERT INTO sessions (token_hash, user_id, expires_at, created_at, user_agent) VALUES (?,?,?,?,?)",
        p![sha256_hex(&token), user_id, now() + SESSION_TTL, now(), agent],
    )
    .await?;
    Ok(token)
}

pub async fn authenticate(app: &App, identifier: &str, password: &str) -> Res<Value> {
    let lowered = identifier.to_lowercase();
    let user = first(
        &app.pool,
        "SELECT * FROM users WHERE (email = ? OR username = ? OR phone = ?) AND status = 'active'",
        p![&lowered, &lowered, identifier],
    )
    .await?;
    match user {
        Some(user) if verify_password(password, user["password_hash"].as_str()) => Ok(user),
        _ => Err(unauthorized("invalid_credentials")),
    }
}

pub async fn login(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let b = body(&bytes);
    require_captcha(&app, &b).await?;
    let user = authenticate(&app, &str_req(&b, "identifier", 256)?, &str_req(&b, "password", 256)?).await?;
    if i(&user, "totp_enabled") != 0 {
        let Some(code) = str_opt(&b, "totp", 16)? else {
            return Err(unauthorized("totp_required"));
        };
        let secret = s(&user, "totp_secret").to_string();
        if secret.is_empty() || call_domain("totp.verify", json!({ "secret": secret, "code": code, "at": now() }))?["ok"] != true {
            return Err(unauthorized("invalid_totp"));
        }
    }
    let token = create_session(&app, s(&user, "id"), &headers).await?;
    ok(json!({ "token": token, "user": public_user(&user) }))
}

fn otpauth_url(secret: &str, account: &str) -> String {
    let label = urlencode(&format!("FastTier:{account}"));
    format!("otpauth://totp/{label}?secret={secret}&issuer=FastTier&algorithm=SHA1&digits=6&period=30")
}

/// Percent-encodes everything except unreserved characters, so the label in an
/// `otpauth://` URL is spelled the same by both backends.
fn urlencode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Starts two-factor enrolment: the secret is kept pending until a code proves it.
pub async fn totp_setup(State(app): State<App>, headers: HeaderMap) -> Out {
    use rand::RngCore;
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    if i(&user, "totp_enabled") != 0 {
        return Err(conflict("totp_already_enabled"));
    }
    let mut seed = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut seed);
    let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let secret = call_domain("totp.secret", json!({ "seed_hex": seed_hex }))?["secret"].as_str().unwrap_or_default().to_string();
    run(&app.pool, "UPDATE users SET totp_pending = ? WHERE id = ?", p![&secret, s(&user, "id")]).await?;
    let account = user["email"].as_str().or(user["username"].as_str()).unwrap_or("account").to_string();
    ok(json!({ "secret": secret, "otpauth_url": otpauth_url(&secret, &account) }))
}

pub async fn totp_enable(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let b = body(&bytes);
    let code = str_req(&b, "code", 16)?;
    let pending = user["totp_pending"].as_str().unwrap_or_default().to_string();
    if pending.is_empty() {
        return Err(bad("totp_not_started"));
    }
    if call_domain("totp.verify", json!({ "secret": pending, "code": code, "at": now() }))?["ok"] != true {
        return Err(unauthorized("invalid_totp"));
    }
    run(&app.pool, "UPDATE users SET totp_secret = ?, totp_pending = NULL, totp_enabled = 1 WHERE id = ?", p![&pending, s(&user, "id")]).await?;
    audit(&app, None, Some(s(&user, "id")), "user.totp_enable", "user", s(&user, "id"), json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn totp_disable(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let b = body(&bytes);
    let password = str_req(&b, "password", 256)?;
    let identifier = user["email"].as_str().or(user["username"].as_str()).unwrap_or_default().to_string();
    authenticate(&app, &identifier, &password).await?;
    run(&app.pool, "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled = 0 WHERE id = ?", p![s(&user, "id")]).await?;
    audit(&app, None, Some(s(&user, "id")), "user.totp_disable", "user", s(&user, "id"), json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn logout(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    if let Some(session) = &c.session {
        run(&app.pool, "DELETE FROM sessions WHERE token_hash = ?", p![session]).await?;
    }
    ok(json!({ "ok": true }))
}

pub async fn me(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?;
    let rows = if i(user, "is_super_admin") != 0 {
        all(&app.pool, "SELECT o.*, 'owner' AS role FROM organizations o WHERE NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = o.id AND m.user_id = ? AND m.status = 'suspended') ORDER BY o.name", p![s(user, "id")]).await?
    } else {
        all(
            &app.pool,
            "SELECT o.*, m.role FROM org_members m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? AND m.status = 'active' ORDER BY o.name",
            p![s(user, "id")],
        )
        .await?
    };
    let orgs: Vec<Value> = rows
        .iter()
        .map(|o| {
            let mut view = org_view(o);
            view["role"] = o["role"].clone();
            view
        })
        .collect();
    ok(json!({ "user": public_user(user), "orgs": orgs }))
}

pub async fn list_tokens(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let rows = all(
        &app.pool,
        "SELECT id, name, prefix, expires_at, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC",
        p![s(&user, "id")],
    )
    .await?;
    ok(json!({ "tokens": rows }))
}

pub async fn create_token(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let b = body(&bytes);
    let name = str_req(&b, "name", 120)?;
    let expires_at: Option<i64> = match &b["expires_in"] {
        Value::Null => None,
        days => Some(days.as_i64().filter(|days| (1..=3650).contains(days)).map(|days| now() + days * 86_400).ok_or_else(|| bad("invalid_request").msg("expires_in is a number of days, 1 to 3650"))?),
    };
    let token = format!("fta_{}", random_token(32));
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, expires_at, created_at) VALUES (?,?,?,?,?,?,?)",
        p![&id, s(&user, "id"), &name, &token[..12], sha256_hex(&token), expires_at, now()],
    )
    .await?;
    audit(&app, None, Some(s(&user, "id")), "token.create", "api_token", &id, json!({ "name": name })).await?;
    created(json!({ "id": id, "token": token, "prefix": &token[..12] }))
}

pub async fn delete_token(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    if run(&app.pool, "DELETE FROM api_tokens WHERE id = ? AND user_id = ?", p![&id, s(&user, "id")]).await? == 0 {
        return Err(not_found("not_found"));
    }
    audit(&app, None, Some(s(&user, "id")), "token.delete", "api_token", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ---------------------------------------------------------- organizations

pub async fn discover(State(app): State<App>, Query(q): Query<HashMap<String, String>>) -> Out {
    let q = q.get("q").map(|v| v.trim().to_lowercase()).unwrap_or_default();
    let like = format!("%{q}%");
    let rows = all(
        &app.pool,
        "SELECT * FROM organizations WHERE (hidden = 0 AND (? = '' OR lower(name) LIKE ? OR slug LIKE ?)) OR slug = ? ORDER BY name LIMIT 50",
        p![&q, &like, &like, &q],
    )
    .await?;
    let orgs: Vec<Value> = rows
        .iter()
        .map(|o| json!({ "id": o["id"], "slug": o["slug"], "name": o["name"], "self_enroll": i(o, "self_enroll") != 0, "allow_pending": i(o, "allow_pending") != 0 }))
        .collect();
    ok(json!({ "orgs": orgs }))
}

pub async fn create_org(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?;
    let b = body(&bytes);
    let name = str_req(&b, "name", 100)?;
    let slug = str_req(&b, "slug", 48)?.to_lowercase();
    let valid = slug.len() >= 2
        && slug.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err(bad("invalid_slug"));
    }
    if exists(&app.pool, "SELECT 1 FROM organizations WHERE slug = ?", p![&slug]).await? {
        return Err(conflict("slug_taken"));
    }
    let id = uuid();
    batch(
        &app.pool,
        vec![
            (
                "INSERT INTO organizations (id, slug, name, hidden, self_enroll, allow_pending, created_at) VALUES (?,?,?,?,?,?,?)",
                p![&id, &slug, name, flag(&b, "hidden")?.unwrap_or(0), flag(&b, "self_enroll")?.unwrap_or(0), flag(&b, "allow_pending")?.unwrap_or(0), now()],
            ),
            ("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)", p![&id, s(user, "id"), "owner", now()]),
        ],
    )
    .await?;
    audit(&app, Some(&id), Some(s(user, "id")), "org.create", "org", &id, json!({})).await?;
    let org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![&id]).await?.unwrap();
    created(org_view(&org))
}

pub async fn get_org(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let mut view = org_view(&a.org);
    view["role"] = json!(a.role);
    ok(view)
}

pub async fn patch_org(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let b = body(&bytes);
    let mut sets: Vec<String> = vec![];
    let mut values: Vec<P> = vec![];
    if let Some(name) = str_opt(&b, "name", 100)? {
        sets.push("name = ?".into());
        values.push(name.into());
    }
    for key in ["hidden", "self_enroll", "allow_pending"] {
        if let Some(v) = flag(&b, key)? {
            sets.push(format!("{key} = ?"));
            values.push(v.into());
        }
    }
    if !b["max_terminals_per_user"].is_null() {
        let n = b["max_terminals_per_user"].as_i64().filter(|n| (0..=10000).contains(n));
        let Some(n) = n else { return Err(bad("invalid_request").msg("max_terminals_per_user")) };
        sets.push("max_terminals_per_user = ?".into());
        values.push(n.into());
    }
    if !b["device_key_days"].is_null() {
        let n = b["device_key_days"].as_i64().filter(|n| (0..=3650).contains(n));
        let Some(n) = n else { return Err(bad("invalid_request").msg("device_key_days")) };
        sets.push("device_key_days = ?".into());
        values.push(n.into());
    }
    if !sets.is_empty() {
        values.push(s(&a.org, "id").into());
        run(&app.pool, &format!("UPDATE organizations SET {}, revision = revision + 1 WHERE id = ?", sets.join(", ")), values).await?;
        audit(&app, Some(s(&a.org, "id")), Some(s(&a.user, "id")), "org.update", "org", s(&a.org, "id"), b.clone()).await?;
    }
    let org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![s(&a.org, "id")]).await?.unwrap();
    ok(org_view(&org))
}

// --------------------------------------------------------------- members

pub async fn list_members(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(
        &app.pool,
        "SELECT u.id, u.email, u.username, u.display_name, m.role, m.status, m.created_at FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.created_at",
        p![s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "members": rows }))
}

async fn owner_count(app: &App, org_id: &str) -> Res<i64> {
    Ok(i(&first(&app.pool, "SELECT COUNT(*) AS n FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.role = 'owner' AND m.status = 'active' AND u.status = 'active'", p![org_id]).await?.unwrap(), "n"))
}

/// Adds an account by email, creating a password-less one when it does not
/// exist yet. Directory sync mirrors an external directory through this; the
/// account finishes onboarding with password recovery.
pub async fn add_member(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let b = body(&bytes);
    let email = str_req(&b, "email", 254)?.trim().to_lowercase();
    if !crate::account::is_email(&email) {
        return Err(bad("invalid_email"));
    }
    let role = str_opt(&b, "role", 64)?.unwrap_or_else(|| "member".into());
    // Ownership is granted through role changes, never by adding an account.
    if !ROLES.contains(&role.as_str()) || role == "owner" {
        return Err(bad("invalid_role"));
    }
    let requested_name = str_opt(&b, "display_name", 100)?;
    let display_name = requested_name.clone().unwrap_or_else(|| email.split('@').next().unwrap_or(&email).to_string());
    let org_id = s(&a.org, "id").to_string();
    let user_id = match first(&app.pool, "SELECT id FROM users WHERE lower(email) = ?", p![&email]).await? {
        Some(user) => {
            let id = s(&user, "id").to_string();
            if exists(&app.pool, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, &id]).await? {
                return Err(conflict("already_member"));
            }
            if requested_name.is_some() {
                run(&app.pool, "UPDATE users SET display_name = ? WHERE id = ?", p![&display_name, &id]).await?;
            }
            id
        }
        None => {
            let id = uuid();
            run(&app.pool, "INSERT INTO users (id, email, display_name, status, created_at) VALUES (?,?,?,?,?)", p![&id, &email, &display_name, "active", now()]).await?;
            id
        }
    };
    run(&app.pool, "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)", p![&org_id, &user_id, &role, now()]).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "member.add", "user", &user_id, json!({ "email": email, "role": role })).await?;
    crate::webhooks::emit(&app, &org_id, "member.joined", json!({ "user_id": user_id, "email": email, "role": role }));
    let member = first(
        &app.pool,
        "SELECT u.id, u.email, u.username, u.display_name, m.role, m.status, m.created_at FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.user_id = ?",
        p![&org_id, &user_id],
    )
    .await?
    .unwrap();
    created(member)
}

pub async fn patch_member(State(app): State<App>, headers: HeaderMap, Path((org, user)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let b = body(&bytes);
    let org_id = s(&a.org, "id").to_string();
    if b.get("status").is_some() {
        let status = str_req(&b, "status", 16)?;
        if !["active", "suspended"].contains(&status.as_str()) || b.get("role").is_some() {
            return Err(bad("invalid_request"));
        }
        let member = first(&app.pool, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, &user]).await?.ok_or_else(|| not_found("member_not_found"))?;
        if s(&member, "role") == "owner" {
            if a.role != "owner" { return Err(forbidden("forbidden")); }
            if status == "suspended" && s(&member, "status") == "active" && owner_count(&app, &org_id).await? <= 1 { return Err(bad("last_owner")); }
        }
        if s(&member, "status") != status {
            run(&app.pool, "UPDATE org_members SET status = ? WHERE org_id = ? AND user_id = ?", p![&status, &org_id, &user]).await?;
            bump(&app, &org_id).await?;
            audit(&app, Some(&org_id), Some(s(&a.user, "id")), "member.status", "user", &user, json!({ "status": status })).await?;
        }
        return ok(json!({ "ok": true }));
    }
    let role = str_req(&b, "role", 64)?;
    if !ROLES.contains(&role.as_str()) {
        return Err(bad("invalid_role"));
    }
    let current = first(&app.pool, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, &user])
        .await?
        .ok_or_else(|| not_found("member_not_found"))?;
    if a.role != "owner" && (role == "owner" || s(&current, "role") == "owner") {
        return Err(forbidden("forbidden"));
    }
    if s(&current, "status") == "active" && s(&current, "role") == "owner" && role != "owner" && owner_count(&app, &org_id).await? <= 1 {
        return Err(bad("last_owner"));
    }
    run(&app.pool, "UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ?", p![&role, &org_id, &user]).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "member.role", "user", &user, json!({ "role": role })).await?;
    ok(json!({ "ok": true }))
}

pub async fn delete_member(State(app): State<App>, headers: HeaderMap, Path((org, user)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let org_id = s(&a.org, "id").to_string();
    let current = first(&app.pool, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, &user])
        .await?
        .ok_or_else(|| not_found("member_not_found"))?;
    if s(&current, "role") == "owner" {
        if a.role != "owner" {
            return Err(forbidden("forbidden"));
        }
        if s(&current, "status") == "active" && owner_count(&app, &org_id).await? <= 1 {
            return Err(bad("last_owner"));
        }
    }
    batch(
        &app.pool,
        vec![
            ("DELETE FROM org_members WHERE org_id = ? AND user_id = ?", p![&org_id, &user]),
            ("DELETE FROM terminals WHERE org_id = ? AND user_id = ?", p![&org_id, &user]),
            ("UPDATE nodes SET owner_user_id = NULL WHERE org_id = ? AND owner_user_id = ?", p![&org_id, &user]),
        ],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "member.remove", "user", &user, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ----------------------------------------------------------- invitations

async fn usable_invite(app: &App, code: &str) -> Res<Value> {
    let invite = first(&app.pool, "SELECT * FROM invitations WHERE code = ?", p![code]).await?.ok_or_else(|| bad("invalid_invite"))?;
    if invite["expires_at"].as_i64().is_some_and(|t| t < now()) {
        return Err(bad("invite_expired"));
    }
    if i(&invite, "used_count") >= i(&invite, "max_uses") {
        return Err(bad("invite_exhausted"));
    }
    Ok(invite)
}

async fn consume_invite(app: &App, invite: &Value, user_id: &str) -> Res<()> {
    if exists(&app.pool, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", p![s(invite, "org_id"), user_id]).await? {
        return Ok(());
    }
    batch(
        &app.pool,
        vec![
            ("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)", p![s(invite, "org_id"), user_id, s(invite, "role"), now()]),
            ("UPDATE invitations SET used_count = used_count + 1 WHERE id = ?", p![s(invite, "id")]),
        ],
    )
    .await?;
    audit(app, Some(s(invite, "org_id")), Some(user_id), "invite.accept", "invitation", s(invite, "id"), json!({})).await
}

pub async fn create_invitation(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let b = body(&bytes);
    let kind = str_opt(&b, "kind", 16)?.unwrap_or_else(|| "code".into());
    if !["code", "link", "email", "phone"].contains(&kind.as_str()) {
        return Err(bad("invalid_kind"));
    }
    let target = str_opt(&b, "target", 256)?;
    if (kind == "email" || kind == "phone") && target.is_none() {
        return Err(bad("invalid_request").msg("target is required"));
    }
    if kind == "email" && !crate::account::is_email(target.as_deref().unwrap_or_default()) {
        return Err(bad("invalid_email"));
    }
    if kind == "phone" && !crate::account::is_phone(target.as_deref().unwrap_or_default()) {
        return Err(bad("invalid_phone"));
    }
    let role = str_opt(&b, "role", 64)?.unwrap_or_else(|| "member".into());
    if !ROLES.contains(&role.as_str()) || role == "owner" {
        return Err(bad("invalid_role"));
    }
    let max_uses = if b["max_uses"].is_null() { 1 } else { b["max_uses"].as_i64().filter(|n| (1..=100000).contains(n)).ok_or_else(|| bad("invalid_request").msg("max_uses"))? };
    let expires_in = if b["expires_in"].is_null() { 7 * 86400 } else { b["expires_in"].as_i64().unwrap_or(0) };
    let id = uuid();
    let code = random_token(12);
    let org_id = s(&a.org, "id").to_string();
    let expires_at = if expires_in > 0 { P::I(now() + expires_in) } else { P::N };
    run(
        &app.pool,
        "INSERT INTO invitations (id, org_id, code, kind, target, role, max_uses, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        vec![id.clone().into(), org_id.clone().into(), code.clone().into(), kind.clone().into(), target.clone().into(), role.clone().into(), max_uses.into(), expires_at, s(&a.user, "id").into(), now().into()],
    )
    .await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "invite.create", "invitation", &id, json!({ "kind": kind, "role": role })).await?;
    if kind == "email" || kind == "phone" {
        let base = crate::account::setting(&app, "public_url").await.unwrap_or_default();
        let link = format!("{}/#/p/join/{code}", base.trim_end_matches('/'));
        let target = target.as_deref().unwrap_or_default();
        let org_name = s(&a.org, "name");
        let validity = if expires_in > 0 { format!("It expires in {} days.", expires_in / 86400) } else { "It does not expire.".to_string() };
        let notice = format!("You have been invited to join {org_name} on FastTier as {role}.\n\nOpen {link} to accept.\n\n{validity}");
        let outcome = if kind == "email" {
            crate::account::send_mail(&app, target, &format!("Join {org_name} on FastTier"), &notice).await
        } else {
            crate::account::send_sms(&app, target, &notice).await
        };
        if let Err(error) = outcome {
            tracing::warn!(code = %error.code, message = %error.message, "invitation message not recorded");
        }
    }
    created(json!({ "id": id, "code": code, "kind": kind, "target": target, "role": role, "max_uses": max_uses, "link": format!("/#/p/join/{code}") }))
}

pub async fn list_invitations(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let rows = all(
        &app.pool,
        "SELECT id, code, kind, target, role, max_uses, used_count, expires_at, created_at FROM invitations WHERE org_id = ? ORDER BY created_at DESC",
        p![s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "invitations": rows }))
}

pub async fn delete_invitation(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let changed = run(&app.pool, "DELETE FROM invitations WHERE id = ? AND org_id = ?", p![&id, s(&a.org, "id")]).await?;
    if changed == 0 {
        return Err(not_found("not_found"));
    }
    audit(&app, Some(s(&a.org, "id")), Some(s(&a.user, "id")), "invite.delete", "invitation", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn accept_invitation(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?;
    let b = body(&bytes);
    let invite = usable_invite(&app, &str_req(&b, "code", 256)?).await?;
    consume_invite(&app, &invite, s(user, "id")).await?;
    let org = first(&app.pool, "SELECT * FROM organizations WHERE id = ?", p![s(&invite, "org_id")]).await?.unwrap();
    crate::webhooks::emit(&app, s(&org, "id"), "member.joined", json!({ "user_id": s(user, "id"), "email": user["email"], "role": invite["role"] }));
    ok(json!({ "org": org_view(&org), "role": invite["role"] }))
}

pub async fn audit_log(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, Query(q): Query<HashMap<String, String>>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(AUDIT)).await?;
    let limit = q.get("limit").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(50).min(200);
    let rows = all(
        &app.pool,
        "SELECT id, actor_user_id, action, target_kind, target_id, detail, created_at FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        p![s(&a.org, "id"), limit],
    )
    .await?;
    let logs: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            r["detail"] = serde_json::from_str(s(&r, "detail")).unwrap_or_else(|_| json!({}));
            r
        })
        .collect();
    ok(json!({ "logs": logs }))
}

