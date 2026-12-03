//! Password recovery: a six-digit, single-use code mailed through a pluggable
//! provider (a capture inbox by default, Resend when configured).

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::HeaderMap,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

use crate::{App, access::*, p, util::*};
use crate::billing::require_super;

const CODE_TTL: i64 = 15 * 60;
const MAX_ATTEMPTS: i64 = 5;
const RESEND_COOLDOWN: i64 = 60;

pub(crate) async fn setting(app: &App, key: &str) -> Option<String> {
    first(&app.pool, "SELECT value FROM settings WHERE key = ?", p![key])
        .await
        .ok()
        .flatten()
        .map(|row| s(&row, "value").to_string())
        .filter(|value| !value.is_empty())
}

/// Records every message in `mail_outbox`; Resend delivery failures are kept as
/// the row's error instead of failing the request that triggered the mail.
pub(crate) async fn send_mail(app: &App, to: &str, subject: &str, body: &str) -> Res<()> {
    let provider = setting(app, "mail_provider").await.unwrap_or_else(|| "capture".into());
    let mut error = String::new();
    let mut used = provider.clone();
    if provider == "resend" {
        match (setting(app, "resend_key").await, setting(app, "mail_from").await) {
            (Some(key), Some(from)) => {
                let _ = rustls::crypto::ring::default_provider().install_default();
                let payload = json!({ "from": from, "to": [to], "subject": subject, "text": body });
                let outcome = match reqwest::Client::builder().timeout(Duration::from_secs(10)).build() {
                    Ok(client) => match client.post("https://api.resend.com/emails").bearer_auth(&key).json(&payload).send().await {
                        Ok(response) if response.status().is_success() => Ok(()),
                        Ok(response) => Err(format!("resend HTTP {}", response.status().as_u16())),
                        Err(caught) => Err(caught.to_string()),
                    },
                    Err(caught) => Err(caught.to_string()),
                };
                if let Err(message) = outcome {
                    error = message.chars().take(500).collect();
                }
            }
            _ => {
                // Without a key Resend cannot deliver; keep the message visible
                // in the outbox so an operator sees what went wrong.
                used = "capture".into();
                error = "resend is not configured".into();
            }
        }
    }
    run(
        &app.pool,
        "INSERT INTO mail_outbox (id, to_addr, subject, body, provider, error, created_at) VALUES (?,?,?,?,?,?,?)",
        p![uuid(), to, subject, body, used, &error, now()],
    )
    .await?;
    Ok(())
}

/// A deliberately small shape check: one `@`, a dotted domain, no whitespace.
pub(crate) fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else { return false };
    !local.is_empty()
        && !domain.is_empty()
        && !value.contains(char::is_whitespace)
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

/// Always answers `{ok:true}` so the endpoint cannot be used to probe accounts.
pub async fn forgot_password(State(app): State<App>, bytes: Bytes) -> Out {
    let b = body(&bytes);
    let email = str_req(&b, "email", 256)?.to_lowercase();
    if !is_email(&email) {
        return Err(bad("invalid_email"));
    }
    let Some(user) = first(&app.pool, "SELECT * FROM users WHERE email = ? AND status = 'active'", p![&email]).await? else {
        return ok(json!({ "ok": true }));
    };
    let recent = first(&app.pool, "SELECT * FROM password_resets WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", p![s(&user, "id")]).await?;
    if recent.as_ref().is_some_and(|row| i(row, "created_at") > now() - RESEND_COOLDOWN) {
        return ok(json!({ "ok": true }));
    }
    run(&app.pool, "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL", p![now(), s(&user, "id")]).await?;
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    run(
        &app.pool,
        "INSERT INTO password_resets (id, user_id, code_hash, attempts, expires_at, created_at) VALUES (?,?,?,0,?,?)",
        p![uuid(), s(&user, "id"), hash_password(&code), now() + CODE_TTL, now()],
    )
    .await?;
    let body = format!("Your FastTier verification code is {code}. It expires in 15 minutes.");
    if let Err(error) = send_mail(&app, &email, "FastTier password reset code", &body).await {
        tracing::warn!(code = %error.code, message = %error.message, "password reset mail not recorded");
    }
    ok(json!({ "ok": true }))
}

pub async fn reset_password(State(app): State<App>, bytes: Bytes) -> Out {
    let b = body(&bytes);
    let email = str_req(&b, "email", 256)?.to_lowercase();
    let code = str_req(&b, "code", 16)?;
    let password = str_req(&b, "password", 256)?;
    if password.chars().count() < 8 {
        return Err(bad("weak_password").msg("password must be at least 8 characters"));
    }
    let Some(user) = first(&app.pool, "SELECT * FROM users WHERE email = ? AND status = 'active'", p![&email]).await? else {
        return Err(bad("invalid_code"));
    };
    let user_id = s(&user, "id").to_string();
    let Some(reset) = first(
        &app.pool,
        "SELECT * FROM password_resets WHERE user_id = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1",
        p![&user_id],
    )
    .await?
    else {
        return Err(bad("invalid_code"));
    };
    if i(&reset, "attempts") >= MAX_ATTEMPTS || i(&reset, "expires_at") < now() {
        return Err(bad("invalid_code"));
    }
    if !verify_password(&code, reset["code_hash"].as_str()) {
        run(&app.pool, "UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?", p![s(&reset, "id")]).await?;
        return Err(bad("invalid_code"));
    }
    run(&app.pool, "UPDATE password_resets SET used_at = ? WHERE id = ?", p![now(), s(&reset, "id")]).await?;
    run(&app.pool, "UPDATE users SET password_hash = ? WHERE id = ?", p![hash_password(&password), &user_id]).await?;
    run(&app.pool, "DELETE FROM sessions WHERE user_id = ?", p![&user_id]).await?;
    audit(&app, None, Some(&user_id), "auth.password_reset", "user", &user_id, json!({})).await?;
    ok(json!({ "ok": true }))
}

/// A small shape check for a phone number: optional `+`, then 6–20 digits.
pub(crate) fn is_phone(value: &str) -> bool {
    let digits = value.strip_prefix('+').unwrap_or(value);
    (6..=20).contains(&digits.chars().count()) && digits.chars().all(|c| c.is_ascii_digit())
}

fn http_client() -> Res<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().timeout(Duration::from_secs(5)).build().map_err(|_| bad("sms_unavailable"))
}

/// Records every message in `sms_outbox`; a gateway failure stays on the row.
pub(crate) async fn send_sms(app: &App, to: &str, body: &str) -> Res<()> {
    let provider = setting(app, "sms_provider").await.unwrap_or_else(|| "capture".into());
    let mut used = provider.clone();
    let mut error = String::new();
    if provider == "webhook" {
        match setting(app, "sms_webhook_url").await {
            Some(url) => {
                let payload = json!({ "to": to, "text": body });
                let mut request = http_client()?.post(&url).json(&payload);
                if let Some(token) = setting(app, "sms_webhook_token").await {
                    request = request.bearer_auth(token);
                }
                match request.send().await {
                    Ok(response) if response.status().is_success() => {}
                    Ok(response) => error = format!("webhook HTTP {}", response.status().as_u16()),
                    Err(caught) => error = caught.to_string().chars().take(500).collect(),
                }
            }
            None => {
                used = "capture".into();
                error = "sms webhook is not configured".into();
            }
        }
    }
    run(
        &app.pool,
        "INSERT INTO sms_outbox (id, to_phone, body, provider, error, created_at) VALUES (?,?,?,?,?,?)",
        p![uuid(), to, body, used, &error, now()],
    )
    .await?;
    Ok(())
}

/// The capture log, newest first; phone invitations land here until delivered.
pub async fn list_sms(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    let c = ctx(&app, &headers).await?;
    require_super(&c)?;
    let limit = q.get("limit").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(50).min(200);
    let rows = all(
        &app.pool,
        "SELECT id, to_phone, body, provider, error, created_at FROM sms_outbox ORDER BY created_at DESC, rowid DESC LIMIT ?",
        p![limit],
    )
    .await?;
    ok(json!({ "messages": rows.into_iter().map(|row| {
        json!({ "id": row["id"], "to": row["to_phone"], "body": row["body"],
                "provider": row["provider"], "error": row["error"], "created_at": row["created_at"] })
    }).collect::<Vec<Value>>() }))
}

/// The capture inbox, newest first; reset codes live here until delivered.
pub async fn list_mail(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    let c = ctx(&app, &headers).await?;
    require_super(&c)?;
    let limit = q.get("limit").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(50).min(200);
    let rows = all(
        &app.pool,
        "SELECT id, to_addr, subject, body, provider, error, created_at FROM mail_outbox ORDER BY created_at DESC, rowid DESC LIMIT ?",
        p![limit],
    )
    .await?;
    ok(json!({ "messages": rows.into_iter().map(|row| {
        json!({ "id": row["id"], "to": row["to_addr"], "subject": row["subject"], "body": row["body"],
                "provider": row["provider"], "error": row["error"], "created_at": row["created_at"] })
    }).collect::<Vec<Value>>() }))
}
