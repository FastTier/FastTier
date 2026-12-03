//! Billing: product catalogue, wallets, orders, subscriptions, redeem codes and entitlements.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::{App, access::*, p, util::*};

const BILLING: &[&str] = &["owner", "admin", "billing_admin"];
const SETTINGS: &[&str] = &["registration", "billing_enforce", "billing_default_entitlements", "public_url", "epay_url", "epay_pid", "epay_key", "mail_provider", "mail_from", "resend_key", "oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_label", "sms_provider", "sms_webhook_url", "sms_webhook_token", "captcha_provider", "turnstile_site_key", "turnstile_secret", "turnstile_verify_url", "turnstile_script_url", "passkey_rp_id", "passkey_rp_name", "passkey_origin", "stripe_secret", "stripe_webhook_secret", "stripe_base_url", "stripe_currency", "alert_offline_seconds", "brand_name", "brand_logo_url", "scim_token", "legacy_webhook_secret", "legacy_internal_token"];
const SECRET_SETTINGS: &[&str] = &["epay_key", "resend_key", "oidc_client_secret", "sms_webhook_token", "turnstile_secret", "stripe_secret", "stripe_webhook_secret", "scim_token", "legacy_webhook_secret", "legacy_internal_token"];
const MASK: &str = "********";
const MAX_MONEY: i64 = 1_000_000_000_000;

fn cents(v: &Value, key: &str, min: i64) -> Res<i64> {
    match v.as_i64() {
        Some(n) if (min..=MAX_MONEY).contains(&n) => Ok(n),
        _ => Err(bad("invalid_request").msg(format!("{key} must be an integer >= {min}"))),
    }
}

fn opt_cents(b: &Value, key: &str, default: i64, min: i64) -> Res<i64> {
    if b[key].is_null() { Ok(default) } else { cents(&b[key], key, min) }
}

pub(crate) fn require_super(c: &Ctx) -> Res<&Value> {
    let user = c.user()?;
    if i(user, "is_super_admin") == 0 {
        return Err(forbidden("forbidden"));
    }
    Ok(user)
}

fn payment_required(code: &str) -> ApiError {
    ApiError::new(StatusCode::PAYMENT_REQUIRED, code)
}

pub(crate) async fn setting(app: &App, key: &str) -> Res<Option<String>> {
    Ok(first(&app.pool, "SELECT value FROM settings WHERE key = ?", p![key]).await?.map(|r| s(&r, "value").to_string()))
}

pub async fn enforcing(app: &App) -> Res<bool> {
    Ok(setting(app, "billing_enforce").await?.as_deref() == Some("1"))
}

/// Plans, add-ons and the free-tier default merged into one set of quotas.
pub async fn entitlements_of(app: &App, org_id: &str) -> Res<Value> {
    let subs = all(
        &app.pool,
        "SELECT s.qty, p.kind, p.payload FROM subscriptions s JOIN products p ON p.id = s.product_id WHERE s.org_id = ? AND (s.expires_at IS NULL OR s.expires_at > ?)",
        p![org_id, now()],
    )
    .await?;
    let default: Value = serde_json::from_str(&setting(app, "billing_default_entitlements").await?.unwrap_or_else(|| "{}".into())).unwrap_or_else(|_| json!({}));
    let mut plans = vec![default];
    let mut addons = vec![];
    for sub in &subs {
        let payload: Value = serde_json::from_str(s(sub, "payload")).unwrap_or_else(|_| json!({}));
        let qty = i(sub, "qty");
        if s(sub, "kind") == "plan" {
            for _ in 0..qty {
                plans.push(payload.clone());
            }
        } else {
            let mut addon = payload;
            addon["qty"] = json!(qty);
            addons.push(addon);
        }
    }
    call_domain("pricing.entitlements", json!({ "plans": plans, "addons": addons }))
}

pub async fn enforce_quota(app: &App, org_id: &str, resource: &str) -> Res<()> {
    if !enforcing(app).await? {
        return Ok(());
    }
    let quota = entitlements_of(app, org_id).await?[resource].clone();
    if quota == json!("unlimited") {
        return Ok(());
    }
    let limit = quota.as_i64().unwrap_or(0);
    let used = i(&first(&app.pool, &format!("SELECT COUNT(*) AS n FROM {resource} WHERE org_id = ?"), p![org_id]).await?.unwrap(), "n");
    if used >= limit {
        return Err(payment_required("quota_exceeded").msg(format!("the {resource} allowance of {limit} is used up")));
    }
    Ok(())
}

async fn balance_of(app: &App, org_id: &str) -> Res<i64> {
    Ok(first(&app.pool, "SELECT balance_cents FROM wallets WHERE org_id = ?", p![org_id]).await?.map(|w| i(&w, "balance_cents")).unwrap_or(0))
}

/// Moves money in or out of an organization's wallet and records the ledger entry.
async fn move_money(app: &App, org_id: &str, delta: i64, kind: &str, reference: &str, note: &str) -> Res<i64> {
    if delta > 0 {
        run(
            &app.pool,
            "INSERT INTO wallets (org_id, balance_cents, updated_at) VALUES (?,?,?) ON CONFLICT(org_id) DO UPDATE SET balance_cents = balance_cents + excluded.balance_cents, updated_at = excluded.updated_at",
            p![org_id, delta, now()],
        )
        .await?;
    } else {
        let changed = run(
            &app.pool,
            "UPDATE wallets SET balance_cents = balance_cents + ?, updated_at = ? WHERE org_id = ? AND balance_cents + ? >= 0",
            p![delta, now(), org_id, delta],
        )
        .await?;
        if changed == 0 {
            return Err(payment_required("insufficient_balance"));
        }
    }
    let balance = balance_of(app, org_id).await?;
    run(
        &app.pool,
        "INSERT INTO wallet_ledger (id, org_id, delta_cents, balance_after, kind, ref, note, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![uuid(), org_id, delta, balance, kind, reference, note.chars().take(200).collect::<String>(), now()],
    )
    .await?;
    Ok(balance)
}

fn product_view(row: &Value) -> Value {
    json!({
        "id": row["id"], "code": row["code"], "kind": row["kind"], "name": row["name"], "description": row["description"],
        "price_cents": row["price_cents"], "months": row["months"], "payload": json_col_obj(row, "payload"),
        "active": i(row, "active") != 0, "sort": row["sort"],
    })
}

fn json_col_obj(v: &Value, key: &str) -> Value {
    serde_json::from_str(s(v, key)).unwrap_or_else(|_| json!({}))
}

fn check_payload(kind: &str, payload: &Value) -> Res<()> {
    if !payload.is_object() {
        return Err(bad("invalid_request").msg("payload"));
    }
    if kind == "plan" {
        call_domain("pricing.entitlements", json!({ "plans": [payload] }))?;
    } else {
        let mut addon = payload.clone();
        addon["qty"] = json!(1);
        call_domain("pricing.entitlements", json!({ "plans": [], "addons": [addon] }))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- catalogue

pub async fn public_products(State(app): State<App>, headers: HeaderMap) -> Out {
    ctx(&app, &headers).await?.user()?;
    let rows = all(&app.pool, "SELECT * FROM products WHERE active = 1 ORDER BY sort, price_cents", p![]).await?;
    ok(json!({ "products": rows.iter().map(product_view).collect::<Vec<_>>() }))
}

pub async fn admin_products(State(app): State<App>, headers: HeaderMap) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let rows = all(&app.pool, "SELECT * FROM products ORDER BY sort, price_cents", p![]).await?;
    ok(json!({ "products": rows.iter().map(product_view).collect::<Vec<_>>() }))
}

pub async fn create_product(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    let b = body(&bytes);
    let code = str_req(&b, "code", 40)?;
    let valid = code.len() >= 2
        && code.chars().next().is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        && code.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'));
    if !valid {
        return Err(bad("invalid_request").msg("code"));
    }
    let kind = str_req(&b, "kind", 16)?;
    if kind != "plan" && kind != "addon" {
        return Err(bad("invalid_kind"));
    }
    check_payload(&kind, &b["payload"])?;
    if exists(&app.pool, "SELECT 1 FROM products WHERE code = ?", p![&code]).await? {
        return Err(conflict("code_taken"));
    }
    let name = str_req(&b, "name", 100)?;
    let description = str_opt(&b, "description", 500)?.unwrap_or_default();
    let price = cents(&b["price_cents"], "price_cents", 0)?;
    let months = opt_cents(&b, "months", 1, 0)?;
    let sort = opt_cents(&b, "sort", 0, 0)?;
    let active = flag(&b, "active")?.unwrap_or(1);
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO products (id, code, kind, name, description, price_cents, months, payload, active, sort, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        p![&id, &code, &kind, &name, &description, price, months, b["payload"].to_string(), active, sort, now()],
    )
    .await?;
    audit(&app, None, Some(&user_id), "product.create", "product", &id, json!({ "code": code })).await?;
    let row = first(&app.pool, "SELECT * FROM products WHERE id = ?", p![&id]).await?.unwrap();
    created(product_view(&row))
}

pub async fn patch_product(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    let product = first(&app.pool, "SELECT * FROM products WHERE id = ?", p![&id]).await?.ok_or_else(|| not_found("product_not_found"))?;
    let b = body(&bytes);
    let mut sets: Vec<&str> = vec![];
    let mut values: Vec<P> = vec![];
    if let Some(name) = str_opt(&b, "name", 100)? {
        sets.push("name = ?");
        values.push(name.into());
    }
    if !b["description"].is_null() {
        sets.push("description = ?");
        values.push(str_opt(&b, "description", 500)?.unwrap_or_default().into());
    }
    if !b["price_cents"].is_null() {
        sets.push("price_cents = ?");
        values.push(cents(&b["price_cents"], "price_cents", 0)?.into());
    }
    if !b["sort"].is_null() {
        sets.push("sort = ?");
        values.push(cents(&b["sort"], "sort", 0)?.into());
    }
    if let Some(active) = flag(&b, "active")? {
        sets.push("active = ?");
        values.push(active.into());
    }
    if !sets.is_empty() {
        values.push(s(&product, "id").into());
        run(&app.pool, &format!("UPDATE products SET {} WHERE id = ?", sets.join(", ")), values).await?;
    }
    audit(&app, None, Some(&user_id), "product.update", "product", &id, json!({})).await?;
    let row = first(&app.pool, "SELECT * FROM products WHERE id = ?", p![&id]).await?.unwrap();
    ok(product_view(&row))
}

// ----------------------------------------------------------------- settings

pub async fn get_settings(State(app): State<App>, headers: HeaderMap) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let rows = all(&app.pool, "SELECT key, value FROM settings", p![]).await?;
    let mut map = serde_json::Map::new();
    for row in rows.iter().filter(|r| SETTINGS.contains(&s(r, "key"))) {
        let masked = SECRET_SETTINGS.contains(&s(row, "key")) && !s(row, "value").is_empty();
        map.insert(s(row, "key").to_string(), if masked { json!(MASK) } else { row["value"].clone() });
    }
    ok(json!({ "settings": map }))
}

pub async fn put_setting(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    let b = body(&bytes);
    let key = str_req(&b, "key", 256)?;
    let value = str_req(&b, "value", 2000)?;
    if !SETTINGS.contains(&key.as_str()) {
        return Err(bad("invalid_setting"));
    }
    match key.as_str() {
        "registration" if !["open", "closed", "invite_only"].contains(&value.as_str()) => return Err(bad("invalid_request").msg("value")),
        "billing_enforce" if !["0", "1"].contains(&value.as_str()) => return Err(bad("invalid_request").msg("value")),
        "billing_default_entitlements" => {
            let parsed: Value = serde_json::from_str(&value).unwrap_or(Value::Null);
            call_domain("pricing.entitlements", json!({ "plans": [parsed] }))?;
        }
        "public_url" | "epay_url" | "oidc_issuer" | "sms_webhook_url" | "turnstile_verify_url" | "turnstile_script_url" | "passkey_origin" | "stripe_base_url" if !is_http_url(&value) => return Err(bad("invalid_request").msg("value must be an http(s) URL")),
        "mail_provider" if !["capture", "resend"].contains(&value.as_str()) => return Err(bad("invalid_request").msg("value")),
        "sms_provider" if !["capture", "webhook"].contains(&value.as_str()) => return Err(bad("invalid_request").msg("value")),
        "captcha_provider" if !["off", "turnstile"].contains(&value.as_str()) => return Err(bad("invalid_request").msg("value")),
        "stripe_currency" if value.len() != 3 || !value.bytes().all(|c| c.is_ascii_lowercase()) => return Err(bad("invalid_request").msg("value must be a three-letter currency code")),
        "alert_offline_seconds" if value.parse::<i64>().map(|seconds| (0..=86400).contains(&seconds)) != Ok(true) => return Err(bad("invalid_request").msg("value must be seconds between 0 and 86400")),
        "brand_name" if value.chars().count() > 40 => return Err(bad("invalid_request").msg("value must be at most 40 characters")),
        "brand_logo_url" if !is_http_url(&value) => return Err(bad("invalid_request").msg("value must be an http(s) URL")),
        "scim_token" if value.len() < 16 => return Err(bad("invalid_request").msg("value must be at least 16 characters")),
        "legacy_webhook_secret" | "legacy_internal_token" if value.len() < 16 => return Err(bad("invalid_request").msg("value must be at least 16 characters")),
        _ => {}
    }
    let secret = SECRET_SETTINGS.contains(&key.as_str());
    run(&app.pool, "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", p![&key, &value]).await?;
    audit(&app, None, Some(&user_id), "setting.update", "setting", &key, if secret { json!({}) } else { json!({ "value": value }) }).await?;
    ok(json!({ "key": key, "value": if secret { MASK.to_string() } else { value } }))
}

fn is_http_url(value: &str) -> bool {
    let rest = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/') && !value.contains(char::is_whitespace))
}

// ------------------------------------------------------------- wallet admin

pub async fn adjust_wallet(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    let org = first(&app.pool, "SELECT id FROM organizations WHERE id = ?", p![&org]).await?.ok_or_else(|| not_found("org_not_found"))?;
    let org_id = s(&org, "id").to_string();
    let b = body(&bytes);
    let delta = cents(&b["cents"], "cents", -MAX_MONEY)?;
    if delta == 0 {
        return Err(bad("invalid_request").msg("cents must not be zero"));
    }
    let note = str_opt(&b, "note", 200)?.unwrap_or_default();
    let balance = move_money(&app, &org_id, delta, "adjust", &user_id, &note).await?;
    audit(&app, Some(&org_id), Some(&user_id), "wallet.adjust", "wallet", &org_id, json!({ "cents": delta })).await?;
    ok(json!({ "balance_cents": balance }))
}

pub async fn list_codes(State(app): State<App>, headers: HeaderMap) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let codes = all(&app.pool, "SELECT id, cents, max_uses, used_count, expires_at, note, created_at FROM redeem_codes ORDER BY created_at DESC LIMIT 200", p![]).await?;
    ok(json!({ "codes": codes }))
}

pub async fn create_code(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    let b = body(&bytes);
    let value = cents(&b["cents"], "cents", 1)?;
    let max_uses = opt_cents(&b, "max_uses", 1, 1)?;
    let expires_at: Option<i64> = if b["expires_in"].is_null() { None } else { Some(now() + cents(&b["expires_in"], "expires_in", 1)?) };
    let code = str_opt(&b, "code", 64)?.unwrap_or_else(|| format!("FTR-{}", random_token(8).to_uppercase()));
    let hash = sha256_hex(&code);
    if exists(&app.pool, "SELECT 1 FROM redeem_codes WHERE code_hash = ?", p![&hash]).await? {
        return Err(conflict("code_taken"));
    }
    let note = str_opt(&b, "note", 200)?.unwrap_or_default();
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO redeem_codes (id, code_hash, cents, max_uses, expires_at, note, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![&id, &hash, value, max_uses, expires_at, &note, &user_id, now()],
    )
    .await?;
    audit(&app, None, Some(&user_id), "redeem_code.create", "redeem_code", &id, json!({ "cents": value })).await?;
    created(json!({ "id": id, "code": code, "cents": value, "max_uses": max_uses }))
}

pub async fn delete_code(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let user_id = s(require_super(&c)?, "id").to_string();
    if run(&app.pool, "DELETE FROM redeem_codes WHERE id = ?", p![&id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    audit(&app, None, Some(&user_id), "redeem_code.delete", "redeem_code", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

// ------------------------------------------------------------ organization

pub async fn summary(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let org_id = s(&a.org, "id").to_string();
    let used = |table: &'static str| {
        let app = app.clone();
        let org_id = org_id.clone();
        async move { Ok::<i64, ApiError>(i(&first(&app.pool, &format!("SELECT COUNT(*) AS n FROM {table} WHERE org_id = ?"), p![&org_id]).await?.unwrap(), "n")) }
    };
    let mut subs = all(
        &app.pool,
        "SELECT s.id, s.product_id, p.name AS product_name, p.kind, s.qty, s.starts_at, s.expires_at FROM subscriptions s JOIN products p ON p.id = s.product_id WHERE s.org_id = ? ORDER BY s.created_at DESC",
        p![&org_id],
    )
    .await?;
    for sub in subs.iter_mut() {
        let active = sub["expires_at"].is_null() || i(sub, "expires_at") > now();
        sub["active"] = json!(active);
    }
    ok(json!({
        "balance_cents": balance_of(&app, &org_id).await?,
        "enforce": enforcing(&app).await?,
        "entitlements": entitlements_of(&app, &org_id).await?,
        "usage": { "networks": used("networks").await?, "nodes": used("nodes").await?, "terminals": used("terminals").await? },
        "subscriptions": subs,
    }))
}

pub async fn ledger(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, Query(q): Query<HashMap<String, String>>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let limit = q.get("limit").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n != 0).unwrap_or(50).clamp(1, 200);
    let entries = all(
        &app.pool,
        "SELECT id, delta_cents, balance_after, kind, ref, note, created_at FROM wallet_ledger WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        p![s(&a.org, "id"), limit],
    )
    .await?;
    ok(json!({ "entries": entries }))
}

pub async fn orders(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let rows = all(
        &app.pool,
        "SELECT id, product_id, product_name, qty, periods, subtotal_cents, discount_cents, total_cents, status, created_at FROM orders WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100",
        p![s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "orders": rows }))
}

pub async fn purchase(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let b = body(&bytes);
    let product = first(&app.pool, "SELECT * FROM products WHERE id = ? AND active = 1", p![str_req(&b, "product_id", 256)?])
        .await?
        .ok_or_else(|| not_found("product_not_found"))?;
    let qty = opt_cents(&b, "qty", 1, 1)?;
    let periods = opt_cents(&b, "periods", 1, 1)?;
    if qty > 1000 || periods > 120 {
        return Err(bad("invalid_request").msg("qty or periods too large"));
    }
    if s(&product, "kind") == "plan" && qty != 1 {
        return Err(bad("invalid_request").msg("plans are bought one at a time"));
    }
    let months = i(&product, "months");
    if months == 0 && periods != 1 {
        return Err(bad("invalid_request").msg("one-off products have a single period"));
    }
    let quote = call_domain(
        "pricing.quote",
        json!({ "items": [{ "unit_cents": product["price_cents"], "qty": qty, "months": if months > 0 { periods } else { 1 } }] }),
    )?;
    let total = i(&quote, "total_cents");

    let order_id = uuid();
    let name = s(&product, "name").to_string();
    if total > 0 {
        move_money(&app, &org_id, -total, "purchase", &order_id, &name).await?;
    }
    let start = now();
    let expires_at: Option<i64> = if months > 0 { Some(start + periods * months * 30 * 86400) } else { None };
    let inserted = batch(
        &app.pool,
        vec![
            (
                "INSERT INTO orders (id, org_id, user_id, product_id, product_name, qty, periods, subtotal_cents, discount_cents, total_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                p![&order_id, &org_id, &user_id, s(&product, "id"), &name, qty, periods, i(&quote, "subtotal_cents"), i(&quote, "discount_cents"), total, "paid", start],
            ),
            (
                "INSERT INTO subscriptions (id, org_id, product_id, order_id, qty, starts_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)",
                p![uuid(), &org_id, s(&product, "id"), &order_id, qty, start, expires_at, start],
            ),
        ],
    )
    .await;
    if let Err(error) = inserted {
        if total > 0 {
            let _ = move_money(&app, &org_id, total, "refund", &order_id, "order failed").await;
        }
        return Err(error);
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(&user_id), "billing.purchase", "order", &order_id, json!({ "product": product["code"], "total_cents": total })).await?;
    created(json!({
        "order_id": order_id, "subtotal_cents": quote["subtotal_cents"], "discount_cents": quote["discount_cents"], "total_cents": total,
        "balance_cents": balance_of(&app, &org_id).await?,
    }))
}

pub async fn redeem(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let b = body(&bytes);
    let code = first(&app.pool, "SELECT * FROM redeem_codes WHERE code_hash = ?", p![sha256_hex(str_req(&b, "code", 64)?.trim())])
        .await?
        .ok_or_else(|| bad("invalid_code"))?;
    if code["expires_at"].as_i64().is_some_and(|t| t < now()) {
        return Err(bad("code_expired"));
    }
    let code_id = s(&code, "id").to_string();
    if exists(&app.pool, "SELECT 1 FROM redemptions WHERE code_id = ? AND org_id = ?", p![&code_id, &org_id]).await? {
        return Err(conflict("already_redeemed"));
    }
    if run(&app.pool, "UPDATE redeem_codes SET used_count = used_count + 1 WHERE id = ? AND used_count < max_uses", p![&code_id]).await? == 0 {
        return Err(bad("code_exhausted"));
    }
    run(&app.pool, "INSERT INTO redemptions (code_id, org_id, user_id, redeemed_at) VALUES (?,?,?,?)", p![&code_id, &org_id, &user_id, now()]).await?;
    let value = i(&code, "cents");
    let balance = move_money(&app, &org_id, value, "redeem", &code_id, s(&code, "note")).await?;
    audit(&app, Some(&org_id), Some(&user_id), "billing.redeem", "redeem_code", &code_id, json!({ "cents": value })).await?;
    ok(json!({ "credited_cents": value, "balance_cents": balance }))
}

// ------------------------------------------------------- payment gateways

const CHANNELS: &[&str] = &["alipay", "wxpay", "qqpay"];

fn money_text(amount_cents: i64) -> String {
    format!("{}.{:02}", amount_cents / 100, amount_cents % 100)
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

struct Epay {
    url: String,
    pid: String,
    key: String,
    public_url: String,
}

async fn epay_config(app: &App) -> Res<Option<Epay>> {
    let (url, pid, key, public_url) = (setting(app, "epay_url").await?, setting(app, "epay_pid").await?, setting(app, "epay_key").await?, setting(app, "public_url").await?);
    Ok(match (url, pid, key, public_url) {
        (Some(url), Some(pid), Some(key), Some(public_url)) if ![&url, &pid, &key, &public_url].iter().any(|v| v.is_empty()) => {
            Some(Epay { url: url.trim_end_matches('/').to_string(), pid, key, public_url: public_url.trim_end_matches('/').to_string() })
        }
        _ => None,
    })
}

struct Stripe {
    secret: String,
    webhook_secret: String,
    base: String,
    currency: String,
    public_url: String,
}

async fn stripe_config(app: &App) -> Res<Option<Stripe>> {
    let (secret, webhook, base, currency, public_url) = (
        setting(app, "stripe_secret").await?,
        setting(app, "stripe_webhook_secret").await?,
        setting(app, "stripe_base_url").await?,
        setting(app, "stripe_currency").await?,
        setting(app, "public_url").await?,
    );
    Ok(match (secret, webhook, public_url) {
        (Some(secret), Some(webhook), Some(public_url)) if !secret.is_empty() && !webhook.is_empty() && !public_url.is_empty() => Some(Stripe {
            secret,
            webhook_secret: webhook,
            base: base.unwrap_or_else(|| "https://api.stripe.com".into()).trim_end_matches('/').to_string(),
            currency: currency.unwrap_or_else(|| "cny".into()),
            public_url: public_url.trim_end_matches('/').to_string(),
        }),
        _ => None,
    })
}

pub async fn providers(State(app): State<App>, headers: HeaderMap) -> Out {
    ctx(&app, &headers).await?.user()?;
    let mut list = Vec::new();
    if epay_config(&app).await?.is_some() {
        list.push(json!({ "id": "epay", "channels": CHANNELS }));
    }
    if stripe_config(&app).await?.is_some() {
        list.push(json!({ "id": "stripe", "channels": ["card"] }));
    }
    ok(json!({ "providers": list }))
}

pub async fn topup(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let b = body(&bytes);
    let provider = str_req(&b, "provider", 32)?;
    let amount = cents(&b["cents"], "cents", 1)?;
    match provider.as_str() {
        "epay" => topup_epay(&app, &org_id, &user_id, &b, amount).await,
        "stripe" => topup_stripe(&app, &org_id, &user_id, &b, amount).await,
        _ => Err(bad("invalid_provider")),
    }
}

async fn topup_epay(app: &App, org_id: &str, user_id: &str, b: &Value, amount: i64) -> Out {
    let channel = str_opt(b, "channel", 16)?.unwrap_or_else(|| "alipay".into());
    if !CHANNELS.contains(&channel.as_str()) {
        return Err(bad("invalid_channel"));
    }
    let config = epay_config(app).await?.ok_or_else(|| bad("provider_unavailable"))?;
    let id = uuid().replace('-', "");
    run(
        &app.pool,
        "INSERT INTO payments (id, org_id, user_id, provider, channel, amount_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![&id, org_id, user_id, "epay", &channel, amount, "pending", now()],
    )
    .await?;
    let params = json!({
        "pid": config.pid, "type": channel, "out_trade_no": id,
        "notify_url": format!("{}/api/platform/v1/payments/epay/notify", config.public_url),
        "return_url": format!("{}/#/p/billing", config.public_url),
        "name": "FastTier top-up", "money": money_text(amount),
    });
    let sign = call_domain("payments.epay_sign", json!({ "params": params, "key": config.key }))?;
    let mut fields: Vec<(String, String)> = params.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
    fields.push(("sign".into(), s(&sign, "sign").to_string()));
    fields.push(("sign_type".into(), "MD5".into()));
    let query = fields.iter().map(|(k, v)| format!("{k}={}", percent_encode(v))).collect::<Vec<_>>().join("&");
    audit(app, Some(org_id), Some(user_id), "billing.topup", "payment", &id, json!({ "cents": amount, "channel": channel })).await?;
    created(json!({ "payment_id": id, "pay_url": format!("{}/submit.php?{query}", config.url) }))
}

async fn topup_stripe(app: &App, org_id: &str, user_id: &str, b: &Value, amount: i64) -> Out {
    let channel = str_opt(b, "channel", 16)?.unwrap_or_else(|| "card".into());
    if channel != "card" {
        return Err(bad("invalid_channel"));
    }
    let config = stripe_config(app).await?.ok_or_else(|| bad("provider_unavailable"))?;
    let id = uuid().replace('-', "");
    run(
        &app.pool,
        "INSERT INTO payments (id, org_id, user_id, provider, channel, amount_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
        p![&id, org_id, user_id, "stripe", "card", amount, "pending", now()],
    )
    .await?;
    let form = [
        ("mode", "payment".to_string()),
        ("success_url", format!("{}/#/p/billing?paid=1", config.public_url)),
        ("cancel_url", format!("{}/#/p/billing", config.public_url)),
        ("client_reference_id", id.clone()),
        ("line_items[0][quantity]", "1".to_string()),
        ("line_items[0][price_data][currency]", config.currency.clone()),
        ("line_items[0][price_data][unit_amount]", amount.to_string()),
        ("line_items[0][price_data][product_data][name]", "FastTier top-up".to_string()),
        ("payment_intent_data[metadata][payment_id]", id.clone()),
    ];
    let payload = form.iter().map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value))).collect::<Vec<_>>().join("&");
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build().map_err(|_| bad("stripe_unavailable"))?;
    let url = match client
        .post(format!("{}/v1/checkout/sessions", config.base))
        .bearer_auth(&config.secret)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(payload)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response.json::<Value>().await.ok().and_then(|value| value["url"].as_str().map(str::to_string)),
        _ => None,
    };
    let Some(url) = url else {
        run(&app.pool, "UPDATE payments SET status = 'failed' WHERE id = ?", p![&id]).await?;
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "stripe_unavailable"));
    };
    audit(app, Some(org_id), Some(user_id), "billing.topup", "payment", &id, json!({ "cents": amount, "channel": "card" })).await?;
    created(json!({ "payment_id": id, "pay_url": url }))
}

pub async fn payments(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(BILLING)).await?;
    let rows = all(
        &app.pool,
        "SELECT id, provider, channel, amount_cents, status, created_at, paid_at FROM payments WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100",
        p![s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "payments": rows }))
}

fn parse_money(text: &str) -> Option<i64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || fraction.len() > 2 || (!fraction.is_empty() && !digits(fraction)) {
        return None;
    }
    let whole: i64 = whole.parse().ok()?;
    let fraction: i64 = format!("{fraction:0<2}").parse().ok()?;
    whole.checked_mul(100)?.checked_add(fraction)
}

/// The gateway calls this with a signed GET (or form POST); the body must be exactly `success` once handled.
pub async fn epay_notify(State(app): State<App>, axum::extract::Form(params): axum::extract::Form<HashMap<String, String>>) -> Res<(StatusCode, &'static str)> {
    const FAIL: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "fail");
    let Some(config) = epay_config(&app).await? else { return Ok(FAIL) };
    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
    if get("pid") != config.pid {
        return Ok(FAIL);
    }
    let received: std::collections::BTreeMap<_, _> = params.iter().collect();
    if !call_domain("payments.epay_verify", json!({ "params": received, "key": config.key }))?["valid"].as_bool().unwrap_or(false) {
        return Ok(FAIL);
    }
    let Some(payment) = first(&app.pool, "SELECT * FROM payments WHERE id = ? AND provider = 'epay'", p![get("out_trade_no")]).await? else { return Ok(FAIL) };
    if get("trade_status") != "TRADE_SUCCESS" {
        return Ok((StatusCode::OK, "success"));
    }
    if parse_money(get("money")) != Some(i(&payment, "amount_cents")) {
        return Ok(FAIL);
    }
    let reference: String = get("trade_no").chars().take(100).collect();
    let claimed = run(&app.pool, "UPDATE payments SET status = 'paid', paid_at = ?, provider_ref = ? WHERE id = ? AND status = 'pending'", p![now(), &reference, s(&payment, "id")]).await?;
    if claimed == 1 {
        let credited = move_money(&app, s(&payment, "org_id"), i(&payment, "amount_cents"), "topup", s(&payment, "id"), &format!("epay {}", s(&payment, "channel"))).await;
        if let Err(error) = credited {
            run(&app.pool, "UPDATE payments SET status = 'pending', paid_at = NULL WHERE id = ?", p![s(&payment, "id")]).await?;
            return Err(error);
        }
        audit(&app, Some(s(&payment, "org_id")), Some(s(&payment, "user_id")), "billing.paid", "payment", s(&payment, "id"), json!({ "cents": i(&payment, "amount_cents") })).await?;
        crate::webhooks::emit(&app, s(&payment, "org_id"), "payment.paid", json!({ "payment_id": s(&payment, "id"), "amount_cents": i(&payment, "amount_cents"), "provider": "epay", "channel": s(&payment, "channel") }));
    }
    Ok((StatusCode::OK, "success"))
}

fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// Stripe signs `{t}.{raw body}` with HMAC-SHA256 and sends `t=…,v1=…`;
/// a completed checkout credits the wallet exactly once.
pub async fn stripe_webhook(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let Some(config) = stripe_config(&app).await? else { return Err(bad("provider_unavailable")) };
    let signature = headers.get("stripe-signature").and_then(|value| value.to_str().ok()).unwrap_or_default();
    let mut timestamp = None;
    let mut candidates: Vec<String> = Vec::new();
    for part in signature.split(',') {
        let Some((key, value)) = part.trim().split_once('=') else { continue };
        if key == "t" {
            timestamp = value.parse::<i64>().ok();
        } else if key == "v1" {
            candidates.push(value.to_string());
        }
    }
    let Some(timestamp) = timestamp.filter(|t| (now() - t).abs() <= 300) else { return Err(bad("invalid_signature")) };
    let body = String::from_utf8_lossy(&bytes);
    let expected = crate::webhooks::hmac_hex(&config.webhook_secret, format!("{timestamp}.{body}").as_bytes());
    if !candidates.iter().any(|candidate| constant_eq(candidate.as_bytes(), expected.as_bytes())) {
        return Err(bad("invalid_signature"));
    }
    let event: Value = serde_json::from_slice(&bytes).map_err(|_| bad("invalid_event"))?;
    if event["type"].as_str() != Some("checkout.session.completed") {
        return ok(json!({ "ok": true, "ignored": true }));
    }
    let session = &event["data"]["object"];
    if session["payment_status"].as_str() != Some("paid") {
        return ok(json!({ "ok": true, "ignored": true }));
    }
    let payment_id = session["client_reference_id"].as_str().unwrap_or_default();
    let Some(payment) = first(&app.pool, "SELECT * FROM payments WHERE id = ? AND provider = 'stripe'", p![payment_id]).await? else {
        return Err(not_found("payment_not_found"));
    };
    let currency_ok = session["currency"].as_str().is_some_and(|value| value.eq_ignore_ascii_case(&config.currency));
    if session["amount_total"].as_i64() != Some(i(&payment, "amount_cents")) || !currency_ok {
        return Err(bad("amount_mismatch"));
    }
    let reference: String = session["id"].as_str().unwrap_or_default().chars().take(100).collect();
    let claimed = run(&app.pool, "UPDATE payments SET status = 'paid', paid_at = ?, provider_ref = ? WHERE id = ? AND status = 'pending'", p![now(), &reference, s(&payment, "id")]).await?;
    if claimed == 1 {
        let credited = move_money(&app, s(&payment, "org_id"), i(&payment, "amount_cents"), "topup", s(&payment, "id"), "stripe card").await;
        if let Err(error) = credited {
            run(&app.pool, "UPDATE payments SET status = 'pending', paid_at = NULL WHERE id = ?", p![s(&payment, "id")]).await?;
            return Err(error);
        }
        audit(&app, Some(s(&payment, "org_id")), Some(s(&payment, "user_id")), "billing.paid", "payment", s(&payment, "id"), json!({ "cents": i(&payment, "amount_cents") })).await?;
        crate::webhooks::emit(&app, s(&payment, "org_id"), "payment.paid", json!({ "payment_id": s(&payment, "id"), "amount_cents": i(&payment, "amount_cents"), "provider": "stripe", "channel": "card" }));
    }
    ok(json!({ "ok": true }))
}
