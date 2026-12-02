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
const SETTINGS: &[&str] = &["registration", "billing_enforce", "billing_default_entitlements"];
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

fn require_super(c: &Ctx) -> Res<&Value> {
    let user = c.user()?;
    if i(user, "is_super_admin") == 0 {
        return Err(forbidden("forbidden"));
    }
    Ok(user)
}

fn payment_required(code: &str) -> ApiError {
    ApiError::new(StatusCode::PAYMENT_REQUIRED, code)
}

async fn setting(app: &App, key: &str) -> Res<Option<String>> {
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
        map.insert(s(row, "key").to_string(), row["value"].clone());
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
        _ => {}
    }
    run(&app.pool, "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", p![&key, &value]).await?;
    audit(&app, None, Some(&user_id), "setting.update", "setting", &key, json!({ "value": value })).await?;
    ok(json!({ "key": key, "value": value }))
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
