//! Webhooks: an organisation's HTTPS endpoints receive a signed JSON body for
//! the events it subscribes to.
//!
//! Every delivery is recorded, so the console can show whether an endpoint
//! answered. The signature is `sha256=` plus the hex HMAC-SHA256 of
//! `<timestamp>.<body>` under the webhook's secret.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::SqlitePool;
use std::time::Duration;

use crate::{App, access::*, p, util::*};

pub const EVENTS: &[&str] = &["member.joined", "node.enrolled", "terminal.enrolled", "plugin.run", "app.grant", "payment.paid", "node.offline", "node.online", "terminal.offline", "terminal.online"];

pub(crate) fn hmac_hex(secret: &str, message: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// `sha256=<hex>` for the `X-Fasttier-Signature` header.
fn sign(secret: &str, timestamp: &str, body: &str) -> String {
    format!("sha256={}", hmac_hex(secret, format!("{timestamp}.{body}").as_bytes()))
}

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"], "url": row["url"], "events": json_col(row, "events"),
        "enabled": i(row, "enabled") != 0, "created_at": row["created_at"],
    })
}

fn events_of(b: &Value) -> Res<Vec<String>> {
    let items = match &b["events"] {
        Value::Null => return Ok(vec![]),
        Value::Array(items) if items.len() <= EVENTS.len() => items,
        _ => return Err(bad("invalid_request").msg("events must be a list")),
    };
    let mut out = Vec::new();
    for item in items {
        let event = item.as_str().unwrap_or_default();
        if !EVENTS.contains(&event) {
            return Err(bad("invalid_event"));
        }
        out.push(event.to_string());
    }
    Ok(out)
}

fn url_of(b: &Value) -> Res<String> {
    let text = str_req(b, "url", 2048)?;
    let url = url::Url::parse(&text).map_err(|_| bad("invalid_url"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(bad("invalid_url"));
    }
    Ok(url.to_string())
}

pub async fn list_webhooks(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(&app.pool, "SELECT * FROM webhooks WHERE org_id = ? ORDER BY created_at", p![s(&a.org, "id")]).await?;
    ok(json!({ "webhooks": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn create_webhook(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let b = body(&bytes);
    let url = url_of(&b)?;
    let events = events_of(&b)?;
    let webhook_id = uuid();
    let secret = format!("whsec_{}", random_token(32));
    run(
        &app.pool,
        "INSERT INTO webhooks (id, org_id, url, secret, events, created_at) VALUES (?,?,?,?,?,?)",
        p![&webhook_id, &org_id, &url, &secret, json!(events).to_string(), now()],
    )
    .await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "webhook.create", "webhook", &webhook_id, json!({ "url": url, "events": events })).await?;
    created(json!({ "id": webhook_id, "secret": secret }))
}

pub async fn patch_webhook(State(app): State<App>, headers: HeaderMap, Path((org, wid)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let row = first(&app.pool, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", p![&wid, &org_id]).await?.ok_or_else(|| not_found("not_found"))?;
    let b = body(&bytes);
    let url = if b["url"].is_null() { s(&row, "url").to_string() } else { url_of(&b)? };
    let events = if b["events"].is_null() { json_col(&row, "events") } else { json!(events_of(&b)?) };
    let enabled = flag(&b, "enabled")?.unwrap_or_else(|| i(&row, "enabled"));
    run(&app.pool, "UPDATE webhooks SET url = ?, events = ?, enabled = ? WHERE id = ?", p![&url, events.to_string(), enabled, &wid]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "webhook.update", "webhook", &wid, json!({ "url": url, "enabled": enabled != 0 })).await?;
    ok(json!({ "ok": true }))
}

pub async fn delete_webhook(State(app): State<App>, headers: HeaderMap, Path((org, wid)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    if run(&app.pool, "DELETE FROM webhooks WHERE id = ? AND org_id = ?", p![&wid, &org_id]).await? == 0 {
        return Err(not_found("not_found"));
    }
    run(&app.pool, "DELETE FROM webhook_deliveries WHERE webhook_id = ?", p![&wid]).await?;
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "webhook.delete", "webhook", &wid, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn list_deliveries(State(app): State<App>, headers: HeaderMap, Path((org, wid)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(
        &app.pool,
        "SELECT id, event, status, response_code, error, created_at FROM webhook_deliveries WHERE webhook_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT 50",
        p![&wid, s(&a.org, "id")],
    )
    .await?;
    ok(json!({ "deliveries": rows }))
}

/// Sends a `test` event now and reports the endpoint's answer.
pub async fn test_webhook(State(app): State<App>, headers: HeaderMap, Path((org, wid)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let row = first(&app.pool, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", p![&wid, &org_id]).await?.ok_or_else(|| not_found("not_found"))?;
    let data = json!({ "message": "FastTier webhook test" });
    let (status, response_code, error) = send(&app.pool, &row, "test", &data).await;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "webhook.test", "webhook", &wid, json!({ "status": status })).await?;
    ok(json!({ "status": status, "response_code": response_code, "error": error }))
}

/// Replays the body of an earlier delivery with a fresh timestamp and signature.
pub async fn retry_delivery(State(app): State<App>, headers: HeaderMap, Path((org, wid, did)): Path<(String, String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let delivery = first(
        &app.pool,
        "SELECT event, payload FROM webhook_deliveries WHERE id = ? AND webhook_id = ? AND org_id = ?",
        p![&did, &wid, &org_id],
    )
    .await?
    .ok_or_else(|| not_found("not_found"))?;
    let hook = first(&app.pool, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", p![&wid, &org_id]).await?.ok_or_else(|| not_found("not_found"))?;
    if i(&hook, "enabled") == 0 {
        return Err(conflict("webhook_disabled"));
    }
    let payload = delivery["payload"].as_str().ok_or_else(|| conflict("payload_unavailable"))?.to_string();
    let event = s(&delivery, "event").to_string();
    let (status, response_code, error, id) = post(&app.pool, &hook, &event, &payload).await;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "webhook.retry", "webhook", &wid, json!({ "delivery": did, "status": status })).await?;
    ok(json!({ "id": id, "status": status, "response_code": response_code, "error": error }))
}

/// Queues deliveries in the background; handlers never wait for an endpoint.
pub fn emit(app: &App, org_id: &str, event: &str, data: Value) {
    let pool = app.pool.clone();
    let (org, event) = (org_id.to_string(), event.to_string());
    tokio::spawn(async move {
        if let Err(error) = deliver(&pool, &org, &event, &data).await {
            tracing::warn!(code = %error.code, message = %error.message, %event, "webhook delivery failed");
        }
    });
}

async fn deliver(pool: &SqlitePool, org_id: &str, event: &str, data: &Value) -> Res<()> {
    let hooks = all(pool, "SELECT * FROM webhooks WHERE org_id = ? AND enabled = 1", p![org_id]).await?;
    for hook in hooks {
        let events: Vec<String> = serde_json::from_value(json_col(&hook, "events")).unwrap_or_default();
        if !events.is_empty() && !events.iter().any(|subscribed| subscribed == event) {
            continue;
        }
        send(pool, &hook, event, data).await;
    }
    Ok(())
}

async fn send(pool: &SqlitePool, hook: &Value, event: &str, data: &Value) -> (String, Option<i64>, String) {
    let body = json!({ "event": event, "org_id": hook["org_id"], "at": now(), "data": data }).to_string();
    let (status, code, error, _) = post(pool, hook, event, &body).await;
    (status, code, error)
}

/// Posts one body, records the attempt and returns its outcome and delivery id.
async fn post(pool: &SqlitePool, hook: &Value, event: &str, body: &str) -> (String, Option<i64>, String, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let timestamp = now().to_string();
    let signature = sign(s(hook, "secret"), &timestamp, body);
    let outcome = match reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
        Err(error) => (None, error.to_string()),
        Ok(client) => match client
            .post(s(hook, "url"))
            .header("content-type", "application/json")
            .header("x-fasttier-event", event)
            .header("x-fasttier-timestamp", &timestamp)
            .header("x-fasttier-signature", &signature)
            .body(body.to_string())
            .send()
            .await
        {
            Ok(response) => (Some(i64::from(response.status().as_u16())), String::new()),
            Err(error) => (None, error.to_string()),
        },
    };
    let (code, error) = outcome;
    let status = if code.is_some_and(|code| (200..300).contains(&code)) && error.is_empty() { "ok" } else { "failed" };
    let error = if status == "failed" && error.is_empty() { format!("HTTP {}", code.unwrap_or(0)) } else { error };
    let id = uuid();
    let _ = run(
        pool,
        "INSERT INTO webhook_deliveries (id, org_id, webhook_id, event, status, response_code, error, payload, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        p![&id, s(hook, "org_id"), s(hook, "id"), event, status, code, &error, body, now()],
    )
    .await;
    (status.to_string(), code, error, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_follow_rfc_4231() {
        assert_eq!(
            hmac_hex("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn the_header_covers_the_timestamp_and_body() {
        let secret = "whsec_test";
        let one = sign(secret, "100", "{\"a\":1}");
        assert!(one.starts_with("sha256="));
        assert_eq!(one.len(), "sha256=".len() + 64);
        assert_ne!(one, sign(secret, "101", "{\"a\":1}"));
        assert_ne!(one, sign(secret, "100", "{\"a\":2}"));
    }

    #[test]
    fn urls_must_be_http_or_https() {
        assert!(url_of(&json!({ "url": "https://example.com/hook" })).is_ok());
        for bad in ["ftp://example.com", "not a url", "file:///etc/passwd"] {
            assert!(url_of(&json!({ "url": bad })).is_err(), "{bad}");
        }
    }
}
