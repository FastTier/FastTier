//! Replay protection for device writes.
//!
//! Control requests are retried after a lost connection. Without a guard a
//! retried report credits usage twice and a retried job result flips a job
//! from `pending` to `done` twice over. A device may therefore send an
//! `Idempotency-Key`; the first response is stored for a day and every replay
//! returns it verbatim. Requests without a key keep working as before.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
};
use serde_json::Value;
use std::future::Future;

use crate::{App, control::Device, p, util::*};

/// How long a stored response stays replayable.
pub const TTL: i64 = 86_400;
/// A reservation this old belongs to an attempt that died; let the device retry.
const STALE: i64 = 300;

fn key_of(headers: &HeaderMap) -> Res<Option<String>> {
    let Some(raw) = headers.get("idempotency-key").or_else(|| headers.get("x-idempotency-key")) else {
        return Ok(None);
    };
    let key = raw.to_str().map_err(|_| bad("invalid_idempotency_key"))?.trim();
    if key.is_empty() {
        return Ok(None);
    }
    if key.len() < 8 || key.len() > 128 || !key.chars().all(|c| c.is_ascii_graphic()) {
        return Err(bad("invalid_idempotency_key"));
    }
    Ok(Some(key.to_string()))
}

/// Runs `work` at most once per `Idempotency-Key` and device.
pub async fn once<F, Fut>(app: &App, device: &Device, headers: &HeaderMap, work: F) -> Out
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Out>,
{
    let Some(nonce) = key_of(headers)? else {
        return work().await;
    };
    let kind = device.kind;
    let id = s(&device.row, "id").to_string();
    let at = now();
    run(&app.pool, "DELETE FROM device_nonces WHERE expires_at <= ?", p![at]).await?;
    run(&app.pool, "DELETE FROM device_nonces WHERE status = 0 AND created_at <= ?", p![at - STALE]).await?;

    let reserved = run(
        &app.pool,
        "INSERT OR IGNORE INTO device_nonces (device_kind, device_id, nonce, status, created_at, expires_at) VALUES (?,?,?,0,?,?)",
        p![kind, &id, &nonce, at, at + TTL],
    )
    .await?
        == 1;
    if !reserved {
        let row = first(
            &app.pool,
            "SELECT status, response FROM device_nonces WHERE device_kind = ? AND device_id = ? AND nonce = ?",
            p![kind, &id, &nonce],
        )
        .await?
        .ok_or_else(|| conflict("idempotency_in_progress"))?;
        let status = i(&row, "status");
        let Some(response) = row["response"].as_str().filter(|_| status > 0) else {
            return Err(conflict("idempotency_in_progress"));
        };
        let status = StatusCode::from_u16(u16::try_from(status).unwrap_or(0)).map_err(|_| conflict("idempotency_in_progress"))?;
        let body: Value = serde_json::from_str(response).map_err(|_| conflict("idempotency_in_progress"))?;
        return Ok((status, Json(body)));
    }

    let out = work().await;
    match &out {
        Ok((status, Json(body))) if status.is_success() => {
            run(
                &app.pool,
                "UPDATE device_nonces SET status = ?, response = ? WHERE device_kind = ? AND device_id = ? AND nonce = ?",
                p![i64::from(status.as_u16()), body.to_string(), kind, &id, &nonce],
            )
            .await?;
        }
        _ => {
            run(
                &app.pool,
                "DELETE FROM device_nonces WHERE device_kind = ? AND device_id = ? AND nonce = ?",
                p![kind, &id, &nonce],
            )
            .await?;
        }
    }
    out
}
