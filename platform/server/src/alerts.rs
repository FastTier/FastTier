//! Offline patrol: raise one alert per outage and announce the recovery.
//!
//! The patrol is a plain sweep so that both the scheduled Worker trigger and an
//! administrator can run it, and so the conformance suite can drive it.

use axum::{extract::State, http::HeaderMap};
use serde_json::{Map, json};

use crate::{App, access::*, billing::{require_super, setting}, p, util::*, webhooks};

const SETTING: &str = "alert_offline_seconds";
const MAX_SECONDS: i64 = 86400;

/// The patrol window; `0` (or a malformed value) leaves the patrol off.
pub async fn threshold(app: &App) -> Res<i64> {
    Ok(setting(app, SETTING)
        .await?
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|seconds| (1..=MAX_SECONDS).contains(seconds))
        .unwrap_or(0))
}

pub async fn patrol(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    require_super(&c)?;
    // Temporary devices are removed before the patrol looks at what is online.
    let (expired_nodes, expired_terminals) = crate::devices::sweep_expired(&app).await?;
    // Housekeeping: the dashboard reads at most a week, so a month is plenty.
    run(&app.pool, "DELETE FROM traffic_hourly WHERE hour < ?", p![now() - 30 * 86400]).await?;
    let seconds = threshold(&app).await?;
    let mut offline = Map::new();
    let mut recovered = Map::new();
    for (table, kind) in [("nodes", "node"), ("terminals", "terminal")] {
        let (mut down, mut up) = (0, 0);
        if seconds > 0 {
            let stale = now() - seconds;
            let rows = all(
                &app.pool,
                &format!("SELECT id, org_id, name, last_seen FROM {table} WHERE status = 'active' AND alert_at IS NULL AND COALESCE(last_seen, created_at) <= ?"),
                p![stale],
            )
            .await?;
            for row in rows {
                let claimed = run(&app.pool, &format!("UPDATE {table} SET alert_at = ? WHERE id = ? AND alert_at IS NULL"), p![now(), s(&row, "id")]).await?;
                if claimed == 1 {
                    webhooks::emit(&app, s(&row, "org_id"), &format!("{kind}.offline"), json!({
                        "device_id": s(&row, "id"), "name": s(&row, "name"), "last_seen": row["last_seen"],
                    }));
                    down += 1;
                }
            }
            let fresh = now() - ONLINE_WINDOW;
            let rows = all(
                &app.pool,
                &format!("SELECT id, org_id, name, last_seen FROM {table} WHERE status = 'active' AND alert_at IS NOT NULL AND last_seen IS NOT NULL AND last_seen > ?"),
                p![fresh],
            )
            .await?;
            for row in rows {
                let cleared = run(&app.pool, &format!("UPDATE {table} SET alert_at = NULL WHERE id = ? AND alert_at IS NOT NULL"), p![s(&row, "id")]).await?;
                if cleared == 1 {
                    webhooks::emit(&app, s(&row, "org_id"), &format!("{kind}.online"), json!({
                        "device_id": s(&row, "id"), "name": s(&row, "name"), "last_seen": row["last_seen"],
                    }));
                    up += 1;
                }
            }
        }
        offline.insert(kind.to_string(), json!(down));
        recovered.insert(kind.to_string(), json!(up));
    }
    ok(json!({
        "threshold_seconds": seconds, "offline": offline, "recovered": recovered,
        "expired": { "node": expired_nodes, "terminal": expired_terminals },
    }))
}
