//! Platform-wide directory for the super administrator: every tenant, every
//! account and every order, with the counts the console shows next to them.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::{App, access::*, p, util::*};
use crate::billing::require_super;

fn limit_of(q: &HashMap<String, String>) -> i64 {
    q.get("limit").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(50).min(200)
}

fn offset_of(q: &HashMap<String, String>) -> i64 {
    q.get("offset").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n >= 0).unwrap_or(0)
}

/// Search terms are matched case-insensitively inside names and addresses.
fn pattern_of(q: &HashMap<String, String>) -> String {
    format!("%{}%", q.get("q").map(|value| value.trim().to_lowercase()).unwrap_or_default())
}

pub async fn orgs(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let pattern = pattern_of(&q);
    let rows = all(
        &app.pool,
        "SELECT o.id, o.slug, o.name, o.hidden, o.created_at,
                (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS members,
                (SELECT COUNT(*) FROM networks n WHERE n.org_id = o.id) AS networks,
                (SELECT COUNT(*) FROM nodes d WHERE d.org_id = o.id) AS nodes,
                (SELECT COUNT(*) FROM terminals t WHERE t.org_id = o.id) AS terminals,
                COALESCE((SELECT balance_cents FROM wallets w WHERE w.org_id = o.id), 0) AS balance_cents
           FROM organizations o
          WHERE lower(o.name) LIKE ? OR lower(o.slug) LIKE ?
          ORDER BY o.created_at DESC, o.rowid
          LIMIT ? OFFSET ?",
        p![&pattern, &pattern, limit_of(&q), offset_of(&q)],
    )
    .await?;
    let total = i(
        &first(&app.pool, "SELECT COUNT(*) AS n FROM organizations WHERE lower(name) LIKE ? OR lower(slug) LIKE ?", p![&pattern, &pattern])
            .await?
            .unwrap(),
        "n",
    );
    let orgs: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row["id"], "slug": row["slug"], "name": row["name"],
                "hidden": i(row, "hidden") != 0, "created_at": row["created_at"],
                "members": i(row, "members"), "networks": i(row, "networks"),
                "nodes": i(row, "nodes"), "terminals": i(row, "terminals"),
                "balance_cents": i(row, "balance_cents"),
            })
        })
        .collect();
    ok(json!({ "orgs": orgs, "total": total }))
}

pub async fn users(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let pattern = pattern_of(&q);
    let rows = all(
        &app.pool,
        "SELECT u.id, u.email, u.username, u.phone, u.display_name, u.is_super_admin, u.status, u.created_at,
                (SELECT COUNT(*) FROM org_members m WHERE m.user_id = u.id) AS orgs,
                (SELECT COUNT(*) FROM terminals t WHERE t.user_id = u.id) AS terminals
           FROM users u
          WHERE lower(COALESCE(u.email, '')) LIKE ? OR lower(COALESCE(u.username, '')) LIKE ? OR lower(u.display_name) LIKE ?
          ORDER BY u.created_at DESC, u.rowid
          LIMIT ? OFFSET ?",
        p![&pattern, &pattern, &pattern, limit_of(&q), offset_of(&q)],
    )
    .await?;
    let total = i(
        &first(
            &app.pool,
            "SELECT COUNT(*) AS n FROM users WHERE lower(COALESCE(email, '')) LIKE ? OR lower(COALESCE(username, '')) LIKE ? OR lower(display_name) LIKE ?",
            p![&pattern, &pattern, &pattern],
        )
        .await?
        .unwrap(),
        "n",
    );
    let users: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row["id"], "email": row["email"], "username": row["username"], "phone": row["phone"],
                "display_name": row["display_name"], "is_super_admin": i(row, "is_super_admin") != 0,
                "status": row["status"], "created_at": row["created_at"],
                "orgs": i(row, "orgs"), "terminals": i(row, "terminals"),
            })
        })
        .collect();
    ok(json!({ "users": users, "total": total }))
}

/// Suspends or restores an account. Disabling revokes every session and token;
/// the last active super administrator cannot be locked out.
pub async fn patch_user(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let actor = require_super(&c)?;
    let actor_id = s(actor, "id").to_string();
    let b = body(&bytes);
    let status = str_req(&b, "status", 16)?;
    if !["active", "disabled"].contains(&status.as_str()) {
        return Err(bad("invalid_request").msg("status must be active or disabled"));
    }
    if id == actor_id {
        return Err(bad("self_target"));
    }
    let Some(target) = first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await? else {
        return Err(not_found("user_not_found"));
    };
    if status == "disabled" && i(&target, "is_super_admin") != 0 {
        let remaining = i(
            &first(
                &app.pool,
                "SELECT COUNT(*) AS n FROM users WHERE is_super_admin = 1 AND status = 'active' AND id != ?",
                p![&id],
            )
            .await?
            .unwrap(),
            "n",
        );
        if remaining == 0 {
            return Err(bad("last_super_admin"));
        }
    }
    run(&app.pool, "UPDATE users SET status = ? WHERE id = ?", p![&status, &id]).await?;
    if status == "disabled" {
        run(&app.pool, "DELETE FROM sessions WHERE user_id = ?", p![&id]).await?;
        run(&app.pool, "DELETE FROM api_tokens WHERE user_id = ?", p![&id]).await?;
    }
    audit(&app, None, Some(&actor_id), if status == "disabled" { "user.disable" } else { "user.enable" }, "user", &id, json!({})).await?;
    ok(json!({ "user": { "id": id, "status": status } }))
}

pub async fn orders(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Out {
    require_super(&ctx(&app, &headers).await?)?;
    let pattern = pattern_of(&q);
    let rows = all(
        &app.pool,
        "SELECT o.id, o.org_id, g.name AS org_name, o.user_id, o.product_name, o.qty, o.periods,
                o.total_cents, o.status, o.created_at
           FROM orders o JOIN organizations g ON g.id = o.org_id
          WHERE lower(g.name) LIKE ? OR lower(o.product_name) LIKE ?
          ORDER BY o.created_at DESC, o.rowid DESC
          LIMIT ? OFFSET ?",
        p![&pattern, &pattern, limit_of(&q), offset_of(&q)],
    )
    .await?;
    let total = i(
        &first(
            &app.pool,
            "SELECT COUNT(*) AS n FROM orders o JOIN organizations g ON g.id = o.org_id WHERE lower(g.name) LIKE ? OR lower(o.product_name) LIKE ?",
            p![&pattern, &pattern],
        )
        .await?
        .unwrap(),
        "n",
    );
    let orders: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row["id"], "org_id": row["org_id"], "org_name": row["org_name"],
                "user_id": row["user_id"], "product_name": row["product_name"],
                "qty": i(row, "qty"), "periods": i(row, "periods"),
                "total_cents": i(row, "total_cents"), "status": row["status"], "created_at": row["created_at"],
            })
        })
        .collect();
    ok(json!({ "orders": orders, "total": total }))
}
