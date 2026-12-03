//! Files dropped inside an organisation: a small Taildrop-style mailbox.
//!
//! Content is stored in fixed-size chunks so every row stays far below D1's
//! row limit and both backends share the same tables.

use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{App, access::*, p, util::*};

/// Chunk size for `file_chunks`; 64 KiB keeps D1 inserts comfortable.
pub const CHUNK: usize = 64 * 1024;
pub const MAX_FILE: i64 = 8 * 1024 * 1024;
pub const ORG_QUOTA: i64 = 256 * 1024 * 1024;
pub const TTL: i64 = 7 * 86400;

#[derive(Deserialize)]
pub struct UploadQuery {
    pub name: Option<String>,
    pub to: Option<String>,
    pub sha256: Option<String>,
}

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"],
        "name": row["name"],
        "size": row["size"],
        "sha256": row["sha256"],
        "content_type": row["content_type"],
        "target_kind": row["target_kind"],
        "target_id": row["target_id"],
        "uploader_user_id": row["uploader_user_id"],
        "downloads": row["downloads"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
    })
}

fn file_name(raw: Option<String>) -> Res<String> {
    let name = raw.unwrap_or_default().trim().to_string();
    if name.is_empty() || name.chars().count() > 255 || name.chars().any(|c| c == '/' || c == '\\' || c.is_control()) {
        return Err(bad("invalid_name"));
    }
    Ok(name)
}

/// Parses `org`, `user:<id>`, `node:<id>` or `terminal:<id>` and checks that
/// the target belongs to the organisation.
async fn target(app: &App, org_id: &str, raw: Option<String>) -> Res<(String, Option<String>)> {
    let raw = raw.unwrap_or_default();
    let (kind, id) = match raw.split_once(':') {
        Some((kind, id)) => (kind.to_string(), Some(id.to_string())),
        None => (raw, None),
    };
    match kind.as_str() {
        "org" if id.is_none() => Ok(("org".into(), None)),
        "user" => {
            let id = id.filter(|id| !id.is_empty()).ok_or_else(|| bad("invalid_target"))?;
            if !exists(&app.pool, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", p![org_id, &id]).await? {
                return Err(bad("invalid_target"));
            }
            Ok(("user".into(), Some(id)))
        }
        "node" => {
            let id = id.filter(|id| !id.is_empty()).ok_or_else(|| bad("invalid_target"))?;
            if !exists(&app.pool, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", p![&id, org_id]).await? {
                return Err(bad("invalid_target"));
            }
            Ok(("node".into(), Some(id)))
        }
        "terminal" => {
            let id = id.filter(|id| !id.is_empty()).ok_or_else(|| bad("invalid_target"))?;
            if !exists(&app.pool, "SELECT 1 FROM terminals WHERE id = ? AND org_id = ?", p![&id, org_id]).await? {
                return Err(bad("invalid_target"));
            }
            Ok(("terminal".into(), Some(id)))
        }
        _ => Err(bad("invalid_target")),
    }
}

/// Whether a member who is not an org admin may see or download the file.
async fn can_see(app: &App, row: &Value, user_id: &str) -> Res<bool> {
    if s(row, "uploader_user_id") == user_id {
        return Ok(true);
    }
    Ok(match s(row, "target_kind") {
        "org" => true,
        "user" => row["target_id"].as_str() == Some(user_id),
        "node" => exists(&app.pool, "SELECT 1 FROM nodes WHERE id = ? AND owner_user_id = ?", p![s(row, "target_id"), user_id]).await?,
        "terminal" => exists(&app.pool, "SELECT 1 FROM terminals WHERE id = ? AND user_id = ?", p![s(row, "target_id"), user_id]).await?,
        _ => false,
    })
}

fn percent(text: &str) -> String {
    let mut out = String::new();
    for byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    run(&app.pool, "DELETE FROM files WHERE org_id = ? AND expires_at <= ?", p![&org_id, now()]).await?;
    let rows = if NETWORK.contains(&a.role.as_str()) {
        all(&app.pool, "SELECT * FROM files WHERE org_id = ? AND expires_at > ? ORDER BY created_at DESC", p![&org_id, now()]).await?
    } else {
        all(
            &app.pool,
            "SELECT * FROM files WHERE org_id = ? AND expires_at > ? AND (uploader_user_id = ? OR target_kind = 'org' OR (target_kind = 'user' AND target_id = ?) OR (target_kind = 'node' AND target_id IN (SELECT id FROM nodes WHERE owner_user_id = ?)) OR (target_kind = 'terminal' AND target_id IN (SELECT id FROM terminals WHERE user_id = ?))) ORDER BY created_at DESC",
            p![&org_id, now(), &user_id, &user_id, &user_id, &user_id],
        )
        .await?
    };
    ok(json!({ "files": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn upload(
    State(app): State<App>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<UploadQuery>,
    bytes: Bytes,
) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let name = file_name(query.name)?;
    let (kind, target_id) = target(&app, &org_id, query.to).await?;
    if bytes.len() as i64 > MAX_FILE {
        return Err(bad("file_too_large").msg(format!("a file may be at most {MAX_FILE} bytes")));
    }
    let hash = sha256_bytes(&bytes);
    if let Some(expected) = query.sha256.as_deref().map(str::trim).filter(|value| !value.is_empty())
        && !expected.eq_ignore_ascii_case(&hash)
    {
        return Err(bad("hash_mismatch"));
    }
    run(&app.pool, "DELETE FROM files WHERE org_id = ? AND expires_at <= ?", p![&org_id, now()]).await?;
    let used = first(&app.pool, "SELECT COALESCE(SUM(size), 0) AS total FROM files WHERE org_id = ? AND expires_at > ?", p![&org_id, now()])
        .await?
        .map_or(0, |row| i(&row, "total"));
    if used + bytes.len() as i64 > ORG_QUOTA {
        return Err(bad("file_quota_exceeded").msg("the organisation's file quota is full"));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .unwrap_or("application/octet-stream")
        .to_string();
    let id = uuid();
    let at = now();
    let mut tx = app.pool.begin().await?;
    sqlx::query(
        "INSERT INTO files (id, org_id, uploader_user_id, name, size, sha256, content_type, target_kind, target_id, downloads, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&name)
    .bind(bytes.len() as i64)
    .bind(&hash)
    .bind(&content_type)
    .bind(&kind)
    .bind(&target_id)
    .bind(0i64)
    .bind(at)
    .bind(at + TTL)
    .execute(&mut *tx)
    .await?;
    for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
        sqlx::query("INSERT INTO file_chunks (file_id, idx, data) VALUES (?,?,?)")
            .bind(&id)
            .bind(index as i64)
            .bind(chunk)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    audit(&app, Some(&org_id), Some(&user_id), "file.upload", "file", &id, json!({ "name": name, "size": bytes.len(), "target_kind": kind, "target_id": target_id })).await?;
    let row = first(&app.pool, "SELECT * FROM files WHERE id = ?", p![&id]).await?.ok_or_else(|| not_found("file_not_found"))?;
    created(view(&row))
}

pub async fn download(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Result<Response, ApiError> {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let row = first(&app.pool, "SELECT * FROM files WHERE id = ? AND org_id = ? AND expires_at > ?", p![&id, &org_id, now()])
        .await?
        .ok_or_else(|| not_found("file_not_found"))?;
    if !NETWORK.contains(&a.role.as_str()) && !can_see(&app, &row, &user_id).await? {
        return Err(not_found("file_not_found"));
    }
    let chunks: Vec<Vec<u8>> = sqlx::query_scalar("SELECT data FROM file_chunks WHERE file_id = ? ORDER BY idx")
        .bind(&id)
        .fetch_all(&app.pool)
        .await?;
    let mut body = Vec::with_capacity(i(&row, "size") as usize);
    for chunk in chunks {
        body.extend_from_slice(&chunk);
    }
    run(&app.pool, "UPDATE files SET downloads = downloads + 1 WHERE id = ?", p![&id]).await?;
    let disposition = format!("attachment; filename*=UTF-8''{}", percent(s(&row, "name")));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, s(&row, "content_type"))
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .header("x-file-sha256", s(&row, "sha256"))
        .body(Body::from(body))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal"))
}

pub async fn delete(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let org_id = s(&a.org, "id").to_string();
    let user_id = s(&a.user, "id").to_string();
    let row = first(&app.pool, "SELECT * FROM files WHERE id = ? AND org_id = ?", p![&id, &org_id])
        .await?
        .ok_or_else(|| not_found("file_not_found"))?;
    if s(&row, "uploader_user_id") != user_id && !NETWORK.contains(&a.role.as_str()) {
        return Err(forbidden("forbidden"));
    }
    run(&app.pool, "DELETE FROM files WHERE id = ?", p![&id]).await?;
    audit(&app, Some(&org_id), Some(&user_id), "file.delete", "file", &id, json!({ "name": s(&row, "name") })).await?;
    ok(json!({ "ok": true }))
}
