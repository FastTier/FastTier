//! SCIM 2.0 user provisioning — the subset identity providers actually use:
//! bearer-token auth, `userName eq` filtering, create/get/patch/delete.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::{App, access::audit, account::is_email, billing::setting, p, util::*};

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const MAX_COUNT: i64 = 200;

fn fail(status: StatusCode, detail: &str) -> Response {
    (status, Json(json!({ "schemas": [ERROR_SCHEMA], "detail": detail, "status": status.as_u16() }))).into_response()
}

fn same_text(left: &str, right: &str) -> bool {
    left.len() == right.len() && left.bytes().zip(right.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

async fn authorize(app: &App, headers: &HeaderMap) -> Result<(), Response> {
    let stored = match setting(app, "scim_token").await {
        Ok(value) => value.unwrap_or_default(),
        Err(error) => return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message)),
    };
    if stored.is_empty() {
        return Err(fail(StatusCode::UNAUTHORIZED, "SCIM provisioning is not configured"));
    }
    let supplied = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if !same_text(supplied, &stored) {
        return Err(fail(StatusCode::UNAUTHORIZED, "invalid SCIM token"));
    }
    Ok(())
}

fn display_name(user: &Value) -> String {
    let name = s(user, "display_name");
    if name.is_empty() { s(user, "email").to_string() } else { name.to_string() }
}

fn resource(user: &Value) -> Value {
    let email = s(user, "email");
    let user_name = if email.is_empty() { s(user, "username") } else { email };
    json!({
        "schemas": [USER_SCHEMA],
        "id": s(user, "id"),
        "userName": user_name,
        "name": { "formatted": display_name(user) },
        "displayName": display_name(user),
        "emails": [{ "value": email, "primary": true }],
        "active": s(user, "status") == "active",
        "meta": { "resourceType": "User" },
    })
}

/// Accepts `userName eq "x"` / `userName eq x`; anything else is unsupported.
fn user_name_filter(query: &HashMap<String, String>) -> Result<Option<String>, Response> {
    let Some(filter) = query.get("filter").map(|value| value.trim()).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let lower = filter.to_lowercase();
    let Some(rest) = lower.strip_prefix("username eq ") else {
        return Err(fail(StatusCode::BAD_REQUEST, "only userName eq is supported"));
    };
    let value = rest.trim().trim_matches('"').trim();
    if value.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "filter value is empty"));
    }
    Ok(Some(value.to_string()))
}

fn paging(query: &HashMap<String, String>) -> Result<(i64, i64), Response> {
    let parse = |key: &str, default: i64| -> Result<i64, Response> {
        match query.get(key) {
            None => Ok(default),
            Some(value) => value.parse::<i64>().map_err(|_| fail(StatusCode::BAD_REQUEST, &format!("{key} must be an integer"))),
        }
    };
    let start = parse("startIndex", 1)?;
    let count = parse("count", 100)?;
    if start < 1 || count < 1 {
        return Err(fail(StatusCode::BAD_REQUEST, "startIndex and count must be positive"));
    }
    Ok((start, count.min(MAX_COUNT)))
}

pub async fn config(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    Json(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_COUNT },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{ "type": "oauthbearertoken", "name": "Bearer token", "primary": true }],
    }))
    .into_response()
}

pub async fn list_users(State(app): State<App>, headers: HeaderMap, Query(query): Query<HashMap<String, String>>) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    let filter = match user_name_filter(&query) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let (start, count) = match paging(&query) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let offset = start - 1;
    let page = match &filter {
        Some(name) => all(
            &app.pool,
            "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ? ORDER BY created_at, id LIMIT ? OFFSET ?",
            p![name, name, count, offset],
        )
        .await,
        None => all(&app.pool, "SELECT * FROM users ORDER BY created_at, id LIMIT ? OFFSET ?", p![count, offset]).await,
    };
    let page = match page {
        Ok(rows) => rows,
        Err(error) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message),
    };
    let total = match &filter {
        Some(name) => first(&app.pool, "SELECT COUNT(*) AS n FROM users WHERE lower(email) = ? OR lower(username) = ?", p![name, name]).await,
        None => first(&app.pool, "SELECT COUNT(*) AS n FROM users", p![]).await,
    };
    let total = match total {
        Ok(row) => row.map(|row| i(&row, "n")).unwrap_or(0),
        Err(error) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message),
    };
    Json(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": page.len(),
        "Resources": page.iter().map(resource).collect::<Vec<_>>(),
    }))
    .into_response()
}

pub async fn get_user(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    match first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await {
        Ok(Some(user)) => Json(resource(&user)).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "user not found"),
        Err(error) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message),
    }
}

pub async fn create_user(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    let body = body(&bytes);
    let Some(user_name) = body["userName"].as_str().map(|value| value.trim().to_lowercase()).filter(|value| !value.is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "userName is required");
    };
    if !is_email(&user_name) {
        return fail(StatusCode::BAD_REQUEST, "userName must be an email address");
    }
    let name = body["name"]["formatted"].as_str().or_else(|| body["displayName"].as_str()).unwrap_or_default().trim().to_string();
    let name = if name.is_empty() { user_name.split('@').next().unwrap_or(&user_name).to_string() } else { name };
    let status = if body["active"].as_bool().unwrap_or(true) { "active" } else { "disabled" };
    if exists(&app.pool, "SELECT id FROM users WHERE lower(email) = ? OR lower(username) = ?", p![&user_name, &user_name]).await.unwrap_or(false) {
        return fail(StatusCode::CONFLICT, "userName is already taken");
    }
    let id = uuid();
    if let Err(error) = run(
        &app.pool,
        "INSERT INTO users (id, email, username, display_name, password_hash, status, created_at) VALUES (?,?,?,?,?,?,?)",
        p![&id, &user_name, Option::<String>::None, &name, Option::<String>::None, status, now()],
    )
    .await
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message);
    }
    let _ = audit(&app, None, None, "scim.user_create", "user", &id, json!({ "status": status })).await;
    let user = match first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await {
        Ok(Some(user)) => user,
        _ => return fail(StatusCode::INTERNAL_SERVER_ERROR, "user was not stored"),
    };
    (StatusCode::CREATED, Json(resource(&user))).into_response()
}

pub async fn patch_user(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, bytes: Bytes) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    let Some(user) = first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await.ok().flatten() else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    let body = body(&bytes);
    let Some(operations) = body["Operations"].as_array().filter(|list| !list.is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "Operations is required");
    };
    let mut status: Option<String> = None;
    let mut name: Option<String> = None;
    for operation in operations {
        let action = operation["op"].as_str().unwrap_or_default().to_lowercase();
        if action != "replace" && action != "add" {
            return fail(StatusCode::BAD_REQUEST, "only replace and add are supported");
        }
        let path = operation["path"].as_str().unwrap_or_default().to_lowercase();
        let read_active = || operation["value"].as_bool();
        match path.as_str() {
            "active" => match read_active() {
                Some(active) => status = Some(if active { "active" } else { "disabled" }.to_string()),
                None => return fail(StatusCode::BAD_REQUEST, "active must be a boolean"),
            },
            "name.formatted" | "displayname" => match operation["value"].as_str().map(str::trim).filter(|value| !value.is_empty()) {
                Some(value) => name = Some(value.to_string()),
                None => return fail(StatusCode::BAD_REQUEST, "name.formatted must be a string"),
            },
            "" => {
                if let Some(active) = operation["value"]["active"].as_bool() {
                    status = Some(if active { "active" } else { "disabled" }.to_string());
                }
                if let Some(value) = operation["value"]["name"]["formatted"].as_str().map(str::trim).filter(|value| !value.is_empty()) {
                    name = Some(value.to_string());
                }
            }
            _ => return fail(StatusCode::BAD_REQUEST, "unsupported path"),
        }
    }
    if let Some(status) = &status {
        if let Err(error) = run(&app.pool, "UPDATE users SET status = ? WHERE id = ?", p![status, &id]).await {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message);
        }
        if status == "disabled" {
            let _ = run(&app.pool, "DELETE FROM sessions WHERE user_id = ?", p![&id]).await;
            let _ = run(&app.pool, "DELETE FROM api_tokens WHERE user_id = ?", p![&id]).await;
        }
    }
    if let Some(name) = &name {
        if let Err(error) = run(&app.pool, "UPDATE users SET display_name = ? WHERE id = ?", p![name, &id]).await {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message);
        }
    }
    let _ = audit(&app, None, None, "scim.user_update", "user", &id, json!({ "status": status, "name": name })).await;
    match first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await {
        Ok(Some(user)) => Json(resource(&user)).into_response(),
        _ => Json(resource(&user)).into_response(),
    }
}

pub async fn delete_user(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(response) = authorize(&app, &headers).await {
        return response;
    }
    if !exists(&app.pool, "SELECT id FROM users WHERE id = ?", p![&id]).await.unwrap_or(false) {
        return fail(StatusCode::NOT_FOUND, "user not found");
    }
    if let Err(error) = run(&app.pool, "UPDATE users SET status = 'disabled' WHERE id = ?", p![&id]).await {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.message);
    }
    let _ = run(&app.pool, "DELETE FROM sessions WHERE user_id = ?", p![&id]).await;
    let _ = run(&app.pool, "DELETE FROM api_tokens WHERE user_id = ?", p![&id]).await;
    let _ = audit(&app, None, None, "scim.user_delete", "user", &id, json!({})).await;
    StatusCode::NO_CONTENT.into_response()
}
