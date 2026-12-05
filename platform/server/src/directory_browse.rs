use crate::{App, access::*, control::device_auth, p, util::*};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

fn name(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v != "."
        && v != ".."
        && !v.ends_with(['.', ' '])
        && !v
            .chars()
            .any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
}
async fn manager(app: &App, h: &HeaderMap, org: &str) -> Res<String> {
    let c = ctx(app, h).await?;
    let uid = s(c.user()?, "id");
    if !exists(&app.pool,"SELECT 1 FROM org_members WHERE org_id=? AND user_id=? AND role IN ('owner','admin') AND status='active'",p![org,uid]).await? { return Err(forbidden("forbidden")); }
    Ok(uid.to_owned())
}
async fn node(app: &App, h: &HeaderMap) -> Res<String> {
    let d = device_auth(app, h).await?;
    if d.kind != "node" || s(&d.row, "status") != "active" {
        return Err(forbidden("device_disabled"));
    }
    Ok(s(&d.row, "id").to_owned())
}
pub async fn request(
    State(app): State<App>,
    h: HeaderMap,
    Path((org, n)): Path<(String, String)>,
    b: Bytes,
) -> Out {
    let uid = manager(&app, &h, &org).await?;
    let b = body(&b);
    let path = b
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("invalid_path"))?;
    if path.len() > 512
        || (!path.is_empty() && (path.split('/').count() > 8 || !path.split('/').all(name)))
    {
        return Err(bad("invalid_path"));
    }
    let id = uuid();
    let at = now();
    let changed=run(&app.pool,"UPDATE directory_exports SET requester=?,request_id=?,relative_path=?,expires_at=?,result=NULL WHERE node_id=? AND available_until>? AND (expires_at IS NULL OR expires_at<=? OR result IS NOT NULL) AND EXISTS(SELECT 1 FROM nodes WHERE id=? AND org_id=? AND status='active')",p![&uid,&id,path,at+45,&n,at,at,&n,&org]).await?;
    if changed == 0 {
        return Err(conflict("export_unavailable_or_busy"));
    }
    created(json!({"id":id}))
}
pub async fn read(
    State(app): State<App>,
    h: HeaderMap,
    Path((org, n, id)): Path<(String, String, String)>,
) -> Out {
    let uid = manager(&app, &h, &org).await?;
    let r=first(&app.pool,"SELECT result FROM authorized_directory_exports WHERE node_id=? AND org_id=? AND requester=? AND request_id=? AND expires_at>? AND available_until>?",p![n,org,uid,id,now(),now()]).await?.ok_or_else(||not_found("request_not_found"))?;
    ok(json!({"result":r["result"].as_str().and_then(|s|serde_json::from_str::<Value>(s).ok())}))
}
pub async fn poll(State(app): State<App>, h: HeaderMap) -> Out {
    let n = node(&app, &h).await?;
    let at = now();
    run(&app.pool,"INSERT INTO directory_exports(node_id,available_until) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET available_until=excluded.available_until",p![&n,at+15]).await?;
    run(&app.pool,"UPDATE directory_exports SET request_id=NULL,requester=NULL,relative_path=NULL,result=NULL,expires_at=NULL WHERE node_id=? AND expires_at<=?",p![&n,at]).await?;
    let r=first(&app.pool,"SELECT request_id AS id,relative_path AS path,expires_at,node_id,org_id FROM authorized_directory_exports WHERE node_id=? AND expires_at>? AND result IS NULL",p![n,at]).await?;
    ok(json!({"request":r}))
}
pub async fn complete(
    State(app): State<App>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Bytes,
) -> Out {
    let n = node(&app, &h).await?;
    if b.len() > 32768 {
        return Err(bad("invalid_result"));
    }
    let r = body(&b);
    let entries = r["entries"]
        .as_array()
        .ok_or_else(|| bad("invalid_result"))?;
    if entries.len() > 100
        || r["truncated"].as_bool().is_none()
        || r["denied"].as_bool().is_none()
        || entries.iter().any(|e| {
            !e.get("name").and_then(Value::as_str).is_some_and(name)
                || !matches!(e["kind"].as_str(), Some("dir" | "file"))
                || e.as_object().map(|o| o.len()) != Some(2)
        })
        || r.as_object().map(|o| o.len()) != Some(3)
    {
        return Err(bad("invalid_result"));
    }
    let at = now();
    let count=run(&app.pool,"UPDATE directory_exports SET result=? WHERE node_id=? AND request_id=? AND result IS NULL AND expires_at>? AND available_until>? AND node_id IN (SELECT node_id FROM authorized_directory_exports)",p![r.to_string(),n,id,at,at]).await?;
    if count == 0 {
        return Err(not_found("request_not_found"));
    }
    ok(json!({"ok":true}))
}
