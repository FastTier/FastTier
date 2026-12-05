use crate::{
    App,
    access::{MANAGE, audit, ctx, org_access},
    p,
    util::*,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::json;

pub async fn list(State(app): State<App>, h: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &h).await?;
    org_access(&app, &c, &org, Some(MANAGE)).await?;
    let groups = all(
        &app.pool,
        "SELECT id,name FROM member_groups WHERE org_id=? ORDER BY name,id",
        p![&org],
    )
    .await?;
    let members = all(
        &app.pool,
        "SELECT group_id,user_id FROM group_members WHERE org_id=? ORDER BY group_id,user_id",
        p![&org],
    )
    .await?;
    let devices = all(
        &app.pool,
        "SELECT group_id,device_id,local_ssh FROM group_devices WHERE org_id=? ORDER BY group_id,device_id",
        p![&org],
    )
    .await?;
    ok(json!({"groups":groups,"members":members,"devices":devices}))
}

pub async fn create(
    State(app): State<App>,
    h: HeaderMap,
    Path(org): Path<String>,
    b: Bytes,
) -> Out {
    let c = ctx(&app, &h).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    let name = str_req(&body(&b), "name", 64)?.trim().to_string();
    if name.is_empty() {
        return Err(bad("invalid_request"));
    }
    let id = uuid();
    if run(&app.pool,"INSERT INTO member_groups(org_id,id,name) VALUES (?,?,?) ON CONFLICT(org_id,name) DO NOTHING",p![&org,&id,&name]).await? == 0 { return Err(conflict("group_name_taken")); }
    audit(
        &app,
        Some(&org),
        Some(s(&a.user, "id")),
        "group.create",
        "member_group",
        &id,
        json!({}),
    )
    .await?;
    created(json!({"id":id,"name":name}))
}

pub async fn remove(
    State(app): State<App>,
    h: HeaderMap,
    Path((org, id)): Path<(String, String)>,
) -> Out {
    let c = ctx(&app, &h).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    if run(
        &app.pool,
        "DELETE FROM member_groups WHERE org_id=? AND id=?",
        p![&org, &id],
    )
    .await?
        == 0
    {
        return Err(not_found("group_not_found"));
    }
    audit(
        &app,
        Some(&org),
        Some(s(&a.user, "id")),
        "group.delete",
        "member_group",
        &id,
        json!({}),
    )
    .await?;
    ok(json!({"ok":true}))
}

pub async fn binding(
    State(app): State<App>,
    h: HeaderMap,
    method: axum::http::Method,
    Path((org, id, kind, target)): Path<(String, String, String, String)>,
) -> Out {
    let c = ctx(&app, &h).await?;
    let a = org_access(&app, &c, &org, Some(MANAGE)).await?;
    if kind == "local-ssh" {
        let enabled = method == axum::http::Method::PUT;
        if run(&app.pool,
            "UPDATE group_devices SET local_ssh=? WHERE org_id=? AND group_id=? AND device_id=?",
            p![i64::from(enabled), &org, &id, &target],
        ).await? == 0 {
            return Err(not_found("binding_not_found"));
        }
        audit(&app, Some(&org), Some(s(&a.user, "id")), "group.local_ssh", "member_group", &id,
            json!({"device_id":target,"enabled":enabled})).await?;
        return ok(json!({"ok":true}));
    }
    let (table, column, source, key) = match kind.as_str() {
        "members" => ("group_members", "user_id", "org_members", "user_id"),
        "devices" => ("group_devices", "device_id", "nodes", "id"),
        _ => return Err(not_found("binding_not_found")),
    };
    if first(
        &app.pool,
        "SELECT 1 FROM member_groups WHERE org_id=? AND id=?",
        p![&org, &id],
    )
    .await?
    .is_none()
    {
        return Err(not_found("group_not_found"));
    }
    let adding = method == axum::http::Method::PUT;
    if adding {
        if first(
            &app.pool,
            &format!("SELECT 1 FROM {source} WHERE org_id=? AND {key}=?"),
            p![&org, &target],
        )
        .await?
        .is_none()
        {
            return Err(not_found("target_not_found"));
        }
        run(
            &app.pool,
            &format!(
                "INSERT INTO {table}(org_id,group_id,{column}) VALUES(?,?,?) ON CONFLICT DO NOTHING"
            ),
            p![&org, &id, &target],
        )
        .await?;
    } else {
        run(
            &app.pool,
            &format!("DELETE FROM {table} WHERE org_id=? AND group_id=? AND {column}=?"),
            p![&org, &id, &target],
        )
        .await?;
    }
    audit(
        &app,
        Some(&org),
        Some(s(&a.user, "id")),
        if adding { "group.bind" } else { "group.unbind" },
        "member_group",
        &id,
        json!({"kind":kind,"target_id":target}),
    )
    .await?;
    ok(json!({"ok":true}))
}
