//! Reusable node policies ("templates") that are applied to many nodes at once.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::{json, Value};

use crate::{App, access::*, p, util::*};

const FIELDS: &[&str] = &["allow_relay", "allow_terminal", "max_terminals", "tags"];
const MAX_NODES: usize = 500;
const MAX_TAGS: usize = 20;

fn config_from(b: &Value) -> Res<Value> {
    let Some(object) = b.as_object() else {
        return Err(bad("invalid_request").msg("config must be an object"));
    };
    if let Some(key) = object.keys().find(|key| !FIELDS.contains(&key.as_str())) {
        return Err(bad("invalid_request").msg(format!("unknown config field {key}")));
    }
    let flag = |key: &str| -> Res<bool> {
        match object.get(key) {
            None => Ok(true),
            Some(Value::Bool(value)) => Ok(*value),
            _ => Err(bad("invalid_request").msg(format!("{key} must be a boolean"))),
        }
    };
    let allow_relay = flag("allow_relay")?;
    let allow_terminal = flag("allow_terminal")?;
    let max_terminals = match object.get("max_terminals") {
        None | Some(Value::Null) => Value::Null,
        Some(value) => match value.as_i64().filter(|n| (0..=10_000).contains(n)) {
            Some(number) => json!(number),
            None => return Err(bad("invalid_request").msg("max_terminals must be between 0 and 10000")),
        },
    };
    let mut tags: Vec<String> = vec![];
    match object.get("tags") {
        None => {}
        Some(Value::Array(list)) => {
            if list.len() > MAX_TAGS {
                return Err(bad("invalid_request").msg(format!("at most {MAX_TAGS} tags")));
            }
            for tag in list {
                let Some(tag) = tag.as_str().map(str::trim).filter(|tag| !tag.is_empty()) else {
                    return Err(bad("invalid_request").msg("tags must be strings"));
                };
                if tag.chars().count() > 32 {
                    return Err(bad("invalid_request").msg("a tag must be at most 32 characters"));
                }
                if !tags.iter().any(|existing| existing == tag) {
                    tags.push(tag.to_string());
                }
            }
        }
        Some(_) => return Err(bad("invalid_request").msg("tags must be an array")),
    }
    Ok(json!({ "allow_relay": allow_relay, "allow_terminal": allow_terminal, "max_terminals": max_terminals, "tags": tags }))
}

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"],
        "org_id": row["org_id"],
        "name": row["name"],
        "config": json_col(row, "config"),
        "created_at": row["created_at"],
    })
}

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, None).await?;
    let rows = all(&app.pool, "SELECT * FROM node_templates WHERE org_id = ? ORDER BY created_at, name", p![s(&a.org, "id")]).await?;
    ok(json!({ "templates": rows.iter().map(view).collect::<Vec<_>>() }))
}

pub async fn create(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let b = body(&bytes);
    let name = str_req(&b, "name", 40)?;
    if name.trim().is_empty() {
        return Err(bad("invalid_name"));
    }
    let config = config_from(&b["config"])?;
    if exists(&app.pool, "SELECT 1 FROM node_templates WHERE org_id = ? AND name = ?", p![&org_id, &name]).await? {
        return Err(conflict("name_taken"));
    }
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO node_templates (id, org_id, name, config, created_at) VALUES (?,?,?,?,?)",
        p![&id, &org_id, &name, &config.to_string(), now()],
    )
    .await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node_template.create", "node_template", &id, json!({ "name": name })).await?;
    let row = first(&app.pool, "SELECT * FROM node_templates WHERE id = ?", p![&id]).await?.unwrap();
    created(view(&row))
}

pub async fn patch(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let row = first(&app.pool, "SELECT * FROM node_templates WHERE id = ? AND org_id = ?", p![&id, &org_id]).await?.ok_or_else(|| not_found("template_not_found"))?;
    let b = body(&bytes);
    if let Some(name) = str_opt(&b, "name", 40)? {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(bad("invalid_name"));
        }
        if exists(&app.pool, "SELECT 1 FROM node_templates WHERE org_id = ? AND name = ? AND id != ?", p![&org_id, &name, &id]).await? {
            return Err(conflict("name_taken"));
        }
        run(&app.pool, "UPDATE node_templates SET name = ? WHERE id = ?", p![&name, &id]).await?;
    }
    if !b["config"].is_null() {
        let config = config_from(&b["config"])?;
        run(&app.pool, "UPDATE node_templates SET config = ? WHERE id = ?", p![&config.to_string(), &id]).await?;
    }
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node_template.update", "node_template", &id, json!({})).await?;
    let row = first(&app.pool, "SELECT * FROM node_templates WHERE id = ?", p![s(&row, "id")]).await?.unwrap();
    ok(view(&row))
}

pub async fn delete(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    if run(&app.pool, "DELETE FROM node_templates WHERE id = ? AND org_id = ?", p![&id, &org_id]).await? == 0 {
        return Err(not_found("template_not_found"));
    }
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node_template.delete", "node_template", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

pub async fn apply(State(app): State<App>, headers: HeaderMap, Path((org, id)): Path<(String, String)>, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let org_id = s(&a.org, "id").to_string();
    let template = first(&app.pool, "SELECT * FROM node_templates WHERE id = ? AND org_id = ?", p![&id, &org_id]).await?.ok_or_else(|| not_found("template_not_found"))?;
    let b = body(&bytes);
    let nodes: Vec<String> = match b["node_ids"].as_array() {
        Some(list) if !list.is_empty() && list.len() <= MAX_NODES => {
            let mut nodes = vec![];
            for value in list {
                let Some(id) = value.as_str().filter(|id| !id.is_empty()) else {
                    return Err(bad("invalid_node_ids"));
                };
                nodes.push(id.to_string());
            }
            nodes
        }
        _ => return Err(bad("invalid_node_ids")),
    };
    let config = json_col(&template, "config");
    let tags = json!(config["tags"].as_array().cloned().unwrap_or_default()).to_string();
    for node in &nodes {
        if !exists(&app.pool, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", p![node, &org_id]).await? {
            return Err(not_found("node_not_found"));
        }
    }
    let mut applied = 0;
    for node in nodes {
        let changed = run(
            &app.pool,
            "UPDATE nodes SET allow_relay = ?, allow_terminal = ?, max_terminals = ?, tags = ? WHERE id = ? AND org_id = ?",
            vec![
                P::I(config["allow_relay"].as_bool().unwrap_or(true) as i64),
                P::I(config["allow_terminal"].as_bool().unwrap_or(true) as i64),
                config["max_terminals"].as_i64().map_or(P::N, P::I),
                P::S(tags.clone()),
                P::S(node),
                P::S(org_id.clone()),
            ],
        )
        .await?;
        if changed == 0 {
            return Err(not_found("node_not_found"));
        }
        applied += changed;
    }
    bump(&app, &org_id).await?;
    audit(&app, Some(&org_id), Some(s(&a.user, "id")), "node_template.apply", "node_template", &id, json!({ "nodes": applied })).await?;
    ok(json!({ "applied": applied }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_normalisation_defaults_and_rejects_bad_fields() {
        assert_eq!(
            config_from(&json!({})).unwrap(),
            json!({ "allow_relay": true, "allow_terminal": true, "max_terminals": null, "tags": [] })
        );
        assert_eq!(
            config_from(&json!({ "allow_relay": false, "max_terminals": 3, "tags": ["edge", " edge ", "core"] })).unwrap(),
            json!({ "allow_relay": false, "allow_terminal": true, "max_terminals": 3, "tags": ["edge", "core"] })
        );
        assert!(config_from(&json!({ "allow_relay": "yes" })).is_err());
        assert!(config_from(&json!({ "max_terminals": -1 })).is_err());
        assert!(config_from(&json!({ "tags": ["x", 1] })).is_err());
        assert!(config_from(&json!({ "tags": ["ok"], "wg_port": 1 })).is_err(), "unknown fields are refused");
        assert!(config_from(&json!([])).is_err());
    }
}
