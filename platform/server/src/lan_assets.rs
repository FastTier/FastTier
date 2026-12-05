use crate::{App, access::*, p, util::*};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use serde_json::json;
use std::net::Ipv4Addr;

pub async fn list(State(app): State<App>, headers: HeaderMap, Path(org): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    org_access(&app, &c, &org, None).await?;
    let assets = all(
        &app.pool,
        "SELECT * FROM lan_assets WHERE org_id = ? ORDER BY name, id",
        p![org],
    )
    .await?;
    ok(json!({"assets": assets}))
}

pub async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Path(org): Path<String>,
    bytes: Bytes,
) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    let b = body(&bytes);
    let name = str_req(&b, "name", 64)?.trim().to_owned();
    if name.is_empty() {
        return Err(bad("invalid_request"));
    }
    let network = str_req(&b, "network_id", 64)?;
    let gateway = str_req(&b, "gateway_id", 64)?;
    let address = str_req(&b, "address", 15)?
        .parse::<Ipv4Addr>()
        .map_err(|_| bad("invalid_address"))?
        .to_string();
    let mac = str_opt(&b, "mac", 17)?.map(|v| v.to_ascii_lowercase());
    if let Some(v) = &mac {
        if v.len() != 17
            || !v
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(bad("invalid_mac"));
        }
    }
    let id = uuid();
    let inserted = run(&app.pool, "INSERT INTO lan_assets(id,org_id,name,address,network_id,gateway_id,mac) SELECT ?,?,?,?,?,?,? FROM node_networks nn JOIN nodes n ON n.id=nn.node_id JOIN networks w ON w.id=nn.network_id WHERE n.id=? AND w.id=? AND n.org_id=? AND w.org_id=? ON CONFLICT(network_id,address) DO NOTHING", p![&id,&org,&name,&address,&network,&gateway,mac.clone().map(P::from).unwrap_or(P::N),&gateway,&network,&org,&org]).await?;
    if inserted == 0 {
        if exists(
            &app.pool,
            "SELECT 1 FROM lan_assets WHERE org_id=? AND network_id=? AND address=?",
            p![&org, &network, &address],
        )
        .await?
        {
            return Err(conflict("address_taken"));
        }
        return Err(bad("invalid_gateway"));
    }
    audit(
        &app,
        Some(&org),
        Some(s(&a.user, "id")),
        "lan_asset.create",
        "lan_asset",
        &id,
        json!({}),
    )
    .await?;
    created(
        json!({"id":id,"org_id":org,"name":name,"address":address,"network_id":network,"gateway_id":gateway,"mac":mac}),
    )
}

pub async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Path((org, id)): Path<(String, String)>,
) -> Out {
    let c = ctx(&app, &headers).await?;
    let a = org_access(&app, &c, &org, Some(NETWORK)).await?;
    if run(
        &app.pool,
        "DELETE FROM lan_assets WHERE id=? AND org_id=?",
        p![&id, &org],
    )
    .await?
        == 0
    {
        return Err(not_found("asset_not_found"));
    }
    audit(
        &app,
        Some(&org),
        Some(s(&a.user, "id")),
        "lan_asset.delete",
        "lan_asset",
        &id,
        json!({}),
    )
    .await?;
    ok(json!({"ok":true}))
}
