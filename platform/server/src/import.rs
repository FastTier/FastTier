//! Imports an existing easytier-web database into the organisation model.
//!
//! Every legacy user keeps their username and argon2 password and receives a
//! personal organisation; their central networks, members and devices become
//! platform networks, nodes and node/network memberships. The legacy device id
//! becomes the node id and the bridge table is primed, so the same machines can
//! keep using their old config server. Importing twice changes nothing.

use anyhow::{Context, Result, bail};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::{collections::HashSet, net::Ipv4Addr};
use uuid::Uuid;

use crate::{p, util::*};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub users: usize,
    pub orgs: usize,
    pub networks: usize,
    pub nodes: usize,
}

pub async fn easytier_web(platform: &SqlitePool, path: &str) -> Result<Imported> {
    let legacy = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(path).read_only(true))
        .await
        .with_context(|| format!("opening legacy database {path}"))?;
    let users = sqlx::query("SELECT id, username, password FROM users ORDER BY id")
        .fetch_all(&legacy)
        .await
        .context("reading legacy users (is this an easytier-web database?)")?;

    let mut summary = Imported::default();
    for user in &users {
        let legacy_user: i64 = user.try_get("id")?;
        let username: String = user.try_get::<String, _>("username")?.trim().to_string();
        let password: String = user.try_get("password")?;
        if username.is_empty() {
            continue;
        }
        let Some(user_id) = import_user(platform, &username, &password, &mut summary).await? else {
            continue;
        };
        let org_id = import_org(platform, &user_id, &username, &mut summary).await?;
        import_networks(platform, &legacy, &org_id, legacy_user, &mut summary).await?;
    }
    Ok(summary)
}

async fn import_user(platform: &SqlitePool, username: &str, password: &str, summary: &mut Imported) -> Result<Option<String>> {
    let id = stable("legacy-user", username);
    if !exists(platform, "SELECT id FROM users WHERE id = ?", p![&id]).await? {
        let fresh = !exists(platform, "SELECT id FROM users WHERE username = ?", p![username]).await?;
        if fresh {
            run(
                platform,
                "INSERT INTO users (id, email, username, password_hash, display_name, created_at) VALUES (?,NULL,?,?,?,?)",
                p![&id, username, password, username, now()],
            )
            .await?;
            summary.users += 1;
        }
    }
    let resolved = first(platform, "SELECT id FROM users WHERE id = ?", p![&id])
        .await?
        .or(first(platform, "SELECT id FROM users WHERE username = ?", p![username]).await?)
        .map(|row| s(&row, "id").to_string());
    Ok(resolved)
}

async fn import_org(platform: &SqlitePool, user_id: &str, username: &str, summary: &mut Imported) -> Result<String> {
    let id = stable("legacy-org", user_id);
    if !exists(platform, "SELECT id FROM organizations WHERE id = ?", p![&id]).await? {
        let slug = unique_slug(platform, username).await?;
        run(
            platform,
            "INSERT INTO organizations (id, slug, name, created_at) VALUES (?,?,?,?)",
            p![&id, &slug, username, now()],
        )
        .await?;
        run(
            platform,
            "INSERT OR IGNORE INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)",
            p![&id, user_id, "owner", now()],
        )
        .await?;
        summary.orgs += 1;
    }
    Ok(id)
}

async fn import_networks(platform: &SqlitePool, legacy: &SqlitePool, org_id: &str, legacy_user: i64, summary: &mut Imported) -> Result<()> {
    let networks = sqlx::query(
        "SELECT id, display_name, network_name, network_secret, virtual_cidr FROM networks WHERE user_id = ? ORDER BY create_time, id",
    )
    .bind(legacy_user)
    .fetch_all(legacy)
    .await
    .context("reading legacy networks")?;
    let devices = devices_of(legacy, legacy_user).await;
    for network in &networks {
        let legacy_id: String = network.try_get("id")?;
        let id = stable("legacy-net", &format!("{legacy_user}:{legacy_id}"));
        if !exists(platform, "SELECT id FROM networks WHERE id = ?", p![&id]).await? {
            let display: String = network.try_get::<Option<String>, _>("display_name")?.unwrap_or_default();
            let network_name: String = network.try_get::<Option<String>, _>("network_name")?.unwrap_or_default();
            let network_secret: String = network.try_get::<Option<String>, _>("network_secret")?.unwrap_or_default();
            let cidr = match network.try_get::<Option<String>, _>("virtual_cidr")?.map(|value| value.trim().to_string()) {
                Some(value) if valid_cidr(&value) => value,
                _ => free_cidr(platform, org_id).await?,
            };
            let base = if display.trim().is_empty() { network_name.trim() } else { display.trim() };
            let name = unique_network_name(platform, org_id, if base.is_empty() { "network" } else { base }).await?;
            let identity = if network_name.trim().is_empty() { format!("ft-{}", &id[..8]) } else { network_name.trim().to_string() };
            let secret = if network_secret.trim().is_empty() { random_token(18) } else { network_secret.trim().to_string() };
            run(
                platform,
                "INSERT INTO networks (id, org_id, name, cidr, topology, discovery, network_name, network_secret, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                p![&id, org_id, &name, &cidr, "mesh", 1, &identity, &secret, now()],
            )
            .await?;
            run(platform, "INSERT INTO acl_policies (network_id, updated_at) VALUES (?,?)", p![&id, now()]).await?;
            summary.networks += 1;
        }
        let members = sqlx::query(
            "SELECT device_id, hostname_override, virtual_ipv4, allocated_ipv4 FROM network_members WHERE user_id = ? AND network_id = ? ORDER BY id",
        )
        .bind(legacy_user)
        .bind(&legacy_id)
        .fetch_all(legacy)
        .await
        .context("reading legacy network members")?;
        for member in &members {
            let device: String = member.try_get::<Option<String>, _>("device_id")?.unwrap_or_default();
            if device.trim().is_empty() {
                continue;
            }
            let node_id = node_id_for(device.trim());
            let hostname = member.try_get::<Option<String>, _>("hostname_override")?.unwrap_or_default().trim().to_string();
            let name = if hostname.is_empty() { devices.get(&node_id).cloned().unwrap_or_else(|| format!("device-{}", &node_id[..8])) } else { hostname };
            let name: String = name.chars().take(100).collect();
            if !exists(platform, "SELECT id FROM nodes WHERE id = ?", p![&node_id]).await? {
                run(
                    platform,
                    "INSERT INTO nodes (id, org_id, name, token_hash, hardware_id, status, created_at) VALUES (?,?,?,?,?,?,?)",
                    p![&node_id, org_id, &name, sha256_hex(&format!("legacy-node:{node_id}")), device.trim(), "active", now()],
                )
                .await?;
                run(
                    platform,
                    "INSERT OR IGNORE INTO legacy_devices (machine_id, node_id, org_id, legacy_user_id, instance_url, config_revision, updated_at) VALUES (?,?,?,'','','',?)",
                    p![&node_id, &node_id, org_id, now()],
                )
                .await?;
                summary.nodes += 1;
            }
            let ip = member
                .try_get::<Option<String>, _>("allocated_ipv4")?
                .or(member.try_get::<Option<String>, _>("virtual_ipv4")?)
                .map(|value| value.trim().to_string())
                .filter(|value| value.parse::<Ipv4Addr>().is_ok());
            if exists(platform, "SELECT 1 FROM node_networks WHERE node_id = ? AND network_id = ?", p![&node_id, &id]).await? {
                continue;
            }
            let ip = match ip {
                Some(ip) => ip,
                None => free_host(platform, &id).await?,
            };
            run(platform, "INSERT OR IGNORE INTO node_networks (node_id, network_id, ip) VALUES (?,?,?)", p![&node_id, &id, &ip]).await?;
        }
    }
    Ok(())
}

/// Legacy device hostnames, keyed by the platform node id derived from the
/// legacy machine id.
async fn devices_of(legacy: &SqlitePool, user: i64) -> std::collections::HashMap<String, String> {
    let Ok(rows) = sqlx::query("SELECT machine_id, hostname, alias FROM devices WHERE user_id = ?")
        .bind(user)
        .fetch_all(legacy)
        .await
    else {
        return Default::default();
    };
    rows.iter()
        .filter_map(|row| {
            let machine: String = row.try_get("machine_id").ok()?;
            let hostname: String = row.try_get("hostname").unwrap_or_default();
            let alias: String = row.try_get("alias").unwrap_or_default();
            if machine.trim().is_empty() {
                return None;
            }
            let name = if alias.trim().is_empty() { hostname } else { alias };
            Some((node_id_for(machine.trim()), name))
        })
        .collect()
}

fn node_id_for(device: &str) -> String {
    Uuid::parse_str(device).map(|id| id.to_string()).unwrap_or_else(|_| stable("legacy-device", device))
}

fn stable(salt: &str, value: &str) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("{salt}:{value}").as_bytes()).to_string()
}

fn valid_cidr(value: &str) -> bool {
    let Some((address, length)) = value.split_once('/') else { return false };
    address.parse::<Ipv4Addr>().is_ok() && length.parse::<u8>().is_ok_and(|length| length <= 32)
}

async fn unique_slug(platform: &SqlitePool, username: &str) -> Result<String> {
    let mut base: String = username
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' })
        .collect();
    base = base.trim_matches('-').to_string();
    if base.len() < 2 || !base.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        base = format!("legacy-{base}");
    }
    base.truncate(48);
    base = base.trim_end_matches('-').to_string();
    let mut candidate = base.clone();
    for suffix in 2..1000 {
        if !exists(platform, "SELECT 1 FROM organizations WHERE slug = ?", p![&candidate]).await? {
            return Ok(candidate);
        }
        candidate = format!("{}-{suffix}", &base[..base.len().min(45)]);
    }
    bail!("no free organisation slug for {username}");
}

async fn unique_network_name(platform: &SqlitePool, org_id: &str, name: &str) -> Result<String> {
    let base: String = name.chars().take(60).collect();
    let mut candidate = base.clone();
    for suffix in 2..1000 {
        if !exists(platform, "SELECT 1 FROM networks WHERE org_id = ? AND name = ?", p![org_id, &candidate]).await? {
            return Ok(candidate);
        }
        candidate = format!("{base} {suffix}");
    }
    bail!("no free network name for {name}");
}

async fn free_cidr(platform: &SqlitePool, org_id: &str) -> Result<String> {
    for third in 0..=255 {
        let candidate = format!("10.144.{third}.0/24");
        if !exists(platform, "SELECT 1 FROM networks WHERE org_id = ? AND cidr = ?", p![org_id, &candidate]).await? {
            return Ok(candidate);
        }
    }
    bail!("no free /24 in 10.144.0.0/16")
}

async fn free_host(platform: &SqlitePool, network_id: &str) -> Result<String> {
    let cidr = first(platform, "SELECT cidr FROM networks WHERE id = ?", p![network_id]).await?.map(|row| s(&row, "cidr").to_string()).unwrap_or_default();
    let (base, length) = cidr.split_once('/').unwrap_or(("10.144.0.0", "24"));
    let base: Ipv4Addr = base.parse().unwrap_or(Ipv4Addr::new(10, 144, 0, 0));
    let length: u8 = length.parse().unwrap_or(24);
    let used: HashSet<String> = all(platform, "SELECT ip FROM node_networks WHERE network_id = ?", p![network_id]).await?.iter().map(|row| s(row, "ip").to_string()).collect();
    let capacity = if length >= 30 { 0 } else { 1u32 << (32 - length as u32) };
    for offset in 2..capacity.saturating_sub(1) {
        let candidate = Ipv4Addr::from(u32::from(base).saturating_add(offset));
        let candidate = candidate.to_string();
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("no free address in {cidr}")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn legacy_fixture(path: &str) {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(path).create_if_missing(true))
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL)",
            "CREATE TABLE networks (user_id INTEGER NOT NULL, id TEXT NOT NULL, display_name TEXT NOT NULL, network_name TEXT NOT NULL, network_secret TEXT NOT NULL, networking_method TEXT NOT NULL DEFAULT 'manual', public_server_url TEXT, peer_urls TEXT NOT NULL DEFAULT '[]', virtual_cidr TEXT, secure_mode INTEGER NOT NULL DEFAULT 1, acl_policy TEXT, create_time TEXT NOT NULL DEFAULT '', update_time TEXT NOT NULL DEFAULT '', PRIMARY KEY (user_id, id))",
            "CREATE TABLE network_members (user_id INTEGER NOT NULL, network_id TEXT NOT NULL, id TEXT NOT NULL, device_id TEXT NOT NULL, hostname_override TEXT, virtual_ipv4 TEXT, allocated_ipv4 TEXT, override_config TEXT, credential_id TEXT, acl_group_secret TEXT, create_time TEXT NOT NULL DEFAULT '', update_time TEXT NOT NULL DEFAULT '', PRIMARY KEY (user_id, network_id, id))",
            "CREATE TABLE devices (user_id INTEGER NOT NULL, machine_id TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', alias TEXT NOT NULL DEFAULT '', easytier_version TEXT NOT NULL DEFAULT '', device_os TEXT NOT NULL DEFAULT '', client_url TEXT NOT NULL DEFAULT '', first_seen_time TEXT NOT NULL DEFAULT '', last_seen_time TEXT NOT NULL DEFAULT '', PRIMARY KEY (user_id, machine_id))",
        ] {
            sqlx::query(sql).execute(&db).await.unwrap();
        }
        sqlx::query("INSERT INTO users (id, username, password) VALUES (1, 'Alice', ?)")
            .bind(password_auth::generate_hash("alice-password"))
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO networks (user_id, id, display_name, network_name, network_secret, virtual_cidr) VALUES (1, 'net-legacy', 'Office', 'old-net', 'old-secret', '10.50.0.0/24')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO networks (user_id, id, display_name, network_name, network_secret) VALUES (1, 'net-second', 'Lab', 'lab-net', 'lab-secret')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO devices (user_id, machine_id, hostname) VALUES (1, '33333333-3333-3333-3333-333333333333', 'laptop')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO network_members (user_id, network_id, id, device_id, allocated_ipv4) VALUES (1, 'net-legacy', 'm1', '33333333-3333-3333-3333-333333333333', '10.50.0.7')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO network_members (user_id, network_id, id, device_id) VALUES (1, 'net-second', 'm2', '44444444-4444-4444-4444-444444444444')")
            .execute(&db)
            .await
            .unwrap();
        db.close().await;
    }

    #[tokio::test]
    async fn imports_users_networks_and_devices_once() {
        let dir = std::env::temp_dir().join(format!("fasttier-legacy-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_path = dir.join("legacy.db");
        let legacy_path = legacy_path.to_str().unwrap().to_string();
        legacy_fixture(&legacy_path).await;

        let platform = crate::open(":memory:").await.unwrap();
        let summary = easytier_web(&platform, &legacy_path).await.unwrap();
        assert_eq!(summary, Imported { users: 1, orgs: 1, networks: 2, nodes: 2 });

        let user = first(&platform, "SELECT * FROM users WHERE username = 'Alice'", p![]).await.unwrap().unwrap();
        assert!(password_auth::verify_password("alice-password", s(&user, "password_hash")).is_ok());
        assert!(user["email"].is_null());
        let org = first(&platform, "SELECT * FROM organizations WHERE id = ?", p![stable("legacy-org", s(&user, "id"))]).await.unwrap().unwrap();
        assert_eq!(s(&org, "slug"), "alice");
        assert_eq!(s(&org, "name"), "Alice");

        let office = first(&platform, "SELECT * FROM networks WHERE org_id = ? AND name = 'Office'", p![s(&org, "id")]).await.unwrap().unwrap();
        assert_eq!(s(&office, "cidr"), "10.50.0.0/24");
        assert_eq!(s(&office, "network_name"), "old-net");
        assert_eq!(s(&office, "network_secret"), "old-secret");
        let lab = first(&platform, "SELECT * FROM networks WHERE org_id = ? AND name = 'Lab'", p![s(&org, "id")]).await.unwrap().unwrap();
        assert_eq!(s(&lab, "cidr"), "10.144.0.0/24");

        let laptop = first(&platform, "SELECT * FROM nodes WHERE id = '33333333-3333-3333-3333-333333333333'", p![]).await.unwrap().unwrap();
        assert_eq!(s(&laptop, "name"), "laptop");
        assert_eq!(s(&laptop, "org_id"), s(&org, "id"));
        let joined = first(&platform, "SELECT ip FROM node_networks WHERE node_id = ? AND network_id = ?", p![s(&laptop, "id"), s(&office, "id")]).await.unwrap().unwrap();
        assert_eq!(s(&joined, "ip"), "10.50.0.7");
        assert!(exists(&platform, "SELECT 1 FROM legacy_devices WHERE machine_id = '33333333-3333-3333-3333-333333333333'", p![]).await.unwrap());

        let second = easytier_web(&platform, &legacy_path).await.unwrap();
        assert_eq!(second, Imported::default(), "importing again changes nothing");
        assert_eq!(i(&first(&platform, "SELECT COUNT(*) AS n FROM networks", p![]).await.unwrap().unwrap(), "n"), 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rejects_a_database_without_legacy_tables() {
        let dir = std::env::temp_dir().join(format!("fasttier-legacy-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("empty.db");
        let path = path.to_str().unwrap().to_string();
        SqlitePoolOptions::new().max_connections(1).connect_with(SqliteConnectOptions::new().filename(&path).create_if_missing(true)).await.unwrap().close().await;
        let platform = crate::open(":memory:").await.unwrap();
        assert!(easytier_web(&platform, &path).await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
