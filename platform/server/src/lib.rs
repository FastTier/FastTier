//! FastTier platform API for the Rust backend. The Cloudflare Worker in
//! `platform/worker` implements the same HTTP contract; both are checked by
//! `platform/conformance`.

use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, patch, post, put},
};
use serde_json::{Value, json};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::str::FromStr;

mod access;
mod account;
mod alerts;
mod auth_orgs;
mod billing;
mod branding;
mod control;
mod devices;
mod directory;
mod files;
mod gateway;
pub mod import;
mod idempotency;
mod lan_assets;
mod directory_browse;
mod member_groups;
mod legacy;
mod plugins;
mod limits;
mod networks;
mod oidc;
mod passkey;
mod scim;
mod ssh;
mod templates;
mod webhooks;
pub mod util;

#[derive(Clone)]
pub struct App {
    pub pool: SqlitePool,
    pub backend: &'static str,
}

const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_core.sql", include_str!("../../migrations/0001_core.sql")),
    ("0002_limits.sql", include_str!("../../migrations/0002_limits.sql")),
    ("0003_billing.sql", include_str!("../../migrations/0003_billing.sql")),
    ("0004_payments.sql", include_str!("../../migrations/0004_payments.sql")),
    ("0005_wireguard.sql", include_str!("../../migrations/0005_wireguard.sql")),
    ("0006_port_forwards.sql", include_str!("../../migrations/0006_port_forwards.sql")),
    ("0007_gateway_apps.sql", include_str!("../../migrations/0007_gateway_apps.sql")),
    ("0008_plugins.sql", include_str!("../../migrations/0008_plugins.sql")),
    ("0009_totp.sql", include_str!("../../migrations/0009_totp.sql")),
    ("0010_api_tokens.sql", include_str!("../../migrations/0010_api_tokens.sql")),
    ("0011_access_grants.sql", include_str!("../../migrations/0011_access_grants.sql")),
    ("0012_webhooks.sql", include_str!("../../migrations/0012_webhooks.sql")),
    ("0013_device_keys.sql", include_str!("../../migrations/0013_device_keys.sql")),
    ("0014_device_health.sql", include_str!("../../migrations/0014_device_health.sql")),
    ("0015_password_reset.sql", include_str!("../../migrations/0015_password_reset.sql")),
    ("0016_oidc.sql", include_str!("../../migrations/0016_oidc.sql")),
    ("0017_sms.sql", include_str!("../../migrations/0017_sms.sql")),
    ("0018_passkey.sql", include_str!("../../migrations/0018_passkey.sql")),
    ("0019_device_alerts.sql", include_str!("../../migrations/0019_device_alerts.sql")),
    ("0020_traffic_hourly.sql", include_str!("../../migrations/0020_traffic_hourly.sql")),
    ("0021_legacy_bridge.sql", include_str!("../../migrations/0021_legacy_bridge.sql")),
    ("0022_node_templates.sql", include_str!("../../migrations/0022_node_templates.sql")),
    ("0023_route_mapped_cidr.sql", include_str!("../../migrations/0023_route_mapped_cidr.sql")),
    ("0024_files.sql", include_str!("../../migrations/0024_files.sql")),
    ("0025_device_nonces.sql", include_str!("../../migrations/0025_device_nonces.sql")),
    ("0026_temporary_devices.sql", include_str!("../../migrations/0026_temporary_devices.sql")),
    ("0027_webhook_payload.sql", include_str!("../../migrations/0027_webhook_payload.sql")),
    ("0028_node_upgrade.sql", include_str!("../../migrations/0028_node_upgrade.sql")),
    ("0029_vless_portal.sql", include_str!("../../migrations/0029_vless_portal.sql")),
    ("0030_ssh_sessions.sql", include_str!("../../migrations/0030_ssh_sessions.sql")),
    ("0031_route_receipts.sql", include_str!("../../migrations/0031_route_receipts.sql")),
    ("0032_lan_assets.sql", include_str!("../../migrations/0032_lan_assets.sql")),
    ("0033_member_status.sql", include_str!("../../migrations/0033_member_status.sql")),
    ("0034_member_groups.sql", include_str!("../../migrations/0034_member_groups.sql")),
    ("0035_directory_browse.sql", include_str!("../../migrations/0035_directory_browse.sql")),
    ("0036_member_local_ssh.sql", include_str!("../../migrations/0036_member_local_ssh.sql")),
    ("0037_ssh_membership_revocation.sql", include_str!("../../migrations/0037_ssh_membership_revocation.sql")),
    ("0038_member_local_sessions.sql", include_str!("../../migrations/0038_member_local_sessions.sql")),
    ("0039_subnet_failover.sql", include_str!("../../migrations/0039_subnet_failover.sql")),
];

/// Opens (and migrates) the platform database. `:memory:` gives a private,
/// single-connection in-memory database.
pub async fn open(database: &str) -> anyhow::Result<SqlitePool> {
    let in_memory = database == ":memory:";
    let url = if in_memory { "sqlite::memory:".to_string() } else { format!("sqlite://{database}?mode=rwc") };
    let options = SqliteConnectOptions::from_str(&url)?.foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(if in_memory { 1 } else { 5 })
        .connect_with(options)
        .await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS _migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)")
        .execute(&pool)
        .await?;
    for (name, sql) in MIGRATIONS {
        let applied: Option<(String,)> = sqlx::query_as("SELECT name FROM _migrations WHERE name = ?")
            .bind(name)
            .fetch_optional(&pool)
            .await?;
        if applied.is_none() {
            sqlx::raw_sql(sql).execute(&pool).await?;
            sqlx::query("INSERT INTO _migrations (name, applied_at) VALUES (?, ?)")
                .bind(name)
                .bind(util::now())
                .execute(&pool)
                .await?;
        }
    }
    Ok(pool)
}

async fn health(axum::extract::State(app): axum::extract::State<App>) -> Json<Value> {
    Json(json!({ "status": "ok", "backend": app.backend }))
}

pub fn router(app: App) -> Router {
    use auth_orgs as a;
    use billing as bil;
    use control as c;
    use devices as d;
    use files as fl;
    use gateway as g;
    use plugins as pl;
    use limits as lim;
    use legacy as lg;
    use networks as n;
    use templates as tpl;
    use webhooks as w;
    let api = Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(c::openapi))
        .route("/branding", get(branding::branding))
        .route("/auth/register", post(a::register))
        .route("/auth/login", post(a::login))
        .route("/auth/captcha", get(a::captcha_meta))
        .route("/auth/logout", post(a::logout))
        .route("/auth/totp/setup", post(a::totp_setup))
        .route("/auth/totp/enable", post(a::totp_enable))
        .route("/auth/totp/disable", post(a::totp_disable))
        .route("/auth/tokens", get(a::list_tokens).post(a::create_token))
        .route("/auth/tokens/{id}", delete(a::delete_token))
        .route("/auth/password/forgot", post(account::forgot_password))
        .route("/auth/password/reset", post(account::reset_password))
        .route("/auth/oidc/meta", get(oidc::meta))
        .route("/auth/oidc/start", post(oidc::start))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/auth/oidc/exchange", post(oidc::exchange))
        .route("/auth/passkeys", get(passkey::list))
        .route("/auth/passkeys/meta", get(passkey::meta))
        .route("/auth/passkeys/options/register", post(passkey::register_options))
        .route("/auth/passkeys/register", post(passkey::register))
        .route("/auth/passkeys/options/authenticate", post(passkey::authenticate_options))
        .route("/auth/passkeys/authenticate", post(passkey::authenticate))
        .route("/auth/passkeys/{id}", delete(passkey::remove))
        .route("/me", get(a::me))
        .route("/orgs/discover", get(a::discover))
        .route("/orgs", post(a::create_org))
        .route("/orgs/{org}", get(a::get_org).patch(a::patch_org))
        .route("/orgs/{org}/members", get(a::list_members).post(a::add_member))
        .route("/orgs/{org}/members/{user}", patch(a::patch_member).delete(a::delete_member))
        .route("/orgs/{org}/invitations", get(a::list_invitations).post(a::create_invitation))
        .route("/orgs/{org}/invitations/{id}", delete(a::delete_invitation))
        .route("/invitations/accept", post(a::accept_invitation))
        .route("/orgs/{org}/networks", get(n::list).post(n::create))
        .route("/orgs/{org}/networks/{id}", get(n::get_one).patch(n::update).delete(n::remove))
        .route("/orgs/{org}/networks/{id}/acl", get(n::get_acl).put(n::put_acl))
        .route("/orgs/{org}/networks/{id}/acl/test", post(n::test_acl))
        .route("/orgs/{org}/networks/{id}/routes", get(n::list_routes).post(n::create_route))
        .route("/orgs/{org}/networks/{id}/routes/{rid}/approve", post(n::approve_route))
        .route("/orgs/{org}/networks/{id}/routes/{rid}", patch(n::set_route_enabled).delete(n::delete_route))
        .route("/orgs/{org}/networks/{id}/forwards", get(n::list_forwards).post(n::create_forward))
        .route("/orgs/{org}/networks/{id}/forwards/{fid}", delete(n::delete_forward))
        .route("/orgs/{org}/networks/{id}/apps", get(g::list_apps).post(g::create_app))
        .route("/orgs/{org}/networks/{id}/apps/{aid}", patch(g::patch_app).delete(g::delete_app))
        .route("/orgs/{org}/networks/{id}/apps/{aid}/grants", get(g::list_grants).post(g::create_grant))
        .route("/orgs/{org}/networks/{id}/apps/{aid}/grants/{gid}", delete(g::delete_grant))
        .route("/orgs/{org}/webhooks", get(w::list_webhooks).post(w::create_webhook))
        .route("/orgs/{org}/webhooks/{wid}", patch(w::patch_webhook).delete(w::delete_webhook))
        .route("/orgs/{org}/webhooks/{wid}/deliveries", get(w::list_deliveries))
        .route("/orgs/{org}/webhooks/{wid}/deliveries/{did}/retry", post(w::retry_delivery))
        .route("/orgs/{org}/webhooks/{wid}/test", post(w::test_webhook))
        .route("/orgs/{org}/networks/{id}/plugins", get(pl::list_plugins).post(pl::create_plugin))
        .route("/orgs/{org}/networks/{id}/plugins/{pid}", patch(pl::patch_plugin).delete(pl::delete_plugin))
        .route("/orgs/{org}/networks/{id}/plugins/{pid}/run", post(pl::run_plugin))
        .route("/control/v2/jobs/{id}", post(pl::finish_job))
        .route("/gateway/jwks", get(g::jwks))
        .route("/gateway/grant", post(g::grant))
        .route("/orgs/{org}/networks/{id}/dns", get(n::list_dns).post(n::create_dns))
        .route("/orgs/{org}/networks/{id}/dns/{rid}", delete(n::delete_dns))
        .route("/orgs/{org}/join-keys", get(d::list_keys).post(d::create_key))
        .route("/orgs/{org}/join-keys/{id}", delete(d::delete_key))
        .route("/orgs/{org}/nodes", get(d::list_nodes))
        .route("/orgs/{org}/nodes/{id}", patch(d::patch_node).delete(d::delete_node))
        .route("/orgs/{org}/nodes/{id}/approve", post(d::approve_node))
        .route("/orgs/{org}/nodes/{id}/upgrade", put(d::request_upgrade).delete(d::cancel_upgrade))
        .route("/orgs/{org}/nodes/{id}/rotate", post(d::rotate_node))
        .route("/orgs/{org}/nodes/{id}/networks", post(d::join_node))
        .route("/orgs/{org}/nodes/{id}/networks/{network}", delete(d::leave_node))
        .route("/orgs/{org}/node-templates", get(tpl::list).post(tpl::create))
        .route("/orgs/{org}/node-templates/{id}", patch(tpl::patch).delete(tpl::delete))
        .route("/orgs/{org}/node-templates/{id}/apply", post(tpl::apply))
        .route("/orgs/{org}/files", get(fl::list).post(fl::upload))
        .route("/orgs/{org}/files/{id}", get(fl::download).delete(fl::delete))
        .route("/orgs/{org}/member-groups", get(member_groups::list).post(member_groups::create))
        .route("/orgs/{org}/member-groups/{id}", delete(member_groups::remove))
        .route("/orgs/{org}/member-groups/{id}/{kind}/{target}", put(member_groups::binding).delete(member_groups::binding))
        .route("/orgs/{org}/nodes/{node}/directory", post(directory_browse::request).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/orgs/{org}/nodes/{node}/directory/{id}", get(directory_browse::read))
        .route("/control/v2/directory/poll", post(directory_browse::poll))
        .route("/control/v2/directory/results/{id}", post(directory_browse::complete).layer(axum::extract::DefaultBodyLimit::max(32768)))
        .route("/orgs/{org}/lan-assets", get(lan_assets::list).post(lan_assets::create))
        .route("/orgs/{org}/lan-assets/{id}", delete(lan_assets::remove))
        .route("/orgs/{org}/terminals", get(d::list_terminals))
        .route("/orgs/{org}/terminals/{id}", patch(d::patch_terminal).delete(d::delete_terminal))
        .route("/orgs/{org}/terminals/{id}/rotate", post(d::rotate_terminal))
        .route("/orgs/{org}/ssh-sessions", get(ssh::list).post(ssh::start))
        .route("/orgs/{org}/ssh-sessions/{id}", get(ssh::get_one).delete(ssh::delete))
        .route("/orgs/{org}/ssh-sessions/{id}/input", post(ssh::input))
        .route("/orgs/{org}/ssh-sessions/{id}/close", post(ssh::close))
        .route("/orgs/{org}/limits", get(lim::list).put(lim::put))
        .route("/orgs/{org}/limits/{id}", delete(lim::delete))
        .route("/orgs/{org}/usage", get(lim::usage))
        .route("/orgs/{org}/traffic", get(lim::traffic))
        .route("/billing/products", get(bil::public_products))
        .route("/admin/products", get(bil::admin_products).post(bil::create_product))
        .route("/admin/mail", get(account::list_mail))
        .route("/admin/sms", get(account::list_sms))
        .route("/admin/orgs", get(directory::orgs))
        .route("/admin/users", get(directory::users))
        .route("/admin/users/{id}", patch(directory::patch_user))
        .route("/admin/orders", get(directory::orders))
        .route("/admin/products/{id}", patch(bil::patch_product))
        .route("/scim/v2/ServiceProviderConfig", get(scim::config))
        .route("/scim/v2/Users", get(scim::list_users).post(scim::create_user))
        .route("/scim/v2/Users/{id}", get(scim::get_user).patch(scim::patch_user).delete(scim::delete_user))
        .route("/admin/settings", get(bil::get_settings).put(bil::put_setting))
        .route("/admin/alerts/patrol", post(alerts::patrol))
        .route("/admin/orgs/{org}/wallet", post(bil::adjust_wallet))
        .route("/admin/redeem-codes", get(bil::list_codes).post(bil::create_code))
        .route("/admin/redeem-codes/{id}", delete(bil::delete_code))
        .route("/orgs/{org}/billing", get(bil::summary))
        .route("/orgs/{org}/billing/ledger", get(bil::ledger))
        .route("/orgs/{org}/billing/orders", get(bil::orders))
        .route("/orgs/{org}/billing/purchase", post(bil::purchase))
        .route("/orgs/{org}/billing/redeem", post(bil::redeem))
        .route("/orgs/{org}/billing/topup", post(bil::topup))
        .route("/orgs/{org}/billing/payments", get(bil::payments))
        .route("/billing/providers", get(bil::providers))
        .route("/payments/epay/notify", get(bil::epay_notify).post(bil::epay_notify))
        .route("/payments/stripe/webhook", post(bil::stripe_webhook))
        .route("/orgs/{org}/audit", get(a::audit_log))
        .route("/control/v2/enroll", post(c::enroll))
        .route("/control/v2/events", get(c::events))
        .route("/control/v2/map", get(c::map))
        .route("/control/v2/networks/{id}/join", post(c::self_join))
        .route("/control/v2/networks/{id}/leave", delete(c::self_leave))
        .route("/control/v2/wg-config", post(c::wg_config))
        .route("/control/v2/vless-config", post(c::vless_config))
        .route("/control/v2/ssh-sessions/{id}/output", post(ssh::device_output))
        .route("/control/v2/ssh-sessions/{id}/input", get(ssh::device_input))
        .route("/control/v2/report", post(c::report))
        .route("/legacy/validate-token", post(lg::validate))
        .route("/legacy/webhook/node-connected", post(lg::node_connected))
        .route("/legacy/webhook/node-disconnected", post(lg::node_disconnected))
        // Dropped files are the largest request bodies the API accepts.
        .layer(DefaultBodyLimit::max(crate::files::MAX_FILE as usize + 1024 * 1024));
    Router::new().nest("/api/platform/v1", api).with_state(app)
}
