//! `fasttier-directory-sync` — mirror an LDAP directory into one organisation.

use anyhow::{bail, Result};
use clap::Parser;
use fasttier_directory_sync::{ldap, platform::PlatformClient, sync};

const ROLES: [&str; 5] = ["admin", "network_admin", "billing_admin", "auditor", "member"];

#[derive(Parser, Debug)]
#[command(about = "Add every person in an LDAP directory to a FastTier organisation", version)]
struct Args {
    /// Platform origin, e.g. https://platform.example.com
    #[arg(long, env = "FASTTIER_PLATFORM_URL")]
    platform_url: String,
    /// Session or personal API token of a manager in the organisation
    #[arg(long, env = "FASTTIER_TOKEN", hide_env_values = true)]
    token: String,
    /// Organisation id shown in the console
    #[arg(long, env = "FASTTIER_ORG")]
    org: String,
    #[arg(long, env = "FASTTIER_LDAP_URL")]
    ldap_url: String,
    #[arg(long, env = "FASTTIER_LDAP_BIND_DN")]
    bind_dn: String,
    #[arg(long, env = "FASTTIER_LDAP_PASSWORD", hide_env_values = true)]
    bind_password: String,
    #[arg(long, env = "FASTTIER_LDAP_BASE_DN")]
    base_dn: String,
    #[arg(long, env = "FASTTIER_LDAP_FILTER", default_value = "(objectClass=person)")]
    filter: String,
    #[arg(long, default_value = "mail")]
    email_attribute: String,
    #[arg(long, default_value = "cn")]
    name_attribute: String,
    #[arg(long, default_value = "member")]
    role: String,
    /// Print what would be added without writing anything
    #[arg(long)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if !ROLES.contains(&args.role.as_str()) {
        bail!("role must be one of {}", ROLES.join(", "));
    }
    let mut config = ldap::Config::new(&args.ldap_url, &args.bind_dn, &args.bind_password, &args.base_dn);
    config.filter = args.filter;
    config.email_attribute = args.email_attribute;
    config.name_attribute = args.name_attribute;
    let entries = ldap::fetch(&config).await?;
    let client = PlatformClient::new(&args.platform_url, &args.token, &args.org)?;
    let summary = sync(&client, &args.role, &entries, args.dry_run).await?;
    println!("directory entries : {}", summary.seen);
    println!("invalid addresses : {}", summary.invalid);
    println!("new members       : {}{}", summary.created, if summary.dry_run { " (dry run)" } else { "" });
    println!("already present   : {}", summary.skipped);
    Ok(())
}
