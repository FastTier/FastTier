//! Reads people from an LDAP directory (read-only).

use anyhow::{Context, Result};
use ldap3::{LdapConnAsync, Scope, SearchEntry};

use crate::Entry;

pub struct Config {
    pub url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    pub filter: String,
    pub email_attribute: String,
    pub name_attribute: String,
}

impl Config {
    /// Plain `ldap://` for an internal directory, `ldaps://` for TLS.
    pub fn new(url: impl Into<String>, bind_dn: impl Into<String>, bind_password: impl Into<String>, base_dn: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            bind_dn: bind_dn.into(),
            bind_password: bind_password.into(),
            base_dn: base_dn.into(),
            filter: "(objectClass=person)".into(),
            email_attribute: "mail".into(),
            name_attribute: "cn".into(),
        }
    }
}

fn attribute(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, values)| values.iter().find(|value| !value.trim().is_empty()))
        .map(|value| value.trim().to_string())
}

/// Every entry that carries an email address; the rest are counted by the caller as invalid.
pub async fn fetch(config: &Config) -> Result<Vec<Entry>> {
    let (connection, mut ldap) = LdapConnAsync::new(&config.url).await.with_context(|| format!("connecting to {}", config.url))?;
    ldap3::drive!(connection);
    ldap.simple_bind(&config.bind_dn, &config.bind_password).await.context("binding to the directory failed")?.success().context("the directory rejected the bind credentials")?;
    let attributes = [config.email_attribute.as_str(), config.name_attribute.as_str()];
    let (rows, _result) = ldap
        .search(&config.base_dn, Scope::Subtree, &config.filter, attributes)
        .await
        .context("searching the directory failed")?
        .success()
        .context("the directory rejected the search")?;
    let _ = ldap.unbind().await;
    Ok(rows
        .into_iter()
        .map(SearchEntry::construct)
        .filter_map(|row| {
            let email = attribute(&row, &config.email_attribute)?;
            Some(Entry::new(email, attribute(&row, &config.name_attribute)))
        })
        .collect())
}
