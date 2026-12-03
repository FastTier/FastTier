//! Mirrors an LDAP directory into one organisation.
//!
//! The platform API is the only thing this crate writes to; LDAP is read-only.
//! Each person is added through `POST /orgs/{org}/members`, so an existing
//! account keeps its credentials and a new one finishes onboarding with
//! password recovery.

pub mod ldap;
pub mod platform;

use std::collections::HashSet;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use platform::{AddOutcome, PlatformClient};

/// One person read from the directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub email: String,
    pub display_name: Option<String>,
}

impl Entry {
    pub fn new(email: impl Into<String>, display_name: Option<String>) -> Self {
        Self { email: email.into().trim().to_lowercase(), display_name: display_name.map(|name| name.trim().to_string()).filter(|name| !name.is_empty()) }
    }

    /// Addresses the platform would reject are dropped before they cost a round trip.
    pub fn is_valid(&self) -> bool {
        let (local, domain) = self.email.split_once('@').unwrap_or_default();
        !local.is_empty() && !domain.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !self.email.contains(char::is_whitespace)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub seen: usize,
    pub created: usize,
    pub skipped: usize,
    pub invalid: usize,
    pub dry_run: bool,
}

/// Adds every unique address that is not a member yet. Re-running it is a no-op.
pub async fn sync(client: &PlatformClient, role: &str, entries: &[Entry], dry_run: bool) -> Result<Summary> {
    let mut summary = Summary { seen: entries.len(), dry_run, ..Summary::default() };
    let mut present: HashSet<String> = client.member_emails().await?.into_iter().collect();
    let mut offered: HashSet<String> = HashSet::new();
    for entry in entries {
        if !entry.is_valid() {
            summary.invalid += 1;
            continue;
        }
        if !offered.insert(entry.email.clone()) || present.contains(&entry.email) {
            summary.skipped += 1;
            continue;
        }
        if dry_run {
            summary.created += 1;
            continue;
        }
        match client.add_member(entry, role).await? {
            AddOutcome::Created => {
                summary.created += 1;
                present.insert(entry.email.clone());
            }
            AddOutcome::AlreadyMember => summary.skipped += 1,
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_normalised_and_filtered() {
        let entry = Entry::new("  Alice@Example.COM ", Some(" Alice ".into()));
        assert_eq!(entry.email, "alice@example.com");
        assert_eq!(entry.display_name.as_deref(), Some("Alice"));
        assert!(entry.is_valid());
        for bad in ["", "alice", "alice@", "@example.com", "alice@example", "a b@example.com"] {
            assert!(!Entry::new(bad, None).is_valid(), "{bad} should be rejected");
        }
        assert_eq!(Entry::new("a@b.example", Some("   ".into())).display_name, None);
    }
}
