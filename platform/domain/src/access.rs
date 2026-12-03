//! Access policy for gateway applications and host validation.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Require {
    /// Anyone may reach the application; the gateway only proxies.
    #[default]
    Public,
    /// Any signed-in platform user.
    Login,
    /// Members of the organisation that owns the application.
    Org,
    /// Members of the organisation who also match one of the allow lists.
    Rules,
}

/// A time-boxed invitation to one email address, independent of membership.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub email: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub require: Require,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub email_domains: Vec<String>,
    /// Temporary access grants (JIT); they lapse on their own.
    #[serde(default)]
    pub grants: Vec<Grant>,
}

#[derive(Debug, Deserialize)]
pub struct Subject {
    pub email: Option<String>,
    /// The subject's role in the owning organisation, if a member.
    pub role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EvaluateRequest {
    pub policy: Policy,
    pub subject: Subject,
    /// Unix seconds; grants at or before this instant no longer count.
    #[serde(default)]
    pub now: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: &'static str,
}

pub fn evaluate(request: &EvaluateRequest) -> Decision {
    let policy = &request.policy;
    let subject = &request.subject;
    let allow = |reason| Decision { allow: true, reason };
    let deny = |reason| Decision { allow: false, reason };
    if matches!(policy.require, Require::Org | Require::Rules) {
        let email = subject.email.as_deref();
        let granted = email.is_some_and(|email| {
            policy.grants.iter().any(|grant| grant.email.eq_ignore_ascii_case(email) && grant.expires_at > request.now)
        });
        if granted {
            return allow("grant");
        }
    }
    match policy.require {
        Require::Public => allow("public"),
        Require::Login => allow("login"),
        Require::Org if subject.role.is_some() => allow("member"),
        Require::Org => deny("not_a_member"),
        Require::Rules => {
            let Some(role) = &subject.role else { return deny("not_a_member") };
            let email = subject.email.as_deref().map(str::to_lowercase);
            let any_list = !(policy.roles.is_empty() && policy.emails.is_empty() && policy.email_domains.is_empty());
            let matched = policy.roles.iter().any(|r| r == role)
                || email.as_deref().is_some_and(|e| policy.emails.iter().any(|x| x.to_lowercase() == e))
                || email.as_deref().and_then(|e| e.rsplit_once('@')).is_some_and(|(_, d)| policy.email_domains.iter().any(|x| x.to_lowercase() == d));
            if !any_list || matched { allow("rule") } else { deny("no_rule_matched") }
        }
    }
}

#[derive(Deserialize)]
pub struct HostRequest {
    pub host: String,
}

/// Normalises a public hostname: lower-case DNS name with at least one dot,
/// letters, digits and hyphens per label, no port or trailing dot.
pub fn normalize_host(request: &HostRequest) -> Result<String, String> {
    let host = request.host.trim().to_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if host.len() > 253 || labels.len() < 2 || !labels.iter().all(label_ok) {
        return Err("invalid host".into());
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(policy: Policy, email: &str, role: Option<&str>) -> Decision {
        evaluate(&EvaluateRequest { policy, subject: Subject { email: Some(email.into()), role: role.map(Into::into) }, now: 0 })
    }

    fn rules(roles: &[&str], emails: &[&str], domains: &[&str]) -> Policy {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        Policy { require: Require::Rules, roles: own(roles), emails: own(emails), email_domains: own(domains), grants: vec![] }
    }

    #[test]
    fn org_policy_needs_membership() {
        let policy = Policy { require: Require::Org, ..Default::default() };
        assert!(eval(policy.clone(), "a@x.io", Some("member")).allow);
        assert_eq!(eval(policy, "a@x.io", None).reason, "not_a_member");
    }

    #[test]
    fn rules_match_role_email_or_domain() {
        assert!(eval(rules(&["admin"], &[], &[]), "a@x.io", Some("admin")).allow);
        assert!(!eval(rules(&["admin"], &[], &[]), "a@x.io", Some("member")).allow);
        assert!(eval(rules(&[], &["A@x.io"], &[]), "a@X.io", Some("member")).allow);
        assert!(eval(rules(&[], &[], &["x.io"]), "b@x.io", Some("member")).allow);
        assert!(!eval(rules(&[], &[], &["x.io"]), "b@y.io", Some("member")).allow);
        assert!(!eval(rules(&["admin"], &[], &[]), "a@x.io", None).allow);
        assert!(eval(rules(&[], &[], &[]), "a@x.io", Some("member")).allow);
    }

    #[test]
    fn a_live_grant_admits_non_members_until_it_lapses() {
        let mut policy = rules(&["admin"], &[], &[]);
        policy.grants.push(Grant { email: "Guest@X.io".into(), expires_at: 1_000 });
        let request = |now| EvaluateRequest { policy: policy.clone(), subject: Subject { email: Some("guest@x.io".into()), role: None }, now };
        assert_eq!(evaluate(&request(999)), Decision { allow: true, reason: "grant" });
        assert_eq!(evaluate(&request(1_000)).reason, "not_a_member");

        let mut expired = rules(&[], &["a@x.io"], &[]);
        expired.grants.push(Grant { email: "b@x.io".into(), expires_at: 10 });
        let subject = |email: &str| EvaluateRequest { policy: expired.clone(), subject: Subject { email: Some(email.into()), role: Some("member".into()) }, now: 11 };
        assert_eq!(evaluate(&subject("b@x.io")).reason, "no_rule_matched");
    }

    #[test]
    fn hosts_are_normalised() {
        let host = |h: &str| normalize_host(&HostRequest { host: h.into() });
        assert_eq!(host(" App.Example.COM ").unwrap(), "app.example.com");
        for bad in ["localhost", "a..b.com", "-a.com", "a.com:80", "a b.com", "a.com."] {
            assert!(host(bad).is_err(), "{bad}");
        }
    }
}
