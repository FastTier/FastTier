//! Access policy evaluation (also used for the "policy test" feature).

use serde::{Deserialize, Serialize};

use crate::ipam::{Cidr4, parse_ip};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    #[default]
    Allow,
    Deny,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Selector {
    Any,
    User { id: String },
    Group { name: String },
    Tag { name: String },
    Member { id: String },
    Cidr { cidr: String },
}

#[derive(Clone, Debug, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Schedule {
    /// 0 = Monday .. 6 = Sunday. Empty means every day.
    #[serde(default)]
    pub days: Vec<u8>,
    pub start_min: u16,
    pub end_min: u16,
    #[serde(default)]
    pub tz_offset_min: i32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: Action,
    /// Larger numbers are evaluated first.
    #[serde(default)]
    pub priority: i32,
    pub sources: Vec<Selector>,
    pub destinations: Vec<Selector>,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub schedule: Option<Schedule>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Subject {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub ip: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Target {
    pub ip: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct EvaluateRequest {
    #[serde(default)]
    pub default_action: Action,
    pub rules: Vec<Rule>,
    pub subject: Subject,
    pub target: Target,
    pub now: i64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub action: Action,
    pub rule_id: Option<String>,
}

fn cidr_matches(cidr: &str, ip: Option<&str>) -> bool {
    let (Ok(cidr), Some(ip)) = (Cidr4::parse(cidr), ip) else {
        return false;
    };
    parse_ip(ip).is_ok_and(|ip| cidr.contains(ip))
}

fn source_matches(selector: &Selector, subject: &Subject) -> bool {
    match selector {
        Selector::Any => true,
        Selector::User { id } => subject.user_id.as_deref() == Some(id),
        Selector::Group { name } => subject.groups.contains(name),
        Selector::Tag { name } => subject.tags.contains(name),
        Selector::Member { id } => subject.member_id.as_deref() == Some(id),
        Selector::Cidr { cidr } => cidr_matches(cidr, subject.ip.as_deref()),
    }
}

fn destination_matches(selector: &Selector, target: &Target) -> bool {
    match selector {
        Selector::Any => true,
        Selector::Tag { name } => target.tags.contains(name),
        Selector::Member { id } => target.member_id.as_deref() == Some(id),
        Selector::Cidr { cidr } => cidr_matches(cidr, Some(&target.ip)),
        Selector::User { .. } | Selector::Group { .. } => false,
    }
}

fn schedule_matches(schedule: &Schedule, now: i64) -> bool {
    let local = now + i64::from(schedule.tz_offset_min) * 60;
    let day = local.div_euclid(86_400);
    let weekday = (day + 3).rem_euclid(7) as u8;
    if !schedule.days.is_empty() && !schedule.days.contains(&weekday) {
        return false;
    }
    let minute = (local.rem_euclid(86_400) / 60) as u16;
    if schedule.start_min <= schedule.end_min {
        minute >= schedule.start_min && minute < schedule.end_min
    } else {
        // Window crosses midnight.
        minute >= schedule.start_min || minute < schedule.end_min
    }
}

fn rule_matches(rule: &Rule, req: &EvaluateRequest) -> bool {
    rule.enabled
        && rule.sources.iter().any(|s| source_matches(s, &req.subject))
        && rule
            .destinations
            .iter()
            .any(|d| destination_matches(d, &req.target))
        && (rule.ports.is_empty()
            || rule
                .ports
                .iter()
                .any(|range| (range.from..=range.to).contains(&req.target.port)))
        && (rule.protocols.is_empty()
            || rule
                .protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&req.target.protocol)))
        && rule
            .schedule
            .as_ref()
            .is_none_or(|schedule| schedule_matches(schedule, req.now))
}

pub fn evaluate(req: &EvaluateRequest) -> Decision {
    let mut ordered: Vec<&Rule> = req.rules.iter().collect();
    // Stable sort keeps list order between rules of equal priority.
    ordered.sort_by_key(|rule| std::cmp::Reverse(rule.priority));
    for rule in ordered {
        if rule_matches(rule, req) {
            return Decision {
                action: rule.action,
                rule_id: Some(rule.id.clone()),
            };
        }
    }
    Decision {
        action: req.default_action,
        rule_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(rules: serde_json::Value, now: i64) -> EvaluateRequest {
        serde_json::from_value(serde_json::json!({
            "default_action": "deny",
            "rules": rules,
            "subject": { "user_id": "u1", "groups": ["staff"], "ip": "10.0.0.5" },
            "target": { "ip": "192.168.1.10", "port": 443, "protocol": "tcp" },
            "now": now,
        }))
        .unwrap()
    }

    #[test]
    fn priority_and_default() {
        let rules = serde_json::json!([
            { "id": "allow-staff", "action": "allow", "priority": 1,
              "sources": [{ "kind": "group", "name": "staff" }],
              "destinations": [{ "kind": "cidr", "cidr": "192.168.1.0/24" }] },
            { "id": "deny-https", "action": "deny", "priority": 10,
              "sources": [{ "kind": "any" }], "destinations": [{ "kind": "any" }],
              "ports": [{ "from": 443, "to": 443 }] },
        ]);
        let got = evaluate(&request(rules, 0));
        assert_eq!(got.rule_id.as_deref(), Some("deny-https"));
        assert_eq!(got.action, Action::Deny);
        let got = evaluate(&request(serde_json::json!([]), 0));
        assert_eq!(got, Decision { action: Action::Deny, rule_id: None });
    }

    #[test]
    fn schedule_window_wraps_midnight() {
        // 2026-12-03 (Thursday) 23:30 UTC.
        let now = 1_796_256_000 + 23 * 3600 + 30 * 60;
        let rules = serde_json::json!([
            { "id": "night", "action": "allow",
              "sources": [{ "kind": "any" }], "destinations": [{ "kind": "any" }],
              "schedule": { "days": [3], "start_min": 1320, "end_min": 360 } },
        ]);
        assert_eq!(evaluate(&request(rules.clone(), now)).rule_id.as_deref(), Some("night"));
        // Noon is outside the window.
        assert_eq!(evaluate(&request(rules, now - 11 * 3600)).rule_id, None);
    }
}
