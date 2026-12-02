//! Plan / add-on entitlements and order quotes.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// A countable allowance. Serialized as a number, or `"unlimited"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Quota {
    Unlimited,
    Limited(u64),
    #[default]
    None,
}

impl Quota {
    fn add(self, other: Quota) -> Quota {
        match (self, other) {
            (Quota::Unlimited, _) | (_, Quota::Unlimited) => Quota::Unlimited,
            (Quota::Limited(a), Quota::Limited(b)) => Quota::Limited(a.saturating_add(b)),
            (Quota::Limited(a), Quota::None) | (Quota::None, Quota::Limited(a)) => Quota::Limited(a),
            (Quota::None, Quota::None) => Quota::None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum QuotaRepr {
    Number(u64),
    Text(String),
}

impl Serialize for Quota {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Quota::Unlimited => QuotaRepr::Text("unlimited".into()).serialize(serializer),
            Quota::Limited(n) => QuotaRepr::Number(*n).serialize(serializer),
            Quota::None => QuotaRepr::Number(0).serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Quota {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match QuotaRepr::deserialize(deserializer)? {
            QuotaRepr::Number(0) => Ok(Quota::None),
            QuotaRepr::Number(n) => Ok(Quota::Limited(n)),
            QuotaRepr::Text(text) if text == "unlimited" => Ok(Quota::Unlimited),
            QuotaRepr::Text(text) => Err(serde::de::Error::custom(format!("invalid quota: {text}"))),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlements {
    #[serde(default)]
    pub terminals: Quota,
    #[serde(default)]
    pub nodes: Quota,
    #[serde(default)]
    pub networks: Quota,
    #[serde(default)]
    pub traffic_bytes: Quota,
    #[serde(default)]
    pub bandwidth_bps: Quota,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AddOn {
    Terminals { amount: u64, qty: u32 },
    Nodes { amount: u64, qty: u32 },
    Networks { amount: u64, qty: u32 },
    TrafficBytes { amount: u64, qty: u32 },
    BandwidthBps { amount: u64, qty: u32 },
    Feature { name: String },
}

#[derive(Debug, Deserialize)]
pub struct EntitlementRequest {
    pub plans: Vec<Entitlements>,
    #[serde(default)]
    pub addons: Vec<AddOn>,
}

pub fn combine(req: &EntitlementRequest) -> Entitlements {
    let mut total = Entitlements::default();
    let mut features = BTreeSet::new();
    for plan in &req.plans {
        total.terminals = total.terminals.add(plan.terminals);
        total.nodes = total.nodes.add(plan.nodes);
        total.networks = total.networks.add(plan.networks);
        total.traffic_bytes = total.traffic_bytes.add(plan.traffic_bytes);
        total.bandwidth_bps = total.bandwidth_bps.add(plan.bandwidth_bps);
        features.extend(plan.features.iter().cloned());
    }
    let grant = |amount: u64, qty: u32| Quota::Limited(amount.saturating_mul(u64::from(qty)));
    for addon in &req.addons {
        match addon {
            AddOn::Terminals { amount, qty } => total.terminals = total.terminals.add(grant(*amount, *qty)),
            AddOn::Nodes { amount, qty } => total.nodes = total.nodes.add(grant(*amount, *qty)),
            AddOn::Networks { amount, qty } => total.networks = total.networks.add(grant(*amount, *qty)),
            AddOn::TrafficBytes { amount, qty } => {
                total.traffic_bytes = total.traffic_bytes.add(grant(*amount, *qty))
            }
            AddOn::BandwidthBps { amount, qty } => {
                total.bandwidth_bps = total.bandwidth_bps.add(grant(*amount, *qty))
            }
            AddOn::Feature { name } => {
                features.insert(name.clone());
            }
        }
    }
    total.features = features.into_iter().collect();
    total
}

#[derive(Debug, Deserialize)]
pub struct QuoteItem {
    pub unit_cents: u64,
    pub qty: u32,
    #[serde(default = "one")]
    pub months: u32,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Discount {
    Percent { percent: u8 },
    Fixed { cents: u64 },
}

#[derive(Debug, Deserialize)]
pub struct QuoteRequest {
    pub items: Vec<QuoteItem>,
    #[serde(default)]
    pub discount: Option<Discount>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Quote {
    pub subtotal_cents: u64,
    pub discount_cents: u64,
    pub total_cents: u64,
}

pub fn quote(req: &QuoteRequest) -> Quote {
    let subtotal = req.items.iter().fold(0u64, |sum, item| {
        sum.saturating_add(
            item.unit_cents
                .saturating_mul(u64::from(item.qty))
                .saturating_mul(u64::from(item.months.max(1))),
        )
    });
    let discount = match &req.discount {
        None => 0,
        Some(Discount::Percent { percent }) => subtotal * u64::from((*percent).min(100)) / 100,
        Some(Discount::Fixed { cents }) => (*cents).min(subtotal),
    };
    Quote {
        subtotal_cents: subtotal,
        discount_cents: discount,
        total_cents: subtotal - discount,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_plus_addons() {
        let req: EntitlementRequest = serde_json::from_value(serde_json::json!({
            "plans": [{ "terminals": 5, "traffic_bytes": 1000, "features": ["sso"] }],
            "addons": [
                { "kind": "terminals", "amount": 1, "qty": 3 },
                { "kind": "traffic_bytes", "amount": 500, "qty": 2 },
                { "kind": "feature", "name": "audit" },
            ],
        }))
        .unwrap();
        let got = combine(&req);
        assert_eq!(got.terminals, Quota::Limited(8));
        assert_eq!(got.traffic_bytes, Quota::Limited(2000));
        assert_eq!(got.nodes, Quota::None);
        assert_eq!(got.features, vec!["audit".to_string(), "sso".to_string()]);
    }

    #[test]
    fn unlimited_absorbs_addons() {
        let req: EntitlementRequest = serde_json::from_value(serde_json::json!({
            "plans": [{ "nodes": "unlimited" }],
            "addons": [{ "kind": "nodes", "amount": 2, "qty": 1 }],
        }))
        .unwrap();
        assert_eq!(combine(&req).nodes, Quota::Unlimited);
    }

    #[test]
    fn quote_applies_discount_once() {
        let req: QuoteRequest = serde_json::from_value(serde_json::json!({
            "items": [{ "unit_cents": 1000, "qty": 2, "months": 3 }],
            "discount": { "kind": "percent", "percent": 10 },
        }))
        .unwrap();
        assert_eq!(
            quote(&req),
            Quote { subtotal_cents: 6000, discount_cents: 600, total_cents: 5400 }
        );
    }
}
