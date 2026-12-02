//! Chooses the node that terminates a terminal's WireGuard tunnel.

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
pub struct NodeCandidate {
    pub id: String,
    pub online: bool,
    #[serde(default = "default_true")]
    pub allow_terminal: bool,
    /// 0.0 (idle) ..= 1.0 (saturated).
    #[serde(default)]
    pub load: f64,
    #[serde(default)]
    pub terminals: u32,
    #[serde(default)]
    pub max_terminals: Option<u32>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Strategy {
    Nearest { lat: f64, lon: f64 },
    LeastLoaded,
    Random { seed: u64 },
    Pinned { node_id: String },
}

#[derive(Debug, Deserialize)]
pub struct PickRequest {
    pub nodes: Vec<NodeCandidate>,
    pub strategy: Strategy,
    #[serde(default)]
    pub exclude: Vec<String>,
}

fn eligible(node: &NodeCandidate, exclude: &[String]) -> bool {
    node.online
        && node.allow_terminal
        && node.max_terminals.is_none_or(|max| node.terminals < max)
        && !exclude.contains(&node.id)
}

fn distance_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lon1) = (a.0.to_radians(), a.1.to_radians());
    let (lat2, lon2) = (b.0.to_radians(), b.1.to_radians());
    let h = ((lat2 - lat1) / 2.0).sin().powi(2)
        + lat1.cos() * lat2.cos() * ((lon2 - lon1) / 2.0).sin().powi(2);
    6371.0 * 2.0 * h.sqrt().asin()
}

pub fn pick(req: &PickRequest) -> Option<String> {
    let candidates: Vec<&NodeCandidate> = req
        .nodes
        .iter()
        .filter(|node| eligible(node, &req.exclude))
        .collect();
    match &req.strategy {
        Strategy::Pinned { node_id } => candidates
            .iter()
            .find(|node| &node.id == node_id)
            .map(|node| node.id.clone()),
        Strategy::LeastLoaded => candidates
            .iter()
            .min_by(|a, b| {
                a.load
                    .total_cmp(&b.load)
                    .then(a.terminals.cmp(&b.terminals))
                    .then(a.id.cmp(&b.id))
            })
            .map(|node| node.id.clone()),
        Strategy::Nearest { lat, lon } => candidates
            .iter()
            .filter_map(|node| Some((node, distance_km((*lat, *lon), (node.lat?, node.lon?)))))
            .min_by(|a, b| a.1.total_cmp(&b.1).then(a.0.id.cmp(&b.0.id)))
            .map(|(node, _)| node.id.clone())
            .or_else(|| {
                // No geo data on any node: fall back to the least loaded one.
                pick(&PickRequest {
                    nodes: req.nodes.clone(),
                    strategy: Strategy::LeastLoaded,
                    exclude: req.exclude.clone(),
                })
            }),
        Strategy::Random { seed } => {
            if candidates.is_empty() {
                return None;
            }
            let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            let mut sorted: Vec<&&NodeCandidate> = candidates.iter().collect();
            sorted.sort_by(|a, b| a.id.cmp(&b.id));
            Some(sorted[(x % sorted.len() as u64) as usize].id.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, load: f64, lat: f64, lon: f64) -> NodeCandidate {
        NodeCandidate {
            id: id.into(),
            online: true,
            allow_terminal: true,
            load,
            terminals: 0,
            max_terminals: None,
            lat: Some(lat),
            lon: Some(lon),
        }
    }

    #[test]
    fn nearest_picks_closest_online_node() {
        let mut offline = node("shanghai", 0.0, 31.2, 121.5);
        offline.online = false;
        let req = PickRequest {
            nodes: vec![offline, node("beijing", 0.9, 39.9, 116.4), node("tokyo", 0.1, 35.7, 139.7)],
            strategy: Strategy::Nearest { lat: 31.0, lon: 121.0 },
            exclude: vec![],
        };
        assert_eq!(pick(&req).as_deref(), Some("beijing"));
    }

    #[test]
    fn least_loaded_respects_capacity_and_exclusion() {
        let mut full = node("a", 0.0, 0.0, 0.0);
        full.max_terminals = Some(1);
        full.terminals = 1;
        let req = PickRequest {
            nodes: vec![full, node("b", 0.5, 0.0, 0.0), node("c", 0.2, 0.0, 0.0)],
            strategy: Strategy::LeastLoaded,
            exclude: vec!["c".into()],
        };
        assert_eq!(pick(&req).as_deref(), Some("b"));
    }

    #[test]
    fn random_is_deterministic_for_a_seed() {
        let nodes = vec![node("a", 0.0, 0.0, 0.0), node("b", 0.0, 0.0, 0.0), node("c", 0.0, 0.0, 0.0)];
        let a = pick(&PickRequest { nodes: nodes.clone(), strategy: Strategy::Random { seed: 7 }, exclude: vec![] });
        let b = pick(&PickRequest { nodes, strategy: Strategy::Random { seed: 7 }, exclude: vec![] });
        assert_eq!(a, b);
        assert!(a.is_some());
    }
}
