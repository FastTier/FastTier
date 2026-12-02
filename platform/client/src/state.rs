//! Identity and port assignments that survive restarts.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub control_url: String,
    pub device_id: String,
    pub device_token: String,
    pub org_id: String,
    /// Listener port per network id; stable so peers' stored endpoints stay valid.
    #[serde(default)]
    pub ports: BTreeMap<String, u16>,
}

impl State {
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Writes through a temporary file so a crash never leaves a half-written token.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
    }

    /// Port for `network_id`: the stored one, or the lowest free port from `base`.
    pub fn port_for(&mut self, network_id: &str, base: u16, is_free: impl Fn(u16) -> bool) -> Option<u16> {
        if let Some(port) = self.ports.get(network_id) {
            return Some(*port);
        }
        let taken: Vec<u16> = self.ports.values().copied().collect();
        let port = (base..=u16::MAX).find(|p| !taken.contains(p) && is_free(*p))?;
        self.ports.insert(network_id.to_string(), port);
        Some(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State { control_url: "http://x".into(), device_id: "d".into(), device_token: "t".into(), org_id: "o".into(), ports: BTreeMap::new() }
    }

    #[test]
    fn ports_are_sticky_and_unique() {
        let mut s = state();
        assert_eq!(s.port_for("a", 11010, |_| true), Some(11010));
        assert_eq!(s.port_for("b", 11010, |_| true), Some(11011));
        assert_eq!(s.port_for("a", 11010, |_| false), Some(11010), "an assigned port is never re-probed");
        assert_eq!(s.port_for("c", 11010, |p| p != 11012), Some(11013), "busy ports are skipped");
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("ft-state-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state.json");
        assert_eq!(State::load(&path).unwrap(), None);
        let mut s = state();
        s.ports.insert("n".into(), 11010);
        s.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap(), Some(s));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
