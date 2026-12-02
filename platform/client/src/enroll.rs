//! First-run enrolment: exchanges credentials for a device token and stores it.

use crate::{ControlClient, State, types::{EnrollMethod, EnrollRequest}};
use anyhow::{Result, bail};
use std::path::Path;

/// Enrols this machine as a node. With a join key the device is usually
/// approved immediately; otherwise it stays pending until an administrator
/// approves it, and the runner idles until then.
pub async fn enroll_node(control_url: &str, name: &str, method: EnrollMethod, state_path: &Path) -> Result<State> {
    if let Some(existing) = State::load(state_path)? {
        if existing.control_url.trim_end_matches('/') == control_url.trim_end_matches('/') {
            return Ok(existing);
        }
        bail!("{} belongs to another platform ({}); remove it to enrol elsewhere", state_path.display(), existing.control_url);
    }
    let client = ControlClient::new(control_url, None)?;
    let response = client
        .enroll(&EnrollRequest { kind: "node", name: name.to_string(), method, hardware_id: String::new(), os: std::env::consts::OS.to_string(), version: env!("CARGO_PKG_VERSION").to_string() })
        .await?;
    let state = State { control_url: control_url.trim_end_matches('/').to_string(), device_id: response.device_id, device_token: response.device_token, org_id: response.org_id, ports: Default::default() };
    state.save(state_path)?;
    Ok(state)
}
