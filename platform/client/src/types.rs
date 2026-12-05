//! Wire types of control protocol v2 (`/api/platform/v1/control/v2/*`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One action the platform wants this node to run for a plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    #[serde(default)]
    pub action: String,
    pub kind: String,
    #[serde(default)]
    pub config: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EnrollMethod {
    JoinKey { join_key: String },
    UserLogin { identifier: String, password: String, org_id: String },
    Pending { org_id: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrollRequest {
    pub kind: &'static str,
    pub name: String,
    #[serde(flatten)]
    pub method: EnrollMethod,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hardware_id: String,
    pub os: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnrollResponse {
    pub device_id: String,
    pub org_id: String,
    pub status: String,
    pub device_token: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DeviceInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub org_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Route {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub generation: u64,
    pub cidr: String,
    #[serde(default)]
    pub mapped_cidr: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub via_node_id: Option<String>,
    #[serde(default)]
    pub backup_node_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Forward {
    pub proto: String,
    pub public_port: u16,
    pub target_ip: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Peer {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VlessPortal {
    pub port: u16,
    #[serde(default)]
    pub uuids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkMap {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub cidr: String,
    pub ip: String,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub network_name: String,
    #[serde(default)]
    pub network_secret: String,
    #[serde(default)]
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    /// The VLESS portal this network's instance should serve, when the node
    /// reports a port. Terminals connect with the matching link.
    #[serde(default)]
    pub vless: Option<VlessPortal>,
    /// Applications published by this node's access gateway. The client does
    /// not interpret them; `fasttier-platform-gateway` does.
    #[serde(default)]
    pub apps: Vec<Value>,
    /// Plugins this node hosts, and the actions the platform queued for them.
    #[serde(default)]
    pub plugins: Vec<Value>,
    #[serde(default)]
    pub jobs: Vec<Job>,
    #[serde(default)]
    pub acl: Value,
    #[serde(default)]
    pub dns: Value,
}

/// The `limit` verdict the server computes for the device.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Verdict {
    Allow {
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    Throttle {
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
        #[serde(default)]
        reasons: Vec<String>,
    },
    Block {
        #[serde(default)]
        reasons: Vec<String>,
    },
}

impl Verdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Verdict::Block { .. })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MapResponse {
    /// `"pending"` while an administrator has not approved the device.
    #[serde(default)]
    pub status: Option<String>,
    /// `Some(false)` when the supplied `since` is still current.
    #[serde(default)]
    pub changed: Option<bool>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub device: DeviceInfo,
    #[serde(default)]
    pub networks: Vec<NetworkMap>,
    #[serde(default)]
    pub limit: Option<Verdict>,
    /// A binary an administrator queued; present until this node reports on it.
    #[serde(default)]
    pub upgrade: Option<UpgradeRequest>,
    /// Browser SSH sessions waiting for this node, resent until it produces output.
    #[serde(default)]
    pub ssh: Vec<SshRequest>,
}

fn admin_ssh_mode() -> String { "manager".into() }

/// One browser SSH session the platform queued for this node.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SshRequest {
    pub id: String,
    #[serde(default = "admin_ssh_mode")]
    pub mode: String,
    /// Required only for legacy administrator sessions.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub title: String,
}

/// A recorded chunk, either keystrokes to replay or output to append.
#[derive(Debug, Clone, Deserialize)]
pub struct SshChunk {
    pub seq: i64,
    /// Base64 payload.
    pub data: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SshPoll {
    #[serde(default)]
    pub input: Vec<SshChunk>,
    pub status: String,
}

impl MapResponse {
    pub fn is_pending(&self) -> bool {
        self.status.as_deref() == Some("pending")
    }
    pub fn is_unchanged(&self) -> bool {
        self.changed == Some(false)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpgradeRequest {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

/// What a node tells the platform after staging one binary. The platform only
/// accepts `downloaded` and `failed` for the version it queued.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeReport {
    pub version: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteReceipt {
    pub id: String,
    pub generation: u64,
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_ssh_ready: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route_receipts: Vec<RouteReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_addrs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeReport>,
}
