//! Keeps a set of EasyTier instances in step with the platform's network map.
//!
//! Transport degradation chain: SSE, then long-poll, then plain polling.
//! After a failure the runner falls back one step and tries the preferred
//! transport again after `Options::upgrade_after`.

use crate::client::{ControlClient, ControlError, Watch};
use crate::compile::{Compiled, compile, tag_endpoint};
use crate::state::State;
use crate::types::{Job, MapResponse, NetworkMap, Report, UpgradeReport, UpgradeRequest, Verdict};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, future::Future, path::PathBuf, sync::{Arc, Mutex}, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    Sse,
    LongPoll,
    Poll,
}

impl Transport {
    fn degraded(self) -> Self {
        match self {
            Transport::Sse => Transport::LongPoll,
            _ => Transport::Poll,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub start: Vec<Compiled>,
    pub replace: Vec<Compiled>,
    pub stop: Vec<Uuid>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.start.is_empty() && self.replace.is_empty() && self.stop.is_empty()
    }
}

/// Data-plane bytes an instance has sent (`up`) and received (`down`) since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub up: u64,
    pub down: u64,
}

impl Counters {
    /// Traffic since `before`. A smaller value means the instance restarted, so the whole value is new.
    pub fn since(self, before: Counters) -> Counters {
        let field = |now: u64, then: u64| if now >= then { now - then } else { now };
        Counters { up: field(self.up, before.up), down: field(self.down, before.down) }
    }

    fn add(&mut self, other: Counters) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }

    fn is_zero(self) -> bool {
        self.up == 0 && self.down == 0
    }
}

/// Starts, replaces and stops instances. The easytier-core binding implements this.
pub trait Applier {
    fn apply(&mut self, plan: &Plan) -> impl Future<Output = Result<()>> + Send;

    /// None while starting or when this binding cannot attest to runtime state.
    fn instance_running(&self, _id: Uuid) -> Option<bool> { None }

    /// The networks this device should currently serve, after `apply`.
    /// Empty when the device is pending, blocked or has left every network.
    fn publish(&mut self, _networks: &[NetworkMap]) {}

    /// Runs a plugin action the platform queued for this node; the text is
    /// reported back as the job's detail.
    async fn run_job(&mut self, kind: &str, _action: &str, _config: &Value) -> Result<String> {
        anyhow::bail!("plugin kind {kind} is not supported by this node")
    }

    /// Cumulative traffic of every running instance, keyed by instance id.
    fn counters(&self) -> BTreeMap<Uuid, Counters> {
        BTreeMap::new()
    }
}

/// `running` maps instance id to the TOML it was started with.
pub fn diff(running: &BTreeMap<Uuid, String>, desired: &[Compiled]) -> Plan {
    let mut plan = Plan::default();
    for want in desired {
        match running.get(&want.instance_id) {
            None => plan.start.push(want.clone()),
            Some(have) if have != &want.toml => plan.replace.push(want.clone()),
            Some(_) => {}
        }
    }
    plan.stop = running.keys().filter(|id| !desired.iter().any(|d| d.instance_id == **id)).copied().collect();
    plan
}

#[derive(Debug, Clone)]
pub struct Options {
    pub state_path: PathBuf,
    pub base_port: u16,
    /// Host other devices should use to reach this one. Without it the device reports no endpoints.
    pub public_host: Option<String>,
    pub transport: Transport,
    pub wait_secs: u64,
    pub poll_every: Duration,
    pub report_every: Duration,
    pub upgrade_after: Duration,
    /// The `ssh` client used for browser sessions; overridable for tests and
    /// for hosts where the binary is not on `PATH`.
    pub ssh_binary: String,
}

impl Options {
    pub fn new(state_path: PathBuf) -> Self {
        Self { state_path, base_port: 11010, public_host: None, transport: Transport::Sse, wait_secs: 25, poll_every: Duration::from_secs(15), report_every: Duration::from_secs(60), upgrade_after: Duration::from_secs(300), ssh_binary: "ssh".into() }
    }

    /// Where staged binaries live: beside the state file, so one profile's
    /// download never lands in another profile's directory.
    pub fn upgrade_dir(&self) -> PathBuf {
        self.state_path.parent().map_or_else(|| PathBuf::from("upgrades"), |dir| dir.join("upgrades"))
    }
}

pub struct Runner<A: Applier> {
    client: ControlClient,
    state: State,
    options: Options,
    applier: A,
    running: BTreeMap<Uuid, String>,
    /// Route generation and the instance expected to serve it (None on compile/apply failure).
    route_targets: Vec<(String, u64, Option<Uuid>)>,
    instance_network: BTreeMap<Uuid, String>,
    baselines: BTreeMap<Uuid, Counters>,
    /// Traffic per network that the platform has not acknowledged yet.
    pending: BTreeMap<String, Counters>,
    blocked: bool,
    networks: Vec<(String, u16)>,
    revision: Option<u64>,
    transport: Transport,
    upgrade_at: Option<Instant>,
    last_report: Option<Instant>,
    failures: u32,
    idle: bool,
    /// Jobs already attempted, so a poll before the report lands does not run them twice.
    attempted: BTreeSet<String>,
    /// A staging outcome the platform has not acknowledged yet, with the
    /// `version:sha256` key so the same build is not staged twice.
    pending_upgrade: Option<(String, UpgradeReport)>,
    /// Browser SSH sessions this node already started, shared with their tasks.
    ssh_running: Arc<Mutex<BTreeSet<String>>>,
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("0.0.0.0", port)).is_ok() && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
}

impl<A: Applier> Runner<A> {
    pub fn new(state: State, options: Options, applier: A) -> Result<Self> {
        let client = ControlClient::new(&state.control_url, Some(state.device_token.clone()))?;
        let transport = options.transport;
        Ok(Self { client, ssh_running: Arc::new(Mutex::new(BTreeSet::new())), state, options, applier, running: BTreeMap::new(), route_targets: Vec::new(), instance_network: BTreeMap::new(), baselines: BTreeMap::new(), pending: BTreeMap::new(), blocked: false, networks: Vec::new(), revision: None, transport, upgrade_at: None, last_report: None, failures: 0, idle: false, attempted: BTreeSet::new(), pending_upgrade: None })
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    pub fn revision(&self) -> Option<u64> {
        self.revision
    }

    /// Runs until `stop` resolves. Returns an error only when the device token is rejected.
    pub async fn run(&mut self, stop: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(stop);
        loop {
            let report_in = self.report_in();
            let fetched = tokio::select! {
                result = self.fetch() => Some(result),
                () = &mut stop => break,
                () = async {
                    match report_in {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending().await,
                    }
                } => None,
            };
            // A report that falls due while waiting for the map interrupts the wait; the next wait starts afresh.
            let Some(fetched) = fetched else {
                self.maybe_report().await?;
                continue;
            };
            match fetched {
                Ok(Some(map)) => {
                    self.failures = 0;
                    if let Err(error) = self.reconcile(map).await {
                        tracing::error!(%error, "applying the network map failed; will retry");
                        self.failures += 1;
                        self.revision = None;
                    }
                }
                Ok(None) => self.failures = 0,
                Err(ControlError::Unauthorized) => {
                    self.reconcile_to(Vec::new()).await.ok();
                    return Err(ControlError::Unauthorized).context("the platform no longer accepts this device; enrol again");
                }
                Err(error) if error.is_disabled() => {
                    tracing::warn!("device is disabled by an administrator");
                    self.reconcile_to(Vec::new()).await.ok();
                    self.revision = None;
                    self.idle = true;
                }
                Err(error) => {
                    self.failures += 1;
                    let next = self.transport.degraded();
                    if next != self.transport {
                        tracing::warn!(%error, from = ?self.transport, to = ?next, "control transport degraded");
                        self.transport = next;
                        self.upgrade_at = Some(Instant::now() + self.options.upgrade_after);
                    } else {
                        tracing::warn!(%error, "control request failed");
                    }
                }
            }
            self.maybe_report().await?;
            if self.failures > 0 {
                let delay = Duration::from_secs((1u64 << self.failures.min(6)).min(60));
                tokio::select! { () = tokio::time::sleep(delay) => {}, () = &mut stop => break }
            }
        }
        Ok(())
    }

    /// One wait-and-fetch cycle. `None` means nothing changed.
    async fn map(&self, since: Option<u64>, wait: u64) -> Result<MapResponse, ControlError> {
        self.client.map_with_local_ssh(since, wait, crate::ssh::local_ready(&self.options.state_path)).await
    }

    async fn fetch(&mut self) -> Result<Option<MapResponse>, ControlError> {
        if let Some(at) = self.upgrade_at
            && Instant::now() >= at
        {
            self.transport = self.options.transport;
            self.upgrade_at = None;
        }
        if self.idle {
            tokio::time::sleep(self.options.poll_every).await;
            self.idle = false;
            return self.map(None, 0).await.map(Some);
        }
        let since = self.revision;
        match (self.transport, since) {
            (Transport::Sse, Some(known)) => {
                let started = Instant::now();
                match self.client.watch(known, Duration::from_secs(120)).await? {
                    Watch::Changed(_) => {}
                    Watch::Closed if started.elapsed() < Duration::from_secs(1) => tokio::time::sleep(Duration::from_secs(1)).await,
                    Watch::Closed => {}
                }
                self.map(since, 0).await.map(Some)
            }
            (Transport::LongPoll, Some(_)) => self.map(since, self.options.wait_secs).await.map(Some),
            (Transport::Poll, Some(_)) => {
                tokio::time::sleep(self.options.poll_every).await;
                self.map(since, 0).await.map(Some)
            }
            (_, None) => self.map(None, 0).await.map(Some),
        }
    }

    async fn reconcile(&mut self, map: MapResponse) -> Result<()> {
        if map.is_unchanged() {
            return Ok(());
        }
        if map.is_pending() {
            tracing::info!("device is waiting for administrator approval");
            self.reconcile_to(Vec::new()).await?;
            self.applier.publish(&[]);
            self.revision = None;
            self.idle = true;
            return Ok(());
        }
        let mut desired = Vec::new();
        if map.limit.as_ref().is_some_and(|v| v.is_blocked()) {
            tracing::warn!("usage limit reached; instances are stopped until the limit resets");
        } else {
            for net in &map.networks {
                let Some(port) = self.state.port_for(&net.id, self.options.base_port, port_is_free) else {
                    tracing::error!(network = %net.name, "no free listener port");
                    continue;
                };
                match compile(&map.device.id, net, port) {
                    Ok(compiled) => desired.push(compiled),
                    Err(error) => tracing::error!(network = %net.name, %error, "network skipped"),
                }
            }
        }
        let compiled: BTreeMap<_, _> = desired.iter().map(|c| (c.network_id.clone(), c.instance_id)).collect();
        let outcome = self.reconcile_to(desired).await;
        self.route_targets.clear();
        for network in &map.networks {
            let instance = compiled.get(&network.id).copied().filter(|_| outcome.is_ok());
            for route in &network.routes {
                if route.kind == "subnet" && route.via_node_id.as_deref() == Some(&map.device.id) && !route.id.is_empty() && route.generation > 0 {
                    self.route_targets.push((route.id.clone(), route.generation, instance));
                }
            }
        }
        // Apply errors reset the map revision; deliver those outcomes before retrying.
        self.report_routes().await;
        outcome?;
        let blocked = map.limit.as_ref().is_some_and(|v| v.is_blocked());
        let served = if blocked { &[][..] } else { &map.networks[..] };
        self.applier.publish(served);
        if !blocked {
            self.run_jobs(&map.networks).await;
        }
        self.stage_upgrade(map.upgrade.as_ref()).await;
        crate::ssh::start(&self.client, &self.options.ssh_binary, &self.options.state_path, &map.ssh, &self.ssh_running);
        self.state.save(&self.options.state_path)?;
        self.revision = Some(map.revision);
        Ok(())
    }

    /// Downloads and verifies a queued binary, then reports the outcome. The
    /// platform decides when to stop resending it; this node never replaces its
    /// own executable, so a restart picks the staged file up.
    async fn stage_upgrade(&mut self, request: Option<&UpgradeRequest>) {
        let Some(request) = request else { return };
        // A build whose outcome the platform has not accepted yet is not downloaded again.
        let key = format!("{}:{}", request.version, request.sha256);
        if self.pending_upgrade.as_ref().is_some_and(|(pending, _)| *pending == key) {
            return;
        }
        let dir = self.options.upgrade_dir();
        let outcome = crate::upgrade::download(&request.url, &request.sha256, &dir).await;
        let report = match outcome {
            Ok(path) => {
                tracing::info!(version = %request.version, staged = %path.display(), "staged the queued upgrade");
                UpgradeReport { version: request.version.clone(), status: "downloaded".into(), detail: Some(format!("staged at {}", path.display())) }
            }
            Err(error) => {
                tracing::warn!(version = %request.version, %error, "staging the queued upgrade failed");
                UpgradeReport { version: request.version.clone(), status: "failed".into(), detail: Some(format!("{error:#}").chars().take(500).collect()) }
            }
        };
        let body = Report { upgrade: Some(report.clone()), ..Report::default() };
        if let Err(error) = self.client.report(&body).await {
            tracing::warn!(version = %request.version, %error, "reporting the upgrade outcome failed; it is sent with the next report");
            self.pending_upgrade = Some((key, report));
        }
    }

    /// Runs every queued plugin action once and reports the outcome.
    async fn run_jobs(&mut self, networks: &[NetworkMap]) {
        let jobs: Vec<Job> = networks.iter().flat_map(|network| network.jobs.iter().cloned()).filter(|job| !self.attempted.contains(&job.id)).collect();
        for job in jobs {
            self.attempted.insert(job.id.clone());
            let outcome = self.applier.run_job(&job.kind, &job.action, &job.config).await;
            let (status, detail) = match outcome {
                Ok(detail) => ("done", detail),
                Err(error) => ("failed", format!("{error:#}")),
            };
            if let Err(error) = self.client.complete_job(&job.id, status, &detail).await {
                tracing::warn!(job = %job.id, %error, "reporting the outcome of a plugin action failed");
            }
        }
    }

    async fn reconcile_to(&mut self, desired: Vec<Compiled>) -> Result<()> {
        if desired.is_empty() {
            self.applier.publish(&[]);
        }
        let plan = diff(&self.running, &desired);
        if !plan.is_empty() {
            // Bank what the outgoing instances moved before their counters disappear.
            self.collect_usage();
            self.applier.apply(&plan).await?;
            for id in plan.stop.iter().chain(plan.replace.iter().map(|c| &c.instance_id)) {
                self.baselines.remove(id);
                self.instance_network.remove(id);
            }
            for id in &plan.stop {
                self.running.remove(id);
            }
            for c in plan.start.iter().chain(&plan.replace) {
                self.running.insert(c.instance_id, c.toml.clone());
                self.instance_network.insert(c.instance_id, c.network_id.clone());
            }
        }
        self.networks = desired.iter().map(|c| (c.network_id.clone(), c.listen_port)).collect();
        Ok(())
    }

    /// Moves the traffic seen since the last call into `pending`.
    fn collect_usage(&mut self) {
        let current = self.applier.counters();
        for (id, now) in &current {
            let Some(network) = self.instance_network.get(id) else { continue };
            let before = self.baselines.insert(*id, *now).unwrap_or_default();
            let delta = now.since(before);
            if !delta.is_zero() {
                self.pending.entry(network.clone()).or_default().add(delta);
            }
        }
        self.baselines.retain(|id, _| current.contains_key(id));
    }

    fn usage_payload(&self) -> Option<serde_json::Value> {
        let mut total = Counters::default();
        let mut networks = serde_json::Map::new();
        for (network, counters) in &self.pending {
            total.add(*counters);
            networks.insert(network.clone(), json!({ "up": counters.up, "down": counters.down }));
        }
        (!total.is_zero()).then(|| json!({ "up": total.up, "down": total.down, "networks": networks }))
    }

    async fn report_routes(&self) {
        let receipts: Vec<_> = self.route_targets.iter().filter_map(|(id, generation, target)| {
            let running = target.map_or(Some(false), |instance| self.applier.instance_running(instance))?;
            Some(crate::types::RouteReceipt { id: id.clone(), generation: *generation, status: if running { "applied" } else { "failed" } })
        }).collect();
        for chunk in receipts.chunks(64) {
            if let Err(error) = self.client.report(&Report { route_receipts: chunk.to_vec(), ..Report::default() }).await {
                tracing::warn!(%error, "route receipts deferred until the next report");
                break;
            }
        }
    }

    /// Time until the next report is due, or `None` while there is no map to report on.
    fn report_in(&self) -> Option<Duration> {
        self.revision?;
        Some(self.last_report.map_or(Duration::ZERO, |at| self.options.report_every.saturating_sub(at.elapsed())))
    }

    async fn maybe_report(&mut self) -> Result<(), ControlError> {
        if self.last_report.is_some_and(|at| at.elapsed() < self.options.report_every) || self.revision.is_none() {
            return Ok(());
        }
        self.last_report = Some(Instant::now());
        self.report_routes().await;
        self.collect_usage();
        let public_addrs = self.options.public_host.as_ref().map(|host| self.networks.iter().map(|(id, port)| tag_endpoint(&format!("tcp://{host}:{port}"), id)).collect());
        let report = Report { local_ssh_ready: Some(crate::ssh::local_ready(&self.options.state_path)), public_addrs, version: Some(env!("CARGO_PKG_VERSION").into()), os: Some(std::env::consts::OS.into()), usage: self.usage_payload(), upgrade: self.pending_upgrade.as_ref().map(|(_, report)| report.clone()), ..Report::default() };
        match self.client.report(&report).await {
            Err(ControlError::Unauthorized) => Err(ControlError::Unauthorized),
            Err(error) => {
                tracing::warn!(%error, "report failed; the traffic is sent with the next report");
                Ok(())
            }
            Ok(answer) => {
                self.pending.clear();
                self.pending_upgrade = None;
                // A verdict that flips between block and allow changes what should run, not the map revision.
                let blocked = answer.get("limit").and_then(|v| serde_json::from_value::<Verdict>(v.clone()).ok()).is_some_and(|v| v.is_blocked());
                if blocked != self.blocked {
                    self.blocked = blocked;
                    self.revision = None;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: u128, toml: &str) -> Compiled {
        Compiled { network_id: n.to_string(), instance_id: Uuid::from_u128(n), name: "n".into(), listen_port: 1, toml: toml.into() }
    }

    #[test]
    fn diff_starts_replaces_and_stops() {
        let running = BTreeMap::from([(Uuid::from_u128(1), "a".to_string()), (Uuid::from_u128(2), "b".to_string()), (Uuid::from_u128(3), "c".to_string())]);
        let plan = diff(&running, &[c(1, "a"), c(2, "b2"), c(4, "d")]);
        assert_eq!(plan.start, vec![c(4, "d")]);
        assert_eq!(plan.replace, vec![c(2, "b2")]);
        assert_eq!(plan.stop, vec![Uuid::from_u128(3)]);
        assert!(diff(&running, &[c(1, "a"), c(2, "b"), c(3, "c")]).is_empty());
    }

    #[test]
    fn counters_since_handles_restarts() {
        let before = Counters { up: 100, down: 50 };
        assert_eq!(Counters { up: 160, down: 50 }.since(before), Counters { up: 60, down: 0 });
        assert_eq!(Counters { up: 7, down: 9 }.since(before), Counters { up: 7, down: 9 });
    }

    #[test]
    fn degradation_chain_ends_at_poll() {
        assert_eq!(Transport::Sse.degraded(), Transport::LongPoll);
        assert_eq!(Transport::LongPoll.degraded(), Transport::Poll);
        assert_eq!(Transport::Poll.degraded(), Transport::Poll);
    }
}
