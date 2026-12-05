//! Connects `easytier-core` to a FastTier platform: enrols this machine, then
//! keeps the local instances in step with the platform's network map.

use crate::{
    common::config::{ConfigFileControl, ConfigLoader, TomlConfigLoader},
    instance::factory::NativeInstanceManager,
    proto::common::FlagsPatch,
};
use anyhow::{Context, Result};
use easytier_core::foundation::stats::MetricName;
use fasttier_platform_client::{
    Applier, ControlClient, Counters, Options, Plan, Runner, State,
    enroll::enroll_node,
    types::{EnrollMethod, NetworkMap},
};
use fasttier_platform_gateway::Gateway;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinHandle;

pub const STATE_FILE: &str = "fasttier-platform.json";

pub struct PlatformOptions {
    pub control_url: String,
    pub join_key: Option<String>,
    pub node_name: String,
    pub public_host: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub gateway: Option<GatewayOptions>,
    /// Command-line flags such as `--no-tun`, applied on top of every compiled network.
    pub flags: FlagsPatch,
}

/// Turns this node into an access gateway for the applications the platform publishes on it.
pub struct GatewayOptions {
    pub listen: std::net::SocketAddr,
    /// Certificate chain and private key, PEM. Plain HTTP without it.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Obtain certificates from an ACME CA instead of, or in addition to, `tls`.
    pub acme: Option<AcmeOptions>,
    /// Defaults to `<control-url>/p/gateway`.
    pub login_url: Option<String>,
}

/// Certificates issued by an ACME CA for the published host names.
pub struct AcmeOptions {
    /// Contact address the CA can reach, e.g. `ops@example.com`.
    pub contact: String,
    /// Directory URL; defaults to Let's Encrypt production.
    pub directory: Option<String>,
    /// Where accounts and certificates are cached.
    pub cache_dir: PathBuf,
    /// Where the CA fetches challenges, usually port 80.
    pub http_listen: std::net::SocketAddr,
}

/// Starts, replaces and stops instances on the native manager.
pub struct ManagerApplier {
    manager: Arc<NativeInstanceManager>,
    flags: FlagsPatch,
    gateway: Option<Arc<Gateway>>,
    /// Instances this applier started and has not removed yet.
    started: Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>>,
}

impl ManagerApplier {
    pub fn new(manager: Arc<NativeInstanceManager>, flags: FlagsPatch) -> Self {
        Self::new_with_started(manager, flags, Arc::new(tokio::sync::Mutex::new(BTreeSet::new())))
    }

    /// `started` is shared with the caller, so a mobile host can follow the
    /// instances this link runs and attach them to its single TUN.
    pub fn new_with_started(
        manager: Arc<NativeInstanceManager>,
        flags: FlagsPatch,
        started: Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>>,
    ) -> Self {
        Self { manager, flags, gateway: None, started }
    }

    pub fn with_gateway(mut self, gateway: Arc<Gateway>) -> Self {
        self.gateway = Some(gateway);
        self
    }

    /// Tracks what is running so a stopping link can remove exactly its own networks.
    pub fn started(&self) -> Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>> {
        self.started.clone()
    }

    fn start(&self, toml: &str, expected: uuid::Uuid) -> Result<()> {
        let config = TomlConfigLoader::new_from_str(toml).context("compiled config is not valid")?;
        config.patch_flags(self.flags.clone());
        anyhow::ensure!(config.get_id() == expected, "compiled config has an unexpected instance id");
        self.manager.run_network_instance(config, ConfigFileControl::STATIC_CONFIG)?;
        Ok(())
    }
}

impl Applier for ManagerApplier {
    fn instance_running(&self, id: uuid::Uuid) -> Option<bool> {
        use easytier_core::instance::CoreInstanceState;
        match self.manager.instance(id).map(|instance| instance.state()) {
            Some(CoreInstanceState::Running) => Some(true),
            Some(CoreInstanceState::Created | CoreInstanceState::Starting) => None,
            _ => Some(false),
        }
    }

    async fn apply(&mut self, plan: &Plan) -> Result<()> {
        let removing: Vec<_> = plan.stop.iter().copied().chain(plan.replace.iter().map(|c| c.instance_id)).collect();
        if !removing.is_empty() {
            self.manager.delete_network_instances(removing.clone()).await?;
            let mut started = self.started.lock().await;
            for id in removing {
                started.remove(&id);
            }
        }
        for compiled in plan.replace.iter().chain(plan.start.iter()) {
            self.start(&compiled.toml, compiled.instance_id)
                .with_context(|| format!("starting network {}", compiled.network_id))?;
            self.started.lock().await.insert(compiled.instance_id);
        }
        Ok(())
    }

    async fn run_job(&mut self, kind: &str, action: &str, config: &serde_json::Value) -> Result<String> {
        match (kind, action) {
            ("wol", "wake") => {
                let mac = config["mac"].as_str().context("the plugin has no MAC address")?;
                let broadcast = config["broadcast"].as_str().unwrap_or("255.255.255.255");
                let port = config["port"].as_u64().unwrap_or(9) as u16;
                wake_on_lan(mac, broadcast, port).await
            }
            ("printer" | "desktop", "check") => {
                let host = config["host"].as_str().context("the plugin has no host")?;
                let port = config["port"].as_u64().unwrap_or(if kind == "printer" { 9100 } else { 3389 }) as u16;
                check_port(host, port).await
            }
            ("usb", "share") => {
                let busid = config["busid"].as_str().context("the plugin has no USB bus id")?;
                let host = config["host"].as_str().unwrap_or_default();
                run_usbip((!host.is_empty()).then_some(host), busid).await
            }
            _ => anyhow::bail!("plugin {kind}/{action} is not supported by this node"),
        }
    }

    fn publish(&mut self, networks: &[NetworkMap]) {
        if let Some(gateway) = &self.gateway {
            let apps: Vec<_> = networks.iter().flat_map(|n| n.apps.iter().cloned()).collect();
            gateway.set_apps_json(&apps);
        }
    }

    /// Data-plane bytes this node sent and received, per network instance.
    fn counters(&self) -> BTreeMap<uuid::Uuid, Counters> {
        let mut out = BTreeMap::new();
        for id in self.manager.instance_ids() {
            let Some(instance) = self.manager.instance(id) else { continue };
            let mut counters = Counters::default();
            for metric in instance.metric_snapshots() {
                match metric.name {
                    MetricName::TrafficBytesTx => counters.up += metric.value,
                    MetricName::TrafficBytesRx => counters.down += metric.value,
                    _ => {}
                }
            }
            out.insert(id, counters);
        }
        out
    }
}

fn state_path(state_dir: Option<&Path>) -> PathBuf {
    state_dir.unwrap_or_else(|| Path::new(".")).join(STATE_FILE)
}

/// What a previous [`run`] left on disk, without the device token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EnrolledState {
    pub control_url: String,
    pub device_id: String,
    pub org_id: String,
    /// Networks that have a remembered listener port.
    pub networks: usize,
}

impl EnrolledState {
    /// Reads the enrolment an earlier run persisted, if any.
    pub fn read(state_dir: Option<&Path>) -> Result<Option<Self>> {
        Ok(State::load(&state_path(state_dir))?.map(|state| Self {
            control_url: state.control_url,
            device_id: state.device_id,
            org_id: state.org_id,
            networks: state.ports.len(),
        }))
    }
}

/// Enrols now if the state file is missing, so a caller can report a bad join key
/// instead of discovering it in a background task later.
pub async fn enroll(options: &PlatformOptions) -> Result<()> {
    let path = state_path(options.state_dir.as_deref());
    if let Some(existing) = State::load(&path)? {
        anyhow::ensure!(
            existing.control_url.trim_end_matches('/') == options.control_url.trim_end_matches('/'),
            "{} belongs to another platform ({}); remove it to enrol elsewhere",
            path.display(),
            existing.control_url
        );
        return Ok(());
    }
    let join_key = options.join_key.as_deref().context("a join key is required for the first start")?;
    enroll_node(&options.control_url, &options.node_name, EnrollMethod::JoinKey { join_key: join_key.to_string() }, &path).await?;
    Ok(())
}

/// Enrols if needed and runs until `stop` resolves.
pub async fn run(
    options: PlatformOptions,
    manager: Arc<NativeInstanceManager>,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    run_with_started(options, manager, stop, Arc::new(tokio::sync::Mutex::new(BTreeSet::new()))).await
}

/// [`run`], publishing the instances this link runs into `started`.
pub async fn run_with_started(
    options: PlatformOptions,
    manager: Arc<NativeInstanceManager>,
    stop: impl std::future::Future<Output = ()>,
    started: Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>>,
) -> Result<()> {
    let path = state_path(options.state_dir.as_deref());
    let state: State = match State::load(&path)? {
        Some(existing) => {
            anyhow::ensure!(
                existing.control_url.trim_end_matches('/') == options.control_url.trim_end_matches('/'),
                "{} belongs to another platform ({}); remove it to enrol elsewhere",
                path.display(),
                existing.control_url
            );
            existing
        }
        None => {
            let join_key = options.join_key.context("--join-key is required for the first start")?;
            enroll_node(&options.control_url, &options.node_name, EnrollMethod::JoinKey { join_key }, &path).await?
        }
    };
    let mut runner_options = Options::new(path);
    runner_options.public_host = options.public_host;
    let mut applier = ManagerApplier::new_with_started(manager.clone(), options.flags, started.clone());
    if let Some(gateway) = options.gateway {
        applier = applier.with_gateway(start_gateway(gateway, &state.control_url).await?);
    }
    let mut runner = Runner::new(state, runner_options, applier)?;
    let result = runner.run(stop).await;
    // Leaving the platform must not leave tunnels behind, so only this link's own networks are removed.
    let leaving: Vec<_> = started.lock().await.iter().copied().collect();
    if !leaving.is_empty() {
        if let Err(error) = manager.delete_network_instances(leaving).await {
            tracing::warn!(%error, "removing the platform networks on shutdown failed");
        }
    }
    result
}

/// Sends the standard magic packet: six `0xff` bytes, then the MAC sixteen times.
async fn wake_on_lan(mac: &str, broadcast: &str, port: u16) -> Result<String> {
    let digits = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>();
    anyhow::ensure!(digits.len() == 12, "{mac} is not a MAC address");
    let mut packet = vec![0xffu8; 6];
    let address = (0..6).map(|i| u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16)).collect::<std::result::Result<Vec<_>, _>>()?;
    for _ in 0..16 {
        packet.extend_from_slice(&address);
    }
    let target = format!("{broadcast}:{port}");
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.context("opening a UDP socket")?;
    socket.set_broadcast(true)?;
    socket.send_to(&packet, &target).await.with_context(|| format!("sending the magic packet to {target}"))?;
    Ok(format!("woke {mac} via {target}"))
}

/// Opens the printer's or desktop's port from this node, which is what a
/// session needs.
async fn check_port(host: &str, port: u16) -> Result<String> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let started = std::time::Instant::now();
    let stream = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(&target))
        .await
        .map_err(|_| anyhow::anyhow!("{target} did not answer within 3 s"))?
        .with_context(|| format!("cannot connect to {target}"))?;
    drop(stream);
    Ok(format!("{target} accepted a connection in {} ms", started.elapsed().as_millis()))
}

/// The USB/IP sub-command: `bind` shares a local device, `attach` takes one
/// from another machine.
fn usbip_args(host: Option<&str>, busid: &str) -> Vec<String> {
    match host {
        Some(host) => vec!["attach".into(), "-r".into(), host.into(), "-b".into(), busid.into()],
        None => vec!["bind".into(), "-b".into(), busid.into()],
    }
}

/// Runs `usbip` (`usbip.exe` on Windows, from usbip-win2).
async fn run_usbip(host: Option<&str>, busid: &str) -> Result<String> {
    let program = if cfg!(windows) { "usbip.exe" } else { "usbip" };
    let command = usbip_args(host, busid);
    let output = tokio::process::Command::new(program)
        .args(&command)
        .output()
        .await
        .with_context(|| format!("{program} is not installed; run `{}` by hand after installing it", command.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        anyhow::bail!("`{program} {}` failed: {}", command.join(" "), if stderr.is_empty() { stdout } else { stderr });
    }
    Ok(if stdout.is_empty() { format!("`{program} {}` finished", command.join(" ")) } else { stdout })
}

/// Binds the listener, then serves it and keeps the verification keys current.
async fn start_gateway(options: GatewayOptions, control_url: &str) -> Result<Arc<Gateway>> {
    let login_url = options.login_url.unwrap_or_else(|| format!("{}/p/gateway", control_url.trim_end_matches('/')));
    let store = Arc::new(fasttier_platform_gateway::CertStore::default());
    if let Some((cert, key)) = &options.tls {
        let chain = std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let secret = std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
        store.set_pem("", &chain, &secret).context("loading the gateway certificate")?;
    }
    let listener = tokio::net::TcpListener::bind(options.listen).await.with_context(|| format!("binding the gateway on {}", options.listen))?;
    let gateway = Gateway::new(login_url);
    let tls = options.tls.is_some() || options.acme.is_some();
    if let Some(acme) = options.acme {
        let config = fasttier_platform_gateway::AcmeConfig {
            directory_url: acme.directory.unwrap_or_else(|| fasttier_platform_gateway::DIRECTORY.to_string()),
            contact: acme.contact,
            cache_dir: acme.cache_dir,
            http_listen: acme.http_listen,
        };
        let client = Arc::new(fasttier_platform_gateway::Acme::new(config));
        let challenge_listener = tokio::net::TcpListener::bind(client.config().http_listen)
            .await
            .with_context(|| format!("binding the ACME challenge listener on {}", client.config().http_listen))?;
        tokio::spawn(client.clone().serve_challenges(challenge_listener));
        let (client, store, gateway) = (client, store.clone(), gateway.clone());
        tokio::spawn(async move {
            loop {
                let failed = client.ensure(&store, &gateway.hosts()).await;
                if !failed.is_empty() {
                    tracing::warn!(failed = ?failed, "some host names have no certificate yet");
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }
    let acceptor = tls.then(|| store.acceptor());
    tokio::spawn(gateway.clone().serve(listener, acceptor));
    let client = ControlClient::new(control_url, None)?;
    let keys = gateway.clone();
    tokio::spawn(async move {
        loop {
            let wait = match client.gateway_jwks().await {
                Ok(document) => {
                    keys.set_keys_json(&document);
                    Duration::from_secs(300)
                }
                Err(error) => {
                    tracing::warn!(error = %format_args!("{error:#}"), "fetching the gateway keys failed");
                    Duration::from_secs(15)
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
    tracing::info!(listen = %options.listen, "access gateway started");
    Ok(gateway)
}

/// Runs [`run`] in the background; the task ends with the process or when the platform rejects this device.
pub fn spawn(options: PlatformOptions, manager: Arc<NativeInstanceManager>) -> JoinHandle<()> {
    spawn_stoppable(options, manager, std::future::pending())
}

fn spawn_stoppable(
    options: PlatformOptions,
    manager: Arc<NativeInstanceManager>,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = run(options, manager, stop).await {
            tracing::error!(error = %format_args!("{error:#}"), "platform link stopped");
        }
    })
}

/// A running platform link that can be asked to leave and remove its networks.
pub struct Handle {
    handle: JoinHandle<()>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Handle {
    /// Stops the link and waits until its networks are gone.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.handle.await;
    }

    /// True while the link has not exited on its own.
    pub fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }
}

/// Like [`spawn`], but the caller can take the machine off the platform again.
pub fn spawn_managed(options: PlatformOptions, manager: Arc<NativeInstanceManager>) -> Handle {
    spawn_managed_tracked(options, manager).0
}

/// [`spawn_managed`], also returning the instances the link runs. A host that
/// owns one shared TUN (Android) polls this set to attach new members; a link
/// started outside it never emits the GUI's instance events.
pub fn spawn_managed_tracked(
    options: PlatformOptions,
    manager: Arc<NativeInstanceManager>,
) -> (Handle, Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>>) {
    let started: Arc<tokio::sync::Mutex<BTreeSet<uuid::Uuid>>> = Arc::new(tokio::sync::Mutex::new(BTreeSet::new()));
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = started.clone();
    let handle = tokio::spawn(async move {
        if let Err(error) = run_with_started(options, manager, async move { let _ = stopped.await; }, running).await {
            tracing::error!(error = %format_args!("{error:#}"), "platform link stopped");
        }
    });
    (Handle { handle, stop: Some(stop) }, started)
}

#[cfg(test)]
mod tests {
    use super::{check_port, usbip_args, wake_on_lan};
    use std::time::Duration;

    #[tokio::test]
    async fn enrolling_reuses_stored_state_without_a_join_key() {
        let dir = std::env::temp_dir().join(format!("fasttier-enroll-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(super::STATE_FILE),
            br#"{"control_url":"https://platform.invalid","device_id":"dev_1","device_token":"t","org_id":"org_1"}"#,
        )
        .unwrap();
        let options = super::PlatformOptions {
            control_url: "https://platform.invalid".to_string(),
            join_key: None,
            node_name: "desk".to_string(),
            public_host: None,
            state_dir: Some(dir.clone()),
            gateway: None,
            flags: Default::default(),
        };
        // No network access: an existing enrolment must short-circuit before any request.
        super::enroll(&options).await.unwrap();

        let fresh = dir.join("fresh");
        let missing_key = super::PlatformOptions { state_dir: Some(fresh), ..options };
        let error = super::enroll(&missing_key).await.unwrap_err();
        assert!(format!("{error:#}").contains("join key"), "{error:#}");

        let elsewhere = super::PlatformOptions {
            control_url: "https://elsewhere.invalid".to_string(),
            join_key: Some("ftk_x".to_string()),
            node_name: "desk".to_string(),
            public_host: None,
            state_dir: Some(dir.clone()),
            gateway: None,
            flags: Default::default(),
        };
        let error = super::enroll(&elsewhere).await.unwrap_err();
        assert!(format!("{error:#}").contains("another platform"), "{error:#}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enrolment_summary_hides_the_device_token() {
        let dir = std::env::temp_dir().join(format!("fasttier-link-{}", uuid::Uuid::new_v4()));
        assert!(super::EnrolledState::read(Some(&dir)).unwrap().is_none());

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(super::STATE_FILE),
            br#"{"control_url":"https://platform.invalid","device_id":"dev_1","device_token":"secret-token","org_id":"org_1","ports":{"net-a":11010}}"#,
        )
        .unwrap();

        let summary = super::EnrolledState::read(Some(&dir)).unwrap().unwrap();
        assert_eq!(summary.control_url, "https://platform.invalid");
        assert_eq!(summary.device_id, "dev_1");
        assert_eq!(summary.org_id, "org_1");
        assert_eq!(summary.networks, 1);
        assert!(!serde_json::to_string(&summary).unwrap().contains("secret-token"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn magic_packets_repeat_the_address_sixteen_times() {
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let note = wake_on_lan("AA-BB-CC-DD-EE-01", "127.0.0.1", port).await.unwrap();
        assert!(note.contains("aa-bb-cc-dd-ee-01") || note.contains("AA-BB-CC-DD-EE-01"), "{note}");

        let mut packet = [0u8; 128];
        let (read, _) = tokio::time::timeout(Duration::from_secs(5), listener.recv_from(&mut packet))
            .await
            .expect("a packet arrives")
            .unwrap();
        assert_eq!(read, 102);
        assert_eq!(&packet[..6], &[0xff; 6]);
        assert_eq!(&packet[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(&packet[96..102], &packet[6..12]);
    }

    #[tokio::test]
    async fn a_printer_check_needs_an_open_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let note = check_port("127.0.0.1", port).await.unwrap();
        assert!(note.contains("accepted a connection"), "{note}");

        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let error = check_port("127.0.0.1", closed_port).await.unwrap_err();
        assert!(format!("{error:#}").contains("cannot connect") || format!("{error:#}").contains("did not answer"), "{error:#}");
    }

    #[test]
    fn usbip_shares_locally_or_attaches_remotely() {
        assert_eq!(usbip_args(None, "1-1.2"), vec!["bind".to_string(), "-b".to_string(), "1-1.2".to_string()]);
        assert_eq!(
            usbip_args(Some("node-b"), "2-1"),
            vec!["attach".to_string(), "-r".to_string(), "node-b".to_string(), "-b".to_string(), "2-1".to_string()]
        );
    }
}
