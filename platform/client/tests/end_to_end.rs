//! Runs the client against the real Rust platform server.

use anyhow::Result;
use fasttier_platform_client::{
    Applier, ControlClient, Counters, Options, Plan, Runner, Transport,
    compile::tag_endpoint,
    enroll::enroll_node,
    types::{EnrollMethod, EnrollRequest, NetworkMap, Report},
};
use fasttier_platform_server::{App, open, router};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::{Arc, Mutex}, time::Duration};
use uuid::Uuid;

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Plan>>>, Arc<Mutex<BTreeMap<Uuid, Counters>>>, Arc<Mutex<Vec<Vec<String>>>>, Arc<Mutex<Vec<(String, String)>>>);

impl Applier for Recorder {
    fn instance_running(&self, id: Uuid) -> Option<bool> {
        Some(self.0.lock().unwrap().iter().any(|plan| plan.start.iter().chain(&plan.replace).any(|c| c.instance_id == id)))
    }

    async fn apply(&mut self, plan: &Plan) -> Result<()> {
        self.0.lock().unwrap().push(plan.clone());
        Ok(())
    }

    async fn run_job(&mut self, kind: &str, action: &str, _config: &Value) -> Result<String> {
        self.3.lock().unwrap().push((kind.to_string(), action.to_string()));
        Ok(format!("ran {kind}/{action}"))
    }

    fn publish(&mut self, networks: &[NetworkMap]) {
        let hosts = networks.iter().flat_map(|n| n.apps.iter()).filter_map(|app| app["host"].as_str().map(str::to_string)).collect();
        self.2.lock().unwrap().push(hosts);
    }

    fn counters(&self) -> BTreeMap<Uuid, Counters> {
        self.1.lock().unwrap().clone()
    }
}

struct Fixture {
    url: String,
    join_key: String,
    network: String,
    api: String,
    token: String,
    org: String,
}

async fn post(http: &reqwest::Client, url: &str, token: Option<&str>, body: Value) -> Value {
    send(http.post(url), url, token, body).await
}

async fn send(request: reqwest::RequestBuilder, url: &str, token: Option<&str>, body: Value) -> Value {
    let mut request = request.json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{url} -> {status} {text:?}"));
    assert!(status.is_success(), "{url} -> {status} {data}");
    data
}

async fn fixture() -> Fixture {
    // FASTTIER_E2E_URL points the suite at an already running server, e.g. the Worker backend.
    let url = match std::env::var("FASTTIER_E2E_URL") {
        Ok(url) => url,
        Err(_) => {
            let pool = open(":memory:").await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let app = router(App { pool, backend: "rust" });
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            url
        }
    };
    let suffix = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();

    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::new();
    let api = format!("{url}/api/platform/v1");
    let admin = post(&http, &format!("{api}/auth/register"), None, json!({ "username": format!("admin-{suffix}"), "password": "correct-horse" })).await;
    let token = admin["token"].as_str().unwrap().to_string();
    let org = post(&http, &format!("{api}/orgs"), Some(&token), json!({ "name": "Acme", "slug": format!("acme-{suffix}") })).await;
    let org_id = org["id"].as_str().unwrap();
    let network = post(&http, &format!("{api}/orgs/{org_id}/networks"), Some(&token), json!({ "name": "office", "cidr": "10.144.0.0/24" })).await;
    let network_id = network["id"].as_str().unwrap().to_string();
    let key = post(&http, &format!("{api}/orgs/{org_id}/join-keys"), Some(&token), json!({ "label": "test", "network_ids": [network_id], "max_uses": 5 })).await;
    Fixture { url, join_key: key["key"].as_str().unwrap().to_string(), network: network_id, api, token, org: org_id.to_string() }
}

async fn wait_for(plans: &Arc<Mutex<Vec<Plan>>>, what: &str, ready: impl Fn(&[Plan]) -> bool) {
    for _ in 0..200 {
        if ready(&plans.lock().unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}; plans: {:#?}", plans.lock().unwrap());
}

async fn follow_the_map(transport: Transport) {
    let fx = fixture().await;
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");

    let state = enroll_node(&fx.url, "node-a", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();
    assert!(state_path.exists());
    assert_eq!(enroll_node(&fx.url, "ignored", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap(), state, "a stored identity is reused, not re-enrolled");

    let recorder = Recorder::default();
    let mut options = Options::new(state_path.clone());
    options.transport = transport;
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 5;
    options.base_port = 28010;
    options.public_host = Some("127.0.0.1".into());
    options.report_every = Duration::from_millis(200);
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        runner.run(async { let _ = stopped.await; }).await.unwrap();
        runner
    });

    wait_for(&recorder.0, "the first instance to start", |p| p.iter().any(|p| p.start.len() == 1)).await;
    let first = recorder.0.lock().unwrap()[0].start[0].clone();
    assert_eq!(first.network_id, fx.network);
    assert!(first.toml.contains("10.144.0."), "instance gets an address inside the network cidr:\n{}", first.toml);
    assert!(!first.toml.contains("garbage"));

    let me = ControlClient::new(&fx.url, Some(state.device_token.clone())).unwrap();
    wait_for(&recorder.0, "the device report to land", |_| true).await;
    let mut mapped = me.map(None, 0).await.unwrap();
    for _ in 0..100 {
        if mapped.networks.first().is_some_and(|n| n.peers.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        mapped = me.map(None, 0).await.unwrap();
    }

    let other = ControlClient::new(&fx.url, None).unwrap();
    let enrolled = other
        .enroll(&EnrollRequest { kind: "node", name: "node-b".into(), method: EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, hardware_id: String::new(), os: "linux".into(), version: "test".into() })
        .await
        .unwrap();
    let other = other.with_token(enrolled.device_token);
    other.report(&Report { public_addrs: Some(vec![tag_endpoint("tcp://203.0.113.9:11010", &fx.network)]), ..Report::default() }).await.unwrap();

    wait_for(&recorder.0, "the new peer to reach the instance config", |p| p.iter().any(|p| p.replace.iter().any(|c| c.toml.contains("203.0.113.9:11010")))).await;

    stop.send(()).unwrap();
    let runner = handle.await.unwrap();
    assert_eq!(runner.transport(), transport, "no degradation on a healthy server");
    assert!(runner.revision().is_some());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn node_follows_the_map_over_sse() {
    follow_the_map(Transport::Sse).await;
}

#[tokio::test]
async fn managed_gateway_updates_its_core_config_when_a_subnet_is_paused() {
    let fx = fixture().await;
    let dir = std::env::temp_dir().join(format!("ft-subnet-{}", Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "subnet-gateway", EnrollMethod::JoinKey { join_key: fx.join_key }, &state_path).await.unwrap();
    let mut options = Options::new(state_path);
    options.poll_every = Duration::from_millis(50);
    options.transport = Transport::Poll;
    let recorder = Recorder::default();
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });
    wait_for(&recorder.0, "gateway to start", |plans| plans.iter().any(|plan| !plan.start.is_empty())).await;

    let http = reqwest::Client::new();
    let routes = format!("{}/orgs/{}/networks/{}/routes", fx.api, fx.org, fx.network);
    let previous = recorder.0.lock().unwrap().len();
    let route = post(&http, &routes, Some(&fx.token), json!({
        "via_node_id": state.device_id, "cidr": "192.168.52.0/24", "mapped_cidr": "10.218.52.0/24", "approved": true,
    })).await;
    let route_url = format!("{routes}/{}", route["id"].as_str().unwrap());
    let has_proxy_config = |plans: &[Plan], previous: usize, enabled: bool| {
        use easytier_core::config::toml::{ConfigLoader, TomlConfigLoader};
        plans.iter().skip(previous).flat_map(|plan| &plan.replace).any(|compiled| {
            let cfg = TomlConfigLoader::new_from_str(&compiled.toml).unwrap();
            cfg.get_proxy_cidrs().iter().any(|proxy| {
                proxy.mapped_cidr.is_some_and(|cidr| cidr.to_string() == "10.218.52.0/24")
            }) == enabled
        })
    };
    wait_for(&recorder.0, "initial proxy configuration", |plans| has_proxy_config(plans, previous, true)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let listing: Value = http.get(&routes).bearer_auth(&fx.token).send().await.unwrap().json().await.unwrap();
            let row = &listing["routes"][0];
            if row["receipt_status"] == "applied" && row["generation"] == row["receipt_generation"] { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("the running gateway must acknowledge the current generation");
    for enabled in [false, true] {
        let previous = recorder.0.lock().unwrap().len();
        send(http.patch(&route_url), &route_url, Some(&fx.token), json!({ "enabled": enabled })).await;
        wait_for(&recorder.0, "updated proxy configuration", |plans| has_proxy_config(plans, previous, enabled)).await;
    }
    let dns_url = format!("{}/orgs/{}/networks/{}/dns", fx.api, fx.org, fx.network);
    let previous = recorder.0.lock().unwrap().len();
    let entry = post(&http, &dns_url, Some(&fx.token), json!({
        "name": "files", "type": "A", "value": "10.144.0.20", "ttl": 120,
    })).await;
    let has_dns_config = |plans: &[Plan], previous: usize, enabled: bool| {
        use easytier_core::config::toml::{ConfigLoader, TomlConfigLoader};
        plans.iter().skip(previous).flat_map(|plan| &plan.replace).any(|compiled| {
            let config = TomlConfigLoader::new_from_str(&compiled.toml).unwrap();
            let dns = config.get_dns();
            if enabled {
                let Some(dns) = dns else { return false };
                easytier_core::config::dns::compile_dns(&dns).unwrap().values().any(|zone| {
                    zone.records.keys().any(|record| record.name.to_string() == "files.et.net.")
                })
            } else {
                dns.is_none()
            }
        })
    };
    wait_for(&recorder.0, "Core DNS record", |plans| has_dns_config(plans, previous, true)).await;
    let previous = recorder.0.lock().unwrap().len();
    let record_url = format!("{dns_url}/{}", entry["id"].as_str().unwrap());
    send(http.delete(&record_url), &record_url, Some(&fx.token), json!({})).await;
    wait_for(&recorder.0, "Core DNS removal", |plans| has_dns_config(plans, previous, false)).await;
    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn sse_requires_an_explicit_close_event() {
    let app = axum::Router::new().route(
        "/api/platform/v1/control/v2/events",
        axum::routing::get(|| async {
            ([("content-type", "text/event-stream")], "event: hello\ndata: {\"revision\":1}\n\n")
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = ControlClient::new(&url, None).unwrap();
    let result = client.watch(1, Duration::from_secs(2)).await;
    assert!(matches!(result, Err(fasttier_platform_client::ControlError::Transport(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn node_follows_the_map_over_long_poll() {
    follow_the_map(Transport::LongPoll).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn node_follows_the_map_over_plain_polling() {
    follow_the_map(Transport::Poll).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_token_stops_instances_and_errors() {
    let fx = fixture().await;
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let mut state = enroll_node(&fx.url, "node-a", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();
    state.device_token = "ftd_not-a-real-token".into();
    let recorder = Recorder::default();
    let mut runner = Runner::new(state, Options::new(state_path), recorder.clone()).unwrap();
    let error = runner.run(std::future::pending()).await.unwrap_err();
    assert!(error.to_string().contains("enrol again"), "{error:#}");
    assert!(recorder.0.lock().unwrap().is_empty(), "nothing was running, so nothing is stopped");
    std::fs::remove_dir_all(dir).ok();
}

async fn network_usage(fx: &Fixture, http: &reqwest::Client, network: &str) -> (u64, u64) {
    let usage: Value = http.get(format!("{}/orgs/{}/usage", fx.api, fx.org)).bearer_auth(&fx.token).send().await.unwrap().json().await.unwrap();
    usage["totals"].as_array().unwrap().iter().find(|t| t["scope_kind"] == "network" && t["scope_id"] == network).map_or((0, 0), |t| (t["up_bytes"].as_u64().unwrap(), t["down_bytes"].as_u64().unwrap()))
}

async fn wait_usage(fx: &Fixture, http: &reqwest::Client, expected: (u64, u64)) {
    let mut seen = (0, 0);
    for _ in 0..200 {
        seen = network_usage(fx, http, &fx.network).await;
        if seen == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("expected usage {expected:?}, platform has {seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn traffic_is_metered_and_a_quota_stops_the_instances() {
    let fx = fixture().await;
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "node-a", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();

    let recorder = Recorder::default();
    let mut options = Options::new(state_path.clone());
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 2;
    options.base_port = 28110;
    options.report_every = Duration::from_millis(150);
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });

    wait_for(&recorder.0, "the instance to start", |p| p.iter().any(|p| p.start.len() == 1)).await;
    let instance = recorder.0.lock().unwrap()[0].start[0].instance_id;
    let http = reqwest::Client::new();
    let counters = |up, down| {
        recorder.1.lock().unwrap().insert(instance, Counters { up, down });
    };

    counters(1000, 4000);
    wait_usage(&fx, &http, (1000, 4000)).await;
    counters(1500, 4200);
    wait_usage(&fx, &http, (1500, 4200)).await;
    counters(10, 20);
    wait_usage(&fx, &http, (1510, 4220)).await;

    let policy = json!({ "scope_kind": "network", "scope_id": fx.network, "traffic_bytes": 2000, "on_exceed": { "kind": "block" } });
    let response = http.put(format!("{}/orgs/{}/limits", fx.api, fx.org)).bearer_auth(&fx.token).json(&policy).send().await.unwrap();
    assert!(response.status().is_success(), "{}", response.text().await.unwrap());
    counters(5000, 400);
    wait_for(&recorder.0, "the quota to stop the instance", |p| p.iter().any(|p| p.stop.contains(&instance))).await;

    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn published_applications_follow_the_map() {
    let fx = fixture().await;
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "gw-node", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();
    let http = reqwest::Client::new();
    let host = format!("wiki-{}.example.com", &uuid::Uuid::new_v4().simple().to_string()[..6]);
    let app = post(
        &http,
        &format!("{}/orgs/{}/networks/{}/apps", fx.api, fx.org, fx.network),
        Some(&fx.token),
        json!({ "node_id": state.device_id, "host": host, "target_ip": "10.144.0.7", "target_port": 8080, "policy": { "require": "org" } }),
    )
    .await;
    assert!(app["id"].is_string(), "{app}");

    let recorder = Recorder::default();
    let mut options = Options::new(state_path.clone());
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 2;
    options.base_port = 28210;
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });

    // The gateway is told what to serve as soon as the network map arrives.
    for _ in 0..200 {
        if recorder.2.lock().unwrap().last().is_some_and(|hosts| hosts == &[host.clone()]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(recorder.2.lock().unwrap().last(), Some(&vec![host.clone()]), "the published app reaches the applier");

    // Leaving the network withdraws every application.
    let left = http.delete(format!("{}/orgs/{}/nodes/{}/networks/{}", fx.api, fx.org, state.device_id, fx.network)).bearer_auth(&fx.token).send().await.unwrap();
    assert!(left.status().is_success());
    for _ in 0..200 {
        if recorder.2.lock().unwrap().last().is_some_and(|hosts| hosts.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(recorder.2.lock().unwrap().last(), Some(&Vec::new()), "no applications are served after leaving");

    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn organisations_that_allow_self_enrolment_are_discoverable() {
    let fx = fixture().await;
    let http = reqwest::Client::new();
    let patched = http.patch(format!("{}/orgs/{}", fx.api, fx.org)).bearer_auth(&fx.token).json(&json!({ "self_enroll": true })).send().await.unwrap();
    assert!(patched.status().is_success());

    let client = ControlClient::new(&fx.url, None).unwrap();
    let answer = client.orgs("").await.unwrap();
    assert!(answer["orgs"].as_array().unwrap().iter().any(|org| org["id"] == fx.org.as_str()), "{answer}");
    let filtered = client.orgs("nothing-matches-this").await.unwrap();
    assert!(filtered["orgs"].as_array().unwrap().is_empty(), "{filtered}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_joins_and_leaves_a_network_with_its_own_token() {
    let fx = fixture().await;
    let http = reqwest::Client::new();
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "lab-node", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();
    let extra = post(
        &http,
        &format!("{}/orgs/{}/networks", fx.api, fx.org),
        Some(&fx.token),
        json!({ "name": "lab", "cidr": "10.147.0.0/24" }),
    )
    .await;
    let extra_id = extra["id"].as_str().unwrap();

    let client = ControlClient::new(&fx.url, Some(state.device_token.clone())).unwrap();
    let joined = client.join_network(extra_id, None).await.unwrap();
    assert!(joined["ip"].as_str().unwrap().starts_with("10.147.0."), "{joined}");
    let map = client.map(None, 0).await.unwrap();
    assert!(map.networks.iter().any(|network| network.id == extra_id), "the joined network is in the map");

    client.leave_network(extra_id).await.unwrap();
    let map = client.map(None, 0).await.unwrap();
    assert!(!map.networks.iter().any(|network| network.id == extra_id), "the network is gone after leaving");
    assert_eq!(map.networks.len(), 1, "the join key network is untouched");
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_actions_run_once_and_are_reported_back() {
    let fx = fixture().await;
    let http = reqwest::Client::new();
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "wol-node", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();
    let plugin = post(
        &http,
        &format!("{}/orgs/{}/networks/{}/plugins", fx.api, fx.org, fx.network),
        Some(&fx.token),
        json!({ "node_id": state.device_id, "kind": "wol", "name": "desk", "config": { "mac": "AA-BB-CC-DD-EE-01" } }),
    )
    .await;
    let job = post(&http, &format!("{}/orgs/{}/networks/{}/plugins/{}/run", fx.api, fx.org, fx.network, plugin["id"].as_str().unwrap()), Some(&fx.token), json!({})).await;

    let recorder = Recorder::default();
    let mut options = Options::new(state_path.clone());
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 2;
    options.base_port = 28310;
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });

    for _ in 0..200 {
        if !recorder.3.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(recorder.3.lock().unwrap().as_slice(), [("wol".to_string(), "wake".to_string())]);

    let me = ControlClient::new(&fx.url, Some(state.device_token.clone())).unwrap();
    let mut jobs = 1;
    for _ in 0..200 {
        jobs = me.map(None, 0).await.unwrap().networks.iter().map(|n| n.jobs.len()).sum();
        if jobs == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(jobs, 0, "the finished job is no longer queued");

    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

async fn serve_binary(bytes: &'static [u8]) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/easytier.exe", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let app = axum::Router::new().route("/easytier.exe", axum::routing::get(move || async move { bytes }));
        axum::serve(listener, app).await.unwrap();
    });
    url
}

async fn node_upgrade(fx: &Fixture, http: &reqwest::Client, id: &str) -> Value {
    let list: Value = http.get(format!("{}/orgs/{}/nodes", fx.api, fx.org)).bearer_auth(&fx.token).send().await.unwrap().json().await.unwrap();
    list["nodes"].as_array().unwrap().iter().find(|node| node["id"] == id).unwrap()["upgrade"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_upgrade_is_staged_verified_and_reported() {
    use sha2::Digest;
    let fx = fixture().await;
    let http = reqwest::Client::new();
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "upgrade-node", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();

    let binary = b"the next binary";
    let digest: String = sha2::Sha256::digest(binary).iter().map(|byte| format!("{byte:02x}")).collect();
    let download = serve_binary(binary).await;
    let upgrade_url = format!("{}/orgs/{}/nodes/{}/upgrade", fx.api, fx.org, state.device_id);
    let queued = send(http.put(&upgrade_url), &upgrade_url, Some(&fx.token), json!({ "version": "9.9.9", "url": download, "sha256": digest.to_uppercase() })).await;
    assert_eq!(queued["upgrade"]["status"], "pending");
    assert_eq!(queued["upgrade"]["sha256"], digest, "the platform normalises the checksum");

    let mut options = Options::new(state_path.clone());
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 2;
    options.base_port = 29310;
    let mut runner = Runner::new(state.clone(), options, Recorder::default()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });

    let mut upgrade = Value::Null;
    for _ in 0..200 {
        upgrade = node_upgrade(&fx, &http, &state.device_id).await;
        if upgrade["status"] == "downloaded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(upgrade["status"], "downloaded", "{upgrade}");
    let staged = dir.join("upgrades").join(&digest);
    assert_eq!(tokio::fs::read(&staged).await.unwrap(), binary, "the verified file is next to the state file");

    // Queueing the same build again must stage it again, not be mistaken for the finished one.
    let again = send(http.put(&upgrade_url), &upgrade_url, Some(&fx.token), json!({ "version": "9.9.9", "url": download, "sha256": digest })).await;
    assert_eq!(again["upgrade"]["status"], "pending");
    let mut second = Value::Null;
    for _ in 0..200 {
        second = node_upgrade(&fx, &http, &state.device_id).await;
        if second["status"] == "downloaded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(second["status"], "downloaded", "a re-queued build is staged again: {second}");

    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

/// A stand-in for `ssh` that writes two lines and exits with code 3.
fn fake_ssh(dir: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    let (path, script) = (dir.join("fake-ssh.cmd"), "@echo off\r\necho hello from fake ssh\r\necho bye\r\nexit /b 3\r\n");
    #[cfg(not(windows))]
    let (path, script) = (dir.join("fake-ssh.sh"), "#!/bin/sh\necho 'hello from fake ssh'\necho bye\nexit 3\n");
    std::fs::write(&path, script).unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn browser_ssh_runs_the_client_and_records_the_session() {
    let fx = fixture().await;
    let http = reqwest::Client::new();
    let dir = std::env::temp_dir().join(format!("ft-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("state.json");
    let state = enroll_node(&fx.url, "ssh-node", EnrollMethod::JoinKey { join_key: fx.join_key.clone() }, &state_path).await.unwrap();

    let recorder = Recorder::default();
    let mut options = Options::new(state_path.clone());
    options.poll_every = Duration::from_millis(100);
    options.wait_secs = 2;
    options.base_port = 29410;
    options.ssh_binary = fake_ssh(&dir).to_string_lossy().into_owned();
    let mut runner = Runner::new(state.clone(), options, recorder.clone()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move { runner.run(async { let _ = stopped.await; }).await.unwrap() });

    // Sessions are refused until the platform has seen the node recently.
    let base = format!("{}/orgs/{}/ssh-sessions", fx.api, fx.org);
    let body = json!({ "device_id": state.device_id, "target": "root@10.144.0.9:2222", "title": "Audit" });
    let mut created = Value::Null;
    for _ in 0..200 {
        let response = http.post(&base).bearer_auth(&fx.token).json(&body).send().await.unwrap();
        let status = response.status();
        created = response.json().await.unwrap_or(Value::Null);
        if status.is_success() || status.as_u16() != 409 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let id = created["id"].as_str().unwrap_or_else(|| panic!("could not queue a session: {created}")).to_string();
    assert_eq!(created["status"], "pending");

    let mut detail = Value::Null;
    for _ in 0..400 {
        detail = http.get(format!("{base}/{id}")).bearer_auth(&fx.token).send().await.unwrap().json().await.unwrap();
        if detail["session"]["status"] == "closed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(detail["session"]["status"], "closed", "{detail}");
    assert_eq!(detail["session"]["exit_code"], 3, "the exit code is recorded: {detail}");
    use base64::Engine as _;
    let transcript: String = detail["output"]
        .as_array()
        .unwrap()
        .iter()
        .map(|chunk| String::from_utf8(base64::engine::general_purpose::STANDARD.decode(chunk["data"].as_str().unwrap()).unwrap()).unwrap())
        .collect();
    assert!(transcript.contains("hello from fake ssh"), "{transcript:?}");
    assert!(transcript.contains("bye"), "{transcript:?}");

    // A closed session is not offered again, even though the map keeps polling.
    let map: Value = http.get(format!("{}/control/v2/map", fx.api)).bearer_auth(&state.device_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(map["ssh"], json!([]), "closed sessions leave the map");

    stop.send(()).unwrap();
    handle.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}
