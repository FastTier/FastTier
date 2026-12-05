//! Runs the browser SSH sessions the platform queues for this node.
//!
//! The node is a dumb relay: it starts the system `ssh` client against the
//! target the manager asked for, streams every byte the process writes back to
//! the platform, and types in whatever the manager sent. The recording lives on
//! the platform, so a dropped node connection does not lose the transcript.

use base64::{Engine, engine::general_purpose::STANDARD};
use std::{path::{Path, PathBuf}, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Command, Child},
    sync::mpsc,
};

use crate::{client::{ControlClient, ControlError}, types::SshRequest};

/// Largest payload the platform accepts in one chunk, before base64.
const MAX_CHUNK: usize = 16 * 1024;
/// How often the node asks for keystrokes the manager typed.
const POLL: Duration = Duration::from_millis(400);

/// A validated `[user@]host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
}

/// Mirrors the platform's validation so a malformed session never reaches the
/// command line. Anything rejected here is closed instead of being started.
pub fn parse_target(target: &str) -> Option<Target> {
    if target.is_empty() || target.len() > 200 || target.starts_with('-') {
        return None;
    }
    let (user, host_port) = match target.rsplit_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, target),
    };
    if let Some(user) = user
        && (user.is_empty() || user.len() > 64 || !user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return None;
    }
    let allowed = |text: &str| text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse::<u16>().ok().filter(|port| *port > 0)?;
            if host.contains(':') {
                return None;
            }
            (host, port)
        }
        None => (host_port, 22),
    };
    let valid_host = !host.is_empty() && host.len() <= 253 && allowed(host) && !host.starts_with('.') && !host.ends_with('.');
    valid_host.then(|| Target { host: host.to_string(), port, user: user.map(str::to_string) })
}

/// The `ssh` invocation for a target. A TTY is forced because the console
/// expects an interactive shell even though the process has no terminal.
pub fn command(binary: &str, target: &Target) -> Command {
    let mut command = Command::new(binary);
    command
        .arg("-tt")
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg(match &target.user {
            Some(user) => format!("{user}@{}", target.host),
            None => target.host.clone(),
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// The account is provisioned by the host administrator without elevated rights.
/// Files are local to this profile and cannot be supplied through the control map.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberConfig { enabled: bool, user: String }

struct MemberLocal { user: String, identity: PathBuf, known_hosts: String }

impl MemberLocal {
    fn load(state: &Path) -> anyhow::Result<Self> {
        let dir = state.with_added_extension("member-ssh");
        let config: MemberConfig = serde_json::from_slice(&std::fs::read(dir.join("config.json"))?)?;
        let user = config.user;
        anyhow::ensure!(config.enabled && user.len() <= 32 && user.starts_with(|c: char| c.is_ascii_lowercase()) && user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')) && !matches!(user.as_str(), "root" | "admin" | "administrator" | "system"), "invalid or disabled member SSH account");
        let dir = std::path::absolute(dir)?;
        let identity = dir.join("identity");
        let known_hosts = dir.join("known_hosts");
        for path in [&identity, &known_hosts] {
            let metadata = std::fs::symlink_metadata(path)?;
            anyhow::ensure!(metadata.is_file() && metadata.len() > 0, "member SSH requires a regular nonempty file");
        }
        let known_hosts = known_hosts.to_str().ok_or_else(|| anyhow::anyhow!("invalid known_hosts path"))?.to_owned();
        // ssh expands tokens in these filenames. Do not accept templates or quote delimiters.
        anyhow::ensure!(!known_hosts.contains(['%', '$', '"', '\'', '\r', '\n']), "unsupported member SSH directory");
        Ok(Self { user, identity, known_hosts })
    }

    fn command(&self, binary: &str) -> Command {
        let mut cmd = Command::new(binary);
        cmd.args(["-F", "none", "-tt", "-e", "none", "-p", "22", "-i"]).arg(&self.identity);
        for option in ["StrictHostKeyChecking=yes", "GlobalKnownHostsFile=none", "UpdateHostKeys=no", "IdentityAgent=none", "IdentitiesOnly=yes", "BatchMode=yes", "PreferredAuthentications=publickey", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "ProxyCommand=none", "ProxyJump=none", "ControlMaster=no", "ControlPath=none"] {
            cmd.arg("-o").arg(option);
        }
        cmd.arg("-o").arg(format!("UserKnownHostsFile=\"{}\"", self.known_hosts.replace('\\', "/")))
            .args(["-l", &self.user, "127.0.0.1"]).env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        cmd
    }
}

pub(crate) fn local_ready(state: &Path) -> bool { MemberLocal::load(state).is_ok() }

/// Runs one session to completion. Returns the process exit code. A session
/// the manager closed underneath us ends quietly: the transcript is already
/// complete and the platform refuses further chunks.
async fn run(client: ControlClient, session: SshRequest, binary: &str, profile: &Path) -> anyhow::Result<i32> {
    let member = session.mode == "member_local";
    let mut command = match (session.mode.as_str(), session.target.as_deref()) {
        ("member_local", None) => MemberLocal::load(profile)?.command(binary),
        ("manager", Some(raw)) => command(binary, &parse_target(raw).ok_or_else(|| anyhow::anyhow!("invalid SSH target"))?),
        _ => anyhow::bail!("unsupported SSH mode or target"),
    };
    // A cached map may still contain a session revoked since it was fetched.
    let state = client.ssh_input(&session.id, 0).await?;
    if state.status != "pending" && state.status != "open" {
        return Ok(0);
    }
    let mut child = command.spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow::anyhow!("ssh has no stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow::anyhow!("ssh has no stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| anyhow::anyhow!("ssh has no stderr"))?;

    let (sender, mut output) = mpsc::channel::<Vec<u8>>(64);
    spawn_reader(stdout, sender.clone());
    spawn_reader(stderr, sender.clone());
    drop(sender);

    // Keep authorization polling independent of backpressure on the recording endpoint.
    let pump_output = async {
        while let Some(bytes) = output.recv().await {
            post_output(&client, &session.id, &bytes, false, None).await?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let pump_input = async {
        let mut cursor = 0;
        loop {
            let poll = match tokio::time::timeout(Duration::from_secs(5), client.ssh_input(&session.id, cursor)).await {
                Ok(Ok(poll)) => poll,
                Ok(Err(error)) if ends_session(&error) => return Ok(()),
                _ if member => anyhow::bail!("member SSH authorization unavailable"),
                _ => { tokio::time::sleep(POLL).await; continue; }
            };
            if !matches!(poll.status.as_str(), "pending" | "open") { return Ok(()); }
            let write = async {
                for chunk in poll.input {
                    cursor = chunk.seq;
                    stdin.write_all(&STANDARD.decode(&chunk.data)?).await?;
                }
                stdin.flush().await?;
                Ok::<(), anyhow::Error>(())
            };
            tokio::time::timeout(Duration::from_secs(5), write).await??;
            tokio::time::sleep(POLL).await;
        }
    };
    // Waiting for the child alone after stdout EOF would strand a silent process.
    let finish = async {
        let (status, ()) = tokio::try_join!(async { Ok::<_, anyhow::Error>(child.wait().await?) }, pump_output)?;
        Ok::<_, anyhow::Error>(status.code().unwrap_or(0))
    };
    let code = tokio::select! {
        result = pump_input => { stop(&mut child).await; result?; return Ok(0); },
        result = finish => result?,
    };
    post_output(&client, &session.id, &[], true, Some(code)).await?;
    Ok(code)
}

fn spawn_reader<R: AsyncRead + Unpin + Send + 'static>(mut pipe: R, sender: mpsc::Sender<Vec<u8>>) {
    tokio::spawn(async move {
        let mut buffer = [0u8; 8 * 1024];
        loop {
            match pipe.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if sender.send(buffer[..read].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

async fn stop(child: &mut Child) {
    let _ = child.kill().await;
}

fn ends_session(error: &ControlError) -> bool {
    match error {
        ControlError::Unauthorized => true,
        ControlError::Api { status: 404 | 409, .. } => true,
        ControlError::Api { status: 403, code, .. } => code == "nodes_only",
        _ => false,
    }
}

/// Appends `bytes` in platform-sized chunks; only the last piece may close the
/// session, so one large read never marks an early piece final.
async fn post_output(client: &ControlClient, id: &str, bytes: &[u8], final_chunk: bool, exit_code: Option<i32>) -> anyhow::Result<()> {
    let mut pieces: Vec<&[u8]> = bytes.chunks(MAX_CHUNK).collect();
    if pieces.is_empty() {
        pieces.push(&[]);
    }
    let last = pieces.len() - 1;
    for (index, piece) in pieces.into_iter().enumerate() {
        let closing = final_chunk && index == last;
        match client.ssh_output(id, &STANDARD.encode(piece), closing, if closing { exit_code } else { None }).await {
            Ok(_) => {}
            Err(error) if ends_session(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Starts every queued session not already running. `running` is shared with
/// the spawned tasks so the platform can resend a pending session on every map
/// without starting a second `ssh` process for it.
pub fn start(client: &ControlClient, binary: &str, profile: &Path, sessions: &[SshRequest], running: &std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>) {
    for session in sessions {
        if !running.lock().unwrap().insert(session.id.clone()) {
            continue;
        }
        let client = client.clone();
        let session = session.clone();
        let binary = binary.to_string();
        let profile = profile.to_owned();
        let guard = running.clone();
        tokio::spawn(async move {
            let id = session.id.clone();
            if let Err(error) = run(client.clone(), session, &binary, &profile).await {
                tracing::warn!(%id, %error, "browser ssh session failed");
                // A session that produced output is already `open`; close it so the console
                // does not wait forever on a relay that stopped. A deleted session ignores this.
                let _ = client.ssh_output(&id, "", true, Some(255)).await;
            }
            guard.lock().unwrap().remove(&id);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn member_fixture_checks_spawn_and_reaps_on_revocation_or_stalled_poll() {
        use axum::{Router, http::StatusCode, routing::get};
        use std::{fs, sync::{Arc, atomic::{AtomicUsize, Ordering}}};
        let root = std::env::temp_dir().join(format!("member ssh {}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let profile = root.join("profile.json");
        let dir = profile.with_added_extension("member-ssh");
        assert!(!local_ready(&profile));
        fs::create_dir(&dir).unwrap();
        let identity = dir.join("identity");
        let config = dir.join("config.json");
        fs::write(&identity, "fixture").unwrap();
        fs::write(dir.join("known_hosts"), "fixture").unwrap();
        for (user, enabled) in [("root", true), ("administrator", true), ("fixture", false)] {
            fs::write(&config, serde_json::json!({"enabled":enabled,"user":user}).to_string()).unwrap();
            assert!(!local_ready(&profile));
        }
        fs::write(config, r#"{"enabled":true,"user":"fixture"}"#).unwrap();
        assert!(local_ready(&profile));
        // A standalone child owns this socket for its entire lifetime. Rebinding proves it exited.
        let src = root.join("fixture.rs");
        let exe = root.join(format!("fixture{}", std::env::consts::EXE_SUFFIX));
        fs::write(&src, r#"fn main() {
            let args: Vec<_> = std::env::args().skip(1).collect();
            let path = std::path::Path::new(&args[args.iter().position(|x| x == "-i").unwrap()+1]);
            let dir = path.parent().unwrap();
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            std::fs::write(dir.join("argv"), args.join("\n")).unwrap();
            let mut line = String::new(); std::io::stdin().read_line(&mut line).unwrap();
            assert_eq!(line, "fixture-command\n");
            std::fs::write(dir.join("socket"), socket.local_addr().unwrap().to_string()).unwrap();
            loop { std::thread::park(); }
        }"#).unwrap();
        assert!(std::process::Command::new("rustc").arg(src).arg("-o").arg(&exe).status().unwrap().success());
        let phase = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route("/api/platform/v1/control/v2/ssh-sessions/s/input", get({
            let phase = phase.clone(); move || { let phase = phase.clone(); async move {
                match phase.load(Ordering::SeqCst) {
                    0 => Err(StatusCode::FORBIDDEN),
                    1 => Ok(axum::Json(serde_json::json!({"status":"open", "input":[{"seq":1,"data":STANDARD.encode(b"fixture-command\n")}]}))),
                    _ => std::future::pending().await,
                }
            }}
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = ControlClient::new(&url, None).unwrap();
        let session = SshRequest { id:"s".into(), mode:"member_local".into(), target:None, title:String::new() };
        assert!(run(client.clone(), session.clone(), exe.to_str().unwrap(), &profile).await.is_err());
        phase.store(1, Ordering::SeqCst);
        for bad in [SshRequest { target: Some("127.0.0.1".into()), ..session.clone() }, SshRequest { target: Some("root@127.0.0.1".into()), ..session.clone() }, SshRequest { mode: "unknown".into(), ..session.clone() }] {
            assert!(run(client.clone(), bad, exe.to_str().unwrap(), &profile).await.is_err());
        }
        assert!(run(client.clone(), session.clone(), exe.to_str().unwrap(), &root.join("unconfigured")).await.is_err());
        assert!(!dir.join("argv").exists());
        for revoked in [0, 2] {
            phase.store(1, Ordering::SeqCst);
            let (client, session, exe, profile) = (client.clone(), session.clone(), exe.clone(), profile.clone());
            let relay = tokio::spawn(async move { run(client, session, exe.to_str().unwrap(), &profile).await });
            let addr = tokio::time::timeout(Duration::from_secs(5), async {
                loop { if let Ok(addr) = fs::read_to_string(dir.join("socket")) && !addr.is_empty() { break addr; } tokio::time::sleep(Duration::from_millis(20)).await; }
            }).await.unwrap();
            assert!(std::net::TcpListener::bind(&addr).is_err());
            let argv = fs::read_to_string(dir.join("argv")).unwrap();
            for arg in ["-F\nnone", "-e\nnone", "StrictHostKeyChecking=yes", "IdentityAgent=none", "ClearAllForwardings=yes", "-p\n22", "-l\nfixture\n127.0.0.1"] { assert!(argv.contains(arg), "{arg}"); }
            phase.store(revoked, Ordering::SeqCst);
            let _ = tokio::time::timeout(Duration::from_secs(7), relay).await.unwrap().unwrap();
            assert!(std::net::TcpListener::bind(&addr).is_ok());
            fs::remove_file(dir.join("socket")).unwrap();
        }
        server.abort();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_user_host_and_port() {
        assert_eq!(parse_target("root@10.126.0.5:2222"), Some(Target { host: "10.126.0.5".into(), port: 2222, user: Some("root".into()) }));
        assert_eq!(parse_target("host.example.com"), Some(Target { host: "host.example.com".into(), port: 22, user: None }));
        assert_eq!(parse_target("admin@build-01"), Some(Target { host: "build-01".into(), port: 22, user: Some("admin".into()) }));
    }

    #[test]
    fn refuses_flags_and_malformed_targets() {
        for target in ["", "-oProxyCommand=x", "root@host:0", "root@host:70000", "a@b@host", "root@", "@host", "host:", "host:22:23", "host/one", "root@host;rm -rf /"] {
            assert_eq!(parse_target(target), None, "accepted {target:?}");
        }
    }

    #[test]
    fn builds_an_interactive_ssh_command() {
        let target = parse_target("deploy@build-01:2200").unwrap();
        let command = command("ssh", &target);
        let args: Vec<_> = command.as_std().get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(args, ["-tt", "-p", "2200", "-o", "StrictHostKeyChecking=accept-new", "deploy@build-01"]);
    }
}
