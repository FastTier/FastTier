//! Runs the browser SSH sessions the platform queues for this node.
//!
//! The node is a dumb relay: it starts the system `ssh` client against the
//! target the manager asked for, streams every byte the process writes back to
//! the platform, and types in whatever the manager sent. The recording lives on
//! the platform, so a dropped node connection does not lose the transcript.

use base64::{Engine, engine::general_purpose::STANDARD};
use std::{process::Stdio, time::Duration};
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

/// Runs one session to completion. Returns the process exit code. A session
/// the manager closed underneath us ends quietly: the transcript is already
/// complete and the platform refuses further chunks.
pub async fn run(client: ControlClient, session: SshRequest, binary: &str) -> anyhow::Result<i32> {
    let Some(target) = parse_target(&session.target) else {
        // Close the queue entry so the platform stops resending a session this node can never run.
        let _ = client.ssh_output(&session.id, "", true, Some(126)).await;
        anyhow::bail!("session {} has an invalid target", session.id);
    };
    let mut child = command(binary, &target).spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow::anyhow!("ssh has no stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow::anyhow!("ssh has no stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| anyhow::anyhow!("ssh has no stderr"))?;

    let (sender, mut output) = mpsc::channel::<Vec<u8>>(64);
    spawn_reader(stdout, sender.clone());
    spawn_reader(stderr, sender.clone());
    drop(sender);

    let mut cursor = 0i64;
    let mut ticker = tokio::time::interval(POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut code = None;
    while code.is_none() {
        tokio::select! {
            chunk = output.recv() => match chunk {
                Some(bytes) => post_output(&client, &session.id, &bytes, false, None).await?,
                None => break,
            },
            _ = ticker.tick() => {
                let poll = match client.ssh_input(&session.id, cursor).await {
                    Ok(poll) => poll,
                    // A closed or deleted session ends the relay; the recording stays.
                    Err(error) if ends_session(&error) => { stop(&mut child).await; return Ok(0) }
                    Err(_) => continue,
                };
                if poll.status == "closed" {
                    stop(&mut child).await;
                    return Ok(0);
                }
                for chunk in poll.input {
                    cursor = chunk.seq;
                    if let Ok(bytes) = STANDARD.decode(&chunk.data)
                        && stdin.write_all(&bytes).await.is_err()
                    {
                        break;
                    }
                }
                let _ = stdin.flush().await;
            },
            status = child.wait() => code = Some(status?.code().unwrap_or(0)),
        }
    }

    if code.is_none() {
        code = Some(child.wait().await?.code().unwrap_or(0));
    }
    // Let the readers drain everything written before the process exited.
    while let Some(bytes) = output.recv().await {
        post_output(&client, &session.id, &bytes, false, None).await?;
    }
    post_output(&client, &session.id, &[], true, code).await?;
    Ok(code.unwrap_or(0))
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
pub fn start(client: &ControlClient, binary: &str, sessions: &[SshRequest], running: &std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>) {
    for session in sessions {
        if !running.lock().unwrap().insert(session.id.clone()) {
            continue;
        }
        let client = client.clone();
        let session = session.clone();
        let binary = binary.to_string();
        let guard = running.clone();
        tokio::spawn(async move {
            let id = session.id.clone();
            if let Err(error) = run(client.clone(), session, &binary).await {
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
