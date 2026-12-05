//! HTTP access to control protocol v2.

use crate::types::{EnrollRequest, EnrollResponse, MapResponse, Report, SshPoll};
use futures::StreamExt;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// 401: the device token is unknown. The device must enrol again.
    #[error("device token rejected")]
    Unauthorized,
    #[error("{status} {code}: {message}")]
    Api { status: u16, code: String, message: String },
    #[error("transport: {0}")]
    Transport(String),
}

impl ControlError {
    pub fn is_disabled(&self) -> bool {
        matches!(self, ControlError::Api { status: 403, code, .. } if code == "device_disabled")
    }
}

impl From<reqwest::Error> for ControlError {
    fn from(error: reqwest::Error) -> Self {
        ControlError::Transport(error.without_url().to_string())
    }
}

type Result<T> = std::result::Result<T, ControlError>;

/// What an SSE watch ended with.
#[derive(Debug, PartialEq, Eq)]
pub enum Watch {
    /// The organisation revision moved past the one the caller knows.
    Changed(u64),
    /// The server closed the stream (it does so after its maximum wait).
    Closed,
}

fn urlencode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

#[derive(Clone)]
pub struct ControlClient {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
}

impl ControlClient {
    /// `url` is the server origin, e.g. `https://platform.example.com`.
    pub fn new(url: &str, token: Option<String>) -> Result<Self> {
        // reqwest is built without a bundled provider; installing twice is harmless.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).user_agent(concat!("fasttier-client/", env!("CARGO_PKG_VERSION"))).build()?;
        Ok(Self { http, base: format!("{}/api/platform/v1", url.trim_end_matches('/')), token })
    }

    pub fn with_token(&self, token: String) -> Self {
        Self { token: Some(token), ..self.clone() }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let request = self.http.request(method, format!("{}{path}", self.base));
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
        let status = response.status();
        if status.is_success() {
            return Ok(response.json().await?);
        }
        Err(Self::failure(status.as_u16(), response.json::<Value>().await.ok()))
    }

    fn failure(status: u16, body: Option<Value>) -> ControlError {
        if status == 401 {
            return ControlError::Unauthorized;
        }
        let error = body.as_ref().and_then(|b| b.get("error"));
        let text = |key: &str| error.and_then(|e| e.get(key)).and_then(Value::as_str).unwrap_or_default().to_string();
        ControlError::Api { status, code: text("code"), message: text("message") }
    }

    async fn send<B: Serialize, T: DeserializeOwned>(&self, method: reqwest::Method, path: &str, body: Option<&B>, timeout: Duration) -> Result<T> {
        let mut request = self.request(method, path).timeout(timeout);
        if let Some(body) = body {
            request = request.json(body);
        }
        Self::decode(request.send().await?).await
    }

    /// A write tagged with an `Idempotency-Key`: if the response is lost and
    /// the same request is sent again, the platform replays the first answer
    /// instead of crediting usage or finishing a job a second time.
    async fn send_idempotent<B: Serialize, T: DeserializeOwned>(&self, method: reqwest::Method, path: &str, body: Option<&B>, timeout: Duration) -> Result<T> {
        let mut request = self.request(method, path).timeout(timeout).header("idempotency-key", uuid::Uuid::new_v4().to_string());
        if let Some(body) = body {
            request = request.json(body);
        }
        Self::decode(request.send().await?).await
    }

    pub async fn enroll(&self, request: &EnrollRequest) -> Result<EnrollResponse> {
        self.send(reqwest::Method::POST, "/control/v2/enroll", Some(request), Duration::from_secs(30)).await
    }

    /// `since` makes the server answer `changed: false` when nothing moved.
    /// A non-zero `wait` turns the call into a long-poll of up to that many seconds.
    pub async fn map(&self, since: Option<u64>, wait: u64) -> Result<MapResponse> {
        self.map_with_local_ssh(since, wait, false).await
    }

    pub(crate) async fn map_with_local_ssh(&self, since: Option<u64>, wait: u64, ready: bool) -> Result<MapResponse> {
        let path = match since {
            Some(since) if since > 0 => format!("/control/v2/map?since={since}&wait={wait}&local_ssh_ready={ready}"),
            _ => format!("/control/v2/map?local_ssh_ready={ready}"),
        };
        self.send::<(), _>(reqwest::Method::GET, &path, None, Duration::from_secs(wait + 20)).await
    }

    /// Organisations that allow self-enrolment, optionally filtered by `query`.
    /// Needs no credential.
    pub async fn orgs(&self, query: &str) -> Result<Value> {
        let path = format!("/orgs/discover?q={}", urlencode(query));
        self.send::<(), _>(reqwest::Method::GET, &path, None, Duration::from_secs(30)).await
    }

    /// The platform's grant-verification keys (a JWK set). Needs no credential.
    pub async fn gateway_jwks(&self) -> Result<Value> {
        self.send::<(), _>(reqwest::Method::GET, "/gateway/jwks", None, Duration::from_secs(30)).await
    }

    /// Reports the outcome of a plugin action the platform queued for this node.
    pub async fn complete_job(&self, id: &str, status: &str, detail: &str) -> Result<Value> {
        let body = serde_json::json!({ "status": status, "detail": detail });
        self.send_idempotent::<_, _>(reqwest::Method::POST, &format!("/control/v2/jobs/{id}"), Some(&body), Duration::from_secs(30)).await
    }

    /// Adds this node to one of its organisation's networks; answers the assigned IP.
    pub async fn join_network(&self, network: &str, ip: Option<&str>) -> Result<Value> {
        let mut body = serde_json::json!({});
        if let Some(ip) = ip {
            body["ip"] = serde_json::json!(ip);
        }
        self.send_idempotent::<_, _>(reqwest::Method::POST, &format!("/control/v2/networks/{network}/join"), Some(&body), Duration::from_secs(30)).await
    }

    /// Removes this node from a network.
    pub async fn leave_network(&self, network: &str) -> Result<Value> {
        self.send_idempotent::<(), _>(reqwest::Method::DELETE, &format!("/control/v2/networks/{network}/leave"), None, Duration::from_secs(30)).await
    }

    pub async fn report(&self, report: &Report) -> Result<Value> {
        self.send_idempotent(reqwest::Method::POST, "/control/v2/report", Some(report), Duration::from_secs(30)).await
    }

    /// Appends one recorded SSH chunk; `final` closes the session with `exit_code`.
    pub async fn ssh_output(&self, id: &str, data: &str, final_chunk: bool, exit_code: Option<i32>) -> Result<Value> {
        let body = serde_json::json!({ "data": data, "final": final_chunk, "exit_code": exit_code });
        self.send(reqwest::Method::POST, &format!("/control/v2/ssh-sessions/{id}/output"), Some(&body), Duration::from_secs(30)).await
    }

    /// Polls the keystrokes a manager typed after `after`.
    pub async fn ssh_input(&self, id: &str, after: i64) -> Result<SshPoll> {
        self.send::<(), _>(reqwest::Method::GET, &format!("/control/v2/ssh-sessions/{id}/input?after={after}"), None, Duration::from_secs(30)).await
    }

    /// Follows `/control/v2/events` until the revision differs from `known`,
    /// the server closes the stream, or `max` elapses.
    pub async fn watch(&self, known: u64, max: Duration) -> Result<Watch> {
        let response = self.request(reqwest::Method::GET, "/control/v2/events")
            .header("accept", "text/event-stream")
            .timeout(max)
            .send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Self::failure(status.as_u16(), response.json::<Value>().await.ok()));
        }
        let is_stream = response.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("text/event-stream"));
        if !is_stream {
            return Err(ControlError::Transport("events endpoint did not return an event stream".into()));
        }
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        let read = async {
            while let Some(chunk) = body.next().await {
                let chunk = chunk?;
                for event in parser.push(&chunk) {
                    if let Some(revision) = event.revision()
                        && revision != known
                    {
                        return Ok(Watch::Changed(revision));
                    }
                    if event.name == "bye" {
                        return Ok(Watch::Closed);
                    }
                }
            }
            Err(ControlError::Transport("event stream ended without a close event".into()))
        };
        tokio::time::timeout(max, read).await
            .map_err(|_| ControlError::Transport("event stream timed out".into()))?
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub name: String,
    pub data: String,
}

impl SseEvent {
    fn revision(&self) -> Option<u64> {
        if self.name != "hello" && self.name != "revision" {
            return None;
        }
        serde_json::from_str::<Value>(&self.data).ok()?.get("revision")?.as_u64()
    }
}

/// Incremental parser for `text/event-stream` (named events with `data:` lines).
#[derive(Default)]
pub struct SseParser {
    buffer: Vec<u8>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some((end, gap)) = find_event_end(&self.buffer) {
            let raw: Vec<u8> = self.buffer.drain(..end + gap).collect();
            let text = String::from_utf8_lossy(&raw[..end]).replace("\r\n", "\n");
            let (mut name, mut data) = (String::from("message"), Vec::new());
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("event:") {
                    name = value.trim().to_string();
                } else if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value).to_string());
                }
            }
            if !data.is_empty() || name != "message" {
                events.push(SseEvent { name, data: data.join("\n") });
            }
        }
        events
    }
}

/// Position of the first blank line (`\n\n` or `\r\n\r\n`) and its length.
fn find_event_end(buffer: &[u8]) -> Option<(usize, usize)> {
    (0..buffer.len()).find_map(|i| {
        if buffer[i..].starts_with(b"\n\n") {
            Some((i, 2))
        } else if buffer[i..].starts_with(b"\r\n\r\n") {
            Some((i, 4))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_events_split_across_chunks() {
        let mut parser = SseParser::default();
        assert!(parser.push(b"event: hello\nda").is_empty());
        let events = parser.push(b"ta: {\"revision\":3}\n\nevent: revision\r\ndata: {\"revision\":4}\r\n\r\n");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].name, "hello");
        assert_eq!(events[0].revision(), Some(3));
        assert_eq!(events[1].revision(), Some(4));
    }

    #[test]
    fn joins_multiline_data_and_ignores_comments() {
        let mut parser = SseParser::default();
        let events = parser.push(b": keep-alive\n\nevent: x\ndata: a\ndata: b\n\n");
        assert_eq!(events, vec![SseEvent { name: "x".into(), data: "a\nb".into() }]);
    }
}
