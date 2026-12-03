//! The only writer in this crate: the platform members API.

use anyhow::{bail, Context, Result};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::Entry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Created,
    AlreadyMember,
}

pub struct PlatformClient {
    http: reqwest::Client,
    base: String,
    token: String,
    org: String,
}

impl PlatformClient {
    /// `url` is the platform origin, e.g. `https://platform.example.com`.
    pub fn new(url: &str, token: impl Into<String>, org: impl Into<String>) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder().connect_timeout(std::time::Duration::from_secs(10)).timeout(std::time::Duration::from_secs(30)).build()?;
        Ok(Self { http, base: format!("{}/api/platform/v1", url.trim_end_matches('/')), token: token.into(), org: org.into() })
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<(StatusCode, Value)> {
        let url = format!("{}/orgs/{}/{}", self.base, self.org, path);
        let mut request = self.http.request(method, &url).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.with_context(|| format!("calling {url}"))?;
        let status = response.status();
        let text = response.text().await.context("reading the platform answer failed")?;
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND {
            let code = value["error"]["code"].as_str().unwrap_or("unauthorized");
            bail!("{url} -> {status} {code}; check the token and the organisation");
        }
        Ok((status, value))
    }

    /// Addresses already in the organisation, lowercased.
    pub async fn member_emails(&self) -> Result<Vec<String>> {
        let (status, body) = self.call(Method::GET, "members", None).await?;
        if !status.is_success() {
            bail!("listing members failed: {status} {body}");
        }
        Ok(body["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|member| member["email"].as_str())
            .map(str::to_lowercase)
            .collect())
    }

    pub async fn add_member(&self, entry: &Entry, role: &str) -> Result<AddOutcome> {
        let body = json!({ "email": entry.email, "display_name": entry.display_name, "role": role });
        let (status, answer) = self.call(Method::POST, "members", Some(body)).await?;
        match status {
            StatusCode::CREATED => Ok(AddOutcome::Created),
            StatusCode::CONFLICT if answer["error"]["code"] == "already_member" => Ok(AddOutcome::AlreadyMember),
            _ => bail!("adding {} failed: {status} {answer}", entry.email),
        }
    }
}
