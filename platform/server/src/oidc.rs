//! OpenID Connect sign-in: discovery, PKCE, an RS256 id_token check against the
//! provider's JWKS and a one-time ticket the browser trades for a session.

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::HeaderMap,
    response::Redirect,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

use crate::account::setting;
use crate::auth_orgs::create_session;
use crate::{App, access::*, p, util::*};

const STATE_TTL: i64 = 600;
const TICKET_TTL: i64 = 120;
const SCOPES: &str = "openid email profile";

struct Provider {
    issuer: String,
    auth_url: String,
    token_url: String,
    jwks_url: String,
    client_id: String,
    client_secret: String,
}

fn b64(value: &str) -> Res<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).map_err(|_| bad("oidc_failed"))
}

/// The callback URL must be identical at the authorisation and token steps.
fn callback_url(base: Option<String>, headers: &HeaderMap) -> String {
    let root = match base.filter(|value| !value.is_empty()) {
        Some(value) => value.trim_end_matches('/').to_string(),
        None => {
            let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("http");
            let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1");
            format!("{proto}://{host}")
        }
    };
    format!("{root}/api/platform/v1/auth/oidc/callback")
}

fn http_client(code: &str) -> Res<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|_| bad(code))
}

async fn provider(app: &App) -> Res<Provider> {
    let Some(issuer) = setting(app, "oidc_issuer").await else {
        return Err(bad("oidc_unavailable"));
    };
    let issuer = issuer.trim_end_matches('/').to_string();
    let client_id = setting(app, "oidc_client_id").await.ok_or_else(|| bad("oidc_unavailable"))?;
    let client_secret = setting(app, "oidc_client_secret").await.unwrap_or_default();
    let client = http_client("oidc_unavailable")?;
    let meta: Value = client
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .await
        .map_err(|_| bad("oidc_unavailable"))?
        .json()
        .await
        .map_err(|_| bad("oidc_unavailable"))?;
    if meta["issuer"].as_str().map(|value| value.trim_end_matches('/')) != Some(issuer.as_str()) {
        return Err(bad("oidc_unavailable").msg("issuer mismatch"));
    }
    let field = |key: &str| meta[key].as_str().filter(|value| value.starts_with("http")).map(str::to_string).ok_or_else(|| bad("oidc_unavailable"));
    Ok(Provider {
        issuer,
        auth_url: field("authorization_endpoint")?,
        token_url: field("token_endpoint")?,
        jwks_url: field("jwks_uri")?,
        client_id,
        client_secret,
    })
}

pub async fn meta(State(app): State<App>) -> Out {
    let enabled = setting(&app, "oidc_issuer").await.is_some() && setting(&app, "oidc_client_id").await.is_some();
    let label = setting(&app, "oidc_label").await.unwrap_or_default();
    ok(json!({ "enabled": enabled, "label": label }))
}

pub async fn start(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let provider = provider(&app).await?;
    let b = body(&bytes);
    let redirect_to = str_opt(&b, "redirect", 512)?.filter(|value| value.starts_with("/p")).unwrap_or_else(|| "/p".into());
    let state = random_token(24);
    let verifier = random_token(32);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect_uri = callback_url(setting(&app, "public_url").await, &headers);
    run(&app.pool, "DELETE FROM oidc_states WHERE created_at < ?", p![now() - 3600]).await?;
    run(
        &app.pool,
        "INSERT INTO oidc_states (state, verifier, redirect_uri, redirect_to, created_at) VALUES (?,?,?,?,?)",
        p![&state, &verifier, &redirect_uri, &redirect_to, now()],
    )
    .await?;
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        provider.auth_url,
        percent(&provider.client_id),
        percent(&redirect_uri),
        percent(SCOPES),
        percent(&state),
        percent(&state),
        percent(&challenge),
    );
    ok(json!({ "url": url, "state": state }))
}

/// Percent-encodes everything except unreserved characters.
fn percent(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn unverified(claims: &Value) -> bool {
    match &claims["email_verified"] {
        Value::Bool(value) => !*value,
        Value::String(value) => value != "true",
        _ => false,
    }
}

fn audience_ok(claims: &Value, client_id: &str) -> bool {
    match &claims["aud"] {
        Value::String(value) => value == client_id,
        Value::Array(values) => values.iter().any(|value| value.as_str() == Some(client_id)),
        _ => false,
    }
}

async fn verify_id_token(provider: &Provider, token: &str, nonce: &str) -> Res<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(bad("oidc_failed"));
    }
    let header: Value = serde_json::from_slice(&b64(parts[0])?).map_err(|_| bad("oidc_failed"))?;
    if header["alg"].as_str() != Some("RS256") {
        return Err(bad("oidc_failed"));
    }
    let claims: Value = serde_json::from_slice(&b64(parts[1])?).map_err(|_| bad("oidc_failed"))?;
    if claims["iss"].as_str().map(|value| value.trim_end_matches('/')) != Some(provider.issuer.as_str())
        || !audience_ok(&claims, &provider.client_id)
        || claims["exp"].as_i64().is_none_or(|exp| exp < now())
        || claims["nonce"].as_str() != Some(nonce)
    {
        return Err(bad("oidc_failed"));
    }
    let client = http_client("oidc_failed")?;
    let jwks: Value = client.get(&provider.jwks_url).send().await.map_err(|_| bad("oidc_failed"))?.json().await.map_err(|_| bad("oidc_failed"))?;
    let keys = jwks["keys"].as_array().cloned().unwrap_or_default();
    let kid = header["kid"].as_str();
    let Some(jwk) = keys.iter().find(|key| {
        key["kty"].as_str() == Some("RSA") && kid.is_none_or(|wanted| key["kid"].as_str() == Some(wanted))
    }) else {
        return Err(bad("oidc_failed"));
    };
    let modulus = b64(jwk["n"].as_str().ok_or_else(|| bad("oidc_failed"))?)?;
    let exponent = b64(jwk["e"].as_str().ok_or_else(|| bad("oidc_failed"))?)?;
    let signature = b64(parts[2])?;
    let message = format!("{}.{}", parts[0], parts[1]);
    let components = ring::signature::RsaPublicKeyComponents { n: modulus.as_slice(), e: exponent.as_slice() };
    components
        .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, message.as_bytes(), &signature)
        .map_err(|_| bad("oidc_failed"))?;
    Ok(claims)
}

pub async fn callback(State(app): State<App>, Query(q): Query<HashMap<String, String>>) -> Result<Redirect, ApiError> {
    let code = q.get("code").cloned().unwrap_or_default();
    let state = q.get("state").cloned().unwrap_or_default();
    if code.is_empty() || state.is_empty() {
        return Err(bad("invalid_state"));
    }
    let Some(row) = first(&app.pool, "SELECT * FROM oidc_states WHERE state = ?", p![&state]).await? else {
        return Err(bad("invalid_state"));
    };
    run(&app.pool, "DELETE FROM oidc_states WHERE state = ?", p![&state]).await?;
    if i(&row, "created_at") < now() - STATE_TTL {
        return Err(bad("invalid_state"));
    }
    let provider = provider(&app).await?;
    let redirect_uri = s(&row, "redirect_uri").to_string();
    let verifier = s(&row, "verifier").to_string();
    let client = http_client("oidc_failed")?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", provider.client_id.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    if !provider.client_secret.is_empty() {
        form.push(("client_secret", provider.client_secret.as_str()));
    }
    let encoded = form.iter().map(|(key, value)| format!("{}={}", percent(key), percent(value))).collect::<Vec<_>>().join("&");
    let response = client
        .post(&provider.token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .map_err(|_| bad("oidc_failed"))?;
    if !response.status().is_success() {
        return Err(bad("oidc_failed"));
    }
    let tokens: Value = response.json().await.map_err(|_| bad("oidc_failed"))?;
    let id_token = tokens["id_token"].as_str().ok_or_else(|| bad("oidc_failed"))?;
    let claims = verify_id_token(&provider, id_token, &state).await?;
    let subject = claims["sub"].as_str().filter(|value| !value.is_empty()).ok_or_else(|| bad("oidc_failed"))?.to_string();
    if unverified(&claims) {
        return Err(bad("email_unverified"));
    }
    let email = claims["email"].as_str().map(str::to_lowercase).filter(|value| !value.is_empty()).ok_or_else(|| bad("oidc_no_email"))?;

    let user = match first(&app.pool, "SELECT * FROM users WHERE oidc_issuer = ? AND oidc_subject = ?", p![&provider.issuer, &subject]).await? {
        Some(user) => user,
        None => {
            let existing = first(&app.pool, "SELECT * FROM users WHERE email = ?", p![&email]).await?;
            match existing {
                Some(user) => {
                    let bound = s(&user, "oidc_subject").to_string();
                    if !bound.is_empty() && bound != subject {
                        return Err(bad("oidc_conflict"));
                    }
                    run(&app.pool, "UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ?", p![&provider.issuer, &subject, s(&user, "id")]).await?;
                    user
                }
                None => {
                    let id = uuid();
                    let display = claims["name"].as_str().filter(|value| !value.is_empty()).map(str::to_string).unwrap_or_else(|| email.clone());
                    run(
                        &app.pool,
                        "INSERT INTO users (id, email, username, password_hash, display_name, is_super_admin, created_at, oidc_issuer, oidc_subject) VALUES (?,?,NULL,NULL,?,0,?,?,?)",
                        p![&id, &email, display, now(), &provider.issuer, &subject],
                    )
                    .await?;
                    first(&app.pool, "SELECT * FROM users WHERE id = ?", p![&id]).await?.ok_or_else(|| bad("oidc_failed"))?
                }
            }
        }
    };
    let ticket = random_token(24);
    let redirect_to = s(&row, "redirect_to").to_string();
    run(
        &app.pool,
        "INSERT INTO oidc_tickets (ticket_hash, user_id, redirect_to, expires_at, created_at) VALUES (?,?,?,?,?)",
        p![sha256_hex(&ticket), s(&user, "id"), &redirect_to, now() + TICKET_TTL, now()],
    )
    .await?;
    let base = setting(&app, "public_url").await.unwrap_or_default();
    let location = format!("{}/#/p/oidc?ticket={ticket}", base.trim_end_matches('/'));
    Ok(Redirect::to(&location))
}

pub async fn exchange(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let ticket = str_req(&body(&bytes), "ticket", 128)?;
    let hash = sha256_hex(&ticket);
    let Some(row) = first(&app.pool, "SELECT * FROM oidc_tickets WHERE ticket_hash = ?", p![&hash]).await? else {
        return Err(bad("invalid_ticket"));
    };
    run(&app.pool, "DELETE FROM oidc_tickets WHERE ticket_hash = ?", p![&hash]).await?;
    if i(&row, "expires_at") < now() {
        return Err(bad("invalid_ticket"));
    }
    let user = first(&app.pool, "SELECT * FROM users WHERE id = ? AND status = 'active'", p![s(&row, "user_id")]).await?.ok_or_else(|| bad("invalid_ticket"))?;
    let token = create_session(&app, s(&user, "id"), &headers).await?;
    audit(&app, None, Some(s(&user, "id")), "auth.oidc_login", "user", s(&user, "id"), json!({})).await?;
    ok(json!({ "token": token, "user": public_user(&user), "redirect": s(&row, "redirect_to") }))
}
