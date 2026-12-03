//! Passkeys (WebAuthn): register an authenticator for a signed-in account and
//! sign in with it later. Attestation is accepted as `none`; the credential key
//! must be an ES256 P-256 pair, which every platform authenticator supports.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{App, access::*, p, util::*};

const CHALLENGE_TTL: i64 = 5 * 60;
const MAX_PASSKEYS: i64 = 10;

// ------------------------------------------------------------- WebAuthn data

/// The subset of CBOR a WebAuthn message needs: integers, byte and text
/// strings, arrays and maps.
#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Cbor {
    Uint(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

fn cbor_at(bytes: &[u8], offset: usize) -> Option<(Cbor, usize)> {
    let initial = *bytes.get(offset)?;
    let major = initial >> 5;
    let info = initial & 0x1f;
    if major == 7 {
        return match info {
            20 => Some((Cbor::Bool(false), offset + 1)),
            21 => Some((Cbor::Bool(true), offset + 1)),
            22 | 23 => Some((Cbor::Null, offset + 1)),
            _ => None,
        };
    }
    let (value, position) = match info {
        0..=23 => (info as u64, offset + 1),
        24 => (*bytes.get(offset + 1)? as u64, offset + 2),
        25 => (u16::from_be_bytes([*bytes.get(offset + 1)?, *bytes.get(offset + 2)?]) as u64, offset + 3),
        26 => (
            u32::from_be_bytes([*bytes.get(offset + 1)?, *bytes.get(offset + 2)?, *bytes.get(offset + 3)?, *bytes.get(offset + 4)?]) as u64,
            offset + 5,
        ),
        27 => (
            u64::from_be_bytes([
                *bytes.get(offset + 1)?,
                *bytes.get(offset + 2)?,
                *bytes.get(offset + 3)?,
                *bytes.get(offset + 4)?,
                *bytes.get(offset + 5)?,
                *bytes.get(offset + 6)?,
                *bytes.get(offset + 7)?,
                *bytes.get(offset + 8)?,
            ]),
            offset + 9,
        ),
        _ => return None,
    };
    match major {
        0 => Some((Cbor::Uint(value), position)),
        1 => Some((Cbor::Int(-1 - value as i64), position)),
        2 => {
            let end = position.checked_add(value as usize)?;
            Some((Cbor::Bytes(bytes.get(position..end)?.to_vec()), end))
        }
        3 => {
            let end = position.checked_add(value as usize)?;
            Some((Cbor::Text(String::from_utf8(bytes.get(position..end)?.to_vec()).ok()?), end))
        }
        4 => {
            let mut items = Vec::new();
            let mut cursor = position;
            for _ in 0..value {
                let (item, next) = cbor_at(bytes, cursor)?;
                items.push(item);
                cursor = next;
            }
            Some((Cbor::Array(items), cursor))
        }
        5 => {
            let mut entries = Vec::new();
            let mut cursor = position;
            for _ in 0..value {
                let (key, next) = cbor_at(bytes, cursor)?;
                let (item, after) = cbor_at(bytes, next)?;
                entries.push((key, item));
                cursor = after;
            }
            Some((Cbor::Map(entries), cursor))
        }
        6 => cbor_at(bytes, position),
        _ => None,
    }
}

fn map_text<'a>(entries: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
    entries.iter().find(|(k, _)| matches!(k, Cbor::Text(text) if text == key)).map(|(_, v)| v)
}

fn map_number<'a>(entries: &'a [(Cbor, Cbor)], key: i64) -> Option<&'a Cbor> {
    entries.iter().find(|(k, _)| number(Some(k)) == Some(key)).map(|(_, v)| v)
}

fn number(value: Option<&Cbor>) -> Option<i64> {
    match value {
        Some(Cbor::Uint(n)) => i64::try_from(*n).ok(),
        Some(Cbor::Int(n)) => Some(*n),
        _ => None,
    }
}

fn bytes_of(value: Option<&Cbor>) -> Option<&[u8]> {
    match value {
        Some(Cbor::Bytes(v)) => Some(v),
        _ => None,
    }
}

struct AuthData {
    flags: u8,
    count: u32,
    credential: Option<Vec<u8>>,
    cose: Option<Vec<(Cbor, Cbor)>>,
}

fn auth_data(data: &[u8], rp_id: &str) -> Res<AuthData> {
    if data.len() < 37 {
        return Err(bad("invalid_attestation"));
    }
    if data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(bad("invalid_rp_id"));
    }
    let flags = data[32];
    let count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut credential = None;
    let mut cose = None;
    if flags & 0x40 != 0 {
        if data.len() < 55 {
            return Err(bad("invalid_attestation"));
        }
        let length = u16::from_be_bytes([data[53], data[54]]) as usize;
        let start: usize = 55;
        let end = start.checked_add(length).ok_or_else(|| bad("invalid_attestation"))?;
        if length == 0 || data.len() <= end {
            return Err(bad("invalid_attestation"));
        }
        credential = Some(data[start..end].to_vec());
        match cbor_at(data, end) {
            Some((Cbor::Map(entries), _)) => cose = Some(entries),
            _ => return Err(bad("invalid_attestation")),
        }
    }
    Ok(AuthData { flags, count, credential, cose })
}

fn public_key(entries: &[(Cbor, Cbor)]) -> Res<Vec<u8>> {
    let kty = number(map_number(entries, 1));
    let alg = number(map_number(entries, 3));
    let curve = number(map_number(entries, -1));
    if kty != Some(2) || alg != Some(-7) || curve != Some(1) {
        return Err(bad("unsupported_algorithm").msg("only ES256 P-256 credentials are accepted"));
    }
    let x = bytes_of(map_number(entries, -2)).filter(|v| v.len() == 32).ok_or_else(|| bad("invalid_attestation"))?;
    let y = bytes_of(map_number(entries, -3)).filter(|v| v.len() == 32).ok_or_else(|| bad("invalid_attestation"))?;
    let mut key = Vec::with_capacity(64);
    key.extend_from_slice(x);
    key.extend_from_slice(y);
    Ok(key)
}

fn unb64(text: &str) -> Res<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).map_err(|_| bad("invalid_request"))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Checks the browser's `clientDataJSON` and the origin it was produced on.
fn client_data(raw: &[u8], expected: &str, challenge: &str, rp_id: &str, origin: Option<&str>) -> Res<()> {
    let value: Value = serde_json::from_slice(raw).map_err(|_| bad("invalid_client_data"))?;
    if value["type"].as_str() != Some(expected) {
        return Err(bad("invalid_client_data"));
    }
    if value["challenge"].as_str() != Some(challenge) {
        return Err(bad("invalid_challenge"));
    }
    let seen = value["origin"].as_str().ok_or_else(|| bad("invalid_client_data"))?;
    let allowed = match origin {
        Some(origin) => seen.trim_end_matches('/').eq_ignore_ascii_case(origin.trim_end_matches('/')),
        None => host_of(seen).is_some_and(|host| host.eq_ignore_ascii_case(rp_id)),
    };
    if !allowed {
        return Err(bad("invalid_origin"));
    }
    Ok(())
}

fn host_of(origin: &str) -> Option<&str> {
    let rest = origin.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    Some(host.split(':').next().unwrap_or(host))
}

// ------------------------------------------------------------------ settings

struct Config {
    rp_id: String,
    rp_name: String,
    origin: Option<String>,
}

async fn config(app: &App) -> Res<Config> {
    let rp_id = crate::account::setting(app, "passkey_rp_id").await.ok_or_else(|| bad("passkey_unavailable"))?;
    Ok(Config {
        rp_id,
        rp_name: crate::account::setting(app, "passkey_rp_name").await.unwrap_or_else(|| "FastTier".into()),
        origin: crate::account::setting(app, "passkey_origin").await,
    })
}

async fn new_challenge(app: &App, user_id: Option<&str>, kind: &str) -> Res<(String, String)> {
    run(&app.pool, "DELETE FROM passkey_challenges WHERE expires_at < ?", p![now()]).await?;
    let id = uuid();
    let challenge = random_token(32);
    run(
        &app.pool,
        "INSERT INTO passkey_challenges (id, user_id, kind, challenge, expires_at, created_at) VALUES (?,?,?,?,?,?)",
        p![&id, user_id, kind, &challenge, now() + CHALLENGE_TTL, now()],
    )
    .await?;
    Ok((id, challenge))
}

/// Challenges are single use: taken even when they turn out to be expired.
async fn take_challenge(app: &App, id: &str, kind: &str) -> Res<(Option<String>, String)> {
    let row = first(&app.pool, "SELECT * FROM passkey_challenges WHERE id = ? AND kind = ?", p![id, kind]).await?;
    run(&app.pool, "DELETE FROM passkey_challenges WHERE id = ?", p![id]).await?;
    match row {
        Some(row) if i(&row, "expires_at") >= now() => Ok((os(&row, "user_id"), s(&row, "challenge").to_string())),
        _ => Err(bad("invalid_challenge")),
    }
}

fn view(row: &Value) -> Value {
    json!({
        "id": row["id"], "name": row["name"], "aaguid": row["aaguid"],
        "transports": json_col(row, "transports"), "sign_count": i(row, "sign_count"),
        "created_at": row["created_at"], "last_used_at": row["last_used_at"],
    })
}

// ------------------------------------------------------------------ handlers

pub async fn meta(State(app): State<App>) -> Out {
    let rp_id = crate::account::setting(&app, "passkey_rp_id").await.unwrap_or_default();
    let rp_name = crate::account::setting(&app, "passkey_rp_name").await.unwrap_or_else(|| "FastTier".into());
    ok(json!({ "enabled": !rp_id.is_empty(), "rp_id": rp_id, "rp_name": rp_name }))
}

pub async fn register_options(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let Config { rp_id, rp_name, .. } = config(&app).await?;
    let user_id = s(&user, "id").to_string();
    let (challenge_id, challenge) = new_challenge(&app, Some(&user_id), "register").await?;
    let rows = all(&app.pool, "SELECT credential_id, transports FROM passkeys WHERE user_id = ?", p![&user_id]).await?;
    let exclude: Vec<Value> = rows
        .iter()
        .map(|row| json!({ "id": row["credential_id"], "transports": json_col(row, "transports") }))
        .collect();
    let account = user["email"].as_str().or(user["username"].as_str()).unwrap_or("account");
    ok(json!({
        "challenge_id": challenge_id,
        "challenge": challenge,
        "rp": { "id": rp_id, "name": rp_name },
        "user": { "id": b64(user_id.as_bytes()), "name": account, "display_name": s(&user, "display_name") },
        "exclude": exclude,
    }))
}

pub async fn register(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let user_id = s(&user, "id").to_string();
    let Config { rp_id, origin, .. } = config(&app).await?;
    let b = body(&bytes);
    let challenge_id = str_req(&b, "challenge_id", 64)?;
    let (owner, challenge) = take_challenge(&app, &challenge_id, "register").await?;
    if owner.as_deref() != Some(user_id.as_str()) {
        return Err(bad("invalid_challenge"));
    }
    let client = unb64(&str_req(&b, "client_data_json", 8192)?)?;
    let attestation = unb64(&str_req(&b, "attestation_object", 8192)?)?;
    client_data(&client, "webauthn.create", &challenge, &rp_id, origin.as_deref())?;

    let Some((Cbor::Map(entries), _)) = cbor_at(&attestation, 0) else {
        return Err(bad("invalid_attestation"));
    };
    match map_text(&entries, "fmt") {
        Some(Cbor::Text(fmt)) if fmt == "none" => {}
        _ => return Err(bad("invalid_attestation").msg("only the none attestation is accepted")),
    }
    match map_text(&entries, "attStmt") {
        Some(Cbor::Map(statement)) if statement.is_empty() => {}
        _ => return Err(bad("invalid_attestation")),
    }
    let raw = bytes_of(map_text(&entries, "authData")).ok_or_else(|| bad("invalid_attestation"))?;
    let parsed = auth_data(raw, &rp_id)?;
    if parsed.flags & 0x01 == 0 || parsed.flags & 0x04 == 0 {
        return Err(bad("invalid_attestation").msg("user presence and verification are required"));
    }
    let credential = parsed.credential.clone().ok_or_else(|| bad("invalid_attestation"))?;
    let key = public_key(parsed.cose.as_deref().ok_or_else(|| bad("invalid_attestation"))?)?;
    let credential_id = b64(&credential);
    if exists(&app.pool, "SELECT 1 FROM passkeys WHERE credential_id = ?", p![&credential_id]).await? {
        return Err(conflict("credential_taken"));
    }
    let total = i(&first(&app.pool, "SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", p![&user_id]).await?.unwrap(), "n");
    if total >= MAX_PASSKEYS {
        return Err(bad("too_many_passkeys"));
    }
    let transports = match &b["transports"] {
        Value::Array(items) => json!(items.iter().filter_map(Value::as_str).take(8).collect::<Vec<_>>()),
        _ => json!(["internal"]),
    };
    let id = uuid();
    run(
        &app.pool,
        "INSERT INTO passkeys (id, user_id, credential_id, public_key, sign_count, aaguid, transports, name, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        p![
            &id,
            &user_id,
            &credential_id,
            b64(&key),
            parsed.count as i64,
            raw.get(37..53).map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap_or_default(),
            transports.to_string(),
            str_opt(&b, "name", 120)?.unwrap_or_else(|| "Passkey".into()),
            now()
        ],
    )
    .await?;
    audit(&app, None, Some(&user_id), "user.passkey_add", "passkey", &id, json!({})).await?;
    let row = first(&app.pool, "SELECT * FROM passkeys WHERE id = ?", p![&id]).await?.unwrap();
    created(json!({ "passkey": view(&row) }))
}

pub async fn authenticate_options(State(app): State<App>, bytes: Bytes) -> Out {
    let b = body(&bytes);
    let Config { rp_id, .. } = config(&app).await?;
    let identifier = str_opt(&b, "identifier", 256)?.map(|value| value.to_lowercase());
    let user = match &identifier {
        Some(identifier) => {
            first(
                &app.pool,
                "SELECT * FROM users WHERE (email = ? OR username = ?) AND status = 'active'",
                p![identifier, identifier],
            )
            .await?
        }
        None => None,
    };
    let owner = user.as_ref().map(|user| s(user, "id").to_string());
    let (challenge_id, challenge) = new_challenge(&app, owner.as_deref(), "authenticate").await?;
    let allow = match &owner {
        Some(owner) => {
            // An unknown account still receives an empty list, so the endpoint
            // cannot be used to probe which addresses are registered.
            all(&app.pool, "SELECT credential_id, transports FROM passkeys WHERE user_id = ?", p![owner])
                .await?
                .iter()
                .map(|row| json!({ "id": row["credential_id"], "transports": json_col(row, "transports") }))
                .collect()
        }
        None => Vec::new(),
    };
    ok(json!({ "challenge_id": challenge_id, "challenge": challenge, "rp_id": rp_id, "allow": allow }))
}

pub async fn authenticate(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Out {
    let Config { rp_id, origin, .. } = config(&app).await?;
    let b = body(&bytes);
    let challenge_id = str_req(&b, "challenge_id", 64)?;
    let (_, challenge) = take_challenge(&app, &challenge_id, "authenticate").await?;
    let client = unb64(&str_req(&b, "client_data_json", 8192)?)?;
    let raw = unb64(&str_req(&b, "authenticator_data", 8192)?)?;
    let signature = unb64(&str_req(&b, "signature", 2048)?)?;
    let credential_id = b64(&unb64(&str_req(&b, "id", 512)?)?);
    client_data(&client, "webauthn.get", &challenge, &rp_id, origin.as_deref())?;

    let passkey = first(&app.pool, "SELECT * FROM passkeys WHERE credential_id = ?", p![&credential_id])
        .await?
        .ok_or_else(|| unauthorized("invalid_assertion"))?;
    let parsed = auth_data(&raw, &rp_id).map_err(|_| unauthorized("invalid_assertion"))?;
    if parsed.flags & 0x01 == 0 || parsed.flags & 0x04 == 0 {
        return Err(unauthorized("invalid_assertion").msg("user presence and verification are required"));
    }
    let stored = unb64(s(&passkey, "public_key"))?;
    if stored.len() != 64 {
        return Err(unauthorized("invalid_assertion"));
    }
    // WebAuthn stores the raw x||y pair; ring wants an uncompressed SEC1 point.
    let mut uncompressed = Vec::with_capacity(65);
    uncompressed.push(4);
    uncompressed.extend_from_slice(&stored);
    let mut message = raw.clone();
    message.extend_from_slice(&Sha256::digest(&client));
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &uncompressed);
    if key.verify(&message, &signature).is_err() {
        return Err(unauthorized("invalid_assertion"));
    }
    let previous = i(&passkey, "sign_count");
    if previous != 0 && (parsed.count as i64) <= previous {
        return Err(unauthorized("invalid_assertion").msg("the credential counter did not advance"));
    }
    let Some(user) = first(&app.pool, "SELECT * FROM users WHERE id = ? AND status = 'active'", p![s(&passkey, "user_id")]).await? else {
        return Err(unauthorized("invalid_assertion"));
    };
    run(
        &app.pool,
        "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
        p![parsed.count as i64, now(), s(&passkey, "id")],
    )
    .await?;
    let user_id = s(&user, "id").to_string();
    let token = crate::auth_orgs::create_session(&app, &user_id, &headers).await?;
    audit(&app, None, Some(&user_id), "auth.passkey_login", "passkey", s(&passkey, "id"), json!({})).await?;
    ok(json!({ "token": token, "user": public_user(&user) }))
}

pub async fn list(State(app): State<App>, headers: HeaderMap) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?;
    let rows = all(
        &app.pool,
        "SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at, rowid",
        p![s(user, "id")],
    )
    .await?;
    ok(json!({ "passkeys": rows.iter().map(view).collect::<Vec<Value>>() }))
}

pub async fn remove(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Out {
    let c = ctx(&app, &headers).await?;
    let user = c.user()?.clone();
    let changed = run(&app.pool, "DELETE FROM passkeys WHERE id = ? AND user_id = ?", p![&id, s(&user, "id")]).await?;
    if changed == 0 {
        return Err(not_found("passkey_not_found"));
    }
    audit(&app, None, Some(s(&user, "id")), "user.passkey_remove", "passkey", &id, json!({})).await?;
    ok(json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A P-256 assertion produced by Node/OpenSSL: WebAuthn keeps the public key
    /// as x||y, while ring's verifier wants the uncompressed SEC1 point.
    #[test]
    fn ring_verifies_a_node_der_signature() {
        let key = unb64("sAbKokIJ_ELV_EmgdiG6QbdxPbQkjt9LsKgeA67nVtrNfvhnYMPlxD3V9H0xQVxybfbHa9vdFzJKnBCcLnDXhg").unwrap();
        let message = unb64("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEFAAAAAQtWg-9C03aNwvRK0QpjGD2YR34PAyJlxMQUA-UbmJDX").unwrap();
        let signature = unb64("MEUCIQCnNzQxks4dFzxPwRvc_Eo-VtFWxSJTAeNzOrIvxpCOvAIgHzWd2pCbz63YC89z6e6To2RUfPrl5qTDbCao51wnurg").unwrap();
        let mut uncompressed = vec![4u8];
        uncompressed.extend_from_slice(&key);
        let verifier = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &uncompressed);
        assert!(verifier.verify(&message, &signature).is_ok());
    }
}
