//! EdDSA (Ed25519) JSON Web Tokens for the access gateway.
//!
//! The platform signs a short-lived token for a user and one gateway host;
//! the gateway verifies it offline against the platform's JWKS. Randomness
//! (the key seed) is supplied by the caller so both backends stay pure.

use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

#[derive(Deserialize)]
pub struct KeypairRequest {
    /// 32 random bytes, base64.
    pub seed: String,
}

#[derive(Serialize)]
pub struct Keypair {
    /// The seed, base64 (what `sign` takes as `private_key`).
    pub private_key: String,
    /// The public key, base64url without padding, as used in a JWK `x`.
    pub public_key: String,
    pub kid: String,
}

fn seed_of(text: &str) -> Result<[u8; 32], String> {
    let raw = STANDARD.decode(text.trim()).map_err(|_| "key is not valid base64".to_string())?;
    raw.try_into().map_err(|_| "key must be 32 bytes".to_string())
}

fn kid_of(public: &[u8]) -> String {
    public.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn keypair(request: &KeypairRequest) -> Result<Keypair, String> {
    let seed = seed_of(&request.seed)?;
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    Ok(Keypair { private_key: STANDARD.encode(seed), public_key: URL_SAFE_NO_PAD.encode(public), kid: kid_of(&public) })
}

#[derive(Deserialize)]
pub struct SignRequest {
    pub private_key: String,
    pub claims: Map<String, Value>,
}

pub fn sign(request: &SignRequest) -> Result<String, String> {
    let key = SigningKey::from_bytes(&seed_of(&request.private_key)?);
    let kid = kid_of(&key.verifying_key().to_bytes());
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(Value::Object(request.claims.clone()).to_string())
    );
    let signature = key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kid: String,
    /// base64url public key.
    pub x: String,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub token: String,
    pub keys: Vec<Jwk>,
    pub now: i64,
    /// When set, the token's `aud` must equal it.
    #[serde(default)]
    pub audience: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Verified {
    pub claims: Value,
}

pub fn verify(request: &VerifyRequest) -> Result<Verified, String> {
    let mut parts = request.token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err("malformed token".into());
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| "malformed token".to_string());
    let header_raw = header;
    let header: Value = serde_json::from_slice(&decode(header_raw)?).map_err(|_| "malformed token")?;
    if header["alg"] != "EdDSA" {
        return Err("unsupported algorithm".into());
    }
    let kid = header["kid"].as_str().unwrap_or_default();
    let jwk = request.keys.iter().find(|k| k.kid == kid).ok_or("unknown signing key")?;
    let public: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&jwk.x)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or("invalid public key")?;
    let verifying = VerifyingKey::from_bytes(&public).map_err(|_| "invalid public key")?;
    let signature: [u8; 64] = decode(signature)?.try_into().map_err(|_| "malformed token")?;
    verifying
        .verify(format!("{header_raw}.{payload}").as_bytes(), &Signature::from_bytes(&signature))
        .map_err(|_| "bad signature".to_string())?;
    let claims: Value = serde_json::from_slice(&decode(payload)?).map_err(|_| "malformed token")?;
    if claims["exp"].as_i64().is_none_or(|exp| exp <= request.now) {
        return Err("token expired".into());
    }
    if claims["nbf"].as_i64().is_some_and(|nbf| nbf > request.now) {
        return Err("token not yet valid".into());
    }
    if let Some(audience) = &request.audience {
        if claims["aud"].as_str() != Some(audience) {
            return Err("wrong audience".into());
        }
    }
    Ok(Verified { claims })
}

#[derive(Deserialize)]
pub struct JwksRequest {
    pub keys: Vec<Jwk>,
}

pub fn jwks(request: &JwksRequest) -> Value {
    json!({ "keys": request.keys.iter().map(|k| json!({ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": k.kid, "x": k.x })).collect::<Vec<_>>() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> Keypair {
        keypair(&KeypairRequest { seed: STANDARD.encode([7u8; 32]) }).unwrap()
    }

    fn claims(exp: i64, aud: &str) -> Map<String, Value> {
        json!({ "sub": "u1", "aud": aud, "exp": exp }).as_object().unwrap().clone()
    }

    #[test]
    fn signs_and_verifies() {
        let pair = pair();
        let token = sign(&SignRequest { private_key: pair.private_key.clone(), claims: claims(200, "app.example.com") }).unwrap();
        let keys = || vec![Jwk { kid: pair.kid.clone(), x: pair.public_key.clone() }];
        let ok = verify(&VerifyRequest { token: token.clone(), keys: keys(), now: 100, audience: Some("app.example.com".into()) }).unwrap();
        assert_eq!(ok.claims["sub"], "u1");
        assert_eq!(verify(&VerifyRequest { token: token.clone(), keys: keys(), now: 300, audience: None }).unwrap_err(), "token expired");
        assert_eq!(verify(&VerifyRequest { token: token.clone(), keys: keys(), now: 100, audience: Some("other".into()) }).unwrap_err(), "wrong audience");
        let mut tampered = token.clone();
        tampered.replace_range(token.len() - 3.., "AAA");
        assert!(verify(&VerifyRequest { token: tampered, keys: keys(), now: 100, audience: None }).is_err());
        assert_eq!(verify(&VerifyRequest { token, keys: vec![], now: 100, audience: None }).unwrap_err(), "unknown signing key");
    }

    #[test]
    fn jwks_lists_okp_keys() {
        let pair = pair();
        let doc = jwks(&JwksRequest { keys: vec![Jwk { kid: pair.kid.clone(), x: pair.public_key.clone() }] });
        assert_eq!(doc["keys"][0]["kty"], "OKP");
        assert_eq!(doc["keys"][0]["x"], pair.public_key);
    }
}
