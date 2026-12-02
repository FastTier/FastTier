//! WireGuard keys and client configuration for terminals.
//!
//! Everything here is a pure function of its input so that both backends
//! render byte-identical configs; randomness is supplied by the caller as a seed.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Deserialize)]
pub struct KeypairRequest {
    /// 32 random bytes, base64. They are clamped as WireGuard requires.
    pub seed: String,
}

#[derive(Serialize)]
pub struct Keypair {
    pub private_key: String,
    pub public_key: String,
}

fn key_bytes(text: &str, what: &str) -> Result<[u8; 32], String> {
    let raw = STANDARD.decode(text.trim()).map_err(|_| format!("{what} is not valid base64"))?;
    raw.try_into().map_err(|_| format!("{what} must be 32 bytes"))
}

/// Derives the public key for a (possibly unclamped) private key.
pub fn public_of(private_key: &str) -> Result<String, String> {
    let secret = StaticSecret::from(key_bytes(private_key, "private key")?);
    Ok(STANDARD.encode(PublicKey::from(&secret).as_bytes()))
}

pub fn keypair(request: &KeypairRequest) -> Result<Keypair, String> {
    let mut bytes = key_bytes(&request.seed, "seed")?;
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    let secret = StaticSecret::from(bytes);
    Ok(Keypair { private_key: STANDARD.encode(bytes), public_key: STANDARD.encode(PublicKey::from(&secret).as_bytes()) })
}

#[derive(Deserialize)]
pub struct PeerRequest {
    pub public_key: String,
    /// A node's advertised address, e.g. `udp://203.0.113.7:11010`, `[2001:db8::1]:11010` or a bare host.
    #[serde(default)]
    pub endpoint_addr: Option<String>,
    pub port: u16,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub keepalive: Option<u16>,
}

#[derive(Deserialize)]
pub struct ConfigRequest {
    pub private_key: String,
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    pub peer: PeerRequest,
}

fn is_address_like(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
}

/// Extracts the host from an advertised address and joins it with the WireGuard port.
fn endpoint(addr: &str, port: u16) -> Result<String, String> {
    let rest = addr.split_once("://").map_or(addr, |(_, rest)| rest);
    let rest = rest.split(['/', '?']).next().unwrap_or("");
    let host = if let Some(inner) = rest.strip_prefix('[') {
        inner.split(']').next().unwrap_or("").to_string()
    } else if rest.matches(':').count() == 1 {
        rest.split(':').next().unwrap_or("").to_string()
    } else {
        rest.to_string()
    };
    let hostname_ok = !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !hostname_ok {
        return Err(format!("endpoint host is not valid: {addr}"));
    }
    Ok(if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") })
}

pub fn config(request: &ConfigRequest) -> Result<String, String> {
    let private = key_bytes(&request.private_key, "private key")?;
    key_bytes(&request.peer.public_key, "peer public key")?;
    if request.addresses.is_empty() {
        return Err("at least one address is required".into());
    }
    if request.peer.allowed_ips.is_empty() {
        return Err("at least one allowed ip is required".into());
    }
    for value in request.addresses.iter().chain(&request.dns).chain(&request.peer.allowed_ips) {
        if !is_address_like(value) {
            return Err(format!("not an address: {value}"));
        }
    }
    let mut out = format!("[Interface]\nPrivateKey = {}\nAddress = {}\n", STANDARD.encode(private), request.addresses.join(", "));
    if !request.dns.is_empty() {
        out.push_str(&format!("DNS = {}\n", request.dns.join(", ")));
    }
    if let Some(mtu) = request.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    out.push_str(&format!("\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n", request.peer.public_key.trim(), request.peer.allowed_ips.join(", ")));
    if let Some(addr) = &request.peer.endpoint_addr {
        out.push_str(&format!("Endpoint = {}\n", endpoint(addr, request.peer.port)?));
    }
    if let Some(seconds) = request.peer.keepalive {
        out.push_str(&format!("PersistentKeepalive = {seconds}\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_alice_public_key() {
        // RFC 7748 section 6.1: Alice's private key and the public key derived from it.
        let private = STANDARD.encode(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        let public = STANDARD.encode(hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(public_of(&private).unwrap(), public);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn keypair_clamps_the_seed() {
        let pair = keypair(&KeypairRequest { seed: STANDARD.encode([0xffu8; 32]) }).unwrap();
        let private = STANDARD.decode(&pair.private_key).unwrap();
        assert_eq!((private[0] & 7, private[31] & 0x80, private[31] & 0x40), (0, 0, 0x40));
        assert_eq!(public_of(&pair.private_key).unwrap(), pair.public_key);
    }

    #[test]
    fn endpoint_forms() {
        assert_eq!(endpoint("udp://203.0.113.7:11010", 51820).unwrap(), "203.0.113.7:51820");
        assert_eq!(endpoint("[2001:db8::1]:11010", 51820).unwrap(), "[2001:db8::1]:51820");
        assert_eq!(endpoint("2001:db8::1", 51820).unwrap(), "[2001:db8::1]:51820");
        assert_eq!(endpoint("vpn.example.com", 51820).unwrap(), "vpn.example.com:51820");
        assert!(endpoint("evil\nhost", 1).is_err());
        assert!(endpoint("tcp://", 1).is_err());
    }

    #[test]
    fn config_rejects_line_injection() {
        let key = STANDARD.encode([1u8; 32]);
        let mut request = ConfigRequest {
            private_key: key.clone(),
            addresses: vec!["10.0.0.2/32".into()],
            dns: vec![],
            mtu: None,
            peer: PeerRequest { public_key: key, endpoint_addr: None, port: 51820, allowed_ips: vec!["10.0.0.0/24".into()], keepalive: None },
        };
        assert!(config(&request).unwrap().contains("Address = 10.0.0.2/32\n"));
        request.addresses[0] = "10.0.0.2/32\nPostUp = id".into();
        assert!(config(&request).is_err());
    }
}
