//! Time-based one-time passwords (RFC 6238) over a base32 secret.
//!
//! Shared by both backends so a code issued for one is valid for the other;
//! the RFC test vectors pin the implementation down.

use serde::Deserialize;

#[derive(Deserialize)]
pub struct CodeRequest {
    pub secret: String,
    pub at: i64,
}

/// A secret from a random seed, given as hex; the entropy stays in the caller.
#[derive(Deserialize)]
pub struct SecretRequest {
    pub seed_hex: String,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub secret: String,
    pub code: String,
    pub at: i64,
}

const DIGITS: u32 = 6;
const PERIOD: i64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for block in message.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(message);
    let mut outer = Vec::with_capacity(84);
    outer.extend(block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&sha1(&inner));
    sha1(&outer)
}

/// Decodes RFC 4648 base32 without padding, case-insensitively.
pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut bits = 0u32;
    let mut value = 0u32;
    let mut out = Vec::new();
    for character in text.chars().filter(|c| *c != '=' && !c.is_whitespace()) {
        let digit = match character.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(format!("{character} is not a base32 character")),
        };
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    Ok(out)
}

/// The secret derived from a hex seed, in the form authenticator apps expect.
pub fn secret_from_seed(request: &SecretRequest) -> Result<String, String> {
    let digits = request.seed_hex.trim();
    if digits.len() % 2 != 0 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("the seed must be an even number of hex digits".into());
    }
    let bytes: Vec<u8> = (0..digits.len() / 2)
        .map(|i| u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    Ok(base32_encode(&bytes))
}

/// Encodes bytes as unpadded base32, the form authenticator apps expect.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut value = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        value = (value << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((value >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((value << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// The code for the step containing `at` (Unix seconds).
pub fn code(secret: &str, at: i64) -> Result<String, String> {
    let key = base32_decode(secret)?;
    if key.is_empty() {
        return Err("the secret is empty".into());
    }
    let step = (at / PERIOD) as u64;
    let digest = hmac_sha1(&key, &step.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let binary = u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    Ok(format!("{:0width$}", binary % 10u32.pow(DIGITS), width = DIGITS as usize))
}

/// Accepts the code for the current step or one step either side.
pub fn verify(secret: &str, candidate: &str, at: i64) -> bool {
    let candidate = candidate.trim().replace(' ', "");
    if candidate.len() != DIGITS as usize || !candidate.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    [-1, 0, 1].iter().any(|offset| code(secret, at + offset * PERIOD).is_ok_and(|expected| expected == candidate))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 uses the ASCII secret "12345678901234567890"; its base32 form is
    // "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn sha1_matches_known_digests() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn base32_round_trips() {
        assert_eq!(base32_encode(b"12345678901234567890"), SECRET);
        assert_eq!(base32_decode(SECRET).unwrap(), b"12345678901234567890".to_vec());
        assert!(base32_decode("not base32!").is_err());
    }

    #[test]
    fn rfc_codes_match() {
        // The RFC lists eight digits; the last six are the six-digit code.
        for (at, expected) in [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037")] {
            assert_eq!(code(SECRET, at).unwrap(), expected, "at {at}");
        }
    }

    #[test]
    fn verification_allows_one_step_either_side() {
        let now = 1_700_000_000;
        let current = code(SECRET, now).unwrap();
        assert!(verify(SECRET, &current, now));
        assert!(verify(SECRET, &code(SECRET, now - 30).unwrap(), now));
        assert!(verify(SECRET, &code(SECRET, now + 30).unwrap(), now));
        assert!(!verify(SECRET, &code(SECRET, now - 60).unwrap(), now));
        assert!(!verify(SECRET, "12345", now));
        assert!(!verify(SECRET, "abcdef", now));
        assert!(!verify("not base32!", &current, now));
    }
}
