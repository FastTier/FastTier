//! Payment gateway signatures.
//!
//! 易支付 (epay) signs a request or notification by sorting the parameters
//! by name, dropping `sign`, `sign_type` and empty values, joining the rest as
//! `name=value&...`, appending the merchant key and taking the MD5 digest.

use std::collections::BTreeMap;

use md5::{Digest, Md5};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct EpayRequest {
    pub params: BTreeMap<String, String>,
    pub key: String,
}

fn canonical(params: &BTreeMap<String, String>) -> String {
    params
        .iter()
        .filter(|(name, value)| !value.is_empty() && name.as_str() != "sign" && name.as_str() != "sign_type")
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn epay_sign(request: &EpayRequest) -> String {
    let digest = Md5::digest(format!("{}{}", canonical(&request.params), request.key).as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Checks the `sign` carried in `params` against a fresh signature, without
/// leaking where the first difference is.
pub fn epay_verify(request: &EpayRequest) -> bool {
    let given = request.params.get("sign").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let expected = epay_sign(request);
    given.len() == expected.len() && given.bytes().zip(expected.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(pairs: &[(&str, &str)], key: &str) -> EpayRequest {
        EpayRequest { params: pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), key: key.into() }
    }

    #[test]
    fn signs_sorted_non_empty_parameters_and_ignores_sign_fields() {
        let plain = request(&[("b", "2"), ("a", "1")], "k");
        let noisy = request(&[("sign", "ignored"), ("sign_type", "MD5"), ("a", "1"), ("empty", ""), ("b", "2")], "k");
        assert_eq!(epay_sign(&plain), epay_sign(&noisy));
        assert_eq!(epay_sign(&plain), "af97cb1e07cd9f9f1279e0bae215015d");
    }

    #[test]
    fn verifies_only_matching_signatures() {
        let mut good = request(&[("a", "1")], "k");
        let sign = epay_sign(&good);
        good.params.insert("sign".into(), sign.to_uppercase());
        assert!(epay_verify(&good));
        good.params.insert("a".into(), "2".into());
        assert!(!epay_verify(&good));
    }
}
