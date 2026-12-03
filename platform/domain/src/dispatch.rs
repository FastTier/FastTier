//! JSON entry point shared by native callers and the wasm ABI.

use serde::Serialize;
use serde_json::{Value, json};

fn run<I, O>(input: &str, f: impl FnOnce(I) -> Result<O, String>) -> Result<Value, String>
where
    I: serde::de::DeserializeOwned,
    O: Serialize,
{
    let parsed: I = serde_json::from_str(input).map_err(|e| format!("invalid input: {e}"))?;
    let output = f(parsed)?;
    serde_json::to_value(output).map_err(|e| e.to_string())
}

/// Runs `op` against a JSON `input`; the result is `{"ok": ...}` or
/// `{"error": "..."}`.
pub fn dispatch(op: &str, input: &str) -> String {
    let result = match op {
        "ipam.allocate" => run(input, |r| crate::ipam::allocate(&r)),
        "ipam.overlaps" => run(input, |r| crate::ipam::find_overlaps(&r)),
        "ipam.normalise" => run(input, |r| crate::ipam::normalise(&r)),
        "limits.period" => run(
            input,
            |r: PeriodRequest| Ok(crate::limits::period(&r.cycle, r.now, r.tz_offset_min)),
        ),
        "limits.evaluate" => run(input, |r| Ok(crate::limits::evaluate(&r))),
        "scheduler.pick" => run(input, |r| Ok(crate::scheduler::pick(&r))),
        "acl.evaluate" => run(input, |r| Ok(crate::acl::evaluate(&r))),
        "pricing.entitlements" => run(input, |r| Ok(crate::pricing::combine(&r))),
        "pricing.quote" => run(input, |r| Ok(crate::pricing::quote(&r))),
        "payments.epay_sign" => run(input, |r| Ok(serde_json::json!({ "sign": crate::payments::epay_sign(&r) }))),
        "payments.epay_verify" => run(input, |r| Ok(serde_json::json!({ "valid": crate::payments::epay_verify(&r) }))),
        "wg.keypair" => run(input, |r| crate::wg::keypair(&r)),
        "wg.public_key" => run(input, |r: PrivateKeyRequest| Ok(serde_json::json!({ "public_key": crate::wg::public_of(&r.private_key)? }))),
        "wg.config" => run(input, |r| Ok(serde_json::json!({ "config": crate::wg::config(&r)? }))),
        "jwt.keypair" => run(input, |r| crate::jwt::keypair(&r)),
        "jwt.sign" => run(input, |r| Ok(serde_json::json!({ "token": crate::jwt::sign(&r)? }))),
        "jwt.verify" => run(input, |r| crate::jwt::verify(&r)),
        "jwt.jwks" => run(input, |r| Ok(crate::jwt::jwks(&r))),
        "access.evaluate" => run(input, |r| Ok(crate::access::evaluate(&r))),
        "access.host" => run(input, |r| Ok(serde_json::json!({ "host": crate::access::normalize_host(&r)? }))),
        "totp.code" => run(input, |r: crate::totp::CodeRequest| {
            Ok(json!({ "code": crate::totp::code(&r.secret, r.at)? }))
        }),
        "plugins.config" => run(input, |r: crate::plugins::ConfigRequest| crate::plugins::config(&r)),
        "plugins.dns_sd" => run(input, |r: crate::plugins::DnsSdRequest| crate::plugins::dns_sd(&r)),
        "plugins.desktop" => run(input, |r: crate::plugins::DesktopRequest| crate::plugins::desktop(&r)),
        "totp.secret" => run(input, |r: crate::totp::SecretRequest| {
            Ok(json!({ "secret": crate::totp::secret_from_seed(&r)? }))
        }),
        "totp.verify" => run(input, |r: crate::totp::VerifyRequest| {
            Ok(json!({ "ok": crate::totp::verify(&r.secret, &r.code, r.at) }))
        }),
        other => Err(format!("unknown operation: {other}")),
    };
    match result {
        Ok(value) => json!({ "ok": value }).to_string(),
        Err(error) => json!({ "error": error }).to_string(),
    }
}

#[derive(serde::Deserialize)]
struct PrivateKeyRequest {
    private_key: String,
}

#[derive(serde::Deserialize)]
struct PeriodRequest {
    cycle: crate::limits::ResetCycle,
    now: i64,
    #[serde(default)]
    tz_offset_min: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every vector in `platform/spec/vectors` is also replayed by the Worker
    /// test suite against the wasm build, so both backends agree.
    #[test]
    fn shared_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors");
        let mut count = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            for case in cases {
                let op = case["op"].as_str().unwrap();
                let got: Value = serde_json::from_str(&dispatch(op, &case["input"].to_string())).unwrap();
                assert_eq!(got, case["expect"], "{}: {}", path.display(), case["name"]);
                count += 1;
            }
        }
        assert!(count > 0, "no vectors found");
    }
}
