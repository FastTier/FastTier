//! Built-in plugin configs, the records a shared printer publishes, and the
//! links that open a remote desktop.
//!
//! Every backend validates plugin configs through [`config`], so a console
//! request is accepted or refused identically, and builds derived fields
//! through [`dns_sd`] and [`desktop`], so both console views show the same
//! strings.

use serde::Deserialize;
use serde_json::{Value, json};

/// `{ "kind", "name", "config" }` as the console submits it.
#[derive(Deserialize)]
pub struct ConfigRequest {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub config: Value,
}

pub const KINDS: &[&str] = &["wol", "printer", "desktop", "usb"];

/// The action a plugin runs when the console does not name one.
pub fn default_action(kind: &str) -> Option<&'static str> {
    match kind {
        "wol" => Some("wake"),
        "printer" | "desktop" => Some("check"),
        "usb" => Some("share"),
        _ => None,
    }
}

pub fn action_allowed(kind: &str, action: &str) -> bool {
    default_action(kind).is_some_and(|default| default == action)
}

/// Returns the normalised config, or `code` / `code: message`.
pub fn config(r: &ConfigRequest) -> Result<Value, String> {
    match r.kind.as_str() {
        "wol" => wol(&r.config),
        "printer" => printer(&r.name, &r.config),
        "desktop" => desktop_config(&r.name, &r.config),
        "usb" => usb(&r.config),
        _ => Err("invalid_kind".into()),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn port(value: &Value, default: i64) -> Result<i64, String> {
    match value.get("port") {
        None | Some(Value::Null) => Ok(default),
        Some(raw) => raw
            .as_i64()
            .filter(|port| (1..=65535).contains(port))
            .ok_or_else(|| "invalid_request: port".into()),
    }
}

fn wol(config: &Value) -> Result<Value, String> {
    let raw = text(config, "mac").ok_or("invalid_mac")?;
    if raw.len() > 64 {
        return Err("invalid_mac".into());
    }
    let digits: String = raw.chars().filter(|ch| !matches!(ch, ':' | '-' | '.')).collect();
    if digits.len() != 12 || !digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("invalid_mac".into());
    }
    let broadcast = text(config, "broadcast").unwrap_or("255.255.255.255");
    if broadcast.len() > 64 || broadcast.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("invalid_request: broadcast must be an IPv4 address".into());
    }
    Ok(json!({
        "mac": digits.to_ascii_lowercase(),
        "broadcast": broadcast,
        "port": port(config, 9)?,
    }))
}

fn host(config: &Value) -> Result<String, String> {
    let host = text(config, "host").map(str::trim).unwrap_or_default();
    if host.is_empty()
        || host.len() > 120
        || !host.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '_'))
    {
        return Err("invalid_host".into());
    }
    Ok(host.to_string())
}

fn display_name(name: &str, config: &Value) -> Result<String, String> {
    let display = match text(config, "display_name").map(str::trim) {
        None | Some("") => truncate(name.trim(), 63),
        Some(value) => {
            if value.chars().count() > 63 || value.chars().any(char::is_control) {
                return Err("invalid_display_name".into());
            }
            value.to_string()
        }
    };
    if display.is_empty() {
        return Err("invalid_display_name".into());
    }
    Ok(display)
}

fn printer(name: &str, config: &Value) -> Result<Value, String> {
    let host = host(config)?;
    let protocol = text(config, "protocol").unwrap_or("raw");
    let default_port = match protocol {
        "raw" => 9100,
        "ipp" => 631,
        _ => return Err("invalid_protocol".into()),
    };
    Ok(json!({
        "host": host,
        "protocol": protocol,
        "port": port(config, default_port)?,
        "display_name": display_name(name, config)?,
    }))
}

fn desktop_config(name: &str, config: &Value) -> Result<Value, String> {
    let host = host(config)?;
    let protocol = text(config, "protocol").unwrap_or("rdp");
    let default_port = match protocol {
        "rdp" => 3389,
        "vnc" => 5900,
        _ => return Err("invalid_protocol".into()),
    };
    Ok(json!({
        "host": host,
        "protocol": protocol,
        "port": port(config, default_port)?,
        "display_name": display_name(name, config)?,
    }))
}

/// `{ "busid", "host" }`: export the device on this node, or attach one from
/// another machine over USB/IP.
fn usb(config: &Value) -> Result<Value, String> {
    let busid = text(config, "busid").map(str::trim).unwrap_or_default();
    let shaped = !busid.is_empty()
        && busid.len() <= 32
        && busid.contains('-')
        && busid.chars().all(|ch| ch.is_ascii_digit() || matches!(ch, '-' | '.'));
    if !shaped {
        return Err("invalid_busid".into());
    }
    let host = match text(config, "host").map(str::trim) {
        None | Some("") => String::new(),
        Some(_) => host(config)?,
    };
    Ok(json!({ "busid": busid, "host": host }))
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// `{ "name", "protocol", "host", "port" }` for a printer.
#[derive(Deserialize)]
pub struct DnsSdRequest {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
}

/// The records that publish the printer on the node's LAN group.
pub fn dns_sd(r: &DnsSdRequest) -> Result<Value, String> {
    let service = match r.protocol.as_str() {
        "raw" => "_pdl-datastream._tcp",
        "ipp" => "_ipp._tcp",
        _ => return Err("invalid_protocol".into()),
    };
    let instance = escape(&r.name);
    let host = r.host.trim_end_matches('.');
    if host.is_empty() {
        return Err("invalid_host".into());
    }
    let target = if host.parse::<std::net::IpAddr>().is_ok() { host.to_string() } else { format!("{host}.local.") };
    Ok(json!({
        "service": service,
        "instance": instance,
        "ptr": format!("{service}.local."),
        "fqdn": format!("{instance}.{service}.local."),
        "srv": { "target": target, "port": r.port },
        "txt": ["txtvers=1", format!("ty={}", r.name)],
    }))
}

/// `{ "protocol", "host", "port" }` for a remote desktop.
#[derive(Deserialize)]
pub struct DesktopRequest {
    pub protocol: String,
    pub host: String,
    pub port: u16,
}

/// The address and the handler URI that opens the desktop.
pub fn desktop(r: &DesktopRequest) -> Result<Value, String> {
    let scheme = match r.protocol.as_str() {
        "rdp" => "rdp",
        "vnc" => "vnc",
        _ => return Err("invalid_protocol".into()),
    };
    let host = r.host.trim();
    if host.is_empty() || host.len() > 120 {
        return Err("invalid_host".into());
    }
    let address = if host.contains(':') { format!("[{host}]:{}", r.port) } else { format!("{host}:{}", r.port) };
    Ok(json!({ "protocol": scheme, "address": address, "uri": format!("{scheme}://{address}") }))
}

/// Escapes a DNS-SD instance label: `\` and `.` are the only special bytes.
fn escape(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for ch in label.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '.' => out.push_str("\\."),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(kind: &str, name: &str, value: Value) -> Result<Value, String> {
        config(&ConfigRequest { kind: kind.into(), name: name.into(), config: value })
    }

    #[test]
    fn wol_normalises_the_mac_and_defaults() {
        let out = cfg("wol", "desk", json!({ "mac": "AA-BB-CC-DD-EE-01" })).unwrap();
        assert_eq!(out, json!({ "mac": "aabbccddee01", "broadcast": "255.255.255.255", "port": 9 }));
        assert!(cfg("wol", "desk", json!({ "mac": "zz" })).is_err());
        assert!(cfg("wol", "desk", json!({ "mac": "aabbccddee01", "port": 9100.5 })).is_err());
        assert!(cfg("camera", "x", json!({})).unwrap_err().starts_with("invalid_kind"));
    }

    #[test]
    fn printer_defaults_the_port_by_protocol() {
        let raw = cfg("printer", "Office Printer", json!({ "host": "192.168.1.20" })).unwrap();
        assert_eq!(raw, json!({ "host": "192.168.1.20", "protocol": "raw", "port": 9100, "display_name": "Office Printer" }));
        let ipp = cfg("printer", "Office Printer", json!({ "host": "printer.lan", "protocol": "ipp" })).unwrap();
        assert_eq!(ipp["port"], 631);
        assert!(cfg("printer", "x", json!({ "host": "" })).unwrap_err().starts_with("invalid_host"));
        assert!(cfg("printer", "x", json!({ "host": "a b" })).unwrap_err().starts_with("invalid_host"));
        assert!(cfg("printer", "x", json!({ "host": "h", "protocol": "lpd" })).unwrap_err().starts_with("invalid_protocol"));
    }

    #[test]
    fn printer_dnssd_names_follow_rfc_6763() {
        let record = dns_sd(&DnsSdRequest {
            name: "Office. Printer".into(),
            protocol: "ipp".into(),
            host: "printer.lan".into(),
            port: 631,
        })
        .unwrap();
        assert_eq!(record["service"], "_ipp._tcp");
        assert_eq!(record["instance"], "Office\\. Printer");
        assert_eq!(record["ptr"], "_ipp._tcp.local.");
        assert_eq!(record["fqdn"], "Office\\. Printer._ipp._tcp.local.");
        assert_eq!(record["srv"], json!({ "target": "printer.lan.local.", "port": 631 }));
        assert_eq!(record["txt"], json!(["txtvers=1", "ty=Office. Printer"]));

        let ip = dns_sd(&DnsSdRequest { name: "hp".into(), protocol: "raw".into(), host: "192.168.1.20".into(), port: 9100 }).unwrap();
        assert_eq!(ip["srv"]["target"], "192.168.1.20");
        assert_eq!(ip["service"], "_pdl-datastream._tcp");
    }

    #[test]
    fn desktop_defaults_the_port_by_protocol() {
        let rdp = cfg("desktop", "Workshop PC", json!({ "host": "192.168.1.30" })).unwrap();
        assert_eq!(rdp, json!({ "host": "192.168.1.30", "protocol": "rdp", "port": 3389, "display_name": "Workshop PC" }));
        let vnc = cfg("desktop", "Workshop PC", json!({ "host": "pc.lan", "protocol": "vnc", "port": 5901 })).unwrap();
        assert_eq!(vnc["port"], 5901);
        assert!(cfg("desktop", "x", json!({ "host": "pc.lan", "protocol": "ssh" })).unwrap_err().starts_with("invalid_protocol"));
    }

    #[test]
    fn desktop_links_use_the_registered_scheme() {
        let rdp = desktop(&DesktopRequest { protocol: "rdp".into(), host: "pc.lan".into(), port: 3389 }).unwrap();
        assert_eq!(rdp, json!({ "protocol": "rdp", "address": "pc.lan:3389", "uri": "rdp://pc.lan:3389" }));
        let vnc = desktop(&DesktopRequest { protocol: "vnc".into(), host: "::1".into(), port: 5900 }).unwrap();
        assert_eq!(vnc["uri"], "vnc://[::1]:5900");
        assert!(desktop(&DesktopRequest { protocol: "ssh".into(), host: "pc.lan".into(), port: 22 }).is_err());
    }

    #[test]
    fn usb_config_exports_or_attaches() {
        let local = cfg("usb", "stick", json!({ "busid": "1-1.2" })).unwrap();
        assert_eq!(local, json!({ "busid": "1-1.2", "host": "" }));
        let remote = cfg("usb", "stick", json!({ "busid": "2-1", "host": "node-b.lan" })).unwrap();
        assert_eq!(remote, json!({ "busid": "2-1", "host": "node-b.lan" }));
        assert!(cfg("usb", "stick", json!({ "busid": "1" })).unwrap_err().starts_with("invalid_busid"));
        assert!(cfg("usb", "stick", json!({ "busid": "1-1", "host": "a b" })).unwrap_err().starts_with("invalid_host"));
    }

    #[test]
    fn actions_match_their_kind() {
        assert!(action_allowed("wol", "wake"));
        assert!(action_allowed("printer", "check"));
        assert!(action_allowed("desktop", "check"));
        assert!(action_allowed("usb", "share"));
        assert!(!action_allowed("printer", "wake"));
        assert!(!action_allowed("wol", "check"));
    }
}
