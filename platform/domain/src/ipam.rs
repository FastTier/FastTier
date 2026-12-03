//! IPv4 address management for platform networks.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr4 {
    pub addr: u32,
    pub prefix: u8,
}

pub fn parse_ip(text: &str) -> Result<u32, String> {
    let parts: Vec<&str> = text.trim().split('.').collect();
    if parts.len() != 4 {
        return Err(format!("invalid IPv4 address: {text}"));
    }
    let mut value = 0u32;
    for part in parts {
        let octet: u8 = part
            .parse()
            .map_err(|_| format!("invalid IPv4 address: {text}"))?;
        value = (value << 8) | u32::from(octet);
    }
    Ok(value)
}

pub fn format_ip(value: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        value >> 24,
        (value >> 16) & 0xff,
        (value >> 8) & 0xff,
        value & 0xff
    )
}

impl Cidr4 {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (ip, prefix) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR: {text}"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("invalid CIDR prefix: {text}"))?;
        if prefix > 32 {
            return Err(format!("invalid CIDR prefix: {text}"));
        }
        Ok(Self {
            addr: parse_ip(ip)?,
            prefix,
        })
    }

    pub fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    pub fn network(&self) -> u32 {
        self.addr & self.mask()
    }

    pub fn broadcast(&self) -> u32 {
        self.network() | !self.mask()
    }

    pub fn contains(&self, ip: u32) -> bool {
        ip & self.mask() == self.network()
    }

    pub fn overlaps(&self, other: &Cidr4) -> bool {
        let shorter = self.prefix.min(other.prefix);
        let mask = if shorter == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(shorter))
        };
        self.addr & mask == other.addr & mask
    }

    /// First and last assignable host address.
    pub fn host_range(&self) -> (u32, u32) {
        if self.prefix >= 31 {
            (self.network(), self.broadcast())
        } else {
            (self.network() + 1, self.broadcast() - 1)
        }
    }

    pub fn to_text(&self) -> String {
        format!("{}/{}", format_ip(self.network()), self.prefix)
    }
}

#[derive(Debug, Deserialize)]
pub struct AllocateRequest {
    pub cidr: String,
    #[serde(default)]
    pub used: Vec<String>,
    /// Addresses never handed out automatically (gateway, infrastructure).
    #[serde(default)]
    pub reserved: Vec<String>,
    /// Skip this many host addresses at the start of the range.
    #[serde(default)]
    pub skip_first: u32,
    #[serde(default)]
    pub preferred: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Allocation {
    pub ip: String,
    pub cidr: String,
}

pub fn allocate(req: &AllocateRequest) -> Result<Allocation, String> {
    let cidr = Cidr4::parse(&req.cidr)?;
    let (first, last) = cidr.host_range();
    let mut taken = std::collections::HashSet::new();
    for text in req.used.iter().chain(req.reserved.iter()) {
        taken.insert(parse_ip(text)?);
    }
    let make = |ip: u32| Allocation {
        ip: format_ip(ip),
        cidr: format!("{}/{}", format_ip(ip), cidr.prefix),
    };
    if let Some(preferred) = &req.preferred {
        let ip = parse_ip(preferred)?;
        if !cidr.contains(ip) || ip < first || ip > last {
            return Err(format!("{preferred} is outside {}", cidr.to_text()));
        }
        if taken.contains(&ip) {
            return Err(format!("{preferred} is already in use"));
        }
        return Ok(make(ip));
    }
    let start = first.saturating_add(req.skip_first);
    let mut ip = start;
    while ip <= last && ip >= start {
        if !taken.contains(&ip) {
            return Ok(make(ip));
        }
        if ip == u32::MAX {
            break;
        }
        ip += 1;
    }
    Err(format!("no free address left in {}", cidr.to_text()))
}

#[derive(Debug, Deserialize)]
pub struct OverlapRequest {
    pub cidr: String,
    pub others: Vec<String>,
}

/// Returns every entry of `others` that overlaps `cidr`.
pub fn find_overlaps(req: &OverlapRequest) -> Result<Vec<String>, String> {
    let cidr = Cidr4::parse(&req.cidr)?;
    let mut hits = Vec::new();
    for other in &req.others {
        if cidr.overlaps(&Cidr4::parse(other)?) {
            hits.push(other.clone());
        }
    }
    Ok(hits)
}

#[derive(Debug, Deserialize)]
pub struct NormaliseRequest {
    pub cidr: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct NormalisedCidr {
    /// The range with host bits cleared, as the core would print it.
    pub cidr: String,
    pub prefix: u8,
    pub first: String,
    pub last: String,
}

/// Parses a CIDR and reports its canonical form, prefix length and bounds.
pub fn normalise(req: &NormaliseRequest) -> Result<NormalisedCidr, String> {
    let cidr = Cidr4::parse(&req.cidr)?;
    Ok(NormalisedCidr {
        cidr: cidr.to_text(),
        prefix: cidr.prefix,
        first: format_ip(cidr.network()),
        last: format_ip(cidr.broadcast()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(cidr: &str, used: &[&str]) -> AllocateRequest {
        AllocateRequest {
            cidr: cidr.into(),
            used: used.iter().map(|s| s.to_string()).collect(),
            reserved: vec![],
            skip_first: 0,
            preferred: None,
        }
    }

    #[test]
    fn allocates_lowest_free_host() {
        let got = allocate(&req("10.144.0.0/24", &["10.144.0.1", "10.144.0.2"])).unwrap();
        assert_eq!(got.ip, "10.144.0.3");
        assert_eq!(got.cidr, "10.144.0.3/24");
    }

    #[test]
    fn exhausted_range_errors() {
        let used = ["10.0.0.1", "10.0.0.2"];
        assert!(allocate(&req("10.0.0.0/30", &used)).is_err());
    }

    #[test]
    fn preferred_must_be_free_and_inside() {
        let mut r = req("10.0.0.0/24", &["10.0.0.9"]);
        r.preferred = Some("10.0.0.9".into());
        assert!(allocate(&r).is_err());
        r.preferred = Some("10.0.1.9".into());
        assert!(allocate(&r).is_err());
        r.preferred = Some("10.0.0.10".into());
        assert_eq!(allocate(&r).unwrap().ip, "10.0.0.10");
    }

    #[test]
    fn overlap_detection() {
        let a = Cidr4::parse("10.0.0.0/16").unwrap();
        assert!(a.overlaps(&Cidr4::parse("10.0.5.0/24").unwrap()));
        assert!(!a.overlaps(&Cidr4::parse("10.1.0.0/16").unwrap()));
        assert!(Cidr4::parse("0.0.0.0/0").unwrap().overlaps(&a));
    }

    #[test]
    fn normalise_clears_host_bits_and_reports_the_prefix() {
        let got = normalise(&NormaliseRequest { cidr: "192.168.5.77/24".into() }).unwrap();
        assert_eq!(got, NormalisedCidr { cidr: "192.168.5.0/24".into(), prefix: 24, first: "192.168.5.0".into(), last: "192.168.5.255".into() });
        assert_eq!(normalise(&NormaliseRequest { cidr: "10.0.0.0/33".into() }).unwrap_err(), "invalid CIDR prefix: 10.0.0.0/33");
        assert!(normalise(&NormaliseRequest { cidr: "10.0.0".into() }).is_err());
    }
}
