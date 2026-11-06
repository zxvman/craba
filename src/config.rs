use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{bail, Context, Result};

pub const RULE_PREF_BASE: u32 = 20000;
pub const RULE_PREF_END: u32 = 20999;
pub const DEFAULT_DIR: &str = "/etc/keel";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap {
    pub proto: u8,
    pub ext_port: u16,
    pub internal_ip: Ipv4Addr,
    pub internal_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FromRule {
    pub cidr: String,
    pub table: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnedRoute {
    pub cidr: String,
    pub via: Option<Ipv4Addr>,
    pub table: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceSpec {
    pub name: String,
    pub maps: Vec<PortMap>,
    pub rules: Vec<FromRule>,
    pub routes: Vec<OwnedRoute>,
}

pub fn load_dir(dir: &Path) -> Result<Vec<IfaceSpec>> {
    let entries = fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?;
    let mut specs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_str().context("interface file name is not utf-8")?;
        if name.starts_with('.') || name.contains('/') || name == ".." || name.len() > 15 {
            bail!("refuse interface file name {name}");
        }
        let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        specs.push(parse_spec(name, &text)?);
    }
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(specs)
}

pub fn parse_spec(name: &str, text: &str) -> Result<IfaceSpec> {
    let mut spec = IfaceSpec {
        name: name.to_string(),
        maps: Vec::new(),
        rules: Vec::new(),
        routes: Vec::new(),
    };
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        parse_line(&mut spec, line)
            .with_context(|| format!("{}:{}: {line}", spec.name, lineno + 1))?;
    }
    spec.rules.sort();
    spec.routes.sort();
    Ok(spec)
}

fn parse_line(spec: &mut IfaceSpec, line: &str) -> Result<()> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["map", proto, ext_port, ip, internal_port] => {
            let proto = match *proto {
                "tcp" => 6,
                "udp" => 17,
                other => bail!("map protocol {other} must be tcp or udp"),
            };
            let ext_port = parse_port(ext_port)?;
            let internal_port = parse_port(internal_port)?;
            let internal_ip: Ipv4Addr = ip.parse().context("internal address")?;
            if spec
                .maps
                .iter()
                .any(|m| m.proto == proto && m.ext_port == ext_port)
            {
                bail!("duplicate map {proto}/{ext_port}");
            }
            spec.maps.push(PortMap {
                proto,
                ext_port,
                internal_ip,
                internal_port,
            });
        }
        ["from", cidr, "table", table] => {
            let cidr = parse_cidr(cidr)?.to_string();
            let table = parse_table(table)?;
            spec.rules.push(FromRule { cidr, table });
        }
        ["route", cidr, "dev", "table", table] => {
            let cidr = parse_cidr(cidr)?.to_string();
            let table = parse_table(table)?;
            spec.routes.push(OwnedRoute {
                cidr,
                via: None,
                table,
            });
        }
        ["route", cidr, "via", gw, "table", table] => {
            let cidr = parse_cidr(cidr)?.to_string();
            let via: Ipv4Addr = gw.parse().context("nexthop")?;
            let table = parse_table(table)?;
            spec.routes.push(OwnedRoute {
                cidr,
                via: Some(via),
                table,
            });
        }
        _ => bail!("want `map`, `from`, or `route`"),
    }
    Ok(())
}

fn parse_port(text: &str) -> Result<u16> {
    let port: u16 = text.parse().context("port")?;
    if port == 0 {
        bail!("port must not be 0");
    }
    Ok(port)
}

fn parse_table(text: &str) -> Result<u32> {
    let table: u32 = text.parse().context("table id")?;
    if table == 0 || (253..=255).contains(&table) {
        bail!("table {table} is reserved");
    }
    Ok(table)
}

fn parse_cidr(text: &str) -> Result<String> {
    let (addr, prefix) = text.split_once('/').context("cidr needs /prefix")?;
    let addr: Ipv4Addr = addr.parse().context("cidr address")?;
    let prefix: u8 = prefix.parse().context("prefix length")?;
    if prefix > 32 {
        bail!("prefix {prefix} is larger than 32");
    }
    let host = u32::from(addr);
    if prefix < 32 {
        let host_bits = host & (!0u32 >> prefix);
        if host_bits != 0 {
            bail!("cidr {text} has host bits set");
        }
    }
    Ok(format!("{addr}/{prefix}"))
}

/// Packet byte order used by the BPF maps.
pub fn raw_ip(ip: Ipv4Addr) -> u32 {
    u32::from(ip).swap_bytes()
}

pub fn raw_port(port: u16) -> u16 {
    port.swap_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_takeover_file() {
        let spec = parse_spec(
            "r-wan",
            r#"
# exit
map tcp 8080 10.1.0.2 80
from 10.1.0.0/24 table 110
route 10.2.0.0/24 dev table 110
route 10.9.0.0/24 via 10.9.0.2 table 111
"#,
        )
        .unwrap();
        assert_eq!(spec.maps.len(), 1);
        assert_eq!(spec.maps[0].proto, 6);
        assert_eq!(spec.maps[0].ext_port, 8080);
        assert_eq!(spec.rules[0].table, 110);
        assert_eq!(spec.routes[1].via, Some(Ipv4Addr::new(10, 9, 0, 2)));
    }

    #[test]
    fn raw_order_matches_packet_bytes() {
        let raw = raw_ip(Ipv4Addr::new(10, 2, 0, 1));
        assert_eq!(raw.to_le_bytes(), [10, 2, 0, 1]);
        assert_eq!(raw_port(8080).to_le_bytes(), 8080u16.to_be_bytes());
    }

    #[test]
    fn rejects_host_bits_and_reserved_table() {
        assert!(parse_spec("eth0", "from 10.1.0.1/24 table 110").is_err());
        assert!(parse_spec("eth0", "from 10.1.0.0/24 table 254").is_err());
        assert!(parse_spec("eth0", "map tcp 0 10.1.0.2 80").is_err());
    }
}
