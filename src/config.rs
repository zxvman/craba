use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

pub const RULE_PREF_BASE: u32 = 20000;
pub const RULE_PREF_END: u32 = 20999;
pub const DEFAULT_DIR: &str = "/etc/craba";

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
    pub pref: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnedRoute {
    pub cidr: String,
    pub via: Option<Ipv4Addr>,
    pub table: u32,
    pub pref: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub network: u32,
    pub mask: u32,
    pub prefix: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFilter {
    pub from: u32,
    pub from_mask: u32,
    pub to: u32,
    pub to_mask: u32,
    pub sport0: u16,
    pub sport1: u16,
    pub dport0: u16,
    pub dport1: u16,
    pub proto: u8,
    pub dir: u8,
    pub action: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap6 {
    pub proto: u8,
    pub ext_port: u16,
    pub internal_ip: Ipv6Addr,
    pub internal_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceSpec {
    pub name: String,
    pub addr: AddrMode,
    pub l3: L3Mode,
    pub masquerade: bool,
    pub masquerade6: bool,
    pub masq_from: Vec<Cidr4>,
    pub nomask_from: Vec<Cidr4>,
    pub nomask_to: Vec<Cidr4>,
    pub maps: Vec<PortMap>,
    pub maps6: Vec<PortMap6>,
    pub policy_egress_deny: bool,
    pub policy_ingress_deny: bool,
    pub filters: Vec<CompiledFilter>,
    pub rules: Vec<FromRule>,
    pub routes: Vec<OwnedRoute>,
    pub tcp_sec: u32,
    pub udp_sec: u32,
    pub syn_sec: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IfaceConfig {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    addr: AddrMode,
    #[serde(default)]
    l3: L3Mode,
    #[serde(default)]
    nat: NatConfig,
    #[serde(default, rename = "map")]
    maps: Vec<PortMapFile>,
    #[serde(default, rename = "map6")]
    maps6: Vec<PortMap6File>,
    #[serde(default)]
    policy: PolicyConfig,
    #[serde(default, rename = "filter")]
    filters: Vec<FilterRule>,
    #[serde(default, rename = "rule")]
    rules: Vec<FromRuleFile>,
    #[serde(default, rename = "route")]
    routes: Vec<RouteFile>,
}

fn default_version() -> u32 {
    1
}

impl Default for IfaceConfig {
    fn default() -> Self {
        Self {
            version: 1,
            addr: AddrMode::Auto,
            l3: L3Mode::Auto,
            nat: NatConfig::default(),
            maps: Vec::new(),
            maps6: Vec::new(),
            policy: PolicyConfig::default(),
            filters: Vec::new(),
            rules: Vec::new(),
            routes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrMode {
    Auto,
    Fixed(Ipv4Addr),
}

impl Default for AddrMode {
    fn default() -> Self {
        AddrMode::Auto
    }
}

impl<'de> Deserialize<'de> for AddrMode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == "auto" {
            return Ok(AddrMode::Auto);
        }
        text.parse()
            .map(AddrMode::Fixed)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum L3Mode {
    #[default]
    Auto,
    Ether,
    Raw,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NatConfig {
    masquerade: bool,
    masq_from: Vec<String>,
    nomask_from: Vec<String>,
    nomask_to: Vec<String>,
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            masquerade: true,
            masq_from: Vec::new(),
            nomask_from: Vec::new(),
            nomask_to: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortMapFile {
    proto: MapProto,
    ext: String,
    dst: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortMap6File {
    proto: MapProto,
    ext: String,
    dst: String,
    dport: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum MapProto {
    Tcp,
    Udp,
}

impl MapProto {
    fn number(self) -> u8 {
        match self {
            MapProto::Tcp => 6,
            MapProto::Udp => 17,
        }
    }

    fn name(self) -> &'static str {
        match self {
            MapProto::Tcp => "tcp",
            MapProto::Udp => "udp",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PolicyConfig {
    egress: Action,
    ingress: Action,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            egress: Action::Allow,
            ingress: Action::Allow,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Egress,
    Ingress,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterRule {
    action: Action,
    dir: Direction,
    #[serde(default = "any_cidr")]
    from: String,
    #[serde(default = "any_cidr")]
    to: String,
    proto: Option<FilterProto>,
    sport: Option<Vec<String>>,
    dport: Option<Vec<String>>,
}

fn any_cidr() -> String {
    "0.0.0.0/0".into()
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum FilterProto {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FromRuleFile {
    from: String,
    table: u32,
    pref: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    dst: String,
    via: Option<Ipv4Addr>,
    table: u32,
    pref: Option<u32>,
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
        if name.starts_with('.') {
            continue;
        }
        if let Some(iface) = name.strip_suffix(".toml") {
            match load_toml_file(iface, &path) {
                Ok(spec) => specs.push(spec),
                Err(err) => eprintln!("craba: skip {name}: {err:#}"),
            }
            continue;
        }
        if name.ends_with(".bak") || name.ends_with(".tmp") {
            continue;
        }
        eprintln!(
            "craba: skip {name}: old line file, run `craba migrate {}`",
            dir.display()
        );
    }
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(specs)
}

fn load_toml_file(iface: &str, path: &Path) -> Result<IfaceSpec> {
    check_iface_name(iface)?;
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    parse_toml(iface, &text)
}

pub fn parse_toml(name: &str, text: &str) -> Result<IfaceSpec> {
    let cfg: IfaceConfig = if text.trim().is_empty() {
        IfaceConfig::default()
    } else {
        toml::from_str(text).with_context(|| format!("parse {name}.toml"))?
    };
    compile_config(name, cfg)
}

fn compile_config(name: &str, cfg: IfaceConfig) -> Result<IfaceSpec> {
    if cfg.version != 1 {
        bail!("version {} is not 1", cfg.version);
    }
    let mut spec = IfaceSpec {
        name: name.to_string(),
        addr: cfg.addr,
        l3: cfg.l3,
        masquerade: cfg.nat.masquerade,
        masquerade6: cfg.nat.masquerade,
        masq_from: Vec::new(),
        nomask_from: Vec::new(),
        nomask_to: Vec::new(),
        maps: Vec::new(),
        maps6: Vec::new(),
        policy_egress_deny: matches!(cfg.policy.egress, Action::Deny),
        policy_ingress_deny: matches!(cfg.policy.ingress, Action::Deny),
        filters: Vec::new(),
        rules: Vec::new(),
        routes: Vec::new(),
        tcp_sec: 600,
        udp_sec: 300,
        syn_sec: 6,
    };
    for cidr in &cfg.nat.masq_from {
        spec.masq_from.push(compile_cidr4(cidr)?);
    }
    for cidr in &cfg.nat.nomask_from {
        spec.nomask_from.push(compile_cidr4(cidr)?);
    }
    for cidr in &cfg.nat.nomask_to {
        spec.nomask_to.push(compile_cidr4(cidr)?);
    }
    for filter in &cfg.filters {
        spec.filters.extend(compile_filter(filter)?);
        if spec.filters.len() > 64 {
            bail!("more than 64 filter rules");
        }
    }
    for map in cfg.maps {
        let (ext_start, ext_end) = parse_port_range(&map.ext).context("map ext")?;
        let (ip, int_start, int_end) = parse_endpoint(&map.dst).context("map dst")?;
        let ext_len = u32::from(ext_end - ext_start) + 1;
        let int_len = u32::from(int_end - int_start) + 1;
        if ext_len != int_len {
            bail!(
                "map {} ext {} and dst {} have different lengths",
                map.proto.name(),
                map.ext,
                map.dst
            );
        }
        let proto = map.proto.number();
        for offset in 0..ext_len as u16 {
            let ext_port = ext_start + offset;
            if spec
                .maps
                .iter()
                .any(|item| item.proto == proto && item.ext_port == ext_port)
            {
                bail!("duplicate map {}/{ext_port}", map.proto.name());
            }
            spec.maps.push(PortMap {
                proto,
                ext_port,
                internal_ip: ip,
                internal_port: int_start + offset,
            });
        }
    }
    for map in cfg.maps6 {
        let (ext_start, ext_end) = parse_port_range(&map.ext).context("map6 ext")?;
        let (int_start, int_end) = parse_port_range(&map.dport).context("map6 dport")?;
        let ip: Ipv6Addr = map.dst.parse().context("map6 dst")?;
        let ext_len = u32::from(ext_end - ext_start) + 1;
        let int_len = u32::from(int_end - int_start) + 1;
        if ext_len != int_len {
            bail!("map6 port ranges have different lengths");
        }
        let proto = map.proto.number();
        for offset in 0..ext_len as u16 {
            spec.maps6.push(PortMap6 {
                proto,
                ext_port: ext_start + offset,
                internal_ip: ip,
                internal_port: int_start + offset,
            });
        }
    }
    for rule in cfg.rules {
        check_pref(rule.pref)?;
        spec.rules.push(FromRule {
            cidr: parse_cidr(&rule.from)?,
            table: check_table(rule.table)?,
            pref: rule.pref,
        });
    }
    for route in cfg.routes {
        check_pref(route.pref)?;
        spec.routes.push(OwnedRoute {
            cidr: parse_cidr(&route.dst)?,
            via: route.via,
            table: check_table(route.table)?,
            pref: route.pref,
        });
    }
    spec.rules.sort();
    spec.routes.sort();
    Ok(spec)
}

fn compile_cidr4(text: &str) -> Result<Cidr4> {
    let cidr = parse_cidr(text)?;
    let (addr, prefix) = cidr.split_once('/').context("cidr")?;
    let addr: Ipv4Addr = addr.parse()?;
    let prefix: u32 = prefix.parse()?;
    let host_mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Ok(Cidr4 {
        network: raw_ip(addr),
        mask: raw_ip(Ipv4Addr::from(host_mask)),
        prefix,
    })
}

fn compile_filter(filter: &FilterRule) -> Result<Vec<CompiledFilter>> {
    let from = compile_cidr4(&filter.from)?;
    let to = compile_cidr4(&filter.to)?;
    let sports = compile_port_list(&filter.sport)?;
    let dports = compile_port_list(&filter.dport)?;
    let proto = match filter.proto {
        None => 0,
        Some(FilterProto::Tcp) => 6,
        Some(FilterProto::Udp) => 17,
        Some(FilterProto::Icmp) => 1,
    };
    let dir = match filter.dir {
        Direction::Egress => 1,
        Direction::Ingress => 2,
    };
    let action = match filter.action {
        Action::Allow => 0,
        Action::Deny => 1,
    };
    let mut out = Vec::new();
    for sport in &sports {
        for dport in &dports {
            out.push(CompiledFilter {
                from: from.network,
                from_mask: from.mask,
                to: to.network,
                to_mask: to.mask,
                sport0: sport.0,
                sport1: sport.1,
                dport0: dport.0,
                dport1: dport.1,
                proto,
                dir,
                action,
            });
        }
    }
    Ok(out)
}

fn compile_port_list(list: &Option<Vec<String>>) -> Result<Vec<(u16, u16)>> {
    let Some(list) = list else {
        return Ok(vec![(0, 0)]);
    };
    if list.is_empty() {
        return Ok(vec![(0, 0)]);
    }
    let mut out = Vec::new();
    for item in list {
        out.push(parse_port_range(item)?);
    }
    Ok(out)
}

pub fn migrate_dir(dir: &Path) -> Result<usize> {
    let entries = fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?;
    let mut converted = 0usize;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_str().context("interface file name is not utf-8")?;
        if name.starts_with('.')
            || name.ends_with(".toml")
            || name.ends_with(".bak")
            || name.ends_with(".tmp")
        {
            continue;
        }
        check_iface_name(name).with_context(|| format!("{name} is not an interface name"))?;
        let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let spec = parse_legacy(name, &text)?;
        let toml_path = dir.join(format!("{name}.toml"));
        if toml_path.exists() {
            eprintln!("craba: skip {name}: {} already exists", toml_path.display());
            continue;
        }
        let body = spec_to_toml(&spec);
        fs::write(&toml_path, body).with_context(|| format!("write {}", toml_path.display()))?;
        let bak = dir.join(format!("{name}.bak"));
        fs::rename(&path, &bak).with_context(|| format!("rename {} to .bak", path.display()))?;
        eprintln!(
            "craba: migrated {name} -> {} (kept {})",
            toml_path.display(),
            bak.display()
        );
        converted += 1;
    }
    Ok(converted)
}

fn spec_to_toml(spec: &IfaceSpec) -> String {
    let mut out = String::from("addr = \"auto\"\nl3 = \"auto\"\n");
    for map in &spec.maps {
        let proto = if map.proto == 6 { "tcp" } else { "udp" };
        out.push_str(&format!(
            "\n[[map]]\nproto = \"{proto}\"\next = \"{}\"\ndst = \"{}:{}\"\n",
            map.ext_port, map.internal_ip, map.internal_port
        ));
    }
    for rule in &spec.rules {
        out.push_str(&format!(
            "\n[[rule]]\nfrom = \"{}\"\ntable = {}\n",
            rule.cidr, rule.table
        ));
    }
    for route in &spec.routes {
        out.push_str(&format!("\n[[route]]\ndst = \"{}\"\n", route.cidr));
        if let Some(via) = route.via {
            out.push_str(&format!("via = \"{via}\"\n"));
        }
        out.push_str(&format!("table = {}\n", route.table));
    }
    out
}

fn parse_legacy(name: &str, text: &str) -> Result<IfaceSpec> {
    let mut spec = IfaceSpec {
        name: name.to_string(),
        addr: AddrMode::Auto,
        l3: L3Mode::Auto,
        masquerade: true,
        masquerade6: true,
        masq_from: Vec::new(),
        nomask_from: Vec::new(),
        nomask_to: Vec::new(),
        maps: Vec::new(),
        maps6: Vec::new(),
        policy_egress_deny: false,
        policy_ingress_deny: false,
        filters: Vec::new(),
        rules: Vec::new(),
        routes: Vec::new(),
        tcp_sec: 600,
        udp_sec: 300,
        syn_sec: 6,
    };
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        parse_legacy_line(&mut spec, line)
            .with_context(|| format!("{}:{}: {line}", spec.name, lineno + 1))?;
    }
    spec.rules.sort();
    spec.routes.sort();
    Ok(spec)
}

fn parse_legacy_line(spec: &mut IfaceSpec, line: &str) -> Result<()> {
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
            spec.rules.push(FromRule {
                cidr: parse_cidr(cidr)?,
                table: parse_table(table)?,
                pref: None,
            });
        }
        ["route", cidr, "dev", "table", table] => {
            spec.routes.push(OwnedRoute {
                cidr: parse_cidr(cidr)?,
                via: None,
                table: parse_table(table)?,
                pref: None,
            });
        }
        ["route", cidr, "via", gw, "table", table] => {
            let via: Ipv4Addr = gw.parse().context("nexthop")?;
            spec.routes.push(OwnedRoute {
                cidr: parse_cidr(cidr)?,
                via: Some(via),
                table: parse_table(table)?,
                pref: None,
            });
        }
        _ => bail!("want `map`, `from`, or `route`"),
    }
    Ok(())
}

fn check_iface_name(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('.') || name.contains('/') || name.len() > 15 {
        bail!("refuse interface name {name}");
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

fn parse_port_range(text: &str) -> Result<(u16, u16)> {
    if let Some((start, end)) = text.split_once('-') {
        let start = parse_port(start)?;
        let end = parse_port(end)?;
        if start > end {
            bail!("port range {text} starts after it ends");
        }
        return Ok((start, end));
    }
    let port = parse_port(text)?;
    Ok((port, port))
}

fn parse_endpoint(text: &str) -> Result<(Ipv4Addr, u16, u16)> {
    let (ip, ports) = text.rsplit_once(':').context("dst wants ip:port")?;
    let ip: Ipv4Addr = ip.parse().context("internal address")?;
    let (start, end) = parse_port_range(ports)?;
    Ok((ip, start, end))
}

fn parse_table(text: &str) -> Result<u32> {
    check_table(text.parse().context("table id")?)
}

fn check_table(table: u32) -> Result<u32> {
    if table == 0 || (253..=255).contains(&table) {
        bail!("table {table} is reserved");
    }
    Ok(table)
}

fn check_pref(pref: Option<u32>) -> Result<()> {
    if let Some(pref) = pref {
        if !(RULE_PREF_BASE..=RULE_PREF_END).contains(&pref) {
            bail!("pref {pref} is outside {RULE_PREF_BASE}-{RULE_PREF_END}");
        }
    }
    Ok(())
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

    const SAMPLE: &str = r#"
addr = "auto"
l3 = "auto"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[rule]]
from = "10.1.0.0/24"
table = 110

[[route]]
dst = "10.2.0.0/24"
table = 110

[[route]]
dst = "10.9.0.0/24"
via = "10.9.0.2"
table = 111
"#;

    #[test]
    fn parses_toml_takeover_file() {
        let spec = parse_toml("r-wan", SAMPLE).unwrap();
        assert_eq!(spec.maps.len(), 1);
        assert_eq!(spec.maps[0].proto, 6);
        assert_eq!(spec.maps[0].ext_port, 8080);
        assert_eq!(spec.maps[0].internal_port, 80);
        assert_eq!(spec.rules[0].table, 110);
        assert_eq!(spec.routes[1].via, Some(Ipv4Addr::new(10, 9, 0, 2)));
    }

    #[test]
    fn empty_toml_is_masquerade_only() {
        let spec = parse_toml("k-tun", "").unwrap();
        assert!(spec.maps.is_empty());
        assert!(spec.rules.is_empty());
        assert!(spec.routes.is_empty());
    }

    #[test]
    fn expands_equal_port_ranges() {
        let spec = parse_toml(
            "eth0",
            r#"
[[map]]
proto = "tcp"
ext = "8000-8002"
dst = "10.1.0.2:80-82"
"#,
        )
        .unwrap();
        assert_eq!(spec.maps.len(), 3);
        assert_eq!(spec.maps[2].ext_port, 8002);
        assert_eq!(spec.maps[2].internal_port, 82);
    }

    #[test]
    fn raw_order_matches_packet_bytes() {
        let raw = raw_ip(Ipv4Addr::new(10, 2, 0, 1));
        assert_eq!(raw.to_le_bytes(), [10, 2, 0, 1]);
        assert_eq!(raw_port(8080).to_le_bytes(), 8080u16.to_be_bytes());
    }

    #[test]
    fn rejects_bad_toml() {
        assert!(parse_toml("eth0", "[[rule]]\nfrom = \"10.1.0.1/24\"\ntable = 110\n").is_err());
        assert!(parse_toml("eth0", "[[rule]]\nfrom = \"10.1.0.0/24\"\ntable = 254\n").is_err());
        assert!(parse_toml(
            "eth0",
            "[[map]]\nproto = \"tcp\"\next = \"0\"\ndst = \"10.1.0.2:80\"\n"
        )
        .is_err());
        assert!(parse_toml("eth0", "version = 2\n").is_err());
        assert!(parse_toml("eth0", "unknown = 1\n").is_err());
        assert!(parse_toml(
            "eth0",
            "[[map]]\nproto = \"tcp\"\next = \"80\"\ndst = \"10.1.0.2:80\"\n[[map]]\nproto = \"tcp\"\next = \"80\"\ndst = \"10.1.0.3:80\"\n"
        )
        .is_err());
        assert!(parse_toml(
            "eth0",
            "[[map]]\nproto = \"tcp\"\next = \"8000-8002\"\ndst = \"10.1.0.2:80\"\n"
        )
        .is_err());
        assert!(parse_toml(
            "eth0",
            "[[rule]]\nfrom = \"10.1.0.0/24\"\ntable = 110\npref = 10\n"
        )
        .is_err());
    }

    #[test]
    fn load_dir_skips_old_files_and_reads_toml() {
        let dir = std::env::temp_dir().join(format!("craba-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("r-wan.toml"), SAMPLE).unwrap();
        fs::write(dir.join("r-wan"), "map tcp 80 10.1.0.2 80\n").unwrap();
        fs::write(dir.join("k-tun.toml"), "").unwrap();
        let specs = load_dir(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "k-tun");
        assert_eq!(specs[1].name, "r-wan");
        assert_eq!(specs[1].maps[0].ext_port, 8080);
    }

    #[test]
    fn migrate_rewrites_old_files() {
        let dir = std::env::temp_dir().join(format!("craba-mig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("r-wan"),
            "map tcp 8080 10.1.0.2 80\nfrom 10.1.0.0/24 table 110\nroute 10.2.0.0/24 dev table 110\n",
        )
        .unwrap();
        let n = migrate_dir(&dir).unwrap();
        assert_eq!(n, 1);
        assert!(dir.join("r-wan.bak").exists());
        assert!(!dir.join("r-wan").exists());
        let spec = parse_toml(
            "r-wan",
            &fs::read_to_string(dir.join("r-wan.toml")).unwrap(),
        )
        .unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(spec.maps[0].ext_port, 8080);
        assert_eq!(spec.rules[0].cidr, "10.1.0.0/24");
        assert_eq!(spec.routes[0].via, None);
    }

    #[test]
    fn vlan_name_strips_only_toml_suffix() {
        let spec = parse_toml("eth0.100", "addr = \"auto\"\n").unwrap();
        assert_eq!(spec.name, "eth0.100");
    }

    #[test]
    fn compiles_nat_and_filter() {
        let spec = parse_toml(
            "eth0",
            r#"
[nat]
masq_from = ["10.1.0.0/24"]
nomask_to = ["10.0.0.0/8"]

[policy]
egress = "deny"

[[filter]]
action = "allow"
dir = "egress"
proto = "tcp"
from = "10.1.0.0/24"
dport = ["80", "443"]
"#,
        )
        .unwrap();
        assert_eq!(spec.masq_from.len(), 1);
        assert!(spec.policy_egress_deny);
        assert_eq!(spec.filters.len(), 2);
        assert_eq!(spec.filters[1].dport0, 443);
    }
}
