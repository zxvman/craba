use std::collections::HashSet;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

pub const DNAT_MAX: usize = 256;
pub const MASQ_IFACE_MAX: usize = 64;
pub const RULE_PREF_BASE: u32 = 20000;
pub const RULE_PREF_END: u32 = 20999;
pub const DEFAULT_DIR: &str = "/usr/local/etc/craba";
pub const DEFAULT_CONFIG: &str = "/usr/local/etc/craba/config.toml";
pub const SYSTEM_DIR: &str = "/etc/craba";
pub const SYSTEM_CONFIG: &str = "/etc/craba/config.toml";
pub const BOOK_FILE: &str = "config.toml";

pub fn is_default_source(path: &Path) -> bool {
    path == Path::new(DEFAULT_CONFIG)
        || path == Path::new(DEFAULT_DIR)
        || path == Path::new(SYSTEM_CONFIG)
        || path == Path::new(SYSTEM_DIR)
}

pub fn resolve_default() -> PathBuf {
    resolve_default_with(Path::is_file, Path::is_dir)
}

pub fn resolve_default_with(
    is_file: impl Fn(&Path) -> bool,
    is_dir: impl Fn(&Path) -> bool,
) -> PathBuf {
    if is_file(Path::new(DEFAULT_CONFIG)) {
        return PathBuf::from(DEFAULT_CONFIG);
    }
    if is_file(Path::new(SYSTEM_CONFIG)) {
        return PathBuf::from(SYSTEM_CONFIG);
    }
    if is_dir(Path::new(SYSTEM_DIR)) {
        return PathBuf::from(SYSTEM_DIR);
    }
    PathBuf::from(DEFAULT_CONFIG)
}

pub fn source_dir(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.to_path_buf()
    } else if let Some(parent) = path.parent() {
        if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        }
    } else {
        PathBuf::from(".")
    }
}

pub fn is_config_file(path: &Path) -> bool {
    path.is_file()
        || path.extension().and_then(|e| e.to_str()) == Some("toml")
        || path.file_name().and_then(|n| n.to_str()) == Some(BOOK_FILE)
}

pub fn load_path(path: &Path) -> Result<Vec<IfaceSpec>> {
    if path.is_file() {
        return load_book(path);
    }
    if path.is_dir() {
        return load_dir(path);
    }
    Ok(Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap {
    pub proto: u8,
    pub ext_port: u16,
    pub internal_ip: Ipv4Addr,
    pub internal_port: u16,
    pub allow_from: Vec<Cidr4>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr6 {
    pub network: [u8; 16],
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
    pub match_mark: u32,
    pub match_mask: u32,
    pub set_mark: u32,
    pub set_mask: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFilter6 {
    pub from: [u32; 4],
    pub from_mask: [u32; 4],
    pub to: [u32; 4],
    pub to_mask: [u32; 4],
    pub sport0: u16,
    pub sport1: u16,
    pub dport0: u16,
    pub dport1: u16,
    pub proto: u8,
    pub dir: u8,
    pub action: u8,
    pub match_mark: u32,
    pub match_mask: u32,
    pub set_mark: u32,
    pub set_mask: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap6 {
    pub proto: u8,
    pub ext_port: u16,
    pub internal_ip: Ipv6Addr,
    pub internal_port: u16,
    pub allow_from: Vec<Cidr6>,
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
    pub masq_from6: Vec<Cidr6>,
    pub nomask_from6: Vec<Cidr6>,
    pub nomask_to6: Vec<Cidr6>,
    pub masq_ifaces: Vec<String>,
    pub redirect_from: Vec<String>,
    pub steer_from: Vec<String>,
    pub steer_via: Option<Ipv4Addr>,
    pub maps: Vec<PortMap>,
    pub maps6: Vec<PortMap6>,
    pub policy_egress_deny: bool,
    pub policy_ingress_deny: bool,
    pub filters: Vec<CompiledFilter>,
    pub filters6: Vec<CompiledFilter6>,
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
    steer_from: Vec<String>,
    #[serde(default)]
    steer_via: Option<String>,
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
            steer_from: Vec::new(),
            steer_via: None,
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
    #[serde(default)]
    masquerade6: bool,
    masq_from: Vec<String>,
    nomask_from: Vec<String>,
    nomask_to: Vec<String>,
    #[serde(default)]
    ifaces: Vec<String>,
    #[serde(default = "default_tcp_sec")]
    tcp_sec: u32,
    #[serde(default = "default_udp_sec")]
    udp_sec: u32,
    #[serde(default = "default_syn_sec")]
    syn_sec: u32,
    #[serde(default)]
    redirect_from: Vec<String>,
}

fn default_tcp_sec() -> u32 {
    600
}
fn default_udp_sec() -> u32 {
    300
}
fn default_syn_sec() -> u32 {
    6
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            masquerade: true,
            masquerade6: false,
            masq_from: Vec::new(),
            nomask_from: Vec::new(),
            nomask_to: Vec::new(),
            ifaces: Vec::new(),
            tcp_sec: 600,
            udp_sec: 300,
            syn_sec: 6,
            redirect_from: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortMapFile {
    proto: MapProto,
    ext: String,
    dst: String,
    #[serde(default)]
    allow_from: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortMap6File {
    proto: MapProto,
    ext: String,
    dst: String,
    dport: String,
    #[serde(default)]
    allow_from: Vec<String>,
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
enum FilterAction {
    Allow,
    Deny,
    Mark,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Egress,
    Ingress,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IntOrStr {
    Int(u64),
    Str(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterRule {
    action: FilterAction,
    dir: Direction,
    #[serde(default = "any_cidr")]
    from: String,
    #[serde(default = "any_cidr")]
    to: String,
    proto: Option<FilterProto>,
    sport: Option<Vec<String>>,
    dport: Option<Vec<String>>,
    #[serde(default)]
    mark: Option<IntOrStr>,
    #[serde(default)]
    mark_mask: Option<IntOrStr>,
    #[serde(default)]
    set_mark: Option<IntOrStr>,
    #[serde(default)]
    set_mask: Option<IntOrStr>,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default, rename = "iface")]
    ifaces: Vec<toml::Value>,
}

pub fn load_dir(dir: &Path) -> Result<Vec<IfaceSpec>> {
    let book = dir.join(BOOK_FILE);
    if book.is_file() {
        warn_ignored_sidecar_toml(dir);
        return load_book(&book);
    }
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
        warn_old_file(name, dir);
    }
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(dedup_steer_from(specs))
}

fn load_book(path: &Path) -> Result<Vec<IfaceSpec>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    parse_book(&text)
}

pub fn parse_book(text: &str) -> Result<Vec<IfaceSpec>> {
    let book: BookFile = if text.trim().is_empty() {
        BookFile {
            version: 1,
            ifaces: Vec::new(),
        }
    } else {
        toml::from_str(text).context("parse config.toml")?
    };
    if book.version != 1 {
        bail!("version {} is not 1", book.version);
    }
    let mut specs = Vec::new();
    let mut seen = HashSet::new();
    for (idx, value) in book.ifaces.into_iter().enumerate() {
        match compile_book_iface(value, &mut seen) {
            Ok(spec) => specs.push(spec),
            Err(err) => eprintln!("craba: skip iface[{idx}]: {err:#}"),
        }
    }
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(dedup_steer_from(specs))
}

fn dedup_steer_from(mut specs: Vec<IfaceSpec>) -> Vec<IfaceSpec> {
    let mut seen = HashSet::new();
    for spec in &mut specs {
        spec.steer_from.retain(|name| {
            if seen.insert(name.clone()) {
                true
            } else {
                eprintln!("craba: skip steer_from {name}: already used");
                false
            }
        });
    }
    specs
}

fn compile_book_iface(value: toml::Value, seen: &mut HashSet<String>) -> Result<IfaceSpec> {
    let mut table = match value {
        toml::Value::Table(table) => table,
        _ => bail!("[[iface]] must be a table"),
    };
    let name = match table.remove("name") {
        Some(toml::Value::String(name)) => name,
        Some(_) => bail!("[[iface]] name must be a string"),
        None => bail!("[[iface]] needs name"),
    };
    check_iface_name(&name)?;
    if !seen.insert(name.clone()) {
        bail!("duplicate interface {name}");
    }
    let cfg: IfaceConfig = toml::Value::Table(table)
        .try_into()
        .with_context(|| format!("parse {name}"))?;
    compile_config(&name, cfg)
}

fn warn_ignored_sidecar_toml(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut extras = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name != BOOK_FILE && name.ends_with(".toml") && !name.starts_with('.') {
            extras.push(name.to_string());
        }
    }
    if extras.is_empty() {
        return;
    }
    extras.sort();
    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let key = format!("{}:{}", dir.display(), extras.join(","));
    let warned = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut set = warned.lock().unwrap();
    if set.insert(key) {
        eprintln!("craba: using {BOOK_FILE}, ignoring {}", extras.join(", "));
    }
}

fn warn_old_file(name: &str, dir: &Path) {
    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let warned = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut set = warned.lock().unwrap();
    if set.insert(name.to_string()) {
        eprintln!(
            "craba: skip {name}: old line file, run `craba migrate {}`",
            dir.display()
        );
    }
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
        masquerade6: cfg.nat.masquerade6,
        masq_from: Vec::new(),
        nomask_from: Vec::new(),
        nomask_to: Vec::new(),
        masq_from6: Vec::new(),
        nomask_from6: Vec::new(),
        nomask_to6: Vec::new(),
        masq_ifaces: Vec::new(),
        redirect_from: cfg.nat.redirect_from.clone(),
        steer_from: Vec::new(),
        steer_via: None,
        maps: Vec::new(),
        maps6: Vec::new(),
        policy_egress_deny: matches!(cfg.policy.egress, Action::Deny),
        policy_ingress_deny: matches!(cfg.policy.ingress, Action::Deny),
        filters: Vec::new(),
        filters6: Vec::new(),
        rules: Vec::new(),
        routes: Vec::new(),
        tcp_sec: if cfg.nat.tcp_sec == 0 {
            600
        } else {
            cfg.nat.tcp_sec
        },
        udp_sec: if cfg.nat.udp_sec == 0 {
            300
        } else {
            cfg.nat.udp_sec
        },
        syn_sec: if cfg.nat.syn_sec == 0 {
            6
        } else {
            cfg.nat.syn_sec
        },
    };
    split_cidrs(
        &cfg.nat.masq_from,
        &mut spec.masq_from,
        &mut spec.masq_from6,
    )?;
    split_cidrs(
        &cfg.nat.nomask_from,
        &mut spec.nomask_from,
        &mut spec.nomask_from6,
    )?;
    split_cidrs(
        &cfg.nat.nomask_to,
        &mut spec.nomask_to,
        &mut spec.nomask_to6,
    )?;
    let mut seen_masq_ifaces = HashSet::new();
    for iface in &cfg.nat.ifaces {
        check_iface_name(iface)?;
        if iface == name {
            bail!("nat.ifaces must not include the takeover NIC {name}");
        }
        if !seen_masq_ifaces.insert(iface.clone()) {
            continue;
        }
        spec.masq_ifaces.push(iface.clone());
    }
    if spec.masq_ifaces.len() > MASQ_IFACE_MAX {
        bail!("more than {MASQ_IFACE_MAX} nat.ifaces");
    }
    let mut seen_steer = HashSet::new();
    for iface in &cfg.steer_from {
        check_iface_name(iface)?;
        if iface == name {
            bail!("steer_from must not include the takeover NIC {name}");
        }
        if !seen_steer.insert(iface.clone()) {
            continue;
        }
        spec.steer_from.push(iface.clone());
    }
    if spec.steer_from.len() > MASQ_IFACE_MAX {
        bail!("more than {MASQ_IFACE_MAX} steer_from");
    }
    if let Some(via) = &cfg.steer_via {
        spec.steer_via = Some(via.parse().context("steer_via")?);
    }
    for filter in &cfg.filters {
        match compile_filter(filter)? {
            FilterCompiled::V4(rules) => {
                spec.filters.extend(rules);
                if spec.filters.len() > 64 {
                    bail!("more than 64 filter rules");
                }
            }
            FilterCompiled::V6(rules) => {
                spec.filters6.extend(rules);
                if spec.filters6.len() > 16 {
                    bail!("more than 16 IPv6 filter rules");
                }
            }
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
            let mut allow_from = Vec::new();
            for cidr in &map.allow_from {
                allow_from.push(compile_cidr4(cidr)?);
            }
            if allow_from.len() > 4 {
                bail!("map allow_from supports at most 4 prefixes");
            }
            spec.maps.push(PortMap {
                proto,
                ext_port,
                internal_ip: ip,
                internal_port: int_start + offset,
                allow_from,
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
        let mut allow_from = Vec::new();
        for cidr in &map.allow_from {
            allow_from.push(compile_cidr6(cidr)?);
        }
        if allow_from.len() > 4 {
            bail!("map6 allow_from supports at most 4 prefixes");
        }
        for offset in 0..ext_len as u16 {
            let ext_port = ext_start + offset;
            if spec
                .maps6
                .iter()
                .any(|item| item.proto == proto && item.ext_port == ext_port)
            {
                bail!("duplicate map6 {}/{ext_port}", map.proto.name());
            }
            spec.maps6.push(PortMap6 {
                proto,
                ext_port,
                internal_ip: ip,
                internal_port: int_start + offset,
                allow_from: allow_from.clone(),
            });
        }
    }
    if spec.maps.len() > DNAT_MAX {
        bail!("more than {DNAT_MAX} port maps");
    }
    if spec.maps6.len() > DNAT_MAX {
        bail!("more than {DNAT_MAX} ipv6 port maps");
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

fn split_cidrs(items: &[String], v4: &mut Vec<Cidr4>, v6: &mut Vec<Cidr6>) -> Result<()> {
    for cidr in items {
        if cidr.contains(':') {
            v6.push(compile_cidr6(cidr)?);
        } else {
            v4.push(compile_cidr4(cidr)?);
        }
    }
    Ok(())
}

fn compile_cidr6(text: &str) -> Result<Cidr6> {
    let (addr, prefix) = text.split_once('/').context("cidr6 needs /prefix")?;
    let addr: Ipv6Addr = addr.parse().context("cidr6 address")?;
    let prefix: u32 = prefix.parse().context("cidr6 prefix")?;
    if prefix > 128 {
        bail!("prefix {prefix} is larger than 128");
    }
    let bytes = addr.octets();
    let full = prefix / 8;
    let rem = prefix % 8;
    for i in (full as usize + if rem > 0 { 1 } else { 0 })..16 {
        if bytes[i] != 0 {
            bail!("cidr {text} has host bits set");
        }
    }
    if rem > 0 {
        let mask = !0u8 << (8 - rem);
        if bytes[full as usize] & !mask != 0 {
            bail!("cidr {text} has host bits set");
        }
    }
    Ok(Cidr6 {
        network: bytes,
        prefix,
    })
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

enum FilterCompiled {
    V4(Vec<CompiledFilter>),
    V6(Vec<CompiledFilter6>),
}

fn cidr_is_v6(text: &str) -> bool {
    text.split_once('/')
        .map(|(addr, _)| addr.contains(':'))
        .unwrap_or(text.contains(':'))
}

fn parse_u32_opt(v: &Option<IntOrStr>, field: &str) -> Result<Option<u32>> {
    match v {
        None => Ok(None),
        Some(IntOrStr::Int(n)) => {
            if *n > u32::MAX as u64 {
                bail!("{field} exceeds u32");
            }
            Ok(Some(*n as u32))
        }
        Some(IntOrStr::Str(s)) => {
            let s = s.trim();
            let n = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u32::from_str_radix(rest, 16).with_context(|| format!("{field} hex"))?
            } else {
                s.parse::<u32>().with_context(|| field.to_string())?
            };
            Ok(Some(n))
        }
    }
}

fn compile_mark_fields(filter: &FilterRule) -> Result<(u32, u32, u32, u32)> {
    let match_mark = parse_u32_opt(&filter.mark, "mark")?.unwrap_or(0);
    let match_mask = match parse_u32_opt(&filter.mark_mask, "mark_mask")? {
        Some(mask) => mask,
        None if filter.mark.is_some() => u32::MAX,
        None => 0,
    };
    let set_mark_opt = parse_u32_opt(&filter.set_mark, "set_mark")?;
    let set_mask_opt = parse_u32_opt(&filter.set_mask, "set_mask")?;
    let (set_mark, set_mask) = match filter.action {
        FilterAction::Mark => {
            if set_mark_opt.is_none() && set_mask_opt.is_none() {
                bail!("action = \"mark\" needs set_mark or set_mask");
            }
            let set_mark = set_mark_opt.unwrap_or(0);
            let set_mask = set_mask_opt.unwrap_or(u32::MAX);
            if set_mark == 0 && set_mask == 0 {
                bail!("action = \"mark\" needs a nonzero set_mark or set_mask");
            }
            (set_mark, set_mask)
        }
        FilterAction::Allow | FilterAction::Deny => {
            if set_mark_opt.is_some() || set_mask_opt.is_some() {
                bail!("set_mark/set_mask only valid with action = \"mark\"");
            }
            (0, 0)
        }
    };
    Ok((match_mark, match_mask, set_mark, set_mask))
}

fn compile_filter(filter: &FilterRule) -> Result<FilterCompiled> {
    let from6 = cidr_is_v6(&filter.from);
    let to6 = cidr_is_v6(&filter.to);
    if from6 != to6 {
        bail!("filter from/to mix IPv4 and IPv6");
    }
    let sports = compile_port_list(&filter.sport)?;
    let dports = compile_port_list(&filter.dport)?;
    let dir = match filter.dir {
        Direction::Egress => 1,
        Direction::Ingress => 2,
    };
    let action = match filter.action {
        FilterAction::Allow => 0,
        FilterAction::Deny => 1,
        FilterAction::Mark => 2,
    };
    let (match_mark, match_mask, set_mark, set_mask) = compile_mark_fields(filter)?;
    if from6 {
        let from = compile_cidr6_masked(&filter.from)?;
        let to = compile_cidr6_masked(&filter.to)?;
        let proto = match filter.proto {
            None => 0,
            Some(FilterProto::Tcp) => 6,
            Some(FilterProto::Udp) => 17,
            Some(FilterProto::Icmp) => 58,
        };
        let mut out = Vec::new();
        for sport in &sports {
            for dport in &dports {
                out.push(CompiledFilter6 {
                    from: from.0,
                    from_mask: from.1,
                    to: to.0,
                    to_mask: to.1,
                    sport0: sport.0,
                    sport1: sport.1,
                    dport0: dport.0,
                    dport1: dport.1,
                    proto,
                    dir,
                    action,
                    match_mark,
                    match_mask,
                    set_mark,
                    set_mask,
                });
            }
        }
        return Ok(FilterCompiled::V6(out));
    }
    let from = compile_cidr4(&filter.from)?;
    let to = compile_cidr4(&filter.to)?;
    let proto = match filter.proto {
        None => 0,
        Some(FilterProto::Tcp) => 6,
        Some(FilterProto::Udp) => 17,
        Some(FilterProto::Icmp) => 1,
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
                match_mark,
                match_mask,
                set_mark,
                set_mask,
            });
        }
    }
    Ok(FilterCompiled::V4(out))
}

fn compile_cidr6_masked(text: &str) -> Result<([u32; 4], [u32; 4])> {
    let cidr = compile_cidr6(text)?;
    let net = ip6_words_cfg(Ipv6Addr::from(cidr.network));
    let mut mask = [0u8; 16];
    let full = (cidr.prefix / 8) as usize;
    mask[..full].fill(0xff);
    if cidr.prefix % 8 != 0 {
        mask[full] = 0xff << (8 - (cidr.prefix % 8));
    }
    Ok((net, ip6_words_cfg(Ipv6Addr::from(mask))))
}

fn ip6_words_cfg(ip: Ipv6Addr) -> [u32; 4] {
    let o = ip.octets();
    [
        u32::from_ne_bytes(o[0..4].try_into().unwrap()),
        u32::from_ne_bytes(o[4..8].try_into().unwrap()),
        u32::from_ne_bytes(o[8..12].try_into().unwrap()),
        u32::from_ne_bytes(o[12..16].try_into().unwrap()),
    ]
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
        if dir.join(BOOK_FILE).is_file() {
            eprintln!(
                "craba: {BOOK_FILE} exists; copy {name} into [[iface]] or the new file will be ignored"
            );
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
    if spec.masquerade6 {
        out.push_str("\n[nat]\nmasquerade6 = true\n");
    }
    for (ext, dst, proto, ip) in coalesce_maps(&spec.maps) {
        out.push_str(&format!(
            "\n[[map]]\nproto = \"{proto}\"\next = \"{ext}\"\ndst = \"{ip}:{dst}\"\n"
        ));
    }
    for rule in &spec.rules {
        out.push_str(&format!(
            "\n[[rule]]\nfrom = \"{}\"\ntable = {}\n",
            rule.cidr, rule.table
        ));
        if let Some(pref) = rule.pref {
            out.push_str(&format!("pref = {pref}\n"));
        }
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

fn coalesce_maps(maps: &[PortMap]) -> Vec<(String, String, &'static str, Ipv4Addr)> {
    let mut items: Vec<&PortMap> = maps.iter().collect();
    items.sort_by_key(|m| (m.proto, m.internal_ip, m.ext_port, m.internal_port));
    let mut out = Vec::new();
    let mut i = 0;
    while i < items.len() {
        let first = items[i];
        let proto = if first.proto == 6 { "tcp" } else { "udp" };
        let mut j = i + 1;
        while j < items.len() {
            let prev = items[j - 1];
            let cur = items[j];
            if cur.proto == first.proto
                && cur.internal_ip == first.internal_ip
                && matches!(prev.ext_port.checked_add(1), Some(n) if cur.ext_port == n)
                && matches!(prev.internal_port.checked_add(1), Some(n) if cur.internal_port == n)
            {
                j += 1;
            } else {
                break;
            }
        }
        let last = items[j - 1];
        let ext = if first.ext_port == last.ext_port {
            first.ext_port.to_string()
        } else {
            format!("{}-{}", first.ext_port, last.ext_port)
        };
        let dst = if first.internal_port == last.internal_port {
            first.internal_port.to_string()
        } else {
            format!("{}-{}", first.internal_port, last.internal_port)
        };
        out.push((ext, dst, proto, first.internal_ip));
        i = j;
    }
    out
}

fn parse_legacy(name: &str, text: &str) -> Result<IfaceSpec> {
    let mut spec = IfaceSpec {
        name: name.to_string(),
        addr: AddrMode::Auto,
        l3: L3Mode::Auto,
        masquerade: true,
        masquerade6: false,
        masq_from: Vec::new(),
        nomask_from: Vec::new(),
        nomask_to: Vec::new(),
        masq_from6: Vec::new(),
        nomask_from6: Vec::new(),
        nomask_to6: Vec::new(),
        masq_ifaces: Vec::new(),
        redirect_from: Vec::new(),
        steer_from: Vec::new(),
        steer_via: None,
        maps: Vec::new(),
        maps6: Vec::new(),
        policy_egress_deny: false,
        policy_ingress_deny: false,
        filters: Vec::new(),
        filters6: Vec::new(),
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
                allow_from: Vec::new(),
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
        assert!(spec.masq_ifaces.is_empty());
    }

    #[test]
    fn parses_nat_ifaces_and_skips_duplicates() {
        let spec = parse_toml(
            "eth0",
            r#"
[nat]
ifaces = ["podman1", "podman1", "veth0"]
"#,
        )
        .unwrap();
        assert_eq!(
            spec.masq_ifaces,
            vec!["podman1".to_string(), "veth0".to_string()]
        );
        assert!(parse_toml("eth0", "[nat]\nifaces = [\"eth0\"]\n").is_err());
        assert!(parse_toml("eth0", "[nat]\nifaces = [\"bad/name\"]\n").is_err());
    }

    #[test]
    fn parses_steer_from() {
        let spec = parse_toml(
            "wg0",
            r#"
steer_from = ["podman1", "podman1"]
steer_via = "10.0.0.1"
"#,
        )
        .unwrap();
        assert_eq!(spec.steer_from, vec!["podman1".to_string()]);
        assert_eq!(
            spec.steer_via.unwrap(),
            "10.0.0.1".parse::<Ipv4Addr>().unwrap()
        );
        assert!(parse_toml("wg0", "steer_from = [\"wg0\"]\n").is_err());
    }

    #[test]
    fn masquerade6_defaults_off_and_allow_from() {
        let spec = parse_toml("eth0", "").unwrap();
        assert!(spec.masquerade);
        assert!(!spec.masquerade6);
        let spec = parse_toml(
            "eth0",
            r#"
[nat]
masquerade6 = true
tcp_sec = 120

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
allow_from = ["192.168.5.0/24"]
"#,
        )
        .unwrap();
        assert!(spec.masquerade6);
        assert_eq!(spec.tcp_sec, 120);
        assert_eq!(spec.maps[0].allow_from.len(), 1);
        let spec = parse_toml(
            "eth0",
            r#"
[[map6]]
proto = "tcp"
ext = "8080"
dst = "fd00:1::2"
dport = "80"
allow_from = ["fd00:2::/64"]
"#,
        )
        .unwrap();
        assert_eq!(spec.maps6.len(), 1);
        assert_eq!(spec.maps6[0].allow_from.len(), 1);
        assert_eq!(spec.maps6[0].allow_from[0].prefix, 64);
    }

    #[test]
    fn map_rejects_more_than_256_ports() {
        let err = parse_toml(
            "eth0",
            r#"
[[map]]
proto = "tcp"
ext = "10000-10256"
dst = "10.0.0.1:10000-10256"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("more than 256"), "{err:#}");
    }

    #[test]
    fn map6_rejects_duplicate_ext_port() {
        let err = parse_toml(
            "eth0",
            r#"
[[map6]]
proto = "tcp"
ext = "8080"
dst = "fd00:1::2"
dport = "80"

[[map6]]
proto = "tcp"
ext = "8080"
dst = "fd00:1::3"
dport = "81"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate map6"), "{err:#}");
    }

    #[test]
    fn v6_filter_compiles_separately() {
        let spec = parse_toml(
            "eth0",
            r#"
[[filter]]
action = "deny"
dir = "egress"
from = "::/0"
to = "fd00:2::/64"
proto = "icmp"
"#,
        )
        .unwrap();
        assert!(spec.filters.is_empty());
        assert_eq!(spec.filters6.len(), 1);
        assert_eq!(spec.filters6[0].proto, 58);
        assert_eq!(spec.filters6[0].action, 1);
    }

    #[test]
    fn filter_mark_hex_and_match() {
        let spec = parse_toml(
            "eth0",
            r#"
[[filter]]
action = "mark"
dir = "ingress"
from = "10.1.0.0/24"
proto = "icmp"
set_mark = "0x200"

[[filter]]
action = "deny"
dir = "egress"
proto = "tcp"
dport = ["443"]
mark = 512
"#,
        )
        .unwrap();
        assert_eq!(spec.filters.len(), 2);
        assert_eq!(spec.filters[0].action, 2);
        assert_eq!(spec.filters[0].set_mark, 0x200);
        assert_eq!(spec.filters[0].set_mask, u32::MAX);
        assert_eq!(spec.filters[0].match_mask, 0);
        assert_eq!(spec.filters[1].action, 1);
        assert_eq!(spec.filters[1].match_mark, 512);
        assert_eq!(spec.filters[1].match_mask, u32::MAX);
        assert_eq!(spec.filters[1].set_mark, 0);
        let spec = parse_toml(
            "eth0",
            r#"
[[filter]]
action = "mark"
dir = "egress"
from = "::/0"
to = "fd00:2::/64"
set_mark = "0x10"
set_mask = "0xff"
mark = "0x1"
mark_mask = "0xf"
"#,
        )
        .unwrap();
        assert_eq!(spec.filters6.len(), 1);
        assert_eq!(spec.filters6[0].action, 2);
        assert_eq!(spec.filters6[0].set_mark, 0x10);
        assert_eq!(spec.filters6[0].set_mask, 0xff);
        assert_eq!(spec.filters6[0].match_mark, 1);
        assert_eq!(spec.filters6[0].match_mask, 0xf);
    }

    #[test]
    fn filter_mark_requires_set() {
        let err = parse_toml(
            "eth0",
            r#"
[[filter]]
action = "mark"
dir = "egress"
from = "10.1.0.0/24"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("set_mark"), "{err:#}");
        let err = parse_toml(
            "eth0",
            r#"
[[filter]]
action = "deny"
dir = "egress"
set_mark = 1
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("set_mark"), "{err:#}");
    }

    #[test]
    fn migrate_coalesces_port_ranges() {
        let dir = std::env::temp_dir().join(format!("craba-mig-range-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("eth0"),
            "map tcp 8000 10.1.0.2 80\nmap tcp 8001 10.1.0.2 81\nmap tcp 8002 10.1.0.2 82\n",
        )
        .unwrap();
        migrate_dir(&dir).unwrap();
        let text = fs::read_to_string(dir.join("eth0.toml")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(text.contains("ext = \"8000-8002\""), "{text}");
        assert!(text.contains("dst = \"10.1.0.2:80-82\""), "{text}");
    }

    #[test]
    fn coalesce_does_not_overflow_last_port() {
        let maps = vec![
            PortMap {
                proto: 6,
                ext_port: 65534,
                internal_ip: "10.1.0.2".parse().unwrap(),
                internal_port: 65534,
                allow_from: Vec::new(),
            },
            PortMap {
                proto: 6,
                ext_port: 65535,
                internal_ip: "10.1.0.2".parse().unwrap(),
                internal_port: 65535,
                allow_from: Vec::new(),
            },
        ];
        let out = coalesce_maps(&maps);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "65534-65535");
    }

    const BOOK: &str = r#"
version = 1

[[iface]]
name = "enp2s0"

[iface.nat]
masquerade = true
redirect_from = ["br-svc"]

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[iface]]
name = "wg0"

[iface.nat]
masquerade = false

[iface.policy]
egress = "deny"
"#;

    #[test]
    fn parse_book_declares_ifaces_and_per_nic_policy() {
        let specs = parse_book(BOOK).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "enp2s0");
        assert!(specs[0].masquerade);
        assert_eq!(specs[0].maps[0].ext_port, 8080);
        assert_eq!(specs[0].redirect_from, vec!["br-svc".to_string()]);
        assert_eq!(specs[1].name, "wg0");
        assert!(!specs[1].masquerade);
        assert!(specs[1].policy_egress_deny);
        assert!(specs[1].maps.is_empty());
    }

    #[test]
    fn parse_book_accepts_dotted_iface_names() {
        let specs = parse_book(
            r#"
[[iface]]
name = "eth0.100"
"#,
        )
        .unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "eth0.100");
    }

    #[test]
    fn parse_book_skips_duplicate_and_nameless() {
        let specs = parse_book(
            r#"
[[iface]]
name = "eth0"

[[iface]]
name = "eth0"

[[iface]]
addr = "auto"
"#,
        )
        .unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "eth0");
    }

    #[test]
    fn empty_book_watches_nothing() {
        let specs = parse_book("").unwrap();
        assert!(specs.is_empty());
        let specs = parse_book("version = 1\n").unwrap();
        assert!(specs.is_empty());
    }

    #[test]
    fn load_dir_prefers_config_toml() {
        let dir = std::env::temp_dir().join(format!("craba-book-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("enp2s0.toml"), SAMPLE).unwrap();
        fs::write(dir.join(BOOK_FILE), BOOK).unwrap();
        let specs = load_dir(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "enp2s0");
        assert_eq!(specs[0].maps[0].ext_port, 8080);
        assert_eq!(specs[1].name, "wg0");
        assert!(!specs[1].masquerade);
    }

    #[test]
    fn load_dir_falls_back_to_per_iface_files() {
        let dir = std::env::temp_dir().join(format!("craba-files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("r-wan.toml"), SAMPLE).unwrap();
        let specs = load_dir(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "r-wan");
        assert_eq!(specs[0].maps[0].ext_port, 8080);
    }

    #[test]
    fn load_path_reads_book_file() {
        let dir = std::env::temp_dir().join(format!("craba-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("mine.toml");
        fs::write(&file, BOOK).unwrap();
        fs::write(dir.join("enp2s0.toml"), SAMPLE).unwrap();
        let specs = load_path(&file).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "enp2s0");
        assert_eq!(specs[1].name, "wg0");
    }

    #[test]
    fn load_path_missing_file_is_empty() {
        let path = std::env::temp_dir().join(format!("craba-missing-{}.toml", std::process::id()));
        let _ = fs::remove_file(&path);
        let specs = load_path(&path).unwrap();
        assert!(specs.is_empty());
    }

    #[test]
    fn resolve_default_prefers_local_over_system() {
        let path = resolve_default_with(
            |p| p == Path::new(DEFAULT_CONFIG) || p == Path::new(SYSTEM_CONFIG),
            |_| false,
        );
        assert_eq!(path, PathBuf::from(DEFAULT_CONFIG));
    }

    #[test]
    fn resolve_default_falls_back_to_system_file() {
        let path = resolve_default_with(|p| p == Path::new(SYSTEM_CONFIG), |_| false);
        assert_eq!(path, PathBuf::from(SYSTEM_CONFIG));
    }

    #[test]
    fn resolve_default_falls_back_to_system_dir() {
        let path = resolve_default_with(|_| false, |p| p == Path::new(SYSTEM_DIR));
        assert_eq!(path, PathBuf::from(SYSTEM_DIR));
    }

    #[test]
    fn resolve_default_waits_for_local_when_nothing() {
        let path = resolve_default_with(|_| false, |_| false);
        assert_eq!(path, PathBuf::from(DEFAULT_CONFIG));
    }

    #[test]
    fn parse_book_rejects_unknown_top_level() {
        assert!(parse_book("unknown = 1\n[[iface]]\nname = \"eth0\"\n").is_err());
        assert!(parse_book("version = 2\n[[iface]]\nname = \"eth0\"\n").is_err());
        assert!(parse_book("[iface.enp2s0]\n").is_err());
        assert!(parse_book("[[iface]]\nname = \"eth0\"\n[nat]\nmasquerade = false\n").is_err());
    }
}
