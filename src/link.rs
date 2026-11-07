use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::ipcmd::ip_out;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkAddr {
    pub ifindex: u32,
    pub l3_off: u32,
    pub addr: Ipv4Addr,
    pub addr6: Option<Ipv6Addr>,
}

pub enum Presence {
    Missing,
    NoAddr,
    Ready(LinkAddr),
}

pub fn inspect(name: &str) -> Result<Presence> {
    let text = match ip_out(&["-j", "link", "show", "dev", name]) {
        Ok(text) => text,
        Err(_) => return Ok(Presence::Missing),
    };
    if text.trim().is_empty() {
        return Ok(Presence::Missing);
    }
    let json: Value = serde_json::from_str(&text).context("ip link json")?;
    let Some(ifindex) = json.get(0).and_then(|v| v.get("ifindex")).and_then(|v| v.as_u64()) else {
        return Ok(Presence::Missing);
    };

    let type_path = format!("/sys/class/net/{name}/type");
    let type_text = fs::read_to_string(&type_path).with_context(|| format!("read {type_path}"))?;
    let l3_off = if type_text.trim() == "1" { 14 } else { 0 };

    let addr_text = ip_out(&["-j", "addr", "show", "dev", name])?;
    let addr_json: Value = serde_json::from_str(&addr_text).context("ip addr json")?;
    match first_ipv4(addr_json.get(0)) {
        Some(addr) => Ok(Presence::Ready(LinkAddr {
            ifindex: ifindex as u32,
            l3_off,
            addr,
            addr6: first_ipv6(addr_json.get(0)),
        })),
        None => Ok(Presence::NoAddr),
    }
}

fn first_ipv4(dev: Option<&Value>) -> Option<Ipv4Addr> {
    let infos = dev?.get("addr_info")?.as_array()?;
    for info in infos {
        if info.get("family").and_then(|v| v.as_str()) != Some("inet") {
            continue;
        }
        let local = info.get("local").and_then(|v| v.as_str())?;
        if let Ok(ip) = local.parse() {
            return Some(ip);
        }
    }
    None
}

fn first_ipv6(dev: Option<&Value>) -> Option<Ipv6Addr> {
    let infos = dev?.get("addr_info")?.as_array()?;
    for info in infos {
        if info.get("family").and_then(|v| v.as_str()) != Some("inet6") {
            continue;
        }
        if info.get("scope").and_then(|v| v.as_str()) == Some("link") {
            continue;
        }
        let local = info.get("local").and_then(|v| v.as_str())?;
        if let Ok(ip) = local.parse() {
            return Some(ip);
        }
    }
    None
}
