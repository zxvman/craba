use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::ipcmd::ip_out;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkAddr {
    pub ifindex: u32,
    pub l3_off: u32,
    pub addr: Option<Ipv4Addr>,
    pub addr6: Option<Ipv6Addr>,
    pub v4_addrs: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Missing,
    Present(LinkAddr),
}

pub fn inspect(name: &str) -> Result<Presence> {
    let addr_text = match ip_out(&["-j", "addr", "show", "dev", name]) {
        Ok(text) => text,
        Err(_) => return Ok(Presence::Missing),
    };
    if addr_text.trim().is_empty() {
        return Ok(Presence::Missing);
    }
    let addr_json: Value = serde_json::from_str(&addr_text).context("ip addr json")?;
    let Some(dev) = addr_json.get(0) else {
        return Ok(Presence::Missing);
    };
    let Some(ifindex) = dev.get("ifindex").and_then(|v| v.as_u64()) else {
        return Ok(Presence::Missing);
    };
    let type_path = format!("/sys/class/net/{name}/type");
    let type_text = fs::read_to_string(&type_path).with_context(|| format!("read {type_path}"))?;
    let l3_off = if type_text.trim() == "1" { 14 } else { 0 };
    let v4_addrs = ipv4_addrs(Some(dev));
    Ok(Presence::Present(LinkAddr {
        ifindex: ifindex as u32,
        l3_off,
        addr: v4_addrs.first().copied(),
        addr6: first_ipv6(Some(dev)),
        v4_addrs,
    }))
}

fn ipv4_addrs(dev: Option<&Value>) -> Vec<Ipv4Addr> {
    let Some(infos) = dev
        .and_then(|d| d.get("addr_info"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for info in infos {
        if info.get("family").and_then(|v| v.as_str()) != Some("inet") {
            continue;
        }
        let Some(local) = info.get("local").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Ok(ip) = local.parse() {
            out.push(ip);
        }
    }
    out
}

fn first_ipv6(dev: Option<&Value>) -> Option<Ipv6Addr> {
    let infos = dev?.get("addr_info")?.as_array()?;
    let mut fallback = None;
    for info in infos {
        if info.get("family").and_then(|v| v.as_str()) != Some("inet6") {
            continue;
        }
        if info.get("scope").and_then(|v| v.as_str()) == Some("link") {
            continue;
        }
        let local = info.get("local").and_then(|v| v.as_str())?;
        let Ok(ip) = local.parse() else {
            continue;
        };
        if info.get("temporary").and_then(|v| v.as_bool()) == Some(true) {
            if fallback.is_none() {
                fallback = Some(ip);
            }
            continue;
        }
        return Some(ip);
    }
    fallback
}
