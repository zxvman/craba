use std::collections::BTreeSet;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::config::{FromRule, OwnedRoute, RULE_PREF_BASE, RULE_PREF_END};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveRule {
    pub pref: u32,
    pub cidr: String,
    pub table: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveRoute {
    pub cidr: String,
    pub via: Option<String>,
    pub dev: String,
    pub table: u32,
}

pub fn assign_rules(rules: &[(String, FromRule)]) -> Vec<LiveRule> {
    let mut sorted = rules.to_vec();
    sorted.sort();
    sorted
        .into_iter()
        .enumerate()
        .map(|(i, (_iface, rule))| LiveRule {
            pref: RULE_PREF_BASE + i as u32,
            cidr: rule.cidr,
            table: rule.table,
        })
        .collect()
}

pub fn desired_routes(items: &[(String, OwnedRoute)]) -> BTreeSet<LiveRoute> {
    items
        .iter()
        .map(|(dev, route)| LiveRoute {
            cidr: route.cidr.clone(),
            via: route.via.map(|ip| ip.to_string()),
            dev: dev.clone(),
            table: route.table,
        })
        .collect()
}

pub fn sync(rules: &[LiveRule], routes: &BTreeSet<LiveRoute>) -> Result<()> {
    let current_rules = list_rules()?;
    for rule in &current_rules {
        if !rules.contains(rule) {
            ip(&["rule", "del", "pref", &rule.pref.to_string()])?;
            log(format!("rule del pref={} from={} table={}", rule.pref, rule.cidr, rule.table));
        }
    }
    for rule in rules {
        if !current_rules.contains(rule) {
            ip(&[
                "rule",
                "add",
                "pref",
                &rule.pref.to_string(),
                "from",
                &rule.cidr,
                "lookup",
                &rule.table.to_string(),
            ])?;
            log(format!("rule add pref={} from={} table={}", rule.pref, rule.cidr, rule.table));
        }
    }

    let current_routes = list_routes()?;
    for route in &current_routes {
        if !routes.contains(route) {
            delete_route(route)?;
        }
    }
    for route in routes {
        if !current_routes.contains(&route) {
            add_route(route)?;
        }
    }
    Ok(())
}

pub fn sweep_startup() -> Result<()> {
    for rule in list_rules()? {
        ip(&["rule", "del", "pref", &rule.pref.to_string()])?;
        log(format!("rule sweep pref={}", rule.pref));
    }
    for route in list_routes()? {
        delete_route(&route)?;
    }
    Ok(())
}

fn add_route(route: &LiveRoute) -> Result<()> {
    let table = route.table.to_string();
    let mut args = vec!["route", "replace", route.cidr.as_str()];
    let via;
    if let Some(gw) = &route.via {
        via = gw.clone();
        args.extend(["via", via.as_str(), "dev", route.dev.as_str()]);
    } else {
        args.extend(["dev", route.dev.as_str()]);
    }
    args.extend(["table", table.as_str(), "proto", "200"]);
    ip(&args)?;
    log(format!(
        "route add {} dev {} via {} table {}",
        route.cidr,
        route.dev,
        route.via.as_deref().unwrap_or("-"),
        route.table
    ));
    Ok(())
}

fn delete_route(route: &LiveRoute) -> Result<()> {
    let table = route.table.to_string();
    let mut args = vec!["route", "del", route.cidr.as_str()];
    let via;
    if let Some(gw) = &route.via {
        via = gw.clone();
        args.extend(["via", via.as_str(), "dev", route.dev.as_str()]);
    } else {
        args.extend(["dev", route.dev.as_str()]);
    }
    args.extend(["table", table.as_str(), "proto", "200"]);
    ip(&args)?;
    log(format!("route del {} dev {} table {}", route.cidr, route.dev, route.table));
    Ok(())
}

fn list_rules() -> Result<Vec<LiveRule>> {
    let text = ip_out(&["-j", "rule", "show"])?;
    let json: Value = serde_json::from_str(&text).context("ip rule json")?;
    let mut rules = Vec::new();
    for item in json.as_array().context("ip rule array")? {
        let Some(pref) = item.get("priority").and_then(|v| v.as_u64()) else {
            continue;
        };
        if !(RULE_PREF_BASE as u64..=RULE_PREF_END as u64).contains(&pref) {
            continue;
        }
        let Some(src) = item.get("src").and_then(|v| v.as_str()) else {
            continue;
        };
        if src == "all" {
            continue;
        }
        let cidr = match item.get("srclen").and_then(|v| v.as_u64()) {
            Some(len) => format!("{src}/{len}"),
            None => src.to_string(),
        };
        let Some(table) = json_u32(item.get("table")) else {
            continue;
        };
        rules.push(LiveRule { pref: pref as u32, cidr, table });
    }
    Ok(rules)
}

fn list_routes() -> Result<BTreeSet<LiveRoute>> {
    let text = ip_out(&["-j", "route", "show", "table", "all", "proto", "200"])?;
    if text.trim().is_empty() {
        return Ok(BTreeSet::new());
    }
    let json: Value = serde_json::from_str(&text).context("ip route json")?;
    let mut routes = BTreeSet::new();
    for item in json.as_array().unwrap_or(&Vec::new()) {
        let Some(dev) = item.get("dev").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(table) = json_u32(item.get("table")) else {
            continue;
        };
        let cidr = match item.get("dst").and_then(|v| v.as_str()) {
            None | Some("default") => "0.0.0.0/0".to_string(),
            Some(dst) => dst.to_string(),
        };
        let via = item.get("gateway").and_then(|v| v.as_str()).map(|s| s.to_string());
        routes.insert(LiveRoute { cidr, via, dev: dev.to_string(), table });
    }
    Ok(routes)
}

fn json_u32(value: Option<&Value>) -> Option<u32> {
    let value = value?;
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).ok();
    }
    value.as_str()?.parse().ok()
}

fn ip(args: &[&str]) -> Result<()> {
    let output = Command::new("ip").args(args).output().context("run ip")?;
    if output.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&output.stderr);
    bail!("ip {} failed: {}", args.join(" "), err.trim());
}

fn ip_out(args: &[&str]) -> Result<String> {
    let output = Command::new("ip").args(args).output().context("run ip")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("ip {} failed: {}", args.join(" "), err.trim());
    }
    Ok(String::from_utf8(output.stdout).context("ip utf8")?)
}

fn log(line: String) {
    eprintln!("keel: {line}");
    let _ = std::io::Write::flush(&mut std::io::stderr());
}
