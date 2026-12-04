use std::collections::BTreeSet;

use anyhow::Result;

use crate::config::{FromRule, OwnedRoute, RULE_PREF_BASE, RULE_PREF_END};
use crate::nl;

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
    let mut used = BTreeSet::new();
    let mut out = Vec::new();
    for (iface, rule) in rules {
        let requested = rule.pref;
        let mut pref = requested.unwrap_or_else(|| hash_pref(iface, &rule.cidr, rule.table));
        while used.contains(&pref) {
            pref = if pref >= RULE_PREF_END {
                RULE_PREF_BASE
            } else {
                pref + 1
            };
        }
        if requested.is_some() && requested != Some(pref) {
            eprintln!(
                "craba: pref {} collides, using {pref} for {} {}",
                requested.unwrap(),
                iface,
                rule.cidr
            );
        }
        used.insert(pref);
        out.push(LiveRule {
            pref,
            cidr: rule.cidr.clone(),
            table: rule.table,
        });
    }
    out
}

fn hash_pref(iface: &str, cidr: &str, table: u32) -> u32 {
    let mut h: u32 = 2166136261;
    for b in iface
        .bytes()
        .chain(std::iter::once(b':'))
        .chain(cidr.bytes())
        .chain(table.to_le_bytes())
    {
        h ^= u32::from(b);
        h = h.wrapping_mul(16777619);
    }
    RULE_PREF_BASE + h % (RULE_PREF_END - RULE_PREF_BASE + 1)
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
            nl::rule_del_pref(rule.pref)?;
            log(format!(
                "rule del pref={} from={} table={}",
                rule.pref, rule.cidr, rule.table
            ));
        }
    }
    for rule in rules {
        if !current_rules.contains(rule) {
            if let Err(err) = nl::rule_add(rule.pref, &rule.cidr, rule.table, Some(200)) {
                eprintln!("craba: rule add with proto 200 failed ({err:#}), retrying");
                nl::rule_add(rule.pref, &rule.cidr, rule.table, None)?;
            }
            log(format!(
                "rule add pref={} from={} table={}",
                rule.pref, rule.cidr, rule.table
            ));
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
        nl::rule_del_pref(rule.pref)?;
        log(format!("rule sweep pref={}", rule.pref));
    }
    for route in list_routes()? {
        delete_route(&route)?;
    }
    Ok(())
}

fn add_route(route: &LiveRoute) -> Result<()> {
    nl::route_replace(&route.cidr, route.via.as_deref(), &route.dev, route.table)?;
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
    nl::route_delete(&route.cidr, route.via.as_deref(), &route.dev, route.table)?;
    log(format!(
        "route del {} dev {} table {}",
        route.cidr, route.dev, route.table
    ));
    Ok(())
}

fn list_rules() -> Result<Vec<LiveRule>> {
    let mut rules = Vec::new();
    for rule in nl::list_rules()? {
        if !(RULE_PREF_BASE..=RULE_PREF_END).contains(&rule.pref) {
            continue;
        }
        // proto 200 is ours. 0, kernel (2) and static (4) stay so an older
        // rule written before the proto attribute existed is still swept.
        if !matches!(rule.proto, None | Some(0) | Some(2) | Some(4) | Some(200)) {
            continue;
        }
        rules.push(LiveRule {
            pref: rule.pref,
            cidr: rule.cidr,
            table: rule.table,
        });
    }
    Ok(rules)
}

fn list_routes() -> Result<BTreeSet<LiveRoute>> {
    let mut routes = BTreeSet::new();
    for route in nl::list_routes()? {
        if route.proto != 200 {
            continue;
        }
        routes.insert(LiveRoute {
            cidr: route.cidr,
            via: route.via,
            dev: route.dev,
            table: route.table,
        });
    }
    Ok(routes)
}

fn log(line: String) {
    eprintln!("craba: {line}");
    let _ = std::io::Write::flush(&mut std::io::stderr());
}
