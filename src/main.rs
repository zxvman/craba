mod config;
mod dataplane;
mod link;
mod route;
mod watch;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::config::{load_dir, FromRule, IfaceSpec, OwnedRoute};
use crate::dataplane::Attached;
use crate::link::{inspect, Presence};
use crate::route::{assign_rules, desired_routes, sweep_startup, sync, LiveRule};

struct Live {
    addr: Ipv4Addr,
    l3_off: u32,
    gen: u32,
    maps: Vec<config::PortMap>,
    attached: Attached,
    stats: [u64; 4],
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("keel: {err:#}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let Some(dir) = take_dir()? else {
        eprintln!(
            "\
keel 常驻监视接管目录里的网卡，只做包的搬运。

用法:
  keel
  keel run <接管目录>

不带参数时监视 {dir}，交给 systemd 拉起。
`keel run` 用在测试，或另一个网络命名空间里的那一份。

文件名是网卡名。地址用网卡上已经有的 IPv4，keel 不分配地址。
从这块网卡转发出去的包，源地址改成这个地址；回来的包改回。

  map tcp <外部端口> <内部地址> <内部端口>
  map udp <外部端口> <内部地址> <内部端口>
  from <网段> table <表号>
  route <网段> dev table <表号>
  route <网段> via <下一跳> table <表号>

策略路由使用优先级 20000-20999，路由协议号 200。名字从目录删除后，这两样会被撤掉。
放进目录的是出口网卡：物理口、wg、tun。容器桥自己留着直连路由即可。",
            dir = config::DEFAULT_DIR,
        );
        return Ok(());
    };
    fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;

    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;

    sweep_startup().context("sweep leftover keel routes")?;
    let mut wake = match watch::Watch::open(&dir) {
        Ok(watch) => Some(watch),
        Err(err) => {
            eprintln!("keel: watch off: {err:#}");
            None
        }
    };
    log(format!("watching {}", dir.display()));
    log("ready");

    let mut live: HashMap<String, Live> = HashMap::new();
    while !stop.load(Ordering::Relaxed) {
        if let Err(err) = reconcile(&dir, &mut live) {
            eprintln!("keel: {err:#}");
            let _ = io::stderr().flush();
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(watch) = wake.as_mut() {
            if let Err(err) = watch.wait(Duration::from_millis(500)) {
                eprintln!("keel: watch: {err:#}");
                wake = None;
            }
        } else {
            for _ in 0..5 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    live.clear();
    sweep_startup().context("remove keel routes")?;
    log("stopped");
    Ok(())
}

fn take_dir() -> Result<Option<PathBuf>> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        return Ok(Some(PathBuf::from(config::DEFAULT_DIR)));
    };
    if cmd == "run" {
        let Some(dir) = args.next() else {
            return Ok(None);
        };
        if args.next().is_some() {
            return Ok(None);
        }
        return Ok(Some(PathBuf::from(dir)));
    }
    Ok(None)
}

fn reconcile(dir: &PathBuf, live: &mut HashMap<String, Live>) -> Result<()> {
    let specs = load_dir(dir)?;
    let mut ready: HashMap<String, (IfaceSpec, link::LinkAddr)> = HashMap::new();
    let mut rule_inputs: Vec<(String, FromRule)> = Vec::new();
    let mut route_inputs: Vec<(String, OwnedRoute)> = Vec::new();

    for spec in specs {
        match inspect(&spec.name)? {
            Presence::Missing => {}
            Presence::NoAddr { .. } | Presence::Ready(_) => {
                rule_inputs.extend(
                    spec.rules
                        .iter()
                        .cloned()
                        .map(|rule| (spec.name.clone(), rule)),
                );
                route_inputs.extend(
                    spec.routes
                        .iter()
                        .cloned()
                        .map(|route| (spec.name.clone(), route)),
                );
                if let Presence::Ready(addr) = inspect(&spec.name)? {
                    ready.insert(spec.name.clone(), (spec, addr));
                }
            }
        }
    }

    let rules: Vec<LiveRule> = assign_rules(&rule_inputs);
    let routes = desired_routes(&route_inputs);
    sync(&rules, &routes)?;

    let gone: Vec<String> = live
        .keys()
        .filter(|name| !ready.contains_key(*name))
        .cloned()
        .collect();
    for name in gone {
        live.remove(&name);
        log(format!("detached {name}"));
    }

    for (name, (spec, addr)) in ready {
        let recreate = live
            .get(&name)
            .is_some_and(|item| item.l3_off != addr.l3_off);
        if recreate {
            live.remove(&name);
            log(format!("detached {name}"));
        }
        if !live.contains_key(&name) {
            let attached = Attached::open(&name, addr.l3_off)?;
            live.insert(
                name.clone(),
                Live {
                    addr: addr.addr,
                    l3_off: addr.l3_off,
                    gen: 0,
                    maps: Vec::new(),
                    attached,
                    stats: [0; 4],
                },
            );
            log(format!(
                "attached {name} addr={} l3_off={}",
                addr.addr, addr.l3_off
            ));
        }
        let item = live.get_mut(&name).context("live iface")?;
        if item.addr != addr.addr || item.maps != spec.maps || item.gen == 0 {
            item.gen = item.gen.wrapping_add(1).max(1);
            item.addr = addr.addr;
            item.maps = spec.maps.clone();
            item.attached
                .configure(addr.addr, addr.l3_off, item.gen, &spec.maps)?;
            log(format!(
                "config {name} addr={} gen={} maps={}",
                addr.addr,
                item.gen,
                spec.maps.len()
            ));
        }
        if let Ok(stats) = item.attached.stats() {
            if stats != item.stats {
                log(format!(
                    "stats {name} snat={} dnat={} rev={} err={}",
                    stats[0], stats[1], stats[2], stats[3]
                ));
                item.stats = stats;
            }
        }
    }
    Ok(())
}

fn log(line: impl AsRef<str>) {
    eprintln!("keel: {}", line.as_ref());
    let _ = io::stderr().flush();
}
