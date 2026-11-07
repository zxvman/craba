mod config;
mod control;
mod dataplane;
mod ipcmd;
mod link;
mod route;
mod watch;

use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{load_dir, migrate_dir, AddrMode, FromRule, IfaceSpec, L3Mode, OwnedRoute};
use crate::control::Overlay;
use crate::dataplane::Attached;
use crate::link::{inspect, Presence};
use crate::route::{assign_rules, desired_routes, sweep_startup, sync};

struct Live {
    addr: Ipv4Addr,
    l3_off: u32,
    gen: u32,
    spec: IfaceSpec,
    extra: Vec<config::PortMap>,
    attached: Attached,
    stats: [u64; 8],
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("craba: {err:#}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cmd = take_cmd()?;
    if matches!(cmd, Cmd::Help) {
        print_usage();
        return Ok(());
    }
    if let Cmd::Migrate(dir) = cmd {
        let n = migrate_dir(&dir)?;
        if n == 0 {
            eprintln!("craba: nothing to migrate in {}", dir.display());
        }
        return Ok(());
    }
    let Cmd::Run(dir) = cmd else {
        print_usage();
        return Ok(());
    };
    fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let _lock = take_lock(&dir)?;

    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;

    sweep_startup().context("sweep leftover craba routes")?;
    let overlay = Arc::new(Mutex::new(Overlay::default()));
    let sock = control::sock_path(&dir);
    if let Err(err) = control::spawn(sock.clone(), Arc::clone(&overlay)) {
        eprintln!("craba: control socket off: {err:#}");
    } else {
        log(format!("control {}", sock.display()));
    }
    let mut wake = match watch::Watch::open(&dir) {
        Ok(watch) => Some(watch),
        Err(err) => {
            eprintln!("craba: watch off: {err:#}");
            None
        }
    };
    log(format!("watching {}", dir.display()));
    log("ready");

    let mut live: HashMap<String, Live> = HashMap::new();
    while !stop.load(Ordering::Relaxed) {
        if let Err(err) = reconcile(&dir, &mut live, &overlay) {
            eprintln!("craba: {err:#}");
            let _ = io::stderr().flush();
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(watch) = wake.as_mut() {
            if let Err(err) = watch.wait(Duration::from_millis(500)) {
                eprintln!("craba: watch: {err:#}");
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
    sweep_startup().context("remove craba routes")?;
    let _ = fs::remove_file(sock);
    log("stopped");
    Ok(())
}

enum Cmd {
    Run(PathBuf),
    Migrate(PathBuf),
    Help,
}

fn take_cmd() -> Result<Cmd> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        return Ok(Cmd::Run(PathBuf::from(config::DEFAULT_DIR)));
    };
    match cmd.as_str() {
        "run" => {
            let Some(dir) = args.next() else {
                return Ok(Cmd::Help);
            };
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Run(PathBuf::from(dir)))
        }
        "migrate" => {
            let Some(dir) = args.next() else {
                return Ok(Cmd::Help);
            };
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Migrate(PathBuf::from(dir)))
        }
        _ => Ok(Cmd::Help),
    }
}

fn print_usage() {
    eprintln!(
        "\
craba 常驻监视接管目录里的网卡，只做包的搬运。

用法:
  craba
  craba run <接管目录>
  craba migrate <接管目录>

不带参数时监视 {dir}，交给 systemd 拉起。
`craba run` 用在测试，或另一个网络命名空间里的那一份。
`craba migrate` 把旧的行式文件转成 `<网卡>.toml`，原文改名为 `<网卡>.bak`。

文件名是 `<网卡>.toml`。控制面是 unix socket：`/run/craba.sock`（或目录里的 `craba.sock`）。
  LIST
  MAP ADD <iface> tcp|udp <ext> <ip> <port>
  MAP DEL <iface> tcp|udp <ext>

策略路由使用优先级 20000-20999，路由协议号 200。",
        dir = config::DEFAULT_DIR,
    );
}

fn take_lock(dir: &Path) -> Result<File> {
    let path = if dir == Path::new(config::DEFAULT_DIR) {
        PathBuf::from("/run/craba.lock")
    } else {
        dir.join(".craba.lock")
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok();
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        bail!("another craba is running ({})", path.display());
    }
    Ok(file)
}

fn reconcile(
    dir: &PathBuf,
    live: &mut HashMap<String, Live>,
    overlay: &Mutex<Overlay>,
) -> Result<()> {
    let specs = load_dir(dir)?;
    let extra_all = overlay.lock().unwrap();
    let mut ready: HashMap<String, (IfaceSpec, link::LinkAddr)> = HashMap::new();
    let mut rule_inputs: Vec<(String, FromRule)> = Vec::new();
    let mut route_inputs: Vec<(String, OwnedRoute)> = Vec::new();

    for spec in specs {
        match inspect(&spec.name) {
            Err(err) => {
                eprintln!("craba: skip {}: {err:#}", spec.name);
                continue;
            }
            Ok(Presence::Missing) => {}
            Ok(Presence::NoAddr { .. } | Presence::Ready(_)) => {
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
                match inspect(&spec.name) {
                    Ok(Presence::Ready(addr)) => {
                        ready.insert(spec.name.clone(), (spec, addr));
                    }
                    Ok(_) => {}
                    Err(err) => eprintln!("craba: skip {}: {err:#}", spec.name),
                }
            }
        }
    }

    if let Err(err) = sync(&assign_rules(&rule_inputs), &desired_routes(&route_inputs)) {
        eprintln!("craba: routes: {err:#}");
    }

    let gone: Vec<String> = live
        .keys()
        .filter(|name| !ready.contains_key(*name))
        .cloned()
        .collect();
    for name in gone {
        live.remove(&name);
        log(format!("detached {name}"));
    }

    for (name, (spec, mut addr)) in ready {
        if let AddrMode::Fixed(ip) = spec.addr {
            addr.addr = ip;
        }
        addr.l3_off = match spec.l3 {
            L3Mode::Ether => 14,
            L3Mode::Raw => 0,
            L3Mode::Auto => addr.l3_off,
        };
        let extra = extra_all.maps.get(&name).cloned().unwrap_or_default();
        let recreate = live
            .get(&name)
            .is_some_and(|item| item.l3_off != addr.l3_off);
        if recreate {
            live.remove(&name);
            log(format!("detached {name}"));
        }
        if !live.contains_key(&name) {
            match Attached::open(&name, addr.l3_off) {
                Ok(attached) => {
                    live.insert(
                        name.clone(),
                        Live {
                            addr: addr.addr,
                            l3_off: addr.l3_off,
                            gen: 0,
                            spec: spec.clone(),
                            extra: Vec::new(),
                            attached,
                            stats: [0; 8],
                        },
                    );
                    log(format!(
                        "attached {name} addr={} l3_off={}",
                        addr.addr, addr.l3_off
                    ));
                }
                Err(err) => {
                    eprintln!("craba: attach {name}: {err:#}");
                    continue;
                }
            }
        }
        let item = live.get_mut(&name).context("live iface")?;
        let addr_changed = item.addr != addr.addr || item.gen == 0;
        let need = addr_changed
            || item.spec != spec
            || item.extra != extra
            || item.l3_off != addr.l3_off;
        if addr_changed {
            item.gen = item.gen.wrapping_add(1).max(1);
        }
        if need {
            if item.gen == 0 {
                item.gen = 1;
            }
            item.addr = addr.addr;
            item.spec = spec.clone();
            item.extra = extra.clone();
            if let Err(err) = item.attached.configure(
                &spec,
                addr.addr,
                addr.addr6,
                addr.l3_off,
                item.gen,
                &extra,
            ) {
                eprintln!("craba: config {name}: {err:#}");
                continue;
            }
            log(format!(
                "config {name} addr={} gen={} maps={}",
                addr.addr,
                item.gen,
                spec.maps.len() + extra.len()
            ));
        }
        let _ = item.attached.gc(now_ns(), &spec);
        if let Ok(stats) = item.attached.stats() {
            if stats != item.stats {
                log(format!(
                    "stats {name} snat={} dnat={} rev={} drop={} err={} frag={} icmperr={} hairpin={}",
                    stats[0], stats[1], stats[2], stats[3], stats[4], stats[5], stats[6], stats[7]
                ));
                item.stats = stats;
            }
        }
    }
    Ok(())
}

fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn log(line: impl AsRef<str>) {
    eprintln!("craba: {}", line.as_ref());
    let _ = io::stderr().flush();
}
