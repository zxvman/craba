mod config;
mod control;
mod dataplane;
mod link;
mod nl;
mod route;
mod watch;

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{load_path, migrate_dir, AddrMode, FromRule, IfaceSpec, L3Mode, OwnedRoute};
use crate::control::{IfaceSnap, Overlay, Snapshot};
use crate::dataplane::{Attached, Steered};
use crate::link::{inspect, Presence};
use crate::route::{assign_rules, desired_routes, sweep_startup, sync};

struct Live {
    addr: Ipv4Addr,
    addr6: Option<Ipv6Addr>,
    l3_off: u32,
    gen: u32,
    spec: IfaceSpec,
    extra: Vec<config::PortMap>,
    extra6: Vec<config::PortMap6>,
    attached: Attached,
    redirects: HashMap<String, Attached>,
    steers: HashMap<String, Steered>,
    stats: [u64; 8],
    last_gc: u64,
    filter6: bool,
    masq_ifindex: Vec<u32>,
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
    let Cmd::Run(path) = cmd else {
        print_usage();
        return Ok(());
    };
    prepare_source(&path)?;
    let watch_dir = config::source_dir(&path);
    let _lock = take_lock(&path)?;

    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;

    sweep_startup().context("sweep leftover craba routes")?;
    let overlay = Arc::new(Mutex::new(Overlay::default()));
    let snap = Arc::new(Mutex::new(Snapshot::default()));
    let sock = control::sock_path(&path);
    if let Err(err) = control::spawn(sock.clone(), Arc::clone(&overlay), Arc::clone(&snap)) {
        eprintln!("craba: control socket off: {err:#}");
    } else {
        log(format!("control {}", sock.display()));
    }
    let mut wake = match watch::Watch::open(&watch_dir) {
        Ok(watch) => Some(watch),
        Err(err) => {
            eprintln!("craba: watch off: {err:#}");
            None
        }
    };
    log(format!("watching {}", path.display()));
    if path == Path::new(config::DEFAULT_CONFIG) && Path::new(config::SYSTEM_CONFIG).is_file() {
        eprintln!(
            "craba: using {}, ignoring {}",
            config::DEFAULT_CONFIG,
            config::SYSTEM_CONFIG
        );
    }
    if config::is_config_file(&path) && !path.is_file() {
        eprintln!("craba: waiting for {}", path.display());
    }
    log("ready");

    let mut live: HashMap<String, Live> = HashMap::new();
    let mut cache = ReconcileCache {
        inspect_due: true,
        ..Default::default()
    };
    while !stop.load(Ordering::Relaxed) {
        if let Err(err) = reconcile(&path, &mut live, &overlay, &snap, &mut cache) {
            eprintln!("craba: {err:#}");
            let _ = io::stderr().flush();
        }
        cache.inspect_due = wake.is_none();
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(watch) = wake.as_mut() {
            match watch.wait(Duration::from_millis(500)) {
                Ok(true) => cache.inspect_due = true,
                Ok(false) => {}
                Err(err) => {
                    eprintln!("craba: watch: {err:#}");
                    wake = None;
                    cache.inspect_due = true;
                }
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

#[derive(Debug)]
enum Cmd {
    Run(PathBuf),
    Migrate(PathBuf),
    Help,
}

fn take_cmd() -> Result<Cmd> {
    parse_cmd(env::args().skip(1))
}

fn parse_cmd<I, S>(args: I) -> Result<Cmd>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Ok(Cmd::Run(config::resolve_default()));
    };
    let first = first.as_ref();
    if let Some(file) = first.strip_prefix("--config=") {
        if args.next().is_some() {
            return Ok(Cmd::Help);
        }
        return Ok(Cmd::Run(PathBuf::from(file)));
    }
    match first {
        "-h" | "--help" | "help" => Ok(Cmd::Help),
        "-c" | "--config" => {
            let Some(file) = args.next() else {
                return Ok(Cmd::Help);
            };
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Run(PathBuf::from(file.as_ref())))
        }
        "run" => {
            let Some(path) = args.next() else {
                return Ok(Cmd::Help);
            };
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Run(PathBuf::from(path.as_ref())))
        }
        "migrate" => {
            let Some(dir) = args.next() else {
                return Ok(Cmd::Help);
            };
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Migrate(PathBuf::from(dir.as_ref())))
        }
        s if s.starts_with('-') => Ok(Cmd::Help),
        s => {
            if args.next().is_some() {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Run(PathBuf::from(s)))
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
craba 常驻读配置文件，只做包的搬运。

用法:
  craba
  craba -c <配置文件>
  craba --config <配置文件>
  craba run <配置文件或接管目录>
  craba migrate <接管目录>

不带参数时先读 {config}，没有这份再读 {system}。推荐用前者，不改系统目录。
`-c` / `--config` 指定一份 TOML。`craba run` 用在测试：路径是文件就按 config.toml 读，是目录则读目录里的 `config.toml` 或 `<网卡>.toml`。
`craba migrate` 把旧的行式文件转成 `<网卡>.toml`，原文改名为 `<网卡>.bak`。

配置用 `[[iface]] name = \"...\"` 声明要接管的出口，每块网卡自己的 `[iface.nat]` / `[[iface.map]]`。NAT 和端口转发只发生在声明了的出口上。
控制面 unix socket：`/run/craba.sock`（或配置文件同目录的 `craba.sock`），权限 0600，仅 root。
  STATUS
  LIST
  MAP ADD <iface> tcp|udp <ext> <ip> <port>
  MAP DEL <iface> tcp|udp <ext>

策略路由使用优先级 20000-20999，路由协议号 200。",
        config = config::DEFAULT_CONFIG,
        system = config::SYSTEM_CONFIG,
    );
}

fn prepare_source(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if config::is_config_file(path) {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
        }
        return Ok(());
    }
    fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))?;
    Ok(())
}

fn flock_exclusive(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok();
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        bail!("another craba is running ({})", path.display());
    }
    Ok(file)
}

fn take_lock(dir: &Path) -> Result<Vec<File>> {
    let mut held = Vec::new();
    let meta = fs::metadata("/proc/self/ns/net").context("read netns")?;
    let path = PathBuf::from(format!("/run/craba/ns-{}.lock", meta.ino()));
    held.push(flock_exclusive(&path)?);
    let path = if config::is_default_source(dir) {
        PathBuf::from("/run/craba.lock")
    } else {
        config::source_dir(dir).join(".craba.lock")
    };
    held.push(flock_exclusive(&path)?);
    Ok(held)
}

#[derive(Default)]
struct ReconcileCache {
    links: HashMap<String, Presence>,
    last_rules: Vec<(String, FromRule)>,
    last_routes: Vec<(String, OwnedRoute)>,
    inspect_due: bool,
}

impl ReconcileCache {
    fn inspect(&mut self, name: &str) -> Result<Presence> {
        if !self.inspect_due {
            if let Some(p) = self.links.get(name) {
                return Ok(p.clone());
            }
        }
        let p = inspect(name)?;
        self.links.insert(name.to_string(), p.clone());
        Ok(p)
    }
}

fn resolve_masq_ifaces(names: &[String], cache: &mut ReconcileCache) -> Vec<u32> {
    let mut out = Vec::new();
    for name in names {
        match cache.inspect(name) {
            Ok(Presence::Present(info)) => {
                if info.ifindex != 0 && !out.contains(&info.ifindex) {
                    out.push(info.ifindex);
                }
            }
            Ok(Presence::Missing) | Err(_) => {}
        }
    }
    out
}

fn reconcile(
    dir: &PathBuf,
    live: &mut HashMap<String, Live>,
    overlay: &Mutex<Overlay>,
    snap: &Mutex<Snapshot>,
    cache: &mut ReconcileCache,
) -> Result<()> {
    let specs = load_path(dir)?;
    let extra_all = overlay.lock().unwrap().clone();
    let mut ready: HashMap<String, (IfaceSpec, link::LinkAddr)> = HashMap::new();
    let mut hold: HashSet<String> = HashSet::new();
    let mut rule_inputs: Vec<(String, FromRule)> = Vec::new();
    let mut route_inputs: Vec<(String, OwnedRoute)> = Vec::new();
    if cache.inspect_due {
        cache.links.clear();
    }

    for spec in specs {
        match cache.inspect(&spec.name) {
            Err(err) => {
                eprintln!("craba: skip {}: {err:#}", spec.name);
                if live.contains_key(&spec.name) {
                    hold.insert(spec.name.clone());
                }
                continue;
            }
            Ok(Presence::Missing) => {}
            Ok(Presence::Present(mut info)) => {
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
                if info.v4_addrs.len() > 1 {
                    eprintln!(
                        "craba: {}: {} IPv4 addresses {:?}; SNAT uses first {}",
                        spec.name,
                        info.v4_addrs.len(),
                        info.v4_addrs,
                        info.addr
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| "none".into())
                    );
                }
                if let AddrMode::Fixed(ip) = spec.addr {
                    if !info.v4_addrs.contains(&ip) {
                        eprintln!(
                            "craba: {}: addr={ip} is not on the NIC {:?}",
                            spec.name, info.v4_addrs
                        );
                    }
                    info.addr = Some(ip);
                }
                if info.addr.is_some() || info.addr6.is_some() {
                    ready.insert(spec.name.clone(), (spec, info));
                }
            }
        }
    }

    if rule_inputs != cache.last_rules || route_inputs != cache.last_routes {
        if let Err(err) = sync(&assign_rules(&rule_inputs), &desired_routes(&route_inputs)) {
            eprintln!("craba: routes: {err:#}");
        } else {
            cache.last_rules = rule_inputs;
            cache.last_routes = route_inputs;
        }
    }

    let gone: Vec<String> = live
        .keys()
        .filter(|name| !ready.contains_key(*name) && !hold.contains(*name))
        .cloned()
        .collect();
    for name in gone {
        live.remove(&name);
        log(format!("detached {name}"));
    }

    let enrolled: HashSet<String> = ready.keys().cloned().collect();
    let any_filter6 = ready.values().any(|(spec, _)| !spec.filters6.is_empty());
    for (name, (spec, mut addr)) in ready {
        let v4 = addr.addr.unwrap_or(Ipv4Addr::UNSPECIFIED);
        addr.l3_off = match spec.l3 {
            L3Mode::Ether => 14,
            L3Mode::Raw => 0,
            L3Mode::Auto => addr.l3_off,
        };
        let extra = extra_all.maps.get(&name).cloned().unwrap_or_default();
        let extra6 = extra_all.maps6.get(&name).cloned().unwrap_or_default();
        /* The v6 filter classifier is a separate BPF program. Loading it
         * twice in one process hangs the 6.12/7.0 verifier. One iface holds
         * it: the one that has v6 [[filter]] rules, or otherwise the first
         * iface so rules can be added later without a second load. */
        let slot_taken = live.values().any(|item| item.filter6);
        let holds = live.get(&name).is_some_and(|item| item.filter6);
        let want_filter6 = if holds || slot_taken {
            holds
        } else if any_filter6 {
            !spec.filters6.is_empty()
        } else {
            true
        };
        if !spec.filters6.is_empty() && !want_filter6 {
            if live.remove(&name).is_some() {
                log(format!("detached {name}"));
            }
            eprintln!(
                "craba: skip {name}: ipv6 filter program is already loaded on another interface"
            );
            continue;
        }
        let recreate = live.get(&name).is_some_and(|item| {
            item.l3_off != addr.l3_off || (!item.filter6 && !spec.filters6.is_empty())
        });
        if recreate {
            live.remove(&name);
            log(format!("detached {name}"));
        }
        if !live.contains_key(&name) {
            log(format!(
                "opening {name} l3_off={} filter6={want_filter6}",
                addr.l3_off
            ));
            match Attached::open(&name, addr.l3_off, want_filter6) {
                Ok(attached) => {
                    live.insert(
                        name.clone(),
                        Live {
                            addr: v4,
                            addr6: addr.addr6,
                            l3_off: addr.l3_off,
                            gen: 0,
                            spec: spec.clone(),
                            extra: Vec::new(),
                            extra6: Vec::new(),
                            attached,
                            redirects: HashMap::new(),
                            steers: HashMap::new(),
                            stats: [0; 8],
                            last_gc: 0,
                            filter6: want_filter6,
                            masq_ifindex: Vec::new(),
                        },
                    );
                    log(format!(
                        "attached {name} addr={v4} l3_off={} masq={} maps={}",
                        addr.l3_off,
                        spec.masquerade as u8,
                        spec.maps.len()
                    ));
                }
                Err(err) => {
                    eprintln!("craba: attach {name}: {err:#}");
                    continue;
                }
            }
        }
        let item = live.get_mut(&name).context("live iface")?;
        let masq_ifindex = resolve_masq_ifaces(&spec.masq_ifaces, cache);
        let addr_changed = item.addr != v4 || item.addr6 != addr.addr6 || item.gen == 0;
        let need = addr_changed
            || item.spec != spec
            || item.extra != extra
            || item.extra6 != extra6
            || item.l3_off != addr.l3_off
            || item.masq_ifindex != masq_ifindex;
        if addr_changed {
            item.gen = item.gen.wrapping_add(1).max(1);
        }
        if need {
            if item.gen == 0 {
                item.gen = 1;
            }
            if let Err(err) = item.attached.configure(
                &spec,
                v4,
                addr.addr6,
                addr.l3_off,
                item.gen,
                &extra,
                &extra6,
                false,
                v4,
                addr.addr6,
                &masq_ifindex,
            ) {
                eprintln!("craba: config {name}: {err:#}");
                continue;
            }
            item.addr = v4;
            item.addr6 = addr.addr6;
            item.spec = spec.clone();
            item.extra = extra.clone();
            item.extra6 = extra6.clone();
            item.masq_ifindex = masq_ifindex;
            log(format!(
                "config {name} addr={v4} gen={} maps={}",
                item.gen,
                dataplane::merge_port_maps(&spec.maps, &extra).len()
                    + dataplane::merge_port_maps6(&spec.maps6, &extra6).len()
            ));
        }
        {
            let spec = item.spec.clone();
            let extra = item.extra.clone();
            let extra6 = item.extra6.clone();
            let v4 = item.addr;
            let addr6 = item.addr6;
            let gen = item.gen;
            if let Err(err) = sync_redirects(
                item, &spec, v4, addr6, gen, &extra, &extra6, &enrolled, cache, need,
            ) {
                eprintln!("craba: redirect {name}: {err:#}");
            }
            let refresh_steer = need || cache.inspect_due;
            let l3_off = item.l3_off;
            let via = spec.steer_via;
            if let Err(err) = sync_steers(
                item,
                &spec,
                &name,
                l3_off,
                via,
                &enrolled,
                cache,
                refresh_steer,
            ) {
                eprintln!("craba: steer {name}: {err:#}");
            }
        }
        let now = now_ns();
        if now.saturating_sub(item.last_gc) >= 30_000_000_000 {
            let _ = item.attached.gc(now, &spec);
            for redir in item.redirects.values_mut() {
                let _ = redir.gc(now, &spec);
            }
            item.last_gc = now;
        }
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
    let owned: HashSet<String> = live.keys().cloned().collect();
    for (owner, item) in live.iter_mut() {
        item.redirects.retain(|n, _| {
            let keep = !owned.contains(n);
            if !keep {
                log(format!("detached {n} redirect-for {owner}"));
            }
            keep
        });
    }
    let mut ifaces = Vec::new();
    for (name, item) in live.iter() {
        let maps = dataplane::merge_port_maps(&item.spec.maps, &item.extra);
        let maps6 = dataplane::merge_port_maps6(&item.spec.maps6, &item.extra6);
        let mut redirects: Vec<String> = item.redirects.keys().cloned().collect();
        redirects.sort();
        let mut steers: Vec<String> = item.steers.keys().cloned().collect();
        steers.sort();
        ifaces.push(IfaceSnap {
            name: name.clone(),
            addr: item.addr.to_string(),
            addr6: item.addr6.map(|a| a.to_string()),
            l3_off: item.l3_off,
            masquerade: item.spec.masquerade,
            masquerade6: item.spec.masquerade6,
            maps,
            maps6,
            redirects,
            steers,
        });
    }
    ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    snap.lock().unwrap().ifaces = ifaces;
    Ok(())
}

fn sync_redirects(
    item: &mut Live,
    spec: &IfaceSpec,
    v4: Ipv4Addr,
    addr6: Option<Ipv6Addr>,
    gen: u32,
    extra: &[config::PortMap],
    extra6: &[config::PortMap6],
    enrolled: &HashSet<String>,
    cache: &mut ReconcileCache,
    refresh: bool,
) -> Result<()> {
    let want: std::collections::HashSet<String> = spec
        .redirect_from
        .iter()
        .filter(|n| *n != &spec.name)
        .cloned()
        .collect();
    item.redirects.retain(|n, _| {
        let keep = want.contains(n) && !enrolled.contains(n);
        if !keep {
            log(format!("detached {n} redirect-for {}", spec.name));
        }
        keep
    });
    for ifname in &want {
        if enrolled.contains(ifname) {
            eprintln!("craba: skip redirect {ifname}: has its own takeover file");
            continue;
        }
        let info = match cache.inspect(ifname)? {
            Presence::Present(info) => info,
            Presence::Missing => continue,
        };
        let l3 = match spec.l3 {
            L3Mode::Ether => 14,
            L3Mode::Raw => 0,
            L3Mode::Auto => info.l3_off,
        };
        if info.addr.is_none() && info.addr6.is_none() {
            continue;
        }
        let self_ip = info.addr.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let fresh = !item.redirects.contains_key(ifname);
        if fresh {
            let attached = Attached::open(ifname, l3, false)?;
            log(format!(
                "attached {ifname} redirect-for {} addr={v4} l3_off={l3}",
                spec.name
            ));
            item.redirects.insert(ifname.clone(), attached);
        }
        if !fresh && !refresh {
            continue;
        }
        let mut rspec = spec.clone();
        rspec.masquerade = false;
        rspec.masquerade6 = false;
        rspec.policy_egress_deny = false;
        rspec.policy_ingress_deny = false;
        rspec.filters.clear();
        rspec.filters6.clear();
        /* Hairpin SNAT uses this NIC's own address. Without it the reply
         * never returns here, so do not publish that family's maps. */
        let pass_extra: &[config::PortMap] = if info.addr.is_some() { extra } else { &[] };
        let pass_extra6: &[config::PortMap6] = if info.addr6.is_some() { extra6 } else { &[] };
        if info.addr.is_none() {
            rspec.maps.clear();
        }
        if info.addr6.is_none() {
            rspec.maps6.clear();
        }
        let nmaps = rspec.maps.len() + pass_extra.len() + rspec.maps6.len() + pass_extra6.len();
        item.redirects.get_mut(ifname).unwrap().configure(
            &rspec,
            v4,
            addr6,
            l3,
            gen,
            pass_extra,
            pass_extra6,
            true,
            self_ip,
            info.addr6,
            &[],
        )?;
        log(format!(
            "config {ifname} redirect-for {} maps={nmaps} lan6={}",
            spec.name,
            info.addr6
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "none".into())
        ));
    }
    Ok(())
}

fn sync_steers(
    item: &mut Live,
    spec: &IfaceSpec,
    owner: &str,
    owner_l3: u32,
    via: Option<Ipv4Addr>,
    enrolled: &HashSet<String>,
    cache: &mut ReconcileCache,
    refresh: bool,
) -> Result<()> {
    let want: HashSet<String> = spec
        .steer_from
        .iter()
        .filter(|n| *n != owner)
        .cloned()
        .collect();
    item.steers.retain(|n, _| {
        let keep = want.contains(n) && !enrolled.contains(n);
        if !keep {
            log(format!("detached {n} steer-for {owner}"));
        }
        keep
    });
    let target = match cache.inspect(owner)? {
        Presence::Present(info) if info.ifindex != 0 => info.ifindex,
        _ => return Ok(()),
    };
    let target_l3 = owner_l3 == 0;
    for ifname in &want {
        if enrolled.contains(ifname) {
            eprintln!("craba: skip steer {ifname}: has its own takeover file");
            continue;
        }
        let info = match cache.inspect(ifname)? {
            Presence::Present(info) => info,
            Presence::Missing => continue,
        };
        let l3 = info.l3_off;
        let fresh = !item.steers.contains_key(ifname);
        if fresh {
            let steered = Steered::open(ifname, l3)?;
            log(format!("attached {ifname} steer-for {owner}"));
            item.steers.insert(ifname.clone(), steered);
        }
        if !fresh && !refresh {
            continue;
        }
        item.steers
            .get_mut(ifname)
            .unwrap()
            .configure(target, target_l3, via)?;
        log(format!(
            "config {ifname} steer-for {owner} target={target} l3={}",
            target_l3 as u8
        ));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn run_path(cmd: Cmd) -> PathBuf {
        match cmd {
            Cmd::Run(path) => path,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn parse_cmd_default_is_config_file() {
        let path = run_path(parse_cmd(Vec::<&str>::new()).unwrap());
        assert_eq!(path, config::resolve_default());
    }

    #[test]
    fn parse_cmd_dash_c() {
        let path = run_path(parse_cmd(["-c", "/tmp/a.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/a.toml"));
        let path = run_path(parse_cmd(["--config", "/tmp/b.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/b.toml"));
        let path = run_path(parse_cmd(["--config=/tmp/c.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/c.toml"));
        let path = run_path(parse_cmd(["/tmp/d.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/d.toml"));
    }

    #[test]
    fn parse_cmd_run_and_migrate() {
        let path = run_path(parse_cmd(["run", "/tmp/ns"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/ns"));
        match parse_cmd(["migrate", "/tmp/old"]).unwrap() {
            Cmd::Migrate(dir) => assert_eq!(dir, PathBuf::from("/tmp/old")),
            other => panic!("expected Migrate, got {other:?}"),
        }
        assert!(matches!(parse_cmd(["-h"]).unwrap(), Cmd::Help));
        assert!(matches!(parse_cmd(["-c"]).unwrap(), Cmd::Help));
        assert!(matches!(parse_cmd(["-c", "a", "b"]).unwrap(), Cmd::Help));
    }
}
