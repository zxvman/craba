mod config;
mod control;
mod dataplane;
mod events;
mod link;
mod nl;
mod route;
mod tui;
mod watch;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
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

use crate::config::{
    filter_action_name, load_path, migrate_dir, AddrMode, FromRule, IfaceSpec, L3Mode, OwnedRoute,
};
use crate::control::{IfaceSnap, Overlay, RuleSnap, Snapshot};
use crate::dataplane::{Attached, Steered};
use crate::events::{EventLog, LogFormat};
use crate::link::{inspect, Presence};
use crate::route::{assign_rules, desired_routes, sweep_startup, sync};
use crate::tui::{Terminal, TuiAction, TuiApp};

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
    stats: [u64; 10],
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
    match cmd {
        Cmd::Help => {
            print_usage();
            return Ok(());
        }
        Cmd::Migrate(dir) => {
            let n = migrate_dir(&dir)?;
            if n == 0 {
                eprintln!("craba: nothing to migrate in {}", dir.display());
            }
            return Ok(());
        }
        Cmd::Check(path) => {
            check_config(&path)?;
            return Ok(());
        }
        Cmd::Status { path, no_tui } => {
            let sock = control::sock_path(&path);
            if !no_tui {
                match Terminal::enter() {
                    Ok(mut term) if term.active() => return run_status_tui(&sock, &mut term),
                    Ok(_) => {}
                    Err(err) => eprintln!("craba: tui off: {err:#}"),
                }
            }
            let reply = cli_request(&sock, "STATUS")?;
            println!("{reply}");
            return Ok(());
        }
        Cmd::Stats { path, json } => {
            let sock = control::sock_path(&path);
            let line = if json { "STATS JSON" } else { "STATS" };
            let reply = cli_request(&sock, line)?;
            println!("{reply}");
            return Ok(());
        }
        Cmd::Reload { path } => {
            let sock = control::sock_path(&path);
            let reply = cli_request(&sock, "RELOAD")?;
            println!("{reply}");
            return Ok(());
        }
        Cmd::Run {
            path,
            no_tui,
            format,
        } => run_daemon(path, no_tui, format),
    }
}

fn cli_request(sock: &Path, line: &str) -> Result<String> {
    let reply = tui::connect_socket(sock, line)?;
    if reply.starts_with("err") {
        bail!("{reply}");
    }
    Ok(reply)
}

fn run_status_tui(sock: &Path, term: &mut Terminal) -> Result<()> {
    let mut app = TuiApp::new();
    let mut snap = Snapshot::default();
    let mut events = VecDeque::new();
    let client_start = now_ns();
    let mut need_fetch = true;
    loop {
        let action = app.handle_keys(&term.read_keys());
        match action {
            TuiAction::Quit => break,
            TuiAction::Refresh => need_fetch = true,
            TuiAction::None => {}
        }
        if need_fetch || !app.paused() {
            let text = tui::connect_socket(sock, "SNAPSHOT")?;
            let (s, e) = control::decode_snapshot(&text)?;
            snap = s;
            events = e;
            need_fetch = false;
        }
        let now = now_ns();
        let started = if snap.started_ns != 0 {
            snap.started_ns
        } else {
            client_start
        };
        let mut out = io::stdout();
        app.render(&mut out, &snap, &events, now, now.saturating_sub(started))?;
        thread::sleep(Duration::from_millis(120));
    }
    Ok(())
}

fn check_config(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!("config not found: {}", path.display());
    }
    let specs = load_path(path)?;
    println!("ok {} iface(s)", specs.len());
    Ok(())
}

fn run_daemon(path: PathBuf, no_tui: bool, format: LogFormat) -> Result<()> {
    prepare_source(&path)?;
    let watch_dir = config::source_dir(&path);
    let _lock = take_lock(&path)?;

    let stop = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload))?;

    sweep_startup().context("sweep leftover craba routes")?;
    let overlay = Arc::new(Mutex::new(Overlay::default()));
    let snap = Arc::new(Mutex::new(Snapshot::default()));
    let sock = control::sock_path(&path);
    if let Err(err) = control::spawn(
        sock.clone(),
        Arc::clone(&overlay),
        Arc::clone(&snap),
        Arc::clone(&reload),
    ) {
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

    let mut term = if no_tui {
        None
    } else {
        match Terminal::enter() {
            Ok(t) if t.active() => Some(t),
            Ok(_) => None,
            Err(err) => {
                eprintln!("craba: tui off: {err:#}");
                None
            }
        }
    };
    let start_ns = now_ns();
    {
        let mut s = snap.lock().unwrap();
        s.started_ns = start_ns;
    }
    let mut app = TuiApp::new();
    let mut event_log = EventLog::new(format);

    let mut live: HashMap<String, Live> = HashMap::new();
    let mut cache = ReconcileCache {
        inspect_due: true,
        ..Default::default()
    };
    while !stop.load(Ordering::Relaxed) {
        if reload.swap(false, Ordering::Acquire) {
            cache.inspect_due = true;
        }
        if let Err(err) = reconcile(
            &path,
            &mut live,
            &overlay,
            &snap,
            &mut cache,
            &mut event_log,
        ) {
            eprintln!("craba: {err:#}");
            let _ = io::stderr().flush();
        }
        let now = now_ns();
        event_log.flush(now, term.is_none());
        {
            let mut s = snap.lock().unwrap();
            s.events = event_log.recent().iter().cloned().collect();
        }
        if let Some(t) = term.as_mut() {
            let action = app.handle_keys(&t.read_keys());
            match action {
                TuiAction::Quit => stop.store(true, Ordering::Relaxed),
                TuiAction::Refresh => cache.inspect_due = true,
                TuiAction::None => {}
            }
            let snap_guard = snap.lock().unwrap();
            let mut out = io::stdout();
            let _ = app.render(
                &mut out,
                &snap_guard,
                event_log.recent(),
                now,
                now.saturating_sub(start_ns),
            );
        }
        cache.inspect_due = wake.is_none();
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let timeout = if term.is_some() {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(500)
        };
        if let Some(watch) = wake.as_mut() {
            match watch.wait(timeout) {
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
    drop(term);
    live.clear();
    sweep_startup().context("remove craba routes")?;
    let _ = fs::remove_file(sock);
    log("stopped");
    Ok(())
}

#[derive(Debug)]
enum Cmd {
    Run {
        path: PathBuf,
        no_tui: bool,
        format: LogFormat,
    },
    Check(PathBuf),
    Status {
        path: PathBuf,
        no_tui: bool,
    },
    Stats {
        path: PathBuf,
        json: bool,
    },
    Reload {
        path: PathBuf,
    },
    Migrate(PathBuf),
    Help,
}

fn take_cmd() -> Result<Cmd> {
    parse_cmd(env::args().skip(1))
}

struct RunOpts {
    path: Option<PathBuf>,
    no_tui: bool,
    format: LogFormat,
}

fn parse_run_opts(args: &[String]) -> Option<RunOpts> {
    let mut path = None;
    let mut no_tui = false;
    let mut format = LogFormat::Text;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--no-tui" => no_tui = true,
            "-c" | "--config" => {
                i += 1;
                let value = args.get(i)?;
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(value));
            }
            "--format" => {
                i += 1;
                format = parse_format(args.get(i)?)?;
            }
            _ if arg.starts_with("--config=") => {
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(&arg["--config=".len()..]));
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format(&arg["--format=".len()..])?;
            }
            _ if arg.starts_with('-') => return None,
            _ => {
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }
    Some(RunOpts {
        path,
        no_tui,
        format,
    })
}

fn parse_format(text: &str) -> Option<LogFormat> {
    match text {
        "text" => Some(LogFormat::Text),
        "json" => Some(LogFormat::Json),
        _ => None,
    }
}

fn parse_config_path(args: &[String]) -> Option<PathBuf> {
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-c" | "--config" => {
                i += 1;
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(args.get(i)?));
            }
            _ if arg.starts_with("--config=") => {
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(&arg["--config=".len()..]));
            }
            _ if arg.starts_with('-') => return None,
            _ => {
                if path.is_some() {
                    return None;
                }
                path = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }
    Some(path.unwrap_or_else(config::resolve_default))
}

fn parse_cmd<I, S>(args: I) -> Result<Cmd>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let Some(first) = args.first() else {
        return Ok(Cmd::Run {
            path: config::resolve_default(),
            no_tui: false,
            format: LogFormat::Text,
        });
    };
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Cmd::Help),
        "migrate" => {
            if args.len() != 2 {
                return Ok(Cmd::Help);
            }
            Ok(Cmd::Migrate(PathBuf::from(&args[1])))
        }
        "check" => match parse_config_path(&args[1..]) {
            Some(path) => Ok(Cmd::Check(path)),
            None => Ok(Cmd::Help),
        },
        "status" => {
            let rest: Vec<String> = args[1..].to_vec();
            let no_tui = rest.iter().any(|a| a == "--no-tui");
            let filtered: Vec<String> = rest.into_iter().filter(|a| a != "--no-tui").collect();
            match parse_config_path(&filtered) {
                Some(path) => Ok(Cmd::Status { path, no_tui }),
                None => Ok(Cmd::Help),
            }
        }
        "reload" => match parse_config_path(&args[1..]) {
            Some(path) => Ok(Cmd::Reload { path }),
            None => Ok(Cmd::Help),
        },
        "stats" => {
            let rest: Vec<String> = args[1..].to_vec();
            let json = rest.iter().any(|a| a == "--json");
            let filtered: Vec<String> = rest.into_iter().filter(|a| a != "--json").collect();
            match parse_config_path(&filtered) {
                Some(path) => Ok(Cmd::Stats { path, json }),
                None => Ok(Cmd::Help),
            }
        }
        "run" => match parse_run_opts(&args[1..]) {
            Some(opts) => Ok(Cmd::Run {
                path: opts.path.unwrap_or_else(config::resolve_default),
                no_tui: opts.no_tui,
                format: opts.format,
            }),
            None => Ok(Cmd::Help),
        },
        _ => match parse_run_opts(&args) {
            Some(opts) => Ok(Cmd::Run {
                path: opts.path.unwrap_or_else(config::resolve_default),
                no_tui: opts.no_tui,
                format: opts.format,
            }),
            None => Ok(Cmd::Help),
        },
    }
}

fn print_usage() {
    eprintln!(
        r#"
craba - TC eBPF packet dataplane driven by numbered rules.

Usage:
  craba [--no-tui] [--format text|json]
  craba -c <config> [--no-tui] [--format text|json]
  craba --config <config> [--no-tui] [--format text|json]
  craba run <config-or-dir> [--no-tui] [--format text|json]
  craba check [-c <config>]
  craba status [--no-tui] [-c <config>]
  craba stats [--json] [-c <config>]
  craba reload [-c <config>]
  craba help

Default config: {config} (fallback: {system}).
-c / --config reads one TOML file. run accepts a config file or a directory
containing config.toml / *.toml. With a terminal, run and status open a TUI;
--no-tui prints plain text. --format json emits event logs as JSON lines.
status / stats / reload talk to the running daemon over the control socket.

Config format:
  version = 1

  [rules.200]
  tag = "web-dnat"
  iif = "enp2s0"
  proto = "tcp"
  dport = [8080, 8443]
  action = {{ type = "dnat", to = "10.10.10.20:80" }}

Rules are matched by ascending numeric ID. Mount points are inferred from
iif (ingress) / oif (egress); rules without either use all inferred hooks,
or the default-route interface egress when no hook is configured. Actions:
accept, drop, reject, limit, mark, snat/masquerade, dnat, redirect.

Control socket: /run/craba.sock (or craba.sock next to the config), mode 0600,
root only. Commands:
  STATUS | LIST | STATS [JSON] | SNAPSHOT | RELOAD
  MAP ADD <iface> tcp|udp <ext> <ip> <port>
  MAP DEL <iface> tcp|udp <ext>"#,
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
    event_log: &mut EventLog,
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
                            stats: [0; 10],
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
                    "stats {name} snat={} dnat={} rev={} drop={} err={} frag={} icmperr={} hairpin={} reject={} limit={}",
                    stats[0], stats[1], stats[2], stats[3], stats[4], stats[5], stats[6], stats[7],
                    stats[8], stats[9]
                ));
                item.stats = stats;
            }
        }
        if let Ok(raw_events) = item.attached.drain_events() {
            let spec = item.spec.clone();
            for ev in raw_events {
                event_log.record_raw(&name, &spec, ev);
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
        let hook = item.attached.hook_stats().unwrap_or([(0, 0); 2]);
        let rule_stats = item
            .attached
            .rule_stats()
            .unwrap_or_else(|_| vec![(0, 0, 0); 80]);
        let rules = build_rule_snaps(&item.spec, &rule_stats);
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
            stats: item.stats.to_vec(),
            hook,
            rules,
        });
    }
    ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    snap.lock().unwrap().ifaces = ifaces;
    Ok(())
}

fn build_rule_snaps(spec: &IfaceSpec, stats: &[(u64, u64, u64)]) -> Vec<RuleSnap> {
    let mut aggs: BTreeMap<u32, (u64, u64, u64)> = BTreeMap::new();
    for (i, f) in spec.filters.iter().enumerate() {
        let (hits, bytes, last_ns) = stats.get(i).copied().unwrap_or((0, 0, 0));
        let e = aggs.entry(f.id).or_insert((0, 0, 0));
        e.0 += hits;
        e.1 += bytes;
        e.2 = e.2.max(last_ns);
    }
    for (i, f) in spec.filters6.iter().enumerate() {
        let (hits, bytes, last_ns) = stats.get(64 + i).copied().unwrap_or((0, 0, 0));
        let e = aggs.entry(f.id).or_insert((0, 0, 0));
        e.0 += hits;
        e.1 += bytes;
        e.2 = e.2.max(last_ns);
    }
    if !spec.rule_meta.is_empty() {
        let mut out: Vec<RuleSnap> = spec
            .rule_meta
            .iter()
            .map(|m| {
                let (hits, bytes, last_ns) = aggs.get(&m.id).copied().unwrap_or((0, 0, 0));
                RuleSnap {
                    rule: m.id,
                    tag: m.tag.clone(),
                    action: m.action.clone(),
                    hits,
                    bytes,
                    last_ns,
                }
            })
            .collect();
        out.sort_by_key(|r| r.rule);
        return out;
    }
    let mut out = Vec::new();
    for (i, f) in spec.filters.iter().enumerate() {
        let (hits, bytes, last_ns) = stats.get(i).copied().unwrap_or((0, 0, 0));
        out.push(RuleSnap {
            rule: f.id,
            tag: f.tag.clone(),
            action: filter_action_name(f.action).to_string(),
            hits,
            bytes,
            last_ns,
        });
    }
    for (i, f) in spec.filters6.iter().enumerate() {
        let (hits, bytes, last_ns) = stats.get(64 + i).copied().unwrap_or((0, 0, 0));
        out.push(RuleSnap {
            rule: f.id,
            tag: f.tag.clone(),
            action: filter_action_name(f.action).to_string(),
            hits,
            bytes,
            last_ns,
        });
    }
    out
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
    if tui::globally_active() {
        return;
    }
    eprintln!("craba: {}", line.as_ref());
    let _ = io::stderr().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_opts(cmd: Cmd) -> (PathBuf, bool, LogFormat) {
        match cmd {
            Cmd::Run {
                path,
                no_tui,
                format,
            } => (path, no_tui, format),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn parse_cmd_default_is_config_file() {
        let (path, no_tui, format) = run_opts(parse_cmd(Vec::<&str>::new()).unwrap());
        assert_eq!(path, config::resolve_default());
        assert!(!no_tui);
        assert_eq!(format, LogFormat::Text);
    }

    #[test]
    fn parse_cmd_dash_c() {
        let (path, _, _) = run_opts(parse_cmd(["-c", "/tmp/a.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/a.toml"));
        let (path, _, _) = run_opts(parse_cmd(["--config", "/tmp/b.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/b.toml"));
        let (path, _, _) = run_opts(parse_cmd(["--config=/tmp/c.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/c.toml"));
        let (path, _, _) = run_opts(parse_cmd(["/tmp/d.toml"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/d.toml"));
    }

    #[test]
    fn parse_cmd_options_and_subcommands() {
        let (path, no_tui, format) =
            run_opts(parse_cmd(["run", "/tmp/ns", "--no-tui", "--format", "json"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/ns"));
        assert!(no_tui);
        assert_eq!(format, LogFormat::Json);
        let (path, _, _) =
            run_opts(parse_cmd(["run", "-c", "/tmp/one.toml", "--format=json"]).unwrap());
        assert_eq!(path, PathBuf::from("/tmp/one.toml"));
        match parse_cmd(["migrate", "/tmp/old"]).unwrap() {
            Cmd::Migrate(dir) => assert_eq!(dir, PathBuf::from("/tmp/old")),
            other => panic!("expected Migrate, got {other:?}"),
        }
        match parse_cmd(["check", "-c", "/tmp/c.toml"]).unwrap() {
            Cmd::Check(path) => assert_eq!(path, PathBuf::from("/tmp/c.toml")),
            other => panic!("expected Check, got {other:?}"),
        }
        match parse_cmd(["status", "/tmp/c.toml"]).unwrap() {
            Cmd::Status { path, no_tui } => {
                assert_eq!(path, PathBuf::from("/tmp/c.toml"));
                assert!(!no_tui);
            }
            other => panic!("expected Status, got {other:?}"),
        }
        match parse_cmd(["status", "--no-tui", "-c", "/tmp/c.toml"]).unwrap() {
            Cmd::Status { path, no_tui } => {
                assert_eq!(path, PathBuf::from("/tmp/c.toml"));
                assert!(no_tui);
            }
            other => panic!("expected Status, got {other:?}"),
        }
        match parse_cmd(["stats", "--json", "-c", "/tmp/c.toml"]).unwrap() {
            Cmd::Stats { path, json } => {
                assert_eq!(path, PathBuf::from("/tmp/c.toml"));
                assert!(json);
            }
            other => panic!("expected Stats, got {other:?}"),
        }
        match parse_cmd(["reload", "/tmp/c.toml"]).unwrap() {
            Cmd::Reload { path } => assert_eq!(path, PathBuf::from("/tmp/c.toml")),
            other => panic!("expected Reload, got {other:?}"),
        }
        assert!(matches!(parse_cmd(["-h"]).unwrap(), Cmd::Help));
        assert!(matches!(parse_cmd(["-c"]).unwrap(), Cmd::Help));
        assert!(matches!(parse_cmd(["-c", "a", "b"]).unwrap(), Cmd::Help));
        assert!(matches!(
            parse_cmd(["run", "--format", "yaml"]).unwrap(),
            Cmd::Help
        ));
    }
}
