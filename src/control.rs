use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};

use crate::config::{PortMap, PortMap6};
use crate::events::EventRecord;

const MAX_LINE: usize = 4096;

#[derive(Clone, Default)]
pub struct Overlay {
    pub maps: HashMap<String, Vec<PortMap>>,
    pub maps6: HashMap<String, Vec<PortMap6>>,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub started_ns: u64,
    pub ifaces: Vec<IfaceSnap>,
    pub events: Vec<EventRecord>,
}

#[derive(Clone, Default)]
pub struct RuleSnap {
    pub rule: u32,
    pub tag: String,
    pub action: String,
    pub hits: u64,
    pub bytes: u64,
    pub last_ns: u64,
}

#[derive(Clone, Default)]
pub struct IfaceSnap {
    pub name: String,
    pub addr: String,
    pub addr6: Option<String>,
    pub l3_off: u32,
    pub masquerade: bool,
    pub masquerade6: bool,
    pub maps: Vec<PortMap>,
    pub maps6: Vec<PortMap6>,
    pub redirects: Vec<String>,
    pub steers: Vec<String>,
    pub stats: Vec<u64>,
    pub hook: [(u64, u64); 2],
    pub rules: Vec<RuleSnap>,
}

pub fn spawn(
    sock: PathBuf,
    overlay: Arc<Mutex<Overlay>>,
    snap: Arc<Mutex<Snapshot>>,
    reload: Arc<AtomicBool>,
) -> Result<()> {
    let _ = std::fs::remove_file(&sock);
    if let Some(dir) = sock.parent() {
        std::fs::create_dir_all(dir).ok();
    }
    let listener = UnixListener::bind(&sock).with_context(|| format!("bind {}", sock.display()))?;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(stream) = conn else {
                continue;
            };
            let overlay = Arc::clone(&overlay);
            let snap = Arc::clone(&snap);
            let reload = Arc::clone(&reload);
            thread::spawn(move || {
                if let Err(err) = handle(stream, &overlay, &snap, &reload) {
                    eprintln!("craba: control: {err:#}");
                }
            });
        }
    });
    Ok(())
}

pub fn sock_path(path: &Path) -> PathBuf {
    if crate::config::is_default_source(path) {
        PathBuf::from("/run/craba.sock")
    } else {
        crate::config::source_dir(path).join("craba.sock")
    }
}

fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        anyhow::bail!("SO_PEERCRED");
    }
    Ok(cred.uid)
}

fn read_line_limited(stream: &mut UnixStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > MAX_LINE {
            anyhow::bail!("control line too long");
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn handle(
    mut stream: UnixStream,
    overlay: &Mutex<Overlay>,
    snap: &Mutex<Snapshot>,
    reload: &AtomicBool,
) -> Result<()> {
    match peer_uid(&stream) {
        Ok(0) => {}
        Ok(uid) => {
            let _ = stream.write_all(format!("err uid {uid} not allowed\n").as_bytes());
            return Ok(());
        }
        Err(err) => {
            let _ = stream.write_all(format!("err {err:#}\n").as_bytes());
            return Ok(());
        }
    }
    let line = read_line_limited(&mut stream)?;
    let reply = dispatch(line.trim(), overlay, snap, reload);
    stream.write_all(reply.as_bytes())?;
    stream.write_all(b"\n")?;
    Ok(())
}

fn dispatch(
    line: &str,
    overlay: &Mutex<Overlay>,
    snap: &Mutex<Snapshot>,
    reload: &AtomicBool,
) -> String {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["LIST"] | ["STATUS"] => {
            let extra = overlay.lock().unwrap();
            let snap = snap.lock().unwrap();
            if snap.ifaces.is_empty() && extra.maps.is_empty() && extra.maps6.is_empty() {
                return "ok".into();
            }
            let mut out = String::from("ok");
            for iface in &snap.ifaces {
                out.push_str(&format!(
                    "\n{} addr={}{} l3_off={} masq={} masq6={} maps={}",
                    iface.name,
                    iface.addr,
                    iface
                        .addr6
                        .as_ref()
                        .map(|a| format!(" addr6={a}"))
                        .unwrap_or_default(),
                    iface.l3_off,
                    if iface.masquerade { 1 } else { 0 },
                    if iface.masquerade6 { 1 } else { 0 },
                    iface.maps.len() + iface.maps6.len()
                ));
                if !iface.redirects.is_empty() {
                    out.push_str(&format!(" redirect={}", iface.redirects.join(",")));
                }
                if !iface.steers.is_empty() {
                    out.push_str(&format!(" steer={}", iface.steers.join(",")));
                }
                for m in &iface.maps {
                    out.push_str(&format!(
                        "\n  {} {} -> {}:{}",
                        if m.proto == 6 { "tcp" } else { "udp" },
                        m.ext_port,
                        m.internal_ip,
                        m.internal_port
                    ));
                }
                for m in &iface.maps6 {
                    out.push_str(&format!(
                        "\n  {}6 {} -> {}:{}",
                        if m.proto == 6 { "tcp" } else { "udp" },
                        m.ext_port,
                        m.internal_ip,
                        m.internal_port
                    ));
                }
            }
            for (name, maps) in &extra.maps {
                if snap.ifaces.iter().any(|i| i.name == *name) {
                    continue;
                }
                for m in maps {
                    out.push_str(&format!(
                        "\n{name} overlay {} {} {} {}",
                        if m.proto == 6 { "tcp" } else { "udp" },
                        m.ext_port,
                        m.internal_ip,
                        m.internal_port
                    ));
                }
            }
            for (name, maps) in &extra.maps6 {
                if snap.ifaces.iter().any(|i| i.name == *name) {
                    continue;
                }
                for m in maps {
                    out.push_str(&format!(
                        "\n{name} overlay {}6 {} {} {}",
                        if m.proto == 6 { "tcp" } else { "udp" },
                        m.ext_port,
                        m.internal_ip,
                        m.internal_port
                    ));
                }
            }
            out
        }
        ["MAP", "ADD", iface, proto, ext, ip, port] => {
            let proto = match *proto {
                "tcp" => 6,
                "udp" => 17,
                _ => return "err proto".into(),
            };
            let Ok(ext_port) = ext.parse::<u16>() else {
                return "err port".into();
            };
            let Ok(internal_port) = port.parse::<u16>() else {
                return "err port".into();
            };
            if ext_port == 0 || internal_port == 0 {
                return "err port".into();
            }
            let mut guard = overlay.lock().unwrap();
            let snap = snap.lock().unwrap();
            if !snap.ifaces.iter().any(|i| i.name == *iface) {
                return format!("err iface {iface} is not attached");
            }
            if let Ok(internal_ip) = ip.parse::<Ipv4Addr>() {
                let maps = guard.maps.entry((*iface).to_string()).or_default();
                maps.retain(|m| !(m.proto == proto && m.ext_port == ext_port));
                maps.push(PortMap {
                    proto,
                    ext_port,
                    internal_ip,
                    internal_port,
                    allow_from: Vec::new(),
                });
                return "ok".into();
            }
            let Ok(internal_ip) = ip.parse::<Ipv6Addr>() else {
                return "err ip".into();
            };
            let maps = guard.maps6.entry((*iface).to_string()).or_default();
            maps.retain(|m| !(m.proto == proto && m.ext_port == ext_port));
            maps.push(PortMap6 {
                proto,
                ext_port,
                internal_ip,
                internal_port,
                allow_from: Vec::new(),
            });
            "ok".into()
        }
        ["MAP", "DEL", iface, proto, ext] => {
            let proto = match *proto {
                "tcp" => 6,
                "udp" => 17,
                _ => return "err proto".into(),
            };
            let Ok(ext_port) = ext.parse::<u16>() else {
                return "err port".into();
            };
            let mut guard = overlay.lock().unwrap();
            if let Some(maps) = guard.maps.get_mut(*iface) {
                maps.retain(|m| !(m.proto == proto && m.ext_port == ext_port));
            }
            if let Some(maps) = guard.maps6.get_mut(*iface) {
                maps.retain(|m| !(m.proto == proto && m.ext_port == ext_port));
            }
            "ok".into()
        }
        ["SNAPSHOT"] => {
            let snap = snap.lock().unwrap();
            encode_snapshot(&snap)
        }
        ["RELOAD"] => {
            reload.store(true, Ordering::Release);
            "ok".into()
        }
        ["STATS"] => {
            let snap = snap.lock().unwrap();
            stats_text(&snap)
        }
        ["STATS", "JSON"] => {
            let snap = snap.lock().unwrap();
            stats_json(&snap)
        }
        _ => {
            "err want STATUS | LIST | STATS [JSON] | RELOAD | MAP ADD <iface> tcp|udp <ext> <ip> <port> | MAP DEL <iface> tcp|udp <ext>"
                .into()
        }
    }
}

fn stats_text(snap: &Snapshot) -> String {
    if snap.ifaces.is_empty() {
        return "ok".into();
    }
    let mut out = String::from("ok");
    for iface in &snap.ifaces {
        let st = |i: usize| iface.stats.get(i).copied().unwrap_or(0);
        out.push_str(&format!(
            "\n{} addr={} snat={} dnat={} rev={} drop={} err={} frag={} icmperr={} hairpin={} reject={} limit={} out_pkts={} out_bytes={} in_pkts={} in_bytes={}",
            iface.name,
            iface.addr,
            st(0),
            st(1),
            st(2),
            st(3),
            st(4),
            st(5),
            st(6),
            st(7),
            st(8),
            st(9),
            iface.hook[0].0,
            iface.hook[0].1,
            iface.hook[1].0,
            iface.hook[1].1,
        ));
        for r in &iface.rules {
            out.push_str(&format!(
                "\n  rule={} tag={} action={} hits={} bytes={}",
                r.rule,
                if r.tag.is_empty() { "-" } else { &r.tag },
                r.action,
                r.hits,
                r.bytes
            ));
        }
    }
    out
}

fn json_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn stats_json(snap: &Snapshot) -> String {
    let mut out = String::from("{\"ifaces\":[");
    for (i, iface) in snap.ifaces.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let st = |idx: usize| iface.stats.get(idx).copied().unwrap_or(0);
        out.push_str(&format!(
            "{{\"name\":\"{}\",\"addr\":\"{}\",\"snat\":{},\"dnat\":{},\"rev\":{},\"drop\":{},\"err\":{},\"frag\":{},\"icmperr\":{},\"hairpin\":{},\"reject\":{},\"limit\":{},\"out_pkts\":{},\"out_bytes\":{},\"in_pkts\":{},\"in_bytes\":{},\"rules\":[",
            json_escape(&iface.name),
            json_escape(&iface.addr),
            st(0),
            st(1),
            st(2),
            st(3),
            st(4),
            st(5),
            st(6),
            st(7),
            st(8),
            st(9),
            iface.hook[0].0,
            iface.hook[0].1,
            iface.hook[1].0,
            iface.hook[1].1,
        ));
        for (j, r) in iface.rules.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"rule\":{},\"tag\":\"{}\",\"action\":\"{}\",\"hits\":{},\"bytes\":{}}}",
                r.rule,
                json_escape(&r.tag),
                json_escape(&r.action),
                r.hits,
                r.bytes
            ));
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

pub fn encode_snapshot(snap: &Snapshot) -> String {
    let mut out = format!("ok\nmeta {}\n", snap.started_ns);
    for iface in &snap.ifaces {
        out.push_str(&format!(
            "iface {} {} {} {} {} {}\n",
            iface.name,
            iface.addr,
            iface.addr6.as_deref().unwrap_or("-"),
            iface.l3_off,
            iface.masquerade as u8,
            iface.masquerade6 as u8
        ));
        for m in &iface.maps {
            out.push_str(&format!(
                "map {} {} {} {} {}\n",
                iface.name, m.proto, m.ext_port, m.internal_ip, m.internal_port
            ));
        }
        for m in &iface.maps6 {
            out.push_str(&format!(
                "map6 {} {} {} {} {}\n",
                iface.name, m.proto, m.ext_port, m.internal_ip, m.internal_port
            ));
        }
        let st = |i: usize| iface.stats.get(i).copied().unwrap_or(0);
        out.push_str(&format!(
            "stats {} {} {} {} {} {} {} {} {} {} {}\n",
            iface.name,
            st(0),
            st(1),
            st(2),
            st(3),
            st(4),
            st(5),
            st(6),
            st(7),
            st(8),
            st(9)
        ));
        out.push_str(&format!(
            "hook {} {} {} {} {}\n",
            iface.name, iface.hook[0].0, iface.hook[0].1, iface.hook[1].0, iface.hook[1].1
        ));
        for r in &iface.rules {
            out.push_str(&format!(
                "rule {} {} {} {} {} {} {}\n",
                iface.name, r.rule, r.action, r.hits, r.bytes, r.last_ns, r.tag
            ));
        }
    }
    for ev in snap.events.iter().rev().take(200).rev() {
        out.push_str(&format!(
            "event {} {} {} {} {} {} {} {} {} {} {} {}\n",
            ev.ts_ns,
            ev.iface,
            ev.rule,
            ev.action,
            ev.dir,
            ev.proto,
            ev.saddr,
            ev.sport,
            ev.daddr,
            ev.dport,
            ev.pkt_len,
            ev.tag
        ));
    }
    out
}

pub fn decode_snapshot(text: &str) -> Result<(Snapshot, VecDeque<EventRecord>)> {
    let mut snap = Snapshot::default();
    let mut events = VecDeque::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["ok"] | [] => {}
            ["meta", ns] => snap.started_ns = ns.parse().context("snapshot meta")?,
            ["iface", name, addr, addr6, l3, masq, masq6] => {
                snap.ifaces.push(IfaceSnap {
                    name: (*name).to_string(),
                    addr: (*addr).to_string(),
                    addr6: (*addr6 != "-").then(|| (*addr6).to_string()),
                    l3_off: l3.parse().context("snapshot iface l3")?,
                    masquerade: *masq == "1",
                    masquerade6: *masq6 == "1",
                    stats: vec![0; 10],
                    ..Default::default()
                });
            }
            ["map", name, proto, ext, ip, port] => {
                let iface = snapshot_iface(&mut snap, name)?;
                iface.maps.push(PortMap {
                    proto: proto.parse().context("snapshot map proto")?,
                    ext_port: ext.parse().context("snapshot map ext")?,
                    internal_ip: ip.parse().context("snapshot map ip")?,
                    internal_port: port.parse().context("snapshot map port")?,
                    allow_from: Vec::new(),
                });
            }
            ["map6", name, proto, ext, ip, port] => {
                let iface = snapshot_iface(&mut snap, name)?;
                iface.maps6.push(PortMap6 {
                    proto: proto.parse().context("snapshot map6 proto")?,
                    ext_port: ext.parse().context("snapshot map6 ext")?,
                    internal_ip: ip.parse().context("snapshot map6 ip")?,
                    internal_port: port.parse().context("snapshot map6 port")?,
                    allow_from: Vec::new(),
                });
            }
            ["stats", name, rest @ ..] if rest.len() == 10 => {
                let iface = snapshot_iface(&mut snap, name)?;
                let mut vals = Vec::with_capacity(10);
                for v in rest {
                    vals.push(v.parse().context("snapshot stats")?);
                }
                iface.stats = vals;
            }
            ["hook", name, out_pkts, out_bytes, in_pkts, in_bytes] => {
                let iface = snapshot_iface(&mut snap, name)?;
                iface.hook = [
                    (
                        out_pkts.parse().context("snapshot hook")?,
                        out_bytes.parse().context("snapshot hook")?,
                    ),
                    (
                        in_pkts.parse().context("snapshot hook")?,
                        in_bytes.parse().context("snapshot hook")?,
                    ),
                ];
            }
            ["rule", name, rule, action, hits, bytes, last_ns, tag @ ..] => {
                let iface = snapshot_iface(&mut snap, name)?;
                iface.rules.push(RuleSnap {
                    rule: rule.parse().context("snapshot rule id")?,
                    tag: tag.join(" "),
                    action: (*action).to_string(),
                    hits: hits.parse().context("snapshot rule hits")?,
                    bytes: bytes.parse().context("snapshot rule bytes")?,
                    last_ns: last_ns.parse().context("snapshot rule last_ns")?,
                });
            }
            ["event", ts, iface, rule, action, dir, proto, saddr, sport, daddr, dport, rest @ ..] =>
            {
                let (pkt_len, tag) = match rest {
                    [len] => (len.parse::<u32>().context("snapshot event len")?, &[][..]),
                    [len, tag @ ..] => (len.parse::<u32>().context("snapshot event len")?, tag),
                    _ => continue,
                };
                events.push_back(EventRecord {
                    ts_ns: ts.parse().context("snapshot event ts")?,
                    iface: (*iface).to_string(),
                    rule: rule.parse().context("snapshot event rule")?,
                    tag: tag.join(" "),
                    action: (*action).to_string(),
                    dir: (*dir).to_string(),
                    proto: (*proto).to_string(),
                    saddr: saddr.parse::<IpAddr>().context("snapshot event saddr")?,
                    sport: sport.parse().context("snapshot event sport")?,
                    daddr: daddr.parse::<IpAddr>().context("snapshot event daddr")?,
                    dport: dport.parse().context("snapshot event dport")?,
                    pkt_len,
                });
            }
            _ => {}
        }
    }
    Ok((snap, events))
}

fn snapshot_iface<'a>(snap: &'a mut Snapshot, name: &str) -> Result<&'a mut IfaceSnap> {
    snap.ifaces
        .iter_mut()
        .find(|i| i.name == name)
        .with_context(|| format!("snapshot iface {name} missing"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip() {
        let mut snap = Snapshot::default();
        snap.started_ns = 12345;
        let mut iface = IfaceSnap::default();
        iface.name = "eth0".into();
        iface.addr = "10.0.0.1".into();
        iface.maps.push(PortMap {
            proto: 6,
            ext_port: 8080,
            internal_ip: "10.0.0.2".parse().unwrap(),
            internal_port: 80,
            allow_from: Vec::new(),
        });
        iface.stats = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        iface.hook = [(11, 12), (13, 14)];
        iface.rules.push(RuleSnap {
            rule: 200,
            tag: "web dnat".into(),
            action: "allow".into(),
            hits: 5,
            bytes: 300,
            last_ns: 777,
        });
        snap.ifaces.push(iface);
        snap.events.push(EventRecord {
            ts_ns: 999,
            iface: "eth0".into(),
            rule: 300,
            tag: "no ssh".into(),
            action: "reject".into(),
            dir: "egress".into(),
            proto: "tcp".into(),
            saddr: "10.0.0.2".parse().unwrap(),
            sport: 22,
            daddr: "10.0.0.3".parse().unwrap(),
            dport: 2222,
            pkt_len: 74,
        });
        let text = encode_snapshot(&snap);
        let (got, events) = decode_snapshot(&text).unwrap();
        assert_eq!(got.started_ns, 12345);
        assert_eq!(got.ifaces[0].name, "eth0");
        assert_eq!(got.ifaces[0].maps[0].internal_port, 80);
        assert_eq!(got.ifaces[0].stats[9], 10);
        assert_eq!(got.ifaces[0].hook[1], (13, 14));
        assert_eq!(got.ifaces[0].rules[0].rule, 200);
        assert_eq!(got.ifaces[0].rules[0].tag, "web dnat");
        assert_eq!(events[0].rule, 300);
        assert_eq!(events[0].tag, "no ssh");
        assert_eq!(events[0].sport, 22);
    }

    #[test]
    fn stats_json_escapes_text() {
        let mut snap = Snapshot::default();
        let mut iface = IfaceSnap::default();
        iface.name = "eth0".into();
        iface.stats = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        iface.rules.push(RuleSnap {
            rule: 0,
            tag: "a\"b".into(),
            action: "drop".into(),
            hits: 3,
            bytes: 120,
            last_ns: 0,
        });
        snap.ifaces.push(iface);
        let text = stats_json(&snap);
        assert!(text.contains("\"reject\":9"));
        assert!(text.contains("\"tag\":\"a\\\"b\""));
    }
}
