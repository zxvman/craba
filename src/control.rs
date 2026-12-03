use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};

use crate::config::{PortMap, PortMap6};

const MAX_LINE: usize = 4096;

#[derive(Clone, Default)]
pub struct Overlay {
    pub maps: HashMap<String, Vec<PortMap>>,
    pub maps6: HashMap<String, Vec<PortMap6>>,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub ifaces: Vec<IfaceSnap>,
}

#[derive(Clone)]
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
}

pub fn spawn(
    sock: PathBuf,
    overlay: Arc<Mutex<Overlay>>,
    snap: Arc<Mutex<Snapshot>>,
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
            thread::spawn(move || {
                if let Err(err) = handle(stream, &overlay, &snap) {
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

fn handle(mut stream: UnixStream, overlay: &Mutex<Overlay>, snap: &Mutex<Snapshot>) -> Result<()> {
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
    let reply = dispatch(line.trim(), overlay, snap);
    stream.write_all(reply.as_bytes())?;
    stream.write_all(b"\n")?;
    Ok(())
}

fn dispatch(line: &str, overlay: &Mutex<Overlay>, snap: &Mutex<Snapshot>) -> String {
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
        _ => {
            "err want STATUS | LIST | MAP ADD <iface> tcp|udp <ext> <ip> <port> | MAP DEL <iface> tcp|udp <ext>"
                .into()
        }
    }
}
