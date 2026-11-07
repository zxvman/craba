use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{Context, Result};

use crate::config::PortMap;

#[derive(Default)]
pub struct Overlay {
    pub maps: HashMap<String, Vec<PortMap>>,
}

pub fn spawn(sock: PathBuf, overlay: Arc<Mutex<Overlay>>) -> Result<()> {
    let _ = std::fs::remove_file(&sock);
    if let Some(dir) = sock.parent() {
        std::fs::create_dir_all(dir).ok();
    }
    let listener = UnixListener::bind(&sock).with_context(|| format!("bind {}", sock.display()))?;
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(stream) = conn else {
                continue;
            };
            let overlay = Arc::clone(&overlay);
            thread::spawn(move || {
                if let Err(err) = handle(stream, &overlay) {
                    eprintln!("craba: control: {err:#}");
                }
            });
        }
    });
    Ok(())
}

pub fn sock_path(dir: &Path) -> PathBuf {
    if dir == Path::new(crate::config::DEFAULT_DIR) {
        PathBuf::from("/run/craba.sock")
    } else {
        dir.join("craba.sock")
    }
}

fn handle(stream: std::os::unix::net::UnixStream, overlay: &Mutex<Overlay>) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let reply = dispatch(line.trim(), overlay);
    writer.write_all(reply.as_bytes())?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn dispatch(line: &str, overlay: &Mutex<Overlay>) -> String {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["LIST"] => {
            let guard = overlay.lock().unwrap();
            if guard.maps.is_empty() {
                return "ok".into();
            }
            let mut out = String::from("ok");
            for (iface, maps) in &guard.maps {
                for m in maps {
                    out.push_str(&format!(
                        "\n{iface} {} {} {} {}",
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
            let Ok(ext_port) = ext.parse() else {
                return "err port".into();
            };
            let Ok(internal_ip) = ip.parse() else {
                return "err ip".into();
            };
            let Ok(internal_port) = port.parse() else {
                return "err port".into();
            };
            let mut guard = overlay.lock().unwrap();
            let maps = guard.maps.entry((*iface).to_string()).or_default();
            maps.retain(|m| !(m.proto == proto && m.ext_port == ext_port));
            maps.push(PortMap {
                proto,
                ext_port,
                internal_ip,
                internal_port,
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
            "ok".into()
        }
        _ => "err want LIST | MAP ADD <iface> tcp|udp <ext> <ip> <port> | MAP DEL <iface> tcp|udp <ext>"
            .into(),
    }
}
