use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::IfaceSpec;
use crate::dataplane::TraceEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

const WINDOW_NS: u64 = 5_000_000_000;
const MAX_LINES_PER_FLUSH: usize = 1000;
const MAX_RECENT: usize = 1000;

#[derive(Debug, Clone)]
pub struct EventRecord {
    pub ts_ns: u64,
    pub iface: String,
    pub rule: u32,
    pub tag: String,
    pub action: String,
    pub dir: String,
    pub proto: String,
    pub saddr: IpAddr,
    pub sport: u16,
    pub daddr: IpAddr,
    pub dport: u16,
    pub pkt_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    iface: String,
    rule: u32,
    tag: String,
    action: String,
    dir: String,
    proto: String,
    saddr: IpAddr,
    sport: u16,
    daddr: IpAddr,
    dport: u16,
}

struct Agg {
    key: FlowKey,
    pkts: u64,
    bytes: u64,
    last_ns: u64,
}

pub struct EventLog {
    format: LogFormat,
    pending: HashMap<FlowKey, Agg>,
    recent: VecDeque<EventRecord>,
    last_flush_ns: u64,
}

impl EventLog {
    pub fn new(format: LogFormat) -> Self {
        Self {
            format,
            pending: HashMap::new(),
            recent: VecDeque::new(),
            last_flush_ns: 0,
        }
    }

    pub fn recent(&self) -> &VecDeque<EventRecord> {
        &self.recent
    }

    pub fn record_raw(&mut self, iface: &str, spec: &IfaceSpec, ev: TraceEvent) {
        let action = match ev.action {
            1 => "drop",
            3 => "reject",
            4 => "limit",
            _ => return,
        };
        let (tag, rule_id) = if ev.family == 6 {
            spec.filters6
                .get(ev.rule as usize)
                .map(|f| (f.tag.clone(), f.id))
                .unwrap_or_else(|| (String::new(), ev.rule))
        } else {
            spec.filters
                .get(ev.rule as usize)
                .map(|f| (f.tag.clone(), f.id))
                .unwrap_or_else(|| (String::new(), ev.rule))
        };
        let dir = if ev.dir == 2 { "ingress" } else { "egress" };
        let proto = proto_name(ev.proto, ev.family);
        let (saddr, daddr): (IpAddr, IpAddr) = if ev.family == 6 {
            (
                ip6_from_words(&ev.saddr).into(),
                ip6_from_words(&ev.daddr).into(),
            )
        } else {
            (
                ip4_from_words(&ev.saddr).into(),
                ip4_from_words(&ev.daddr).into(),
            )
        };
        let sport = u16::from_be_bytes(ev.sport.to_ne_bytes());
        let dport = u16::from_be_bytes(ev.dport.to_ne_bytes());
        let record = EventRecord {
            ts_ns: ev.ts,
            iface: iface.to_string(),
            rule: rule_id,
            tag,
            action: action.to_string(),
            dir: dir.to_string(),
            proto: proto.to_string(),
            saddr,
            sport,
            daddr,
            dport,
            pkt_len: ev.pkt_len,
        };
        if self.recent.len() >= MAX_RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(record.clone());
        let key = FlowKey {
            iface: record.iface,
            rule: record.rule,
            tag: record.tag,
            action: record.action,
            dir: record.dir,
            proto: record.proto,
            saddr: record.saddr,
            sport: record.sport,
            daddr: record.daddr,
            dport: record.dport,
        };
        match self.pending.get_mut(&key) {
            Some(agg) => {
                agg.pkts += 1;
                agg.bytes += ev.pkt_len as u64;
                agg.last_ns = ev.ts;
            }
            None => {
                self.pending.insert(
                    key.clone(),
                    Agg {
                        key,
                        pkts: 1,
                        bytes: ev.pkt_len as u64,
                        last_ns: ev.ts,
                    },
                );
            }
        }
    }

    pub fn flush(&mut self, now_ns: u64, emit: bool) {
        if self.last_flush_ns == 0 {
            self.last_flush_ns = now_ns;
        }
        if now_ns.saturating_sub(self.last_flush_ns) < WINDOW_NS {
            return;
        }
        self.last_flush_ns = now_ns;
        if self.pending.is_empty() {
            return;
        }
        let mut aggs: Vec<Agg> = self.pending.drain().map(|(_, v)| v).collect();
        aggs.sort_by(|a, b| b.pkts.cmp(&a.pkts));
        if emit {
            let stamp = local_stamp();
            for agg in aggs.into_iter().take(MAX_LINES_PER_FLUSH) {
                match self.format {
                    LogFormat::Text => {
                        let tag = if agg.key.tag.is_empty() {
                            "-"
                        } else {
                            &agg.key.tag
                        };
                        eprintln!(
                            "{stamp} [{}] iface={} rule={} tag={tag} {}:{} -> {}:{} proto={} dir={} pkts={} bytes={}",
                            agg.key.action.to_uppercase(),
                            agg.key.iface,
                            agg.key.rule,
                            agg.key.saddr,
                            agg.key.sport,
                            agg.key.daddr,
                            agg.key.dport,
                            agg.key.proto,
                            agg.key.dir,
                            agg.pkts,
                            agg.bytes
                        );
                    }
                    LogFormat::Json => {
                        eprintln!(
                            "{{\"ts\":\"{}\",\"type\":\"{}\",\"iface\":\"{}\",\"rule\":{},\"tag\":\"{}\",\"dir\":\"{}\",\"proto\":\"{}\",\"saddr\":\"{}\",\"sport\":{},\"daddr\":\"{}\",\"dport\":{},\"pkts\":{},\"bytes\":{}}}",
                            stamp.replace(' ', "T"),
                            agg.key.action,
                            json_escape(&agg.key.iface),
                            agg.key.rule,
                            json_escape(&agg.key.tag),
                            agg.key.dir,
                            agg.key.proto,
                            agg.key.saddr,
                            agg.key.sport,
                            agg.key.daddr,
                            agg.key.dport,
                            agg.pkts,
                            agg.bytes
                        );
                    }
                }
            }
        }
    }
}

fn proto_name(proto: u8, family: u8) -> &'static str {
    match proto {
        6 => "tcp",
        17 => "udp",
        1 if family == 4 => "icmp",
        58 if family == 6 => "icmp6",
        1 => "icmp",
        58 => "icmp6",
        _ => "other",
    }
}

fn ip4_from_words(words: &[u32; 4]) -> Ipv4Addr {
    let b = words[0].to_ne_bytes();
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

fn ip6_from_words(words: &[u32; 4]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    for (i, word) in words.iter().enumerate() {
        octets[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
    }
    Ipv6Addr::from(octets)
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

pub fn local_stamp() -> String {
    let mut ts = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    unsafe {
        libc::gettimeofday(&mut ts, std::ptr::null_mut());
    }
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::localtime_r(&ts.tv_sec, &mut tm);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_uses_configured_rule_index() {
        let spec = crate::config::parse_toml(
            "eth0",
            "[rules.10]\naction = \"deny\"\ntag = \"t\"\ndir = \"egress\"\n",
        )
        .unwrap();
        let mut log = EventLog::new(LogFormat::Text);
        let ev = TraceEvent {
            ts: 1,
            rule: 0,
            pkt_len: 42,
            saddr: [u32::from_ne_bytes([10, 0, 0, 1]), 0, 0, 0],
            daddr: [u32::from_ne_bytes([10, 0, 0, 2]), 0, 0, 0],
            sport: 0,
            dport: 0,
            proto: 17,
            action: 1,
            dir: 1,
            family: 4,
        };
        log.record_raw("eth0", &spec, ev);
        let rec = log.recent().front().unwrap();
        assert_eq!(rec.rule, 10);
        assert_eq!(rec.tag, "t");
        assert_eq!(rec.action, "drop");
        assert_eq!(rec.saddr.to_string(), "10.0.0.1");
        assert_eq!(rec.daddr.to_string(), "10.0.0.2");
    }

    #[test]
    fn converts_wire_words() {
        let mut words = [0u32; 4];
        words[0] = u32::from_ne_bytes([10, 0, 0, 1]);
        assert_eq!(ip4_from_words(&words), Ipv4Addr::new(10, 0, 0, 1));
        let mut w6 = [0u32; 4];
        for (i, chunk) in [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            .chunks(4)
            .enumerate()
        {
            w6[i] = u32::from_ne_bytes(chunk.try_into().unwrap());
        }
        assert_eq!(
            ip6_from_words(&w6),
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        );
        let port = u16::from_be_bytes(8080u16.to_be().to_ne_bytes());
        assert_eq!(port, 8080);
    }
}
