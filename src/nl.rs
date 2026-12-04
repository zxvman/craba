//! rtnetlink for link addresses, policy rules, and routes.
//! Integer attributes are host byte order. Addresses are network byte order.

use std::ffi::{CStr, CString};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{bail, Context, Result};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;
const NLA_TYPE_MASK: u16 = 0x3fff;

// family, dst_len, src_len, tos, table, res1, res2, action, flags.
const RULE_HDR: usize = 12;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_NOOP: u16 = 1;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_TABLE: u16 = 15;
const FRA_SRC: u16 = 2;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;

const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const FR_ACT_TO_TBL: u8 = 1;
const RTM_F_CLONED: u32 = 0x200;
const ARPHRD_ETHER: u16 = 1;

pub struct LinkInfo {
    pub ifindex: u32,
    pub l3_off: u32,
}

pub struct IfAddr {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<std::net::Ipv6Addr>,
    pub scope: u8,
    pub flags: u32,
}

pub struct ListedRule {
    pub pref: u32,
    pub cidr: String,
    pub table: u32,
    pub proto: Option<u8>,
}

pub struct ListedRoute {
    pub cidr: String,
    pub via: Option<String>,
    pub dev: String,
    pub table: u32,
    pub proto: u8,
}

#[derive(Debug)]
struct NlErrno(i32);

impl std::fmt::Display for NlErrno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", io::Error::from_raw_os_error(self.0))
    }
}

impl std::error::Error for NlErrno {}

fn is_missing(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(nl) = cause.downcast_ref::<NlErrno>() {
            return nl.0 == libc::ENODEV || nl.0 == libc::ENOENT;
        }
    }
    false
}

struct Sock {
    fd: OwnedFd,
    seq: u32,
}

struct RawMsg {
    kind: u16,
    payload: Vec<u8>,
}

impl Sock {
    fn open() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("netlink socket");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("bind netlink");
        }
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("netlink timeout");
        }
        Ok(Self { fd, seq: 0 })
    }

    fn talk(&mut self, kind: u16, flags: u16, payload: &[u8], dump: bool) -> Result<Vec<RawMsg>> {
        self.seq = self.seq.wrapping_add(1);
        let mut buf = Vec::with_capacity(16 + payload.len());
        let len = (16 + payload.len()) as u32;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&self.seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(payload);
        let addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut dest = addr;
        dest.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                0,
                &dest as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("netlink send");
        }
        if sent as usize != buf.len() {
            bail!("short netlink send");
        }
        self.recv(dump)
    }

    fn recv(&self, dump: bool) -> Result<Vec<RawMsg>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65536];
        for _ in 0..64 {
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // The object already arrived and the trailing ACK timed out.
                if !dump && !out.is_empty() && err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(out);
                }
                return Err(err).context("netlink recv");
            }
            let mut off = 0usize;
            let n = n as usize;
            let mut finished = false;
            while off + 16 <= n {
                let msg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                if msg_len < 16 || off + msg_len > n {
                    break;
                }
                let kind = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                let seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                let payload = buf[off + 16..off + msg_len].to_vec();
                off = (off + msg_len + 3) & !3;
                if seq != self.seq && seq != 0 {
                    continue;
                }
                if kind == NLMSG_NOOP {
                    continue;
                }
                if kind == NLMSG_ERROR {
                    let code = i32_at(&payload).unwrap_or(-1);
                    if code == 0 {
                        finished = true;
                        break;
                    }
                    let errno = if code < 0 { -code } else { code };
                    return Err(NlErrno(errno).into());
                }
                if kind == NLMSG_DONE {
                    if let Some(code) = i32_at(&payload) {
                        if code < 0 {
                            return Err(NlErrno(-code).into());
                        }
                    }
                    finished = true;
                    break;
                }
                out.push(RawMsg { kind, payload });
            }
            if finished {
                return Ok(out);
            }
        }
        if dump {
            bail!("netlink dump did not finish");
        }
        if out.is_empty() {
            bail!("netlink reply missing");
        }
        Ok(out)
    }
}

fn i32_at(buf: &[u8]) -> Option<i32> {
    buf.get(..4)
        .and_then(|b| b.try_into().ok())
        .map(i32::from_ne_bytes)
}

fn put_attr(buf: &mut Vec<u8>, typ: u16, data: &[u8]) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&typ.to_ne_bytes());
    buf.extend_from_slice(data);
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn put_u32(buf: &mut Vec<u8>, typ: u16, value: u32) {
    put_attr(buf, typ, &value.to_ne_bytes());
}

fn attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes(buf[off..off + 2].try_into().unwrap()) as usize;
        let typ = u16::from_ne_bytes(buf[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if len < 4 || off + len > buf.len() {
            break;
        }
        out.push((typ, &buf[off + 4..off + len]));
        off = (off + len + 3) & !3;
    }
    out
}

fn attr<'a>(list: &[(u16, &'a [u8])], typ: u16) -> Option<&'a [u8]> {
    list.iter().find(|(t, _)| *t == typ).map(|(_, data)| *data)
}

fn u32_attr(list: &[(u16, &[u8])], typ: u16) -> Option<u32> {
    let data = attr(list, typ)?;
    let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

fn ipv4_attr(list: &[(u16, &[u8])], typ: u16) -> Option<Ipv4Addr> {
    let data = attr(list, typ)?;
    let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
    Some(Ipv4Addr::from(bytes))
}

pub fn get_link(name: &str) -> Result<Option<LinkInfo>> {
    // IF_NAMESIZE includes the trailing NUL. A longer name cannot exist, and
    // the kernel answers ERANGE rather than ENODEV.
    if name.len() >= libc::IF_NAMESIZE {
        return Ok(None);
    }
    let mut payload = vec![0u8; 16];
    let cname = CString::new(name).context("interface name")?;
    put_attr(&mut payload, IFLA_IFNAME, cname.as_bytes_with_nul());
    let mut sock = Sock::open()?;
    let msgs = match sock.talk(RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &payload, false) {
        Ok(msgs) => msgs,
        Err(err) if is_missing(&err) => return Ok(None),
        Err(err) => return Err(err).context("get link"),
    };
    let Some(msg) = msgs.into_iter().find(|m| m.kind == RTM_NEWLINK) else {
        return Ok(None);
    };
    if msg.payload.len() < 16 {
        bail!("short link message");
    }
    let kind = u16::from_ne_bytes(msg.payload[2..4].try_into().unwrap());
    let ifindex = i32::from_ne_bytes(msg.payload[4..8].try_into().unwrap());
    if ifindex <= 0 {
        return Ok(None);
    }
    Ok(Some(LinkInfo {
        ifindex: ifindex as u32,
        l3_off: if kind == ARPHRD_ETHER { 14 } else { 0 },
    }))
}

pub fn list_addrs(ifindex: u32) -> Result<Vec<IfAddr>> {
    let mut out = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut payload = vec![0u8; 8];
        payload[0] = family;
        let mut sock = Sock::open()?;
        let msgs = sock
            .talk(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &payload, true)
            .context("get addresses")?;
        for msg in msgs {
            if msg.kind != RTM_NEWADDR || msg.payload.len() < 8 {
                continue;
            }
            let index = u32::from_ne_bytes(msg.payload[4..8].try_into().unwrap());
            if index != ifindex {
                continue;
            }
            let scope = msg.payload[3];
            let flag8 = u32::from(msg.payload[2]);
            let list = attrs(&msg.payload[8..]);
            let flags = u32_attr(&list, IFA_FLAGS).unwrap_or(flag8);
            let v4 = if family == libc::AF_INET as u8 {
                ipv4_attr(&list, IFA_LOCAL).or_else(|| ipv4_attr(&list, IFA_ADDRESS))
            } else {
                None
            };
            let v6 = if family == libc::AF_INET6 as u8 {
                let raw = attr(&list, IFA_LOCAL).or_else(|| attr(&list, IFA_ADDRESS));
                raw.and_then(|data| {
                    let bytes: [u8; 16] = data.get(..16)?.try_into().ok()?;
                    Some(std::net::Ipv6Addr::from(bytes))
                })
            } else {
                None
            };
            out.push(IfAddr {
                v4,
                v6,
                scope,
                flags,
            });
        }
    }
    Ok(out)
}

pub fn list_rules() -> Result<Vec<ListedRule>> {
    let mut payload = vec![0u8; RULE_HDR];
    payload[0] = libc::AF_INET as u8;
    let mut sock = Sock::open()?;
    let msgs = sock
        .talk(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, &payload, true)
        .context("get rules")?;
    let mut rules = Vec::new();
    for msg in msgs {
        if msg.kind != RTM_NEWRULE || msg.payload.len() < RULE_HDR {
            continue;
        }
        if msg.payload[0] != libc::AF_INET as u8 {
            continue;
        }
        let src_len = msg.payload[2];
        let hdr_table = msg.payload[4];
        let list = attrs(&msg.payload[RULE_HDR..]);
        let Some(pref) = u32_attr(&list, FRA_PRIORITY) else {
            continue;
        };
        let Some(src) = ipv4_attr(&list, FRA_SRC) else {
            continue;
        };
        let table = u32_attr(&list, FRA_TABLE)
            .filter(|t| *t != 0)
            .unwrap_or(u32::from(hdr_table));
        let proto = attr(&list, FRA_PROTOCOL).and_then(|d| d.first().copied());
        rules.push(ListedRule {
            pref,
            cidr: format!("{src}/{src_len}"),
            table,
            proto,
        });
    }
    Ok(rules)
}

pub fn list_routes() -> Result<Vec<ListedRoute>> {
    let mut payload = vec![0u8; 12];
    payload[0] = libc::AF_INET as u8;
    let mut sock = Sock::open()?;
    let msgs = sock
        .talk(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &payload, true)
        .context("get routes")?;
    let mut routes = Vec::new();
    for msg in msgs {
        if msg.kind != RTM_NEWROUTE || msg.payload.len() < 12 {
            continue;
        }
        if msg.payload[0] != libc::AF_INET as u8 {
            continue;
        }
        let dst_len = msg.payload[1];
        let hdr_table = msg.payload[4];
        let proto = msg.payload[5];
        let flags = u32::from_ne_bytes(msg.payload[8..12].try_into().unwrap());
        if flags & RTM_F_CLONED != 0 {
            continue;
        }
        let list = attrs(&msg.payload[12..]);
        let Some(oif) = u32_attr(&list, RTA_OIF) else {
            continue;
        };
        let Some(dev) = name_by_index(oif) else {
            continue;
        };
        let cidr = match ipv4_attr(&list, RTA_DST) {
            Some(ip) if dst_len > 0 => format!("{ip}/{dst_len}"),
            _ => "0.0.0.0/0".to_string(),
        };
        let table = u32_attr(&list, RTA_TABLE)
            .filter(|t| *t != 0)
            .unwrap_or(u32::from(hdr_table));
        routes.push(ListedRoute {
            cidr,
            via: ipv4_attr(&list, RTA_GATEWAY).map(|ip| ip.to_string()),
            dev,
            table,
            proto,
        });
    }
    Ok(routes)
}

pub fn rule_add(pref: u32, cidr: &str, table: u32, proto: Option<u8>) -> Result<()> {
    let (addr, prefix) = split_v4(cidr)?;
    let mut payload = vec![0u8; RULE_HDR];
    payload[0] = libc::AF_INET as u8;
    payload[2] = prefix;
    payload[4] = if table <= 255 { table as u8 } else { 0 };
    payload[7] = FR_ACT_TO_TBL;
    put_attr(&mut payload, FRA_SRC, &addr.octets());
    put_u32(&mut payload, FRA_PRIORITY, pref);
    put_u32(&mut payload, FRA_TABLE, table);
    if let Some(proto) = proto {
        put_attr(&mut payload, FRA_PROTOCOL, &[proto]);
    }
    let mut sock = Sock::open()?;
    sock.talk(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        &payload,
        false,
    )
    .context("add rule")?;
    Ok(())
}

pub fn rule_del_pref(pref: u32) -> Result<()> {
    let mut payload = vec![0u8; RULE_HDR];
    payload[0] = libc::AF_INET as u8;
    put_u32(&mut payload, FRA_PRIORITY, pref);
    let mut sock = Sock::open()?;
    sock.talk(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, &payload, false)
        .context("delete rule")?;
    Ok(())
}

pub fn route_replace(cidr: &str, via: Option<&str>, dev: &str, table: u32) -> Result<()> {
    route_change(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        cidr,
        via,
        dev,
        table,
    )
}

pub fn route_delete(cidr: &str, via: Option<&str>, dev: &str, table: u32) -> Result<()> {
    route_change(
        RTM_DELROUTE,
        NLM_F_REQUEST | NLM_F_ACK,
        cidr,
        via,
        dev,
        table,
    )
}

fn route_change(
    kind: u16,
    flags: u16,
    cidr: &str,
    via: Option<&str>,
    dev: &str,
    table: u32,
) -> Result<()> {
    let (dst, prefix) = split_v4(cidr)?;
    let oif = index_by_name(dev)?;
    let mut payload = vec![0u8; 12];
    payload[0] = libc::AF_INET as u8;
    payload[1] = prefix;
    payload[4] = if table <= 255 { table as u8 } else { 0 };
    payload[5] = 200;
    payload[6] = if via.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    payload[7] = RTN_UNICAST;
    if prefix > 0 {
        put_attr(&mut payload, RTA_DST, &dst.octets());
    }
    if let Some(gw) = via {
        let gw: Ipv4Addr = gw.parse().with_context(|| format!("gateway {gw}"))?;
        put_attr(&mut payload, RTA_GATEWAY, &gw.octets());
    }
    put_u32(&mut payload, RTA_OIF, oif);
    put_u32(&mut payload, RTA_TABLE, table);
    let mut sock = Sock::open()?;
    sock.talk(kind, flags, &payload, false)
        .context("route change")?;
    Ok(())
}

fn split_v4(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (addr, prefix) = cidr.split_once('/').context("cidr needs /prefix")?;
    let addr: Ipv4Addr = addr.parse().with_context(|| format!("address {addr}"))?;
    let prefix: u8 = prefix.parse().context("prefix length")?;
    if prefix > 32 {
        bail!("prefix {prefix} is larger than 32");
    }
    Ok((addr, prefix))
}

fn index_by_name(name: &str) -> Result<u32> {
    let cname = CString::new(name).context("interface name")?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        bail!("no such device {name}");
    }
    Ok(idx)
}

fn name_by_index(index: u32) -> Option<String> {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(ptr) };
    name.to_str().ok().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_rules_include_builtin_priorities() {
        let mut payload = vec![0u8; RULE_HDR];
        payload[0] = libc::AF_INET as u8;
        let mut sock = Sock::open().expect("netlink");
        let msgs = sock
            .talk(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, &payload, true)
            .expect("dump rules");
        let mut prefs = Vec::new();
        for msg in msgs {
            if msg.kind != RTM_NEWRULE || msg.payload.len() < RULE_HDR {
                continue;
            }
            if msg.payload[0] != libc::AF_INET as u8 {
                continue;
            }
            let list = attrs(&msg.payload[RULE_HDR..]);
            if let Some(pref) = u32_attr(&list, FRA_PRIORITY) {
                prefs.push(pref);
            }
        }
        assert!(prefs.contains(&32766), "{prefs:?}");
        assert!(prefs.contains(&32767), "{prefs:?}");
    }

    #[test]
    fn route_dump_finishes() {
        list_routes().expect("dump routes");
    }
}
