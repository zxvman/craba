use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHash, MapData, PerCpuArray, RingBuf};
use aya::programs::links::LinkOrder;
use aya::programs::tc::{qdisc_add_clsact, SchedClassifierLink, TcAttachOptions};
use aya::programs::{SchedClassifier, TcAttachType};
use aya::{Ebpf, Pod};

use crate::config::{
    raw_ip, raw_port, Cidr4, Cidr6, CompiledFilter, CompiledFilter6, IfaceSpec, PortMap, PortMap6,
    DNAT_MAX, MASQ_IFACE_MAX,
};

/// One process can BPF_PROG_LOAD the v6 filter classifier once. A second
/// load of that walk hangs the 6.12/7.0 verifier.
static FILTER6_OWNER: AtomicBool = AtomicBool::new(false);

struct Filter6Slot {
    held: bool,
}

impl Filter6Slot {
    fn claim() -> Result<Self> {
        if FILTER6_OWNER
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            bail!("ipv6 filter program is already loaded on another interface");
        }
        Ok(Self { held: true })
    }
}

impl Drop for Filter6Slot {
    fn drop(&mut self) {
        if self.held {
            FILTER6_OWNER.store(false, Ordering::Release);
        }
    }
}

const BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/craba.bpf.o"));

const F_MASQ: u32 = 1;
const F_EGRESS_DENY: u32 = 2;
const F_INGRESS_DENY: u32 = 4;
const F_MASQ_FROM: u32 = 8;
const F_NOMASK_FROM: u32 = 16;
const F_NOMASK_TO: u32 = 32;
const F_MASQ6: u32 = 64;
const F_MASQ_FROM6: u32 = 128;
const F_NOMASK_FROM6: u32 = 256;
const F_NOMASK_TO6: u32 = 512;
const F_HAIRPIN: u32 = 1024;
const F_MASQ_IFACE: u32 = 2048;

#[repr(C)]
#[derive(Clone, Copy)]
struct Cfg {
    ext_ip: u32,
    gen: u32,
    l3_off: u32,
    flags: u32,
    nfilter: u32,
    nfilter6: u32,
    tcp_sec: u32,
    udp_sec: u32,
    syn_sec: u32,
    ext_ip6: [u32; 4],
    self_ip: u32,
    self_ip6: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
struct DnatKey {
    proto: u8,
    pad: [u8; 3],
    port: u16,
    pad2: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
struct DnatVal {
    ip: u32,
    port: u16,
    nfrom: u8,
    pad: u8,
    from_net: [u32; 4],
    from_mask: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
struct Dnat6Val {
    ip: [u32; 4],
    port: u16,
    nfrom: u8,
    pad: u8,
    from_net: [u32; 16],
    from_mask: [u32; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FilterRule {
    from: u32,
    from_mask: u32,
    to: u32,
    to_mask: u32,
    sport0: u16,
    sport1: u16,
    dport0: u16,
    dport1: u16,
    proto: u8,
    dir: u8,
    action: u8,
    pad: u8,
    match_mark: u32,
    match_mask: u32,
    set_mark: u32,
    set_mask: u32,
    limit_interval_ns: u64,
    limit_burst: u32,
    pad2: u32,
    iif_ifindex: u32,
    ct_mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Filter6Rule {
    from: [u32; 4],
    from_mask: [u32; 4],
    to: [u32; 4],
    to_mask: [u32; 4],
    sport0: u16,
    sport1: u16,
    dport0: u16,
    dport1: u16,
    proto: u8,
    dir: u8,
    action: u8,
    pad: u8,
    match_mark: u32,
    match_mask: u32,
    set_mark: u32,
    set_mask: u32,
    limit_interval_ns: u64,
    limit_burst: u32,
    pad2: u32,
    iif_ifindex: u32,
    ct_mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtKey {
    src: u32,
    dst: u32,
    sport: u16,
    dport: u16,
    proto: u8,
    pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtVal {
    new_src: u32,
    new_dst: u32,
    new_sport: u16,
    new_dport: u16,
    do_src: u8,
    do_dst: u8,
    flags: u8,
    pad: u8,
    gen: u32,
    last_seen: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ct6Key {
    src: [u32; 4],
    dst: [u32; 4],
    sport: u16,
    dport: u16,
    proto: u8,
    pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ct6Val {
    new_src: [u32; 4],
    new_dst: [u32; 4],
    new_sport: u16,
    new_dport: u16,
    do_src: u8,
    do_dst: u8,
    flags: u8,
    pad: u8,
    gen: u32,
    last_seen: u64,
}

const STEER_L3: u32 = 1;
const STEER_VIA4: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct SteerCfg {
    target: u32,
    flags: u32,
    via4: u32,
}

unsafe impl Pod for Cfg {}
unsafe impl Pod for SteerCfg {}
unsafe impl Pod for DnatKey {}
unsafe impl Pod for DnatVal {}
unsafe impl Pod for Dnat6Val {}
unsafe impl Pod for FilterRule {}
unsafe impl Pod for Filter6Rule {}
unsafe impl Pod for CtKey {}
unsafe impl Pod for CtVal {}
unsafe impl Pod for Ct6Key {}
unsafe impl Pod for Ct6Val {}

#[repr(C)]
#[derive(Clone, Copy)]
struct RuleStat {
    hits: u64,
    bytes: u64,
    last_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HookStat {
    pkts: u64,
    bytes: u64,
}

unsafe impl Pod for RuleStat {}
unsafe impl Pod for HookStat {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TraceEvent {
    pub ts: u64,
    pub rule: u32,
    pub pkt_len: u32,
    pub saddr: [u32; 4],
    pub daddr: [u32; 4],
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub action: u8,
    pub dir: u8,
    pub family: u8,
}

pub struct Attached {
    bpf: Ebpf,
    _filter6_egress: Option<SchedClassifierLink>,
    _filter6_ingress: Option<SchedClassifierLink>,
    _egress: SchedClassifierLink,
    _ingress: SchedClassifierLink,
    _egress6: Option<SchedClassifierLink>,
    _ingress6: Option<SchedClassifierLink>,
    dnat_keys: Vec<DnatKey>,
    dnat6_keys: Vec<DnatKey>,
    ext_ip: u32,
    ext_ip6: [u32; 4],
    lpm_src: Vec<(u32, u32)>,
    lpm_nsrc: Vec<(u32, u32)>,
    lpm_ndst: Vec<(u32, u32)>,
    lpm_src6: Vec<(u32, [u8; 16])>,
    lpm_nsrc6: Vec<(u32, [u8; 16])>,
    lpm_ndst6: Vec<(u32, [u8; 16])>,
    masq_ifindex: Vec<u32>,
    filter6_claimed: bool,
    ring: RingBuf<MapData>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        if self.filter6_claimed {
            FILTER6_OWNER.store(false, Ordering::Release);
        }
    }
}

impl Attached {
    pub fn open(iface: &str, l3_off: u32, filter6: bool) -> Result<Self> {
        if let Err(err) = qdisc_add_clsact(iface) {
            let text = err.to_string();
            if !text.to_lowercase().contains("exist") {
                eprintln!("craba: clsact {iface}: {err}");
            }
        }
        let aligned = BPF_OBJ.to_vec();
        let mut bpf = Ebpf::load(&aligned).map_err(|err| anyhow::anyhow!("{err:?}"))?;
        let ring = match bpf.take_map("events") {
            Some(map) => RingBuf::try_from(map).context("ringbuf")?,
            None => bail!("missing events map"),
        };
        let (egress_name, ingress_name, egress6, ingress6, filter6_eg, filter6_in) = if l3_off == 0
        {
            (
                "craba_egress_l3",
                "craba_ingress_l3",
                "craba_egress6_l3",
                "craba_ingress6_l3",
                "craba_filter6_egress_l3",
                "craba_filter6_ingress_l3",
            )
        } else {
            (
                "craba_egress_eth",
                "craba_ingress_eth",
                "craba_egress6_eth",
                "craba_ingress6_eth",
                "craba_filter6_egress_eth",
                "craba_filter6_ingress_eth",
            )
        };
        /* TCX: filter first (TCX_NEXT / SHOT), then v4/v6 NAT. The caller
         * sets `filter6` for the one iface that holds this program. Load
         * failure aborts attach so those rules cannot look installed.
         * Default [policy] flags still live in the NAT programs. */
        let mut filter6_slot = if filter6 {
            Some(Filter6Slot::claim()?)
        } else {
            None
        };
        let (filter6_egress, filter6_ingress) = if filter6 {
            let eg = load_attach_first(&mut bpf, filter6_eg, iface, TcAttachType::Egress)?;
            let ing = load_attach_first(&mut bpf, filter6_in, iface, TcAttachType::Ingress)?;
            (Some(eg), Some(ing))
        } else {
            (None, None)
        };
        let egress = load_attach(&mut bpf, egress_name, iface, TcAttachType::Egress)?;
        let ingress = load_attach(&mut bpf, ingress_name, iface, TcAttachType::Ingress)?;
        let egress6 = match load_attach(&mut bpf, egress6, iface, TcAttachType::Egress) {
            Ok(link) => Some(link),
            Err(err) => {
                eprintln!("craba: ipv6 egress {iface} off");
                let _ = err;
                None
            }
        };
        let ingress6 = match load_attach(&mut bpf, ingress6, iface, TcAttachType::Ingress) {
            Ok(link) => Some(link),
            Err(err) => {
                eprintln!("craba: ipv6 ingress {iface} off");
                let _ = err;
                None
            }
        };
        let filter6_claimed = filter6_slot.is_some();
        if let Some(slot) = filter6_slot.as_mut() {
            slot.held = false;
        }
        Ok(Self {
            bpf,
            _filter6_egress: filter6_egress,
            _filter6_ingress: filter6_ingress,
            _egress: egress,
            _ingress: ingress,
            _egress6: egress6,
            _ingress6: ingress6,
            dnat_keys: Vec::new(),
            dnat6_keys: Vec::new(),
            ext_ip: 0,
            ext_ip6: [0; 4],
            lpm_src: Vec::new(),
            lpm_nsrc: Vec::new(),
            lpm_ndst: Vec::new(),
            lpm_src6: Vec::new(),
            lpm_nsrc6: Vec::new(),
            lpm_ndst6: Vec::new(),
            masq_ifindex: Vec::new(),
            filter6_claimed,
            ring,
        })
    }

    pub fn configure(
        &mut self,
        spec: &IfaceSpec,
        addr: Ipv4Addr,
        addr6: Option<Ipv6Addr>,
        l3_off: u32,
        gen: u32,
        extra_maps: &[PortMap],
        extra_maps6: &[PortMap6],
        hairpin: bool,
        self_ip: Ipv4Addr,
        self_ip6: Option<Ipv6Addr>,
        masq_ifindex: &[u32],
    ) -> Result<()> {
        let mut flags = 0u32;
        if spec.masquerade && !addr.is_unspecified() {
            flags |= F_MASQ;
        }
        if hairpin {
            flags |= F_HAIRPIN;
        }
        if spec.masquerade6 && addr6.is_some() {
            flags |= F_MASQ6;
        }
        if spec.policy_egress_deny {
            flags |= F_EGRESS_DENY;
        }
        if spec.policy_ingress_deny {
            flags |= F_INGRESS_DENY;
        }
        if !spec.masq_from.is_empty() {
            flags |= F_MASQ_FROM;
        }
        if !spec.masq_ifaces.is_empty() {
            flags |= F_MASQ_IFACE;
        }
        if !spec.nomask_from.is_empty() {
            flags |= F_NOMASK_FROM;
        }
        if !spec.nomask_to.is_empty() {
            flags |= F_NOMASK_TO;
        }
        if !spec.masq_from6.is_empty() {
            flags |= F_MASQ_FROM6;
        }
        if !spec.nomask_from6.is_empty() {
            flags |= F_NOMASK_FROM6;
        }
        if !spec.nomask_to6.is_empty() {
            flags |= F_NOMASK_TO6;
        }
        let mut ext_ip6 = [0u32; 4];
        if let Some(ip6) = addr6 {
            ext_ip6 = ip6_words(ip6);
        }
        let mut lan_ip6 = [0u32; 4];
        if let Some(ip6) = self_ip6 {
            lan_ip6 = ip6_words(ip6);
        }
        let maps = merge_port_maps(&spec.maps, extra_maps);
        let maps6 = merge_port_maps6(&spec.maps6, extra_maps6);
        if maps.len() > DNAT_MAX {
            bail!("more than {DNAT_MAX} port maps");
        }
        if maps6.len() > DNAT_MAX {
            bail!("more than {DNAT_MAX} ipv6 port maps");
        }
        self.ext_ip = raw_ip(addr);
        self.ext_ip6 = ext_ip6;

        self.write_filters(&spec.filters)?;
        self.write_filters6(&spec.filters6)?;
        self.write_lpm("masq_src", &spec.masq_from)?;
        self.write_lpm("nomask_src", &spec.nomask_from)?;
        self.write_lpm("nomask_dst", &spec.nomask_to)?;
        self.write_lpm6("masq_src6", &spec.masq_from6)?;
        self.write_lpm6("nomask_src6", &spec.nomask_from6)?;
        self.write_lpm6("nomask_dst6", &spec.nomask_to6)?;
        self.write_masq_ifindex(masq_ifindex)?;
        self.write_dnat(&maps)?;
        self.write_dnat6(&maps6)?;

        let cfg = Cfg {
            ext_ip: raw_ip(addr),
            gen,
            l3_off,
            flags,
            nfilter: spec.filters.len() as u32,
            nfilter6: spec.filters6.len() as u32,
            tcp_sec: spec.tcp_sec,
            udp_sec: spec.udp_sec,
            syn_sec: spec.syn_sec,
            ext_ip6,
            self_ip: raw_ip(self_ip),
            self_ip6: lan_ip6,
        };
        let mut cfg_map =
            Array::<_, Cfg>::try_from(self.bpf.map_mut("cfg_map").context("cfg_map")?)?;
        cfg_map.set(0, cfg, 0).context("set cfg")?;
        Ok(())
    }

    fn write_filters(&mut self, filters: &[CompiledFilter]) -> Result<()> {
        let mut map = Array::<_, FilterRule>::try_from(
            self.bpf.map_mut("filter_map").context("filter_map")?,
        )?;
        for (i, f) in filters.iter().enumerate() {
            let rule = FilterRule {
                from: f.from,
                from_mask: f.from_mask,
                to: f.to,
                to_mask: f.to_mask,
                sport0: f.sport0,
                sport1: f.sport1,
                dport0: f.dport0,
                dport1: f.dport1,
                proto: f.proto,
                dir: f.dir,
                action: f.action,
                pad: 0,
                match_mark: f.match_mark,
                match_mask: f.match_mask,
                set_mark: f.set_mark,
                set_mask: f.set_mask,
                limit_interval_ns: f.limit_interval_ns,
                limit_burst: f.limit_burst,
                pad2: 0,
                iif_ifindex: f.iif_ifindex,
                ct_mask: f.ct_mask,
            };
            map.set(i as u32, rule, 0)?;
        }
        let empty = FilterRule {
            from: 0,
            from_mask: 0,
            to: 0,
            to_mask: 0,
            sport0: 0,
            sport1: 0,
            dport0: 0,
            dport1: 0,
            proto: 0,
            dir: 0,
            action: 0,
            pad: 0,
            match_mark: 0,
            match_mask: 0,
            set_mark: 0,
            set_mask: 0,
            limit_interval_ns: 0,
            limit_burst: 0,
            pad2: 0,
            iif_ifindex: 0,
            ct_mask: 0,
        };
        for i in filters.len()..64 {
            let _ = map.set(i as u32, empty, 0);
        }
        Ok(())
    }

    fn write_filters6(&mut self, filters: &[CompiledFilter6]) -> Result<()> {
        let mut map = Array::<_, Filter6Rule>::try_from(
            self.bpf.map_mut("filter6_map").context("filter6_map")?,
        )?;
        for (i, f) in filters.iter().enumerate() {
            let rule = Filter6Rule {
                from: f.from,
                from_mask: f.from_mask,
                to: f.to,
                to_mask: f.to_mask,
                sport0: f.sport0,
                sport1: f.sport1,
                dport0: f.dport0,
                dport1: f.dport1,
                proto: f.proto,
                dir: f.dir,
                action: f.action,
                pad: 0,
                match_mark: f.match_mark,
                match_mask: f.match_mask,
                set_mark: f.set_mark,
                set_mask: f.set_mask,
                limit_interval_ns: f.limit_interval_ns,
                limit_burst: f.limit_burst,
                pad2: 0,
                iif_ifindex: f.iif_ifindex,
                ct_mask: f.ct_mask,
            };
            map.set(i as u32, rule, 0)?;
        }
        let empty = Filter6Rule {
            from: [0; 4],
            from_mask: [0; 4],
            to: [0; 4],
            to_mask: [0; 4],
            sport0: 0,
            sport1: 0,
            dport0: 0,
            dport1: 0,
            proto: 0,
            dir: 0,
            action: 0,
            pad: 0,
            match_mark: 0,
            match_mask: 0,
            set_mark: 0,
            set_mask: 0,
            limit_interval_ns: 0,
            limit_burst: 0,
            pad2: 0,
            iif_ifindex: 0,
            ct_mask: 0,
        };
        for i in filters.len()..16 {
            let _ = map.set(i as u32, empty, 0);
        }
        Ok(())
    }

    fn write_masq_ifindex(&mut self, ifindexes: &[u32]) -> Result<()> {
        if ifindexes.len() > MASQ_IFACE_MAX {
            bail!("more than {MASQ_IFACE_MAX} nat.ifaces");
        }
        let mut map = BpfHash::<_, u32, u8>::try_from(
            self.bpf.map_mut("masq_ifindex").context("masq_ifindex")?,
        )?;
        let mut next = Vec::new();
        for ifindex in ifindexes {
            if *ifindex == 0 {
                continue;
            }
            if next.contains(ifindex) {
                continue;
            }
            map.insert(ifindex, 1, 0).context("insert masq_ifindex")?;
            next.push(*ifindex);
        }
        for old in &self.masq_ifindex {
            if !next.contains(old) {
                let _ = map.remove(old);
            }
        }
        self.masq_ifindex = next;
        Ok(())
    }

    fn write_lpm(&mut self, name: &str, cidrs: &[Cidr4]) -> Result<()> {
        let mut trie = LpmTrie::<_, u32, u32>::try_from(
            self.bpf.map_mut(name).with_context(|| name.to_string())?,
        )?;
        let old = if name == "masq_src" {
            &mut self.lpm_src
        } else if name == "nomask_src" {
            &mut self.lpm_nsrc
        } else {
            &mut self.lpm_ndst
        };
        let mut next = Vec::new();
        for cidr in cidrs {
            let data = u32::from(Ipv4Addr::from(u32::from_be(cidr.network))).to_be();
            let key = LpmKey::new(cidr.prefix, data);
            trie.insert(&key, 1, 0)?;
            next.push((cidr.prefix, data));
        }
        for (prefix, data) in old.iter() {
            if !next.contains(&(*prefix, *data)) {
                let key = LpmKey::new(*prefix, *data);
                let _ = trie.remove(&key);
            }
        }
        *old = next;
        Ok(())
    }

    fn write_dnat(&mut self, maps: &[PortMap]) -> Result<()> {
        if maps.len() > DNAT_MAX {
            bail!("more than {DNAT_MAX} port maps");
        }
        let mut dnat = BpfHash::<_, DnatKey, DnatVal>::try_from(
            self.bpf.map_mut("dnat_map").context("dnat_map")?,
        )?;
        let mut next = Vec::new();
        let mut removed = Vec::new();
        for map in maps {
            let key = DnatKey {
                proto: map.proto,
                pad: [0; 3],
                port: raw_port(map.ext_port),
                pad2: 0,
            };
            let mut from_net = [0u32; 4];
            let mut from_mask = [0u32; 4];
            let nfrom = map.allow_from.len().min(4) as u8;
            for (i, cidr) in map.allow_from.iter().take(4).enumerate() {
                from_net[i] = cidr.network;
                from_mask[i] = cidr.mask;
            }
            let val = DnatVal {
                ip: raw_ip(map.internal_ip),
                port: raw_port(map.internal_port),
                nfrom,
                pad: 0,
                from_net,
                from_mask,
            };
            if let Ok(old) = dnat.get(&key, 0) {
                if old != val {
                    removed.push((key, old.ip, old.port));
                }
            }
            if let Err(err) = dnat.insert(key, val, 0) {
                self.remember_dnat_keys(&next);
                return Err(err).context("insert dnat");
            }
            next.push(key);
        }
        for key in &self.dnat_keys {
            if !next.contains(key) {
                if let Ok(val) = dnat.get(key, 0) {
                    removed.push((*key, val.ip, val.port));
                }
                let _ = dnat.remove(key);
            }
        }
        self.dnat_keys = next;
        drop(dnat);
        if !removed.is_empty() {
            self.purge_ct(&removed);
        }
        Ok(())
    }

    fn purge_ct(&mut self, removed: &[(DnatKey, u32, u16)]) {
        let ext_ip = self.ext_ip;
        let Ok(mut ct) = BpfHash::<_, CtKey, CtVal>::try_from(self.bpf.map_mut("ct_map").unwrap())
        else {
            return;
        };
        let mut dead = Vec::new();
        for key in ct.keys() {
            let Ok(key) = key else {
                continue;
            };
            let Ok(val) = ct.get(&key, 0) else {
                continue;
            };
            for (rk, ip, port) in removed {
                let forward = key.dport == rk.port
                    && key.dst == ext_ip
                    && val.new_dst == *ip
                    && val.new_dport == *port;
                let reverse = val.do_src != 0
                    && key.src == *ip
                    && key.sport == *port
                    && val.new_src == ext_ip
                    && val.new_sport == rk.port;
                if key.proto == rk.proto && (forward || reverse) {
                    dead.push(key);
                    break;
                }
            }
        }
        for key in dead {
            let _ = ct.remove(&key);
        }
    }

    fn write_lpm6(&mut self, name: &str, cidrs: &[Cidr6]) -> Result<()> {
        let mut trie = LpmTrie::<_, [u8; 16], u32>::try_from(
            self.bpf.map_mut(name).with_context(|| name.to_string())?,
        )?;
        let old = if name == "masq_src6" {
            &mut self.lpm_src6
        } else if name == "nomask_src6" {
            &mut self.lpm_nsrc6
        } else {
            &mut self.lpm_ndst6
        };
        let mut next = Vec::new();
        for cidr in cidrs {
            let key = LpmKey::new(cidr.prefix, cidr.network);
            trie.insert(&key, 1, 0)?;
            next.push((cidr.prefix, cidr.network));
        }
        for (prefix, data) in old.iter() {
            if !next.contains(&(*prefix, *data)) {
                let key = LpmKey::new(*prefix, *data);
                let _ = trie.remove(&key);
            }
        }
        *old = next;
        Ok(())
    }

    fn write_dnat6(&mut self, maps: &[PortMap6]) -> Result<()> {
        if maps.len() > DNAT_MAX {
            bail!("more than {DNAT_MAX} ipv6 port maps");
        }
        let mut dnat = BpfHash::<_, DnatKey, Dnat6Val>::try_from(
            self.bpf.map_mut("dnat6_map").context("dnat6_map")?,
        )?;
        let mut next = Vec::new();
        let mut removed = Vec::new();
        for map in maps {
            let key = DnatKey {
                proto: map.proto,
                pad: [0; 3],
                port: raw_port(map.ext_port),
                pad2: 0,
            };
            let ip = ip6_words(map.internal_ip);
            let mut from_net = [0u32; 16];
            let mut from_mask = [0u32; 16];
            let nfrom = map.allow_from.len().min(4) as u8;
            for (i, cidr) in map.allow_from.iter().take(4).enumerate() {
                let (net, mask) = cidr6_words(cidr);
                from_net[i * 4..i * 4 + 4].copy_from_slice(&net);
                from_mask[i * 4..i * 4 + 4].copy_from_slice(&mask);
            }
            let val = Dnat6Val {
                ip,
                port: raw_port(map.internal_port),
                nfrom,
                pad: 0,
                from_net,
                from_mask,
            };
            if let Ok(old) = dnat.get(&key, 0) {
                if old != val {
                    removed.push((key, old.ip, old.port));
                }
            }
            if let Err(err) = dnat.insert(key, val, 0) {
                self.remember_dnat6_keys(&next);
                return Err(err).context("insert dnat6");
            }
            next.push(key);
        }
        for key in &self.dnat6_keys {
            if !next.contains(key) {
                if let Ok(val) = dnat.get(key, 0) {
                    removed.push((*key, val.ip, val.port));
                }
                let _ = dnat.remove(key);
            }
        }
        self.dnat6_keys = next;
        drop(dnat);
        if !removed.is_empty() {
            self.purge_ct6(&removed);
        }
        Ok(())
    }

    fn purge_ct6(&mut self, removed: &[(DnatKey, [u32; 4], u16)]) {
        let ext_ip6 = self.ext_ip6;
        let Ok(mut ct) =
            BpfHash::<_, Ct6Key, Ct6Val>::try_from(self.bpf.map_mut("ct6_map").unwrap())
        else {
            return;
        };
        let mut dead = Vec::new();
        for key in ct.keys() {
            let Ok(key) = key else {
                continue;
            };
            let Ok(val) = ct.get(&key, 0) else {
                continue;
            };
            for (rk, ip, port) in removed {
                let forward = key.dport == rk.port
                    && key.dst == ext_ip6
                    && val.new_dst == *ip
                    && val.new_dport == *port;
                let reverse = val.do_src != 0
                    && key.src == *ip
                    && key.sport == *port
                    && val.new_src == ext_ip6
                    && val.new_sport == rk.port;
                if key.proto == rk.proto && (forward || reverse) {
                    dead.push(key);
                    break;
                }
            }
        }
        for key in dead {
            let _ = ct.remove(&key);
        }
    }

    pub fn gc(&mut self, now_ns: u64, spec: &IfaceSpec) -> Result<usize> {
        let mut ct =
            BpfHash::<_, CtKey, CtVal>::try_from(self.bpf.map_mut("ct_map").context("ct_map")?)?;
        let mut dead = Vec::new();
        for key in ct.keys() {
            let Ok(key) = key else {
                continue;
            };
            let Ok(val) = ct.get(&key, 0) else {
                continue;
            };
            let limit = if key.proto == 6 {
                if val.flags & 1 != 0 {
                    spec.syn_sec
                } else {
                    spec.tcp_sec
                }
            } else {
                spec.udp_sec
            } as u64
                * 1_000_000_000;
            if now_ns.saturating_sub(val.last_seen) > limit {
                dead.push(key);
            }
        }
        let n = dead.len();
        for key in dead {
            let _ = ct.remove(&key);
        }
        let mut n6 = 0;
        if let Ok(mut ct6) =
            BpfHash::<_, Ct6Key, Ct6Val>::try_from(self.bpf.map_mut("ct6_map").context("ct6_map")?)
        {
            let mut dead6 = Vec::new();
            for key in ct6.keys() {
                let Ok(key) = key else {
                    continue;
                };
                let Ok(val) = ct6.get(&key, 0) else {
                    continue;
                };
                let limit = if key.proto == 6 {
                    if val.flags & 1 != 0 {
                        spec.syn_sec
                    } else {
                        spec.tcp_sec
                    }
                } else {
                    spec.udp_sec
                } as u64
                    * 1_000_000_000;
                if now_ns.saturating_sub(val.last_seen) > limit {
                    dead6.push(key);
                }
            }
            n6 = dead6.len();
            for key in dead6 {
                let _ = ct6.remove(&key);
            }
        }
        Ok(n + n6)
    }

    fn remember_dnat_keys(&mut self, extra: &[DnatKey]) {
        for key in extra {
            if !self.dnat_keys.contains(key) {
                self.dnat_keys.push(*key);
            }
        }
    }

    fn remember_dnat6_keys(&mut self, extra: &[DnatKey]) {
        for key in extra {
            if !self.dnat6_keys.contains(key) {
                self.dnat6_keys.push(*key);
            }
        }
    }

    pub fn stats(&self) -> Result<[u64; 10]> {
        let stats = PerCpuArray::<_, u64>::try_from(self.bpf.map("stats").context("stats")?)?;
        let mut out = [0u64; 10];
        for idx in 0..10u32 {
            if let Ok(values) = stats.get(&idx, 0) {
                out[idx as usize] = values.iter().copied().sum();
            }
        }
        Ok(out)
    }

    pub fn hook_stats(&self) -> Result<[(u64, u64); 2]> {
        let stats = PerCpuArray::<_, HookStat>::try_from(
            self.bpf.map("hook_stats").context("hook_stats")?,
        )?;
        let mut out = [(0u64, 0u64); 2];
        for idx in 0..2u32 {
            if let Ok(values) = stats.get(&idx, 0) {
                for value in values.iter() {
                    out[idx as usize].0 += value.pkts;
                    out[idx as usize].1 += value.bytes;
                }
            }
        }
        Ok(out)
    }

    pub fn rule_stats(&self) -> Result<Vec<(u64, u64, u64)>> {
        let stats = PerCpuArray::<_, RuleStat>::try_from(
            self.bpf.map("rule_stats").context("rule_stats")?,
        )?;
        let mut out = vec![(0u64, 0u64, 0u64); 80];
        for idx in 0..80u32 {
            if let Ok(values) = stats.get(&idx, 0) {
                for value in values.iter() {
                    out[idx as usize].0 += value.hits;
                    out[idx as usize].1 += value.bytes;
                    out[idx as usize].2 = out[idx as usize].2.max(value.last_ns);
                }
            }
        }
        Ok(out)
    }

    pub fn drain_events(&mut self) -> Result<Vec<TraceEvent>> {
        let mut out = Vec::new();
        let mut guard = 0usize;
        while let Some(sample) = self.ring.next() {
            guard += 1;
            if guard > 8192 {
                break;
            }
            if sample.len() < std::mem::size_of::<TraceEvent>() {
                continue;
            }
            let ev = unsafe { std::ptr::read_unaligned(sample.as_ptr().cast::<TraceEvent>()) };
            out.push(ev);
        }
        Ok(out)
    }
}

pub fn merge_port_maps(base: &[PortMap], extra: &[PortMap]) -> Vec<PortMap> {
    let mut maps = base.to_vec();
    for extra in extra {
        if let Some(slot) = maps
            .iter_mut()
            .find(|item| item.proto == extra.proto && item.ext_port == extra.ext_port)
        {
            *slot = extra.clone();
        } else {
            maps.push(extra.clone());
        }
    }
    maps
}

pub fn merge_port_maps6(base: &[PortMap6], extra: &[PortMap6]) -> Vec<PortMap6> {
    let mut maps = base.to_vec();
    for extra in extra {
        if let Some(slot) = maps
            .iter_mut()
            .find(|item| item.proto == extra.proto && item.ext_port == extra.ext_port)
        {
            *slot = extra.clone();
        } else {
            maps.push(extra.clone());
        }
    }
    maps
}

fn ip6_words(ip: Ipv6Addr) -> [u32; 4] {
    let o = ip.octets();
    [
        u32::from_ne_bytes(o[0..4].try_into().unwrap()),
        u32::from_ne_bytes(o[4..8].try_into().unwrap()),
        u32::from_ne_bytes(o[8..12].try_into().unwrap()),
        u32::from_ne_bytes(o[12..16].try_into().unwrap()),
    ]
}

fn cidr6_words(cidr: &Cidr6) -> ([u32; 4], [u32; 4]) {
    let net = ip6_words(Ipv6Addr::from(cidr.network));
    let mut mask = [0u8; 16];
    let full = (cidr.prefix / 8) as usize;
    mask[..full].fill(0xff);
    if cidr.prefix % 8 != 0 {
        mask[full] = 0xff << (8 - (cidr.prefix % 8));
    }
    (net, ip6_words(Ipv6Addr::from(mask)))
}

pub struct Steered {
    bpf: Ebpf,
    _ingress: SchedClassifierLink,
}

impl Steered {
    pub fn open(iface: &str, l3_off: u32) -> Result<Self> {
        if let Err(err) = qdisc_add_clsact(iface) {
            let text = err.to_string();
            if !text.to_lowercase().contains("exist") {
                eprintln!("craba: clsact {iface}: {err}");
            }
        }
        let aligned = BPF_OBJ.to_vec();
        let mut bpf = Ebpf::load(&aligned).map_err(|err| anyhow::anyhow!("{err:?}"))?;
        let name = if l3_off == 0 {
            "craba_steer_l3"
        } else {
            "craba_steer_eth"
        };
        let ingress = load_attach(&mut bpf, name, iface, TcAttachType::Ingress)?;
        Ok(Self {
            bpf,
            _ingress: ingress,
        })
    }

    pub fn configure(
        &mut self,
        target_ifindex: u32,
        target_l3: bool,
        via: Option<Ipv4Addr>,
    ) -> Result<()> {
        let mut flags = 0u32;
        if target_l3 {
            flags |= STEER_L3;
        }
        let via4 = via.map(raw_ip).unwrap_or(0);
        if via.is_some() {
            flags |= STEER_VIA4;
        }
        let mut map =
            Array::<_, SteerCfg>::try_from(self.bpf.map_mut("steer_map").context("steer_map")?)?;
        map.set(
            0,
            SteerCfg {
                target: target_ifindex,
                flags,
                via4,
            },
            0,
        )
        .context("steer_map")?;
        Ok(())
    }
}

fn load_attach(
    bpf: &mut Ebpf,
    name: &str,
    iface: &str,
    kind: TcAttachType,
) -> Result<SchedClassifierLink> {
    let program: &mut SchedClassifier = bpf
        .program_mut(name)
        .with_context(|| format!("program {name}"))?
        .try_into()
        .with_context(|| format!("{name} is not a tc classifier"))?;
    program.load().with_context(|| format!("load {name}"))?;
    let id = program
        .attach(iface, kind)
        .with_context(|| format!("attach {name} to {iface}"))?;
    program
        .take_link(id)
        .with_context(|| format!("take {name} link"))
}

fn load_attach_first(
    bpf: &mut Ebpf,
    name: &str,
    iface: &str,
    kind: TcAttachType,
) -> Result<SchedClassifierLink> {
    let program: &mut SchedClassifier = bpf
        .program_mut(name)
        .with_context(|| format!("program {name}"))?
        .try_into()
        .with_context(|| format!("{name} is not a tc classifier"))?;
    program.load().with_context(|| format!("load {name}"))?;
    let id = program
        .attach_with_options(iface, kind, TcAttachOptions::TcxOrder(LinkOrder::first()))
        .with_context(|| format!("attach {name} first on {iface}"))?;
    program
        .take_link(id)
        .with_context(|| format!("take {name} link"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v4(proto: u8, ext: u16, ip: &str, port: u16) -> PortMap {
        PortMap {
            proto,
            ext_port: ext,
            internal_ip: ip.parse().unwrap(),
            internal_port: port,
            allow_from: Vec::new(),
        }
    }

    fn v6(proto: u8, ext: u16, ip: &str, port: u16) -> PortMap6 {
        PortMap6 {
            proto,
            ext_port: ext,
            internal_ip: ip.parse::<Ipv6Addr>().unwrap(),
            internal_port: port,
            allow_from: Vec::new(),
        }
    }

    #[test]
    fn overlay_replaces_same_ext_port() {
        let base = vec![v4(6, 8080, "10.1.0.2", 80)];
        let extra = vec![v4(6, 8080, "10.1.0.9", 81), v4(17, 9000, "10.1.0.3", 9000)];
        let merged = merge_port_maps(&base, &extra);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0].internal_ip,
            "10.1.0.9".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(merged[0].internal_port, 81);
        assert_eq!(merged[1].proto, 17);

        let base6 = vec![v6(17, 9006, "fd00:1::2", 9006)];
        let extra6 = vec![v6(17, 9006, "fd00:1::9", 9)];
        let merged6 = merge_port_maps6(&base6, &extra6);
        assert_eq!(merged6.len(), 1);
        assert_eq!(merged6[0].internal_port, 9);
    }
}
