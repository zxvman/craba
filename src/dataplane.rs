use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHash, PerCpuArray};
use aya::programs::tc::{qdisc_add_clsact, SchedClassifierLink};
use aya::programs::{SchedClassifier, TcAttachType};
use aya::{Ebpf, Pod};

use crate::config::{raw_ip, raw_port, Cidr4, CompiledFilter, IfaceSpec, PortMap, PortMap6};

const BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/craba.bpf.o"));

const F_MASQ: u32 = 1;
const F_EGRESS_DENY: u32 = 2;
const F_INGRESS_DENY: u32 = 4;
const F_MASQ_FROM: u32 = 8;
const F_NOMASK_FROM: u32 = 16;
const F_NOMASK_TO: u32 = 32;
const F_MASQ6: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct Cfg {
    ext_ip: u32,
    gen: u32,
    l3_off: u32,
    flags: u32,
    nfilter: u32,
    tcp_sec: u32,
    udp_sec: u32,
    syn_sec: u32,
    ext_ip6: [u32; 4],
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
#[derive(Clone, Copy)]
struct DnatVal {
    ip: u32,
    port: u16,
    pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Dnat6Val {
    ip: [u32; 4],
    port: u16,
    pad: u16,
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
    _pad: u32,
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

unsafe impl Pod for Cfg {}
unsafe impl Pod for DnatKey {}
unsafe impl Pod for DnatVal {}
unsafe impl Pod for Dnat6Val {}
unsafe impl Pod for FilterRule {}
unsafe impl Pod for CtKey {}
unsafe impl Pod for CtVal {}

pub struct Attached {
    bpf: Ebpf,
    _egress: SchedClassifierLink,
    _ingress: SchedClassifierLink,
    dnat_keys: Vec<DnatKey>,
    dnat6_keys: Vec<DnatKey>,
    lpm_src: Vec<(u32, u32)>,
    lpm_nsrc: Vec<(u32, u32)>,
    lpm_ndst: Vec<(u32, u32)>,
}

impl Attached {
    pub fn open(iface: &str, l3_off: u32) -> Result<Self> {
        if let Err(err) = qdisc_add_clsact(iface) {
            let text = err.to_string();
            if !text.to_lowercase().contains("exist") {
                eprintln!("craba: clsact {iface}: {err}");
            }
        }
        let aligned = BPF_OBJ.to_vec();
        let mut bpf = Ebpf::load(&aligned).map_err(|err| anyhow::anyhow!("{err:?}"))?;
        let (egress_name, ingress_name) = if l3_off == 0 {
            ("craba_egress_l3", "craba_ingress_l3")
        } else {
            ("craba_egress_eth", "craba_ingress_eth")
        };
        let egress = load_attach(&mut bpf, egress_name, iface, TcAttachType::Egress)?;
        let ingress = load_attach(&mut bpf, ingress_name, iface, TcAttachType::Ingress)?;
        Ok(Self {
            bpf,
            _egress: egress,
            _ingress: ingress,
            dnat_keys: Vec::new(),
            dnat6_keys: Vec::new(),
            lpm_src: Vec::new(),
            lpm_nsrc: Vec::new(),
            lpm_ndst: Vec::new(),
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
    ) -> Result<()> {
        let mut flags = 0u32;
        if spec.masquerade {
            flags |= F_MASQ;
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
        if !spec.nomask_from.is_empty() {
            flags |= F_NOMASK_FROM;
        }
        if !spec.nomask_to.is_empty() {
            flags |= F_NOMASK_TO;
        }
        let mut ext_ip6 = [0u32; 4];
        if let Some(ip6) = addr6 {
            ext_ip6 = ip6_words(ip6);
        }
        let cfg = Cfg {
            ext_ip: raw_ip(addr),
            gen,
            l3_off,
            flags,
            nfilter: spec.filters.len() as u32,
            tcp_sec: spec.tcp_sec,
            udp_sec: spec.udp_sec,
            syn_sec: spec.syn_sec,
            ext_ip6,
        };
        let mut cfg_map = Array::<_, Cfg>::try_from(self.bpf.map_mut("cfg_map").context("cfg_map")?)?;
        cfg_map.set(0, cfg, 0).context("set cfg")?;

        self.write_filters(&spec.filters)?;
        self.write_lpm("masq_src", &spec.masq_from)?;
        self.write_lpm("nomask_src", &spec.nomask_from)?;
        self.write_lpm("nomask_dst", &spec.nomask_to)?;

        let mut maps = spec.maps.clone();
        for extra in extra_maps {
            if !maps
                .iter()
                .any(|m| m.proto == extra.proto && m.ext_port == extra.ext_port)
            {
                maps.push(extra.clone());
            }
        }
        self.write_dnat(&maps)?;
        self.write_dnat6(&spec.maps6)?;
        Ok(())
    }

    fn write_filters(&mut self, filters: &[CompiledFilter]) -> Result<()> {
        let mut map =
            Array::<_, FilterRule>::try_from(self.bpf.map_mut("filter_map").context("filter_map")?)?;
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
                _pad: 0,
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
            _pad: 0,
        };
        for i in filters.len()..64 {
            let _ = map.set(i as u32, empty, 0);
        }
        Ok(())
    }

    fn write_lpm(&mut self, name: &str, cidrs: &[Cidr4]) -> Result<()> {
        let mut trie =
            LpmTrie::<_, u32, u32>::try_from(self.bpf.map_mut(name).with_context(|| name.to_string())?)?;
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
        let mut dnat = BpfHash::<_, DnatKey, DnatVal>::try_from(
            self.bpf.map_mut("dnat_map").context("dnat_map")?,
        )?;
        let mut next = Vec::new();
        for map in maps {
            let key = DnatKey {
                proto: map.proto,
                pad: [0; 3],
                port: raw_port(map.ext_port),
                pad2: 0,
            };
            let val = DnatVal {
                ip: raw_ip(map.internal_ip),
                port: raw_port(map.internal_port),
                pad: 0,
            };
            dnat.insert(key, val, 0).context("insert dnat")?;
            next.push(key);
        }
        for key in &self.dnat_keys {
            if !next.contains(key) {
                let _ = dnat.remove(key);
            }
        }
        self.dnat_keys = next;
        Ok(())
    }

    fn write_dnat6(&mut self, maps: &[PortMap6]) -> Result<()> {
        let mut dnat = BpfHash::<_, DnatKey, Dnat6Val>::try_from(
            self.bpf.map_mut("dnat6_map").context("dnat6_map")?,
        )?;
        let mut next = Vec::new();
        for map in maps {
            let key = DnatKey {
                proto: map.proto,
                pad: [0; 3],
                port: raw_port(map.ext_port),
                pad2: 0,
            };
            let ip = ip6_words(map.internal_ip);
            let val = Dnat6Val {
                ip,
                port: raw_port(map.internal_port),
                pad: 0,
            };
            dnat.insert(key, val, 0)?;
            next.push(key);
        }
        for key in &self.dnat6_keys {
            if !next.contains(key) {
                let _ = dnat.remove(key);
            }
        }
        self.dnat6_keys = next;
        Ok(())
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
        Ok(n)
    }

    pub fn stats(&self) -> Result<[u64; 8]> {
        let stats = PerCpuArray::<_, u64>::try_from(self.bpf.map("stats").context("stats")?)?;
        let mut out = [0u64; 8];
        for idx in 0..8u32 {
            if let Ok(values) = stats.get(&idx, 0) {
                out[idx as usize] = values.iter().copied().sum();
            }
        }
        Ok(out)
    }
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
