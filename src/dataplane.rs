use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap as BpfHash};
use aya::programs::tc::{qdisc_add_clsact, SchedClassifierLink};
use aya::programs::{SchedClassifier, TcAttachType};
use aya::{Ebpf, Pod};

use crate::config::{raw_ip, raw_port, PortMap};

const BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/keel.bpf.o"));

#[repr(C)]
#[derive(Clone, Copy)]
struct Cfg {
    ext_ip: u32,
    gen: u32,
    l3_off: u32,
    pad: u32,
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

unsafe impl Pod for Cfg {}
unsafe impl Pod for DnatKey {}
unsafe impl Pod for DnatVal {}

pub struct Attached {
    bpf: Ebpf,
    _egress: SchedClassifierLink,
    _ingress: SchedClassifierLink,
    keys: Vec<DnatKey>,
}

impl Attached {
    pub fn open(iface: &str, l3_off: u32) -> Result<Self> {
        if let Err(err) = qdisc_add_clsact(iface) {
            let text = err.to_string();
            if !text.to_lowercase().contains("exist") {
                eprintln!("keel: clsact {iface}: {err}");
            }
        }
        // include_bytes! is only 1-byte aligned. The ELF parser rejects that.
        let aligned = BPF_OBJ.to_vec();
        let mut bpf = Ebpf::load(&aligned).map_err(|err| anyhow::anyhow!("{err:?}"))?;
        let (egress_name, ingress_name) = if l3_off == 14 {
            ("keel_egress_eth", "keel_ingress_eth")
        } else {
            ("keel_egress_l3", "keel_ingress_l3")
        };
        let egress = load_attach(&mut bpf, egress_name, iface, TcAttachType::Egress)?;
        let ingress = load_attach(&mut bpf, ingress_name, iface, TcAttachType::Ingress)?;
        Ok(Self { bpf, _egress: egress, _ingress: ingress, keys: Vec::new() })
    }

    pub fn configure(&mut self, addr: Ipv4Addr, l3_off: u32, gen: u32, maps: &[PortMap]) -> Result<()> {
        let cfg = Cfg { ext_ip: raw_ip(addr), gen, l3_off, pad: 0 };
        let mut cfg_map =
            Array::<_, Cfg>::try_from(self.bpf.map_mut("cfg_map").context("cfg_map")?)?;
        cfg_map.set(0, cfg, 0).context("set cfg")?;

        let mut dnat =
            BpfHash::<_, DnatKey, DnatVal>::try_from(self.bpf.map_mut("dnat_map").context("dnat_map")?)?;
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
        for key in &self.keys {
            if !next.contains(key) {
                let _ = dnat.remove(key);
            }
        }
        self.keys = next;
        Ok(())
    }

    pub fn stats(&self) -> Result<[u64; 4]> {
        let stats = Array::<_, u64>::try_from(self.bpf.map("stats").context("stats")?)?;
        let mut out = [0; 4];
        for idx in 0..4u32 {
            out[idx as usize] = stats.get(&idx, 0).unwrap_or(0);
        }
        Ok(out)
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
    let id = program.attach(iface, kind).with_context(|| format!("attach {name} to {iface}"))?;
    program.take_link(id).with_context(|| format!("take {name} link"))
}
