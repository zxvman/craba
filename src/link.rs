use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::Result;

use crate::nl::{self, IfAddr};

const RT_SCOPE_LINK: u8 = 253;
const IFA_F_TEMPORARY: u32 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkAddr {
    pub ifindex: u32,
    pub l3_off: u32,
    pub addr: Option<Ipv4Addr>,
    pub addr6: Option<Ipv6Addr>,
    pub v4_addrs: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Missing,
    Present(LinkAddr),
}

pub fn inspect(name: &str) -> Result<Presence> {
    let Some(link) = nl::get_link(name)? else {
        return Ok(Presence::Missing);
    };
    let addrs = nl::list_addrs(link.ifindex)?;
    let v4_addrs: Vec<Ipv4Addr> = addrs.iter().filter_map(|a| a.v4).collect();
    Ok(Presence::Present(LinkAddr {
        ifindex: link.ifindex,
        l3_off: link.l3_off,
        addr: v4_addrs.first().copied(),
        addr6: first_ipv6(&addrs),
        v4_addrs,
    }))
}

fn first_ipv6(addrs: &[IfAddr]) -> Option<Ipv6Addr> {
    let mut fallback = None;
    for addr in addrs {
        let Some(ip) = addr.v6 else {
            continue;
        };
        if addr.scope == RT_SCOPE_LINK {
            continue;
        }
        if addr.flags & IFA_F_TEMPORARY != 0 {
            if fallback.is_none() {
                fallback = Some(ip);
            }
            continue;
        }
        return Some(ip);
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_loopback_and_missing() {
        let Presence::Present(link) = inspect("lo").unwrap() else {
            panic!("lo is missing");
        };
        assert!(link.v4_addrs.contains(&Ipv4Addr::LOCALHOST));
        assert_eq!(link.l3_off, 0);
        assert!(matches!(inspect("craba-nodev").unwrap(), Presence::Missing));
        assert!(matches!(
            inspect("craba-no-such-dev-xyz").unwrap(),
            Presence::Missing
        ));
    }
}
