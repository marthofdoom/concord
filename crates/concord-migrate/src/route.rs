//! Which of the target's addresses the migration stream goes to (CON-10).

use std::net::{IpAddr, Ipv4Addr};

use concord_core::addr::{best_address, LocalNet};
use concord_pve::NetworkIface;

use crate::gather::{Endpoint, Side};
use crate::types::{AddressPlan, Check};

fn v4_prefix(i: &NetworkIface) -> Option<(Ipv4Addr, u8)> {
    if let Some(c) = &i.cidr {
        let (a, p) = c.split_once('/')?;
        return Some((a.parse().ok()?, p.parse().ok()?));
    }
    let a: Ipv4Addr = i.address.as_ref()?.parse().ok()?;
    let m = i.netmask.as_ref()?;
    let prefix = match m.parse::<u8>() {
        Ok(p) => p,
        Err(_) => u32::from(m.parse::<Ipv4Addr>().ok()?).count_ones() as u8,
    };
    Some((a, prefix))
}

fn v6(i: &NetworkIface) -> Option<IpAddr> {
    if let Some(c) = &i.cidr6 {
        return c.split_once('/')?.0.parse().ok();
    }
    i.address6.as_ref()?.parse().ok()
}

/// A bridge with no port to the outside carries only its guests: an address
/// on it is no way to reach the host from another one.
fn isolated(i: &NetworkIface) -> bool {
    matches!(i.kind.as_str(), "bridge" | "OVSBridge")
        && i.bridge_ports
            .as_deref()
            .is_none_or(|p| p.trim().is_empty() || p.trim() == "none")
}

/// The source's own interfaces as the ranking needs them: IPv4 with its
/// subnet and, when the agent knows, the link speed; IPv6 addresses (from
/// `address6`) for the own-address rule.
pub fn local_nets(side: &Side) -> Vec<LocalNet> {
    let Ok(list) = &side.interfaces else {
        return Vec::new();
    };
    let nics = side.host_report.as_ref().ok().map(|r| &r.nics);
    let speed = |i: &NetworkIface| -> Option<u32> {
        let nics = nics?;
        let ports = i.bridge_ports.as_deref().unwrap_or_default();
        nics.iter()
            .filter(|n| n.name == i.iface || ports.split_whitespace().any(|p| p == n.name))
            .filter_map(|n| n.speed_mbps)
            .max()
    };
    let mut out = Vec::new();
    for i in list {
        if let Some((a, prefix)) = v4_prefix(i) {
            out.push(LocalNet {
                iface: i.iface.clone(),
                addr: IpAddr::V4(a),
                prefix,
                speed_mbps: speed(i),
            });
        }
        if let Some(a) = v6(i) {
            out.push(LocalNet {
                iface: i.iface.clone(),
                addr: a,
                prefix: 0,
                speed_mbps: speed(i),
            });
        }
    }
    out
}

fn candidates(tgt: &Side, api_ip: Option<IpAddr>) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(list) = &tgt.interfaces {
        for i in list.iter().filter(|i| !isolated(i) && i.kind != "vnet") {
            if let Some((a, _)) = v4_prefix(i) {
                out.push(IpAddr::V4(a));
            }
            if let Some(a) = v6(i) {
                out.push(a);
            }
        }
    }
    out.extend(api_ip);
    out.sort();
    out.dedup();
    out
}

pub fn address(src: &Side, tgt: &Side, to: &Endpoint) -> (Check, Option<AddressPlan>) {
    let name = "address";
    let local = local_nets(src);
    let cands = candidates(tgt, to.api_ip);
    if cands.is_empty() {
        let why = match &tgt.interfaces {
            Err(e) => format!("the target's interfaces could not be read ({e}) and its API address is a name, not an IP"),
            Ok(_) => "the target has no interface address to reach it on".to_string(),
        };
        return (
            Check::fail(name, why)
                .with_fix("grant the read-only token Sys.Audit on the target's node, or configure its API address as an IP"),
            None,
        );
    }
    match best_address(&cands, &local) {
        Some((addr, reason)) => {
            let mut why = reason;
            if src.interfaces.is_err() {
                why.push_str(
                    " (the source's interfaces could not be read, so subnets were not compared)",
                );
            }
            // `reason` opens with the address; the plan keeps it apart.
            let plain = why
                .strip_prefix(&format!("{addr}: "))
                .unwrap_or(&why)
                .to_string();
            (
                Check::pass(name, why),
                Some(AddressPlan {
                    address: addr.to_string(),
                    reason: plain,
                }),
            )
        }
        None => (
            Check::fail(
                name,
                format!(
                    "none of the target's addresses ({}) can reach another host",
                    cands
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_fix("give the target an address on a network the source can reach"),
            None,
        ),
    }
}
