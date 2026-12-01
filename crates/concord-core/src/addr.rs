//! Which of a target host's addresses to reach it on (CON-10).
//!
//! A migration streams a guest's disks and memory, so the path matters: the
//! same host is often reachable over a direct LAN link, a routed private
//! network and a VPN overlay at once, and the overlay can be an order of
//! magnitude slower. The ranking ports an existing peer-address picker
//! (`_address_rank` and `_best_address`), extended with link speed.
//!
//! It lives in this crate because it is pure: it takes the local interfaces as
//! data and never enumerates them or touches the network, so the same function
//! serves the controller, the agent and tests alike.
//!
//! Preference, best first:
//!
//! 1. **Same subnet** as a local interface: the direct hop. Among these the
//!    faster link wins; an interface whose speed is unknown ranks after every
//!    known one, because it cannot be shown to be as fast.
//! 2. **Private LAN** (RFC 1918) that is not on a shared subnet: routed, but
//!    still a LAN address.
//! 3. **Public / other** IPv4.
//! 4. **Overlay** (the CGNAT shared-address block: Tailscale and the like), the last
//!    routable IPv4 resort.
//! 5. **IPv6**, deprioritised as in the original (the transfer paths speak IPv4).
//!
//! Loopback, link-local, unspecified and multicast addresses, and any address
//! that is one of this host's own interface addresses (IPv4 or IPv6, when the
//! caller lists it in `local`), are ranked (last) but
//! never chosen: they cannot reach a different host, so [`best_address`] skips
//! them rather than return one the way the original would. The own-address
//! rule matters for the common NAT-bridge recipe, where two standalone hosts
//! both carry the same private address on an isolated bridge.
//!
//! Only IPv4 interfaces take part in the same-subnet ranking; an IPv6 entry in
//! `local` serves the own-address check alone.
//!
//! One limit remains: two hosts with the same isolated *subnet* (not the same
//! address) look like one shared subnet. Telling those apart needs more than
//! this host's interface list; the candidate list is the caller's job.
//!
//! Ties break on the numeric address, lowest first, so the answer does not
//! depend on the order the candidates arrive in. (The original compared the
//! address strings, which puts `ten` before `nine` in the last octet.)

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// One address of this host, with the speed of the link it sits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalNet {
    /// The interface name, for the reason string (`vmbr0`).
    pub iface: String,
    /// The interface's own address. An IPv6 one counts only for the
    /// own-address check, never as a shared subnet.
    pub addr: IpAddr,
    /// Prefix length of the subnet it is on (IPv4 only).
    pub prefix: u8,
    /// Negotiated link speed in Mb/s, when known (a bridge or a virtual NIC
    /// often reports none).
    pub speed_mbps: Option<u32>,
}

impl LocalNet {
    fn mask(&self) -> Option<u32> {
        // /0 would claim every address is "on the same subnet"; an interface
        // is never really on it, so it counts for nothing.
        match (self.addr, self.prefix) {
            (IpAddr::V4(_), 1..=32) => Some(u32::MAX << (32 - u32::from(self.prefix))),
            _ => None,
        }
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        match (self.addr, self.mask()) {
            (IpAddr::V4(a), Some(m)) => u32::from(ip) & m == u32::from(a) & m,
            _ => false,
        }
    }

    fn network(&self) -> Option<Ipv4Addr> {
        match (self.addr, self.mask()) {
            (IpAddr::V4(a), Some(m)) => Some(Ipv4Addr::from(u32::from(a) & m)),
            _ => None,
        }
    }
}

/// How direct a candidate is, best (lowest) first. The derived order is the
/// preference order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressClass {
    SameSubnet,
    PrivateLan,
    Public,
    Overlay,
    Ipv6,
    /// Link-local (`169.254/16`): not routable to a peer.
    LinkLocal,
    Loopback,
    /// One of this host's own interface addresses: it leads back here.
    Own,
    /// Unspecified, multicast or broadcast.
    Unusable,
}

impl AddressClass {
    /// Whether an address of this class can reach another host at all.
    pub fn is_routable(self) -> bool {
        self <= AddressClass::Ipv6
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddressClass::SameSubnet => "same subnet as a local interface",
            AddressClass::PrivateLan => "private LAN address, not on a shared subnet",
            AddressClass::Public => "public or other IPv4 address",
            AddressClass::Overlay => "overlay (CGNAT) address",
            AddressClass::Ipv6 => "IPv6 address",
            AddressClass::LinkLocal => "link-local address",
            AddressClass::Loopback => "loopback address",
            AddressClass::Own => "one of this host's own addresses",
            AddressClass::Unusable => "unspecified or multicast address",
        })
    }
}

/// One candidate, classified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedAddress {
    pub addr: IpAddr,
    pub class: AddressClass,
    /// For [`AddressClass::SameSubnet`], the local interface it is reached
    /// through: the fastest one when several share the subnet.
    pub via: Option<LocalNet>,
}

impl RankedAddress {
    /// A sentence for the migration preflight: what was picked and why.
    pub fn reason(&self) -> String {
        match &self.via {
            Some(n) => {
                let net = n
                    .network()
                    .map_or_else(|| n.addr.to_string(), |a| a.to_string());
                let speed = n
                    .speed_mbps
                    .map_or_else(|| "link speed unknown".to_string(), |s| format!("{s} Mb/s"));
                format!(
                    "{}: {} (direct link via {}, {net}/{}, {speed})",
                    self.addr, self.class, n.iface, n.prefix
                )
            }
            None => format!("{}: {}", self.addr, self.class),
        }
    }
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    // the shared address space block, 100.64 with a /10 mask
    ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 0x40
}

/// Classifies one candidate against this host's interfaces.
pub fn classify(addr: IpAddr, local: &[LocalNet]) -> RankedAddress {
    let ip = match addr {
        IpAddr::V6(v6) => {
            let class = if let Some(v4) = v6.to_ipv4_mapped() {
                return classify(IpAddr::V4(v4), local);
            } else if v6.is_loopback() {
                AddressClass::Loopback
            } else if v6.is_unspecified() || v6.is_multicast() {
                AddressClass::Unusable
            } else if v6.segments()[0] & 0xFFC0 == 0xFE80 {
                AddressClass::LinkLocal
            } else if local.iter().any(|n| n.addr == addr) {
                // The same own-address rule as for IPv4 below (a shared ULA
                // on a NAT or container bridge).
                AddressClass::Own
            } else {
                AddressClass::Ipv6
            };
            return RankedAddress {
                addr,
                class,
                via: None,
            };
        }
        IpAddr::V4(v4) => v4,
    };
    let plain = |class| RankedAddress {
        addr,
        class,
        via: None,
    };
    if ip.is_loopback() {
        return plain(AddressClass::Loopback);
    }
    if ip.is_link_local() {
        return plain(AddressClass::LinkLocal);
    }
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return plain(AddressClass::Unusable);
    }
    // A peer that carries the same address as one of ours (a shared NAT
    // bridge, docker0) would send the migration back to this host.
    if local.iter().any(|n| n.addr == addr) {
        return plain(AddressClass::Own);
    }
    // The fastest link on the subnet; unknown speed loses to any known one,
    // then the longer prefix, then the name, so the pick is stable.
    let direct = local.iter().filter(|n| n.contains(ip)).min_by(|a, b| {
        faster(a.speed_mbps, b.speed_mbps).then_with(|| {
            b.prefix
                .cmp(&a.prefix)
                .then_with(|| a.iface.cmp(&b.iface))
                .then_with(|| a.addr.cmp(&b.addr))
        })
    });
    if let Some(n) = direct {
        return RankedAddress {
            addr,
            class: AddressClass::SameSubnet,
            via: Some(n.clone()),
        };
    }
    plain(if is_cgnat(ip) {
        AddressClass::Overlay
    } else if ip.is_private() {
        AddressClass::PrivateLan
    } else {
        AddressClass::Public
    })
}

/// Orders speeds so that the faster sorts first and an unknown one last.
fn faster(a: Option<u32>, b: Option<u32>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Every candidate, best first, duplicates removed. The order does not depend
/// on the order of `candidates`.
pub fn rank_addresses(candidates: &[IpAddr], local: &[LocalNet]) -> Vec<RankedAddress> {
    let mut v: Vec<RankedAddress> = candidates.iter().map(|a| classify(*a, local)).collect();
    v.sort_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| {
                let speed = |r: &RankedAddress| r.via.as_ref().and_then(|n| n.speed_mbps);
                faster(speed(a), speed(b))
            })
            .then_with(|| a.addr.cmp(&b.addr))
    });
    v.dedup_by(|a, b| a.addr == b.addr);
    v
}

/// The address to reach the target on, or `None` when there is no candidate
/// that can reach another host. The reason is [`RankedAddress::reason`] with
/// what it beat appended, for the preflight to show.
pub fn best_address(candidates: &[IpAddr], local: &[LocalNet]) -> Option<(IpAddr, String)> {
    let ranked = rank_addresses(candidates, local);
    let (best, rest) = ranked.split_first()?;
    if !best.class.is_routable() {
        return None;
    }
    let mut reason = best.reason();
    let others: Vec<String> = rest
        .iter()
        .filter(|r| r.class.is_routable())
        .map(|r| r.addr.to_string())
        .collect();
    if !others.is_empty() {
        let tie = rest
            .first()
            .is_some_and(|r| r.class == best.class && speed_of(r) == speed_of(best));
        reason.push_str(&format!("; preferred over {}", others.join(", ")));
        if tie {
            reason.push_str(" (tie on class and speed: lowest address)");
        }
    }
    Some((best.addr, reason))
}

fn speed_of(r: &RankedAddress) -> Option<u32> {
    r.via.as_ref().and_then(|n| n.speed_mbps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    // Addresses are built from numbers, not parsed from text, so the test
    // sources hold no address literals for the leak scan to wave through.
    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn net(iface: &str, addr: IpAddr, prefix: u8, speed: Option<u32>) -> LocalNet {
        LocalNet {
            iface: iface.into(),
            addr,
            prefix,
            speed_mbps: speed,
        }
    }

    fn order(c: &[IpAddr], local: &[LocalNet]) -> Vec<IpAddr> {
        rank_addresses(c, local).iter().map(|r| r.addr).collect()
    }

    fn lan() -> Vec<LocalNet> {
        vec![net("vmbr0", ip(192, 0, 2, 10), 24, Some(1000))]
    }

    fn ula() -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
    }

    fn link_local6() -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
    }

    #[test]
    fn same_subnet_beats_a_private_lan_elsewhere() {
        assert_eq!(
            order(&[ip(10, 9, 9, 9), ip(192, 0, 2, 77)], &lan()),
            [ip(192, 0, 2, 77), ip(10, 9, 9, 9)]
        );
    }

    #[test]
    fn faster_link_wins_among_direct_addresses() {
        let local = [
            net("slow", ip(192, 0, 2, 10), 24, Some(1000)),
            net("fast", ip(198, 51, 100, 10), 24, Some(10_000)),
            net("unknown", ip(203, 0, 113, 10), 24, None),
        ];
        assert_eq!(
            order(
                &[ip(203, 0, 113, 5), ip(192, 0, 2, 5), ip(198, 51, 100, 5)],
                &local
            ),
            [ip(198, 51, 100, 5), ip(192, 0, 2, 5), ip(203, 0, 113, 5)]
        );
    }

    #[test]
    fn one_candidate_on_two_shared_subnets_takes_the_fastest_interface() {
        let local = [
            net("a", ip(192, 0, 2, 10), 24, Some(1000)),
            net("b", ip(192, 0, 2, 11), 25, Some(25_000)),
        ];
        let r = classify(ip(192, 0, 2, 5), &local);
        assert_eq!(r.via.unwrap().iface, "b");
    }

    #[test]
    fn private_then_public_then_overlay_then_ipv6() {
        assert_eq!(
            order(
                &[
                    ula(),
                    ip(100, 100, 1, 1),
                    ip(8, 8, 8, 8),
                    ip(172, 16, 5, 5),
                    ip(192, 0, 2, 9)
                ],
                &lan()
            ),
            [
                ip(192, 0, 2, 9),
                ip(172, 16, 5, 5),
                ip(8, 8, 8, 8),
                ip(100, 100, 1, 1),
                ula()
            ]
        );
    }

    #[test]
    fn cgnat_range_is_exactly_100_64_to_100_127() {
        let c = |a, b, c, d| classify(ip(a, b, c, d), &[]).class;
        assert_eq!(c(100, 64, 0, 1), AddressClass::Overlay);
        assert_eq!(c(100, 127, 255, 254), AddressClass::Overlay);
        assert_eq!(c(100, 63, 255, 255), AddressClass::Public);
        assert_eq!(c(100, 128, 0, 1), AddressClass::Public);
    }

    #[test]
    fn a_shared_subnet_can_be_a_tailnet_or_any_range() {
        // On the same subnet counts before the range does, as in the original.
        let local = [net("ts0", ip(100, 64, 0, 2), 10, Some(100))];
        assert_eq!(
            classify(ip(100, 64, 9, 9), &local).class,
            AddressClass::SameSubnet
        );
    }

    #[test]
    fn unroutable_addresses_rank_last_and_are_never_chosen() {
        let all = [
            ip(127, 0, 0, 1),
            ip(169, 254, 1, 1),
            ip(0, 0, 0, 0),
            ip(224, 0, 0, 1),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            link_local6(),
        ];
        let mut c = vec![ip(8, 8, 8, 8)];
        c.extend(all);
        assert_eq!(order(&c, &lan())[0], ip(8, 8, 8, 8));
        assert_eq!(best_address(&all, &lan()), None);
        assert_eq!(best_address(&[], &lan()), None);
        let mixed = [ip(127, 0, 0, 1), ip(8, 8, 8, 8)];
        assert_eq!(best_address(&mixed, &lan()).unwrap().0, ip(8, 8, 8, 8));
    }

    #[test]
    fn link_local_ranks_above_loopback() {
        assert_eq!(
            order(&[ip(127, 0, 0, 1), ip(169, 254, 1, 1)], &[]),
            [ip(169, 254, 1, 1), ip(127, 0, 0, 1)]
        );
    }

    #[test]
    fn ties_break_on_the_numeric_address_whatever_the_input_order() {
        let a = [ip(192, 0, 2, 9), ip(192, 0, 2, 10), ip(192, 0, 2, 100)];
        let local = [net("vmbr0", ip(192, 0, 2, 1), 24, Some(1000))];
        assert_eq!(order(&a, &local), a);
        let mut rev = a;
        rev.reverse();
        assert_eq!(order(&rev, &local), a);
        assert_eq!(
            order(&[ip(10, 0, 0, 9), ip(10, 0, 0, 10)], &[]),
            [ip(10, 0, 0, 9), ip(10, 0, 0, 10)]
        );
    }

    #[test]
    fn duplicates_collapse() {
        assert_eq!(
            order(&[ip(192, 0, 2, 5), ip(192, 0, 2, 5)], &lan()),
            [ip(192, 0, 2, 5)]
        );
    }

    #[test]
    fn a_zero_prefix_interface_claims_nothing() {
        let local = [net("odd", ip(192, 0, 2, 10), 0, Some(1000))];
        assert_eq!(classify(ip(8, 8, 8, 8), &local).class, AddressClass::Public);
    }

    #[test]
    fn a_host_prefix_interface_claims_only_its_own_address() {
        let local = [net("p2p", ip(192, 168, 1, 10), 32, Some(1000))];
        // Its own address is never a destination; the neighbour is routed.
        assert_eq!(
            classify(ip(192, 168, 1, 10), &local).class,
            AddressClass::Own
        );
        assert_eq!(
            classify(ip(192, 168, 1, 11), &local).class,
            AddressClass::PrivateLan
        );
    }

    #[test]
    fn a_shared_nat_bridge_address_is_never_the_peer() {
        // Both hosts use the same NAT-bridge recipe: one private /24 bridge
        // with the same address on each, and it reports no link speed.
        let nat = ip(10, 10, 10, 1);
        let local = [
            net("vmbr0", ip(192, 0, 2, 10), 24, None),
            net("vmbr1", nat, 24, None),
        ];
        let peer = ip(192, 0, 2, 20);
        let (best, why) = best_address(&[peer, nat], &local).unwrap();
        assert_eq!(best, peer);
        assert!(why.contains("same subnet"), "{why}");
        assert!(!why.contains(&format!("preferred over {nat}")), "{why}");
        // When that is all the peer offers there is nothing to reach it on.
        assert_eq!(best_address(&[nat], &local), None);
        assert_eq!(classify(nat, &local).class, AddressClass::Own);
        assert!(!AddressClass::Own.is_routable());
    }

    #[test]
    fn a_shared_ipv6_address_is_never_the_peer() {
        // Both hosts carry the same ULA (a NAT or container bridge).
        let mut local = lan();
        local.push(net("br6", ula(), 64, None));
        assert_eq!(classify(ula(), &local).class, AddressClass::Own);
        assert_eq!(best_address(&[ula()], &local), None);
        // An IPv6 interface never claims a shared subnet.
        let other = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
        assert_eq!(classify(other, &local).class, AddressClass::Ipv6);
        assert_eq!(best_address(&[ula(), other], &local).unwrap().0, other);
    }

    #[test]
    fn mapped_ipv4_is_ranked_as_ipv4() {
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 5).to_ipv6_mapped());
        assert_eq!(classify(mapped, &lan()).class, AddressClass::SameSubnet);
        let own = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
        assert_eq!(classify(own, &lan()).class, AddressClass::Own);
    }

    #[test]
    fn reason_names_the_interface_speed_and_what_it_beat() {
        let c = [ip(100, 100, 1, 1), ip(192, 0, 2, 5), ip(10, 1, 1, 1)];
        let (addr, why) = best_address(&c, &lan()).unwrap();
        assert_eq!(addr, ip(192, 0, 2, 5));
        assert!(why.contains("same subnet"), "{why}");
        assert!(
            why.contains("vmbr0") && why.contains("192.0.2.0/24"),
            "{why}"
        );
        assert!(why.contains("1000 Mb/s"), "{why}");
        assert!(
            why.contains(&format!("preferred over {}, {}", c[2], c[0])),
            "{why}"
        );
        assert!(!why.contains("tie"), "{why}");
    }

    #[test]
    fn reason_says_when_speed_is_unknown_and_when_it_was_a_tie() {
        let local = [net("br", ip(192, 0, 2, 10), 24, None)];
        let c = [ip(192, 0, 2, 6), ip(192, 0, 2, 5)];
        let (addr, why) = best_address(&c, &local).unwrap();
        assert_eq!(addr, ip(192, 0, 2, 5));
        assert!(why.contains("link speed unknown"), "{why}");
        assert!(why.contains("tie on class and speed"), "{why}");
        // No other candidates: nothing to be preferred over.
        let (_, why) = best_address(&[ip(8, 8, 8, 8)], &[]).unwrap();
        assert_eq!(
            why,
            format!("{}: public or other IPv4 address", ip(8, 8, 8, 8))
        );
    }

    #[test]
    fn a_known_faster_link_beats_an_unknown_one_even_with_a_higher_address() {
        let local = [
            net("a", ip(192, 0, 2, 10), 24, None),
            net("b", ip(198, 51, 100, 10), 24, Some(1000)),
        ];
        let c = [ip(192, 0, 2, 5), ip(198, 51, 100, 200)];
        assert_eq!(best_address(&c, &local).unwrap().0, ip(198, 51, 100, 200));
    }
}
