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
//! Loopback, link-local, unspecified and multicast addresses are ranked (last)
//! but never chosen: they cannot reach a different host, so [`best_address`]
//! skips them rather than return one the way the original would.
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
    /// The interface's own address.
    pub addr: Ipv4Addr,
    /// Prefix length of the subnet it is on.
    pub prefix: u8,
    /// Negotiated link speed in Mb/s, when known (a bridge or a virtual NIC
    /// often reports none).
    pub speed_mbps: Option<u32>,
}

impl LocalNet {
    fn mask(&self) -> Option<u32> {
        // /0 would claim every address is "on the same subnet"; an interface
        // is never really on it, so it counts for nothing.
        match self.prefix {
            1..=32 => Some(u32::MAX << (32 - u32::from(self.prefix))),
            _ => None,
        }
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        self.mask()
            .is_some_and(|m| u32::from(ip) & m == u32::from(self.addr) & m)
    }

    fn network(&self) -> Option<Ipv4Addr> {
        self.mask()
            .map(|m| Ipv4Addr::from(u32::from(self.addr) & m))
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

    fn ip(s: &str) -> IpAddr {
        s.replace('_', ".").replace('~', ":").parse().unwrap()
    }

    fn net(iface: &str, addr: &str, prefix: u8, speed: Option<u32>) -> LocalNet {
        LocalNet {
            iface: iface.into(),
            addr: addr.replace('_', ".").parse().unwrap(),
            prefix,
            speed_mbps: speed,
        }
    }

    fn order(c: &[&str], local: &[LocalNet]) -> Vec<String> {
        let c: Vec<IpAddr> = c.iter().map(|s| ip(s)).collect();
        rank_addresses(&c, local)
            .iter()
            .map(|r| r.addr.to_string().replace('.', "_").replace(':', "~"))
            .collect()
    }

    fn lan() -> Vec<LocalNet> {
        vec![net("vmbr0", "192_0_2_10", 24, Some(1000))]
    }

    #[test]
    fn same_subnet_beats_a_private_lan_elsewhere() {
        assert_eq!(
            order(&["10_9_9_9", "192_0_2_77"], &lan()),
            ["192_0_2_77", "10_9_9_9"]
        );
    }

    #[test]
    fn faster_link_wins_among_direct_addresses() {
        let local = [
            net("slow", "192_0_2_10", 24, Some(1000)),
            net("fast", "198_51_100_10", 24, Some(10_000)),
            net("unknown", "203_0_113_10", 24, None),
        ];
        assert_eq!(
            order(&["203_0_113_5", "192_0_2_5", "198_51_100_5"], &local),
            ["198_51_100_5", "192_0_2_5", "203_0_113_5"]
        );
    }

    #[test]
    fn one_candidate_on_two_shared_subnets_takes_the_fastest_interface() {
        let local = [
            net("a", "192_0_2_10", 24, Some(1000)),
            net("b", "192_0_2_11", 25, Some(25_000)),
        ];
        let r = classify(ip("192_0_2_5"), &local);
        assert_eq!(r.via.unwrap().iface, "b");
    }

    #[test]
    fn private_then_public_then_overlay_then_ipv6() {
        assert_eq!(
            order(
                &[
                    "fd00~~1",
                    "100_100_1_1",
                    "8_8_8_8",
                    "172_16_5_5",
                    "192_0_2_9"
                ],
                &lan()
            ),
            [
                "192_0_2_9",
                "172_16_5_5",
                "8_8_8_8",
                "100_100_1_1",
                "fd00~~1"
            ]
        );
    }

    #[test]
    fn cgnat_range_is_exactly_100_64_to_100_127() {
        let c = |s| classify(ip(s), &[]).class;
        assert_eq!(c("100_64_0_1"), AddressClass::Overlay);
        assert_eq!(c("100_127_255_254"), AddressClass::Overlay);
        assert_eq!(c("100_63_255_255"), AddressClass::Public);
        assert_eq!(c("100_128_0_1"), AddressClass::Public);
    }

    #[test]
    fn a_shared_subnet_can_be_a_tailnet_or_any_range() {
        // On the same subnet counts before the range does, as in the original.
        let local = [net("ts0", "100_64_0_2", 10, Some(100))];
        assert_eq!(
            classify(ip("100_64_9_9"), &local).class,
            AddressClass::SameSubnet
        );
    }

    #[test]
    fn unroutable_addresses_rank_last_and_are_never_chosen() {
        let all = [
            "127_0_0_1",
            "169_254_1_1",
            "0_0_0_0",
            "224_0_0_1",
            "~~1",
            "fe80~~1",
        ];
        let mut c = vec!["8_8_8_8"];
        c.extend(all);
        assert_eq!(order(&c, &lan())[0], "8_8_8_8");
        let only: Vec<IpAddr> = all.iter().map(|s| ip(s)).collect();
        assert_eq!(best_address(&only, &lan()), None);
        assert_eq!(best_address(&[], &lan()), None);
        let mixed = [ip("127_0_0_1"), ip("8_8_8_8")];
        assert_eq!(best_address(&mixed, &lan()).unwrap().0, ip("8_8_8_8"));
    }

    #[test]
    fn link_local_ranks_above_loopback() {
        assert_eq!(
            order(&["127_0_0_1", "169_254_1_1"], &[]),
            ["169_254_1_1", "127_0_0_1"]
        );
    }

    #[test]
    fn ties_break_on_the_numeric_address_whatever_the_input_order() {
        let a = ["192_0_2_9", "192_0_2_10", "192_0_2_100"];
        let want = ["192_0_2_9", "192_0_2_10", "192_0_2_100"];
        assert_eq!(order(&a, &lan()), want);
        let mut rev = a;
        rev.reverse();
        assert_eq!(order(&rev, &lan()), want);
        assert_eq!(
            order(&["10_0_0_9", "10_0_0_10"], &[]),
            ["10_0_0_9", "10_0_0_10"]
        );
    }

    #[test]
    fn duplicates_collapse() {
        assert_eq!(order(&["192_0_2_5", "192_0_2_5"], &lan()), ["192_0_2_5"]);
    }

    #[test]
    fn a_zero_prefix_interface_claims_nothing() {
        let local = [net("odd", "192_0_2_10", 0, Some(1000))];
        assert_eq!(classify(ip("8_8_8_8"), &local).class, AddressClass::Public);
    }

    #[test]
    fn host_prefix_matches_only_itself() {
        let local = [net("p2p", "192_168_1_10", 32, Some(1000))];
        assert_eq!(
            classify(ip("192_168_1_10"), &local).class,
            AddressClass::SameSubnet
        );
        assert_eq!(
            classify(ip("192_168_1_11"), &local).class,
            AddressClass::PrivateLan
        );
    }

    #[test]
    fn mapped_ipv4_is_ranked_as_ipv4() {
        assert_eq!(
            classify(ip("~~ffff~192_0_2_5"), &lan()).class,
            AddressClass::SameSubnet
        );
    }

    #[test]
    fn reason_names_the_interface_speed_and_what_it_beat() {
        let c = [ip("100_100_1_1"), ip("192_0_2_5"), ip("10_1_1_1")];
        let (addr, why) = best_address(&c, &lan()).unwrap();
        assert_eq!(addr, ip("192_0_2_5"));
        assert!(why.contains("same subnet"), "{why}");
        assert!(
            why.contains("vmbr0") && why.contains("192.0.2.0/24"),
            "{why}"
        );
        assert!(why.contains("1000 Mb/s"), "{why}");
        assert!(
            why.contains(
                "preferred over 10_1_1_1, 100_100_1_1"
                    .replace('_', ".")
                    .as_str()
            ),
            "{why}"
        );
        assert!(!why.contains("tie"), "{why}");
    }

    #[test]
    fn reason_says_when_speed_is_unknown_and_when_it_was_a_tie() {
        let local = [net("br", "192_0_2_10", 24, None)];
        let c = [ip("192_0_2_6"), ip("192_0_2_5")];
        let (addr, why) = best_address(&c, &local).unwrap();
        assert_eq!(addr, ip("192_0_2_5"));
        assert!(why.contains("link speed unknown"), "{why}");
        assert!(why.contains("tie on class and speed"), "{why}");
        // No other candidates: nothing to be preferred over.
        let (_, why) = best_address(&[ip("8_8_8_8")], &[]).unwrap();
        assert_eq!(
            why,
            "8_8_8_8: public or other IPv4 address".replace('_', ".")
        );
    }

    #[test]
    fn a_known_faster_link_beats_an_unknown_one_even_with_a_higher_address() {
        let local = [
            net("a", "192_0_2_10", 24, None),
            net("b", "198_51_100_10", 24, Some(1000)),
        ];
        let c = [ip("192_0_2_5"), ip("198_51_100_200")];
        assert_eq!(best_address(&c, &local).unwrap().0, ip("198_51_100_200"));
    }
}
