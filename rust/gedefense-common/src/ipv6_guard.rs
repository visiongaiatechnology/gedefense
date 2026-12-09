//! P1 (2026-12-08, CVE-2026-139281 mitigation): pure bounded IPv6
//! extension-header chain decision shared by the eBPF ingress programs.
//!
//! The eBPF crate runs this over a `load_word` closure so the security contract
//! is host-testable without a kernel: any fragment header is a drop; more than
//! [`IPV6_EXT_HEADER_HOPS`] headers is a drop; unsupported/ambiguous headers are
//! a drop; ICMPv6 stays a clean terminal protocol for NDP/PMTU.

/// Maximum extension headers accepted before the terminal protocol.
pub const IPV6_EXT_HEADER_HOPS: u8 = 4;
pub const IPV6_NEXT_HOP_BY_HOP: u8 = 0;
pub const IPV6_NEXT_ROUTING: u8 = 43;
pub const IPV6_NEXT_FRAGMENT: u8 = 44;
pub const IPV6_NEXT_ESP: u8 = 50;
pub const IPV6_NEXT_AH: u8 = 51;
pub const IPV6_NEXT_ICMPV6: u8 = 58;
pub const IPV6_NEXT_DEST_OPTS: u8 = 60;
pub const IPV6_NEXT_MOBILITY: u8 = 135;

/// Verdict for one bounded IPv6 chain walk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv6Guard {
    /// Terminal protocol and the absolute offset of its transport header.
    Allow {
        protocol: u8,
        transport_offset: usize,
    },
    /// Fragment header (44) encountered: drop before conntrack.
    Fragment,
    /// Unsupported or overlong extension chain: drop before conntrack.
    Extension { protocol: u8 },
}

fn is_terminal(protocol: u8) -> bool {
    matches!(protocol, 6 | 17 | IPV6_NEXT_ICMPV6 | 59)
}

fn is_supported_extension(protocol: u8) -> bool {
    matches!(
        protocol,
        IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS
    )
}

/// Bounded chain walk. `packet_len` is the actual frame length, not the IPv6
/// payload-length field. The caller's `load_word` must bound the read to the
/// packet and return `None` when the two-byte extension prefix is not readable.
pub fn walk_ipv6_guard(
    header_next: u8,
    packet_len: usize,
    transport_offset: usize,
    mut load_word: impl FnMut(usize) -> Option<[u8; 2]>,
) -> Ipv6Guard {
    let mut offset = transport_offset;
    let mut next = header_next;
    let mut hops = 0u8;
    loop {
        if is_terminal(next) {
            return Ipv6Guard::Allow {
                protocol: next,
                transport_offset: offset,
            };
        }
        if next == IPV6_NEXT_FRAGMENT {
            return Ipv6Guard::Fragment;
        }
        if !is_supported_extension(next) {
            return Ipv6Guard::Extension { protocol: next };
        }
        let Some(word) = load_word(offset) else {
            return Ipv6Guard::Extension { protocol: next };
        };
        let (following, raw_len) = (word[0], word[1]);
        let Some(length) = extension_length(next, raw_len) else {
            return Ipv6Guard::Extension { protocol: next };
        };
        hops = hops.saturating_add(1);
        if hops > IPV6_EXT_HEADER_HOPS {
            return Ipv6Guard::Extension { protocol: next };
        }
        offset = match offset.checked_add(length) {
            Some(next_offset) => next_offset,
            None => return Ipv6Guard::Extension { protocol: next },
        };
        if offset > packet_len {
            return Ipv6Guard::Extension { protocol: next };
        }
        next = following;
    }
}

fn extension_length(protocol: u8, raw_len: u8) -> Option<usize> {
    match protocol {
        IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS => {
            Some((usize::from(raw_len) + 1) * 8)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[(usize, [u8; 2])]) -> impl FnMut(usize) -> Option<[u8; 2]> + '_ {
        move |offset| {
            values
                .iter()
                .find_map(|(candidate, word)| (*candidate == offset).then_some(*word))
        }
    }

    #[test]
    fn direct_tcp_and_icmpv6_are_allowed() {
        assert_eq!(
            walk_ipv6_guard(6, 100, 40, words(&[])),
            Ipv6Guard::Allow {
                protocol: 6,
                transport_offset: 40
            }
        );
        assert_eq!(
            walk_ipv6_guard(IPV6_NEXT_ICMPV6, 100, 40, words(&[])),
            Ipv6Guard::Allow {
                protocol: IPV6_NEXT_ICMPV6,
                transport_offset: 40
            }
        );
        assert_eq!(
            walk_ipv6_guard(17, 100, 40, words(&[])),
            Ipv6Guard::Allow {
                protocol: 17,
                transport_offset: 40
            }
        );
    }

    #[test]
    fn fragment_header_is_always_dropped() {
        assert_eq!(
            walk_ipv6_guard(IPV6_NEXT_FRAGMENT, 100, 40, words(&[])),
            Ipv6Guard::Fragment
        );
    }

    #[test]
    fn bounded_extension_chain_reaches_icmpv6_or_tcp() {
        // Hop-by-Hop (next=43, len=1 => 16 bytes), Routing (next=6, len=0 =>
        // 8 bytes), then TCP at 40+16+8=64.
        let chain = [(40usize, [IPV6_NEXT_ROUTING, 1u8]), (56usize, [6u8, 0u8])];
        assert_eq!(
            walk_ipv6_guard(IPV6_NEXT_HOP_BY_HOP, 100, 40, words(&chain)),
            Ipv6Guard::Allow {
                protocol: 6,
                transport_offset: 64
            }
        );
        let icmp = [(40usize, [IPV6_NEXT_ICMPV6, 0u8])];
        assert_eq!(
            walk_ipv6_guard(IPV6_NEXT_DEST_OPTS, 100, 40, words(&icmp)),
            Ipv6Guard::Allow {
                protocol: IPV6_NEXT_ICMPV6,
                transport_offset: 48
            }
        );
    }

    #[test]
    fn oversized_chain_and_unsupported_headers_are_dropped() {
        // Five Hop-by-Hop headers exceed the four-header limit.
        let mut chain = [(0usize, [0u8; 2]); 5];
        let mut offset = 40usize;
        for entry in &mut chain {
            *entry = (offset, [IPV6_NEXT_HOP_BY_HOP, 0u8]);
            offset += 8;
        }
        assert!(matches!(
            walk_ipv6_guard(IPV6_NEXT_HOP_BY_HOP, 500, 40, words(&chain)),
            Ipv6Guard::Extension {
                protocol: IPV6_NEXT_HOP_BY_HOP
            }
        ));
        for protocol in [IPV6_NEXT_AH, IPV6_NEXT_ESP, IPV6_NEXT_MOBILITY, 99] {
            assert_eq!(
                walk_ipv6_guard(protocol, 500, 40, words(&[])),
                Ipv6Guard::Extension { protocol }
            );
        }
    }

    #[test]
    fn truncated_or_out_of_packet_chain_is_dropped() {
        assert!(matches!(
            walk_ipv6_guard(IPV6_NEXT_HOP_BY_HOP, 100, 40, words(&[])),
            Ipv6Guard::Extension { .. }
        ));
        // Header claims 32 bytes but the frame ends at 50.
        let chain = [(40usize, [6u8, 3u8])];
        assert!(matches!(
            walk_ipv6_guard(IPV6_NEXT_HOP_BY_HOP, 50, 40, words(&chain)),
            Ipv6Guard::Extension { .. }
        ));
    }
}
