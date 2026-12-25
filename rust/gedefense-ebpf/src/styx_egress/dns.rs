//! DNS/DoT pinning policy for StyX egress (child module of `styx_egress`):
//! ports 53/853 are only reachable to configured resolvers and only with the
//! `DNS_RESOLVER` flag on the cgroup scope or globally.

use super::parse::{ipv4_octets, EgressPacket};
use crate::maps::{STYX_RESOLVER_V4, STYX_RESOLVER_V6};
use aya_ebpf::maps::lpm_trie::Key;
use gedefense_common::{NETWORK_FAMILY_V4, NETWORK_FAMILY_V6, STYX_FLAG_DNS_RESOLVER};

const DNS_TRANSPORT_PORT: u16 = 53;
const DOT_TRANSPORT_PORT: u16 = 853;

/// §6.8: `dst_port = 53/853` is only allowed to configured resolvers and only
/// with the DNS_RESOLVER flag on the cgroup scope (or globally).
#[inline(always)]
pub(super) fn dns_pinning_violated(packet: &EgressPacket, flags: u8, global_flags: u8) -> bool {
    if !is_dns_transport_port(packet.dst_port) {
        return false;
    }
    let resolver_known = match packet.family {
        NETWORK_FAMILY_V4 => STYX_RESOLVER_V4
            .get(&Key::new(32, ipv4_octets(packet)))
            .is_some(),
        NETWORK_FAMILY_V6 => STYX_RESOLVER_V6.get(&Key::new(128, packet.dst)).is_some(),
        _ => false,
    };
    if !resolver_known {
        return true;
    }
    (flags & STYX_FLAG_DNS_RESOLVER) == 0 && (global_flags & STYX_FLAG_DNS_RESOLVER) == 0
}

#[inline(always)]
const fn is_dns_transport_port(port: u16) -> bool {
    port == DNS_TRANSPORT_PORT || port == DOT_TRANSPORT_PORT
}
