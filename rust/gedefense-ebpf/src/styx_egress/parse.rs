//! Bounded L3/L4 egress packet parser and `EgressPacket` view (child module of
//! `styx_egress`): IPv4/IPv6 extension-header walk, IPv4-mapped normalisation
//! and transport-prefix metadata, unchanged from the monolithic module.

use crate::net_parse::{Ipv4Hdr, Ipv6Hdr, TcpPrefix, UdpPrefix};
use aya_ebpf::programs::SkBuffContext;
use core::mem;
use gedefense_common::{
    NETWORK_ADDRESS_BYTES, NETWORK_FAMILY_V4, NETWORK_FAMILY_V6, NETWORK_PROTOCOL_TCP,
    STYX_PROTO_TCP, STYX_PROTO_UDP, STYX_PROTO_UNKNOWN,
};

/// Bounded parser limit for IPv6 extension headers before the L4 header (§6.8).
const IPV6_EXT_HEADER_HOPS: u8 = 4;
pub(super) const IPV6_PROTOCOL_ICMPV6: u8 = 58;

/// L3/L4 metadata of one egress packet, normalised for policy evaluation.
#[derive(Clone, Copy)]
pub(crate) struct EgressPacket {
    /// 4 or 6. IPv4-mapped/compatible IPv6 destinations are normalised to 4.
    pub(crate) family: u8,
    /// Wire protocol marker for FlowEvent (0/6/17).
    pub(crate) proto: u8,
    /// Actual L4 protocol byte (6/17/1/58/..., 0 when an extension-header chain
    /// was cut by the bound).
    pub(crate) protocol: u8,
    /// Canonical address: IPv4 in the last four bytes, first twelve zero.
    pub(crate) src: [u8; NETWORK_ADDRESS_BYTES],
    pub(crate) dst: [u8; NETWORK_ADDRESS_BYTES],
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) tcp_flags: u8,
    pub(crate) icmpv6_type: u8,
    pub(crate) packet_len: u32,
}

impl EgressPacket {
    pub(crate) const fn zeroed() -> Self {
        Self {
            family: 0,
            proto: 0,
            protocol: 0,
            src: [0u8; NETWORK_ADDRESS_BYTES],
            dst: [0u8; NETWORK_ADDRESS_BYTES],
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            icmpv6_type: 0,
            packet_len: 0,
        }
    }
}

/// Inlined dispatcher into the v4/v6 subprograms so it adds neither a stack
/// frame nor an `Option<EgressPacket>` return buffer (`parse_egress_v4`/`_v6`
/// write directly into `out`, staying well below the 512-byte BPF stack limit).
#[inline(always)]
pub(crate) fn parse_egress_packet(ctx: &SkBuffContext, out: &mut EgressPacket) -> bool {
    let Ok(version) = ctx.load::<u8>(0) else {
        return false;
    };
    match version >> 4 {
        NETWORK_FAMILY_V4 => parse_egress_v4(ctx, out),
        NETWORK_FAMILY_V6 => parse_egress_v6(ctx, out),
        _ => false,
    }
}

/// Kept as a BPF subprogram (`#[inline(never)]`) so the IPv4 header/temporary
/// stack objects do not join the IPv6 parser or hot-path frames.
#[inline(never)]
fn parse_egress_v4(ctx: &SkBuffContext, out: &mut EgressPacket) -> bool {
    let Ok(header) = ctx.load::<Ipv4Hdr>(0) else {
        return false;
    };
    if header.version_ihl >> 4 != NETWORK_FAMILY_V4 || header.version_ihl & 0x0f < 5 {
        return false;
    }
    let transport_offset = usize::from(header.version_ihl & 0x0f) * 4;
    // Non-first fragments carry no L4 header: IP policy only (§6.8).
    let fragment_offset = u16::from_be_bytes(header.frag) & 0x1fff;
    let (src_port, dst_port, tcp_flags) = if fragment_offset == 0 {
        skb_transport_metadata(ctx, transport_offset, header.protocol)
    } else {
        (0, 0, 0)
    };
    let proto = if fragment_offset == 0 {
        wire_protocol(header.protocol)
    } else {
        STYX_PROTO_UNKNOWN
    };
    out.family = NETWORK_FAMILY_V4;
    out.proto = proto;
    out.protocol = header.protocol;
    out.src = canonical_ipv4(header.src);
    out.dst = canonical_ipv4(header.dst);
    out.src_port = src_port;
    out.dst_port = dst_port;
    out.tcp_flags = tcp_flags;
    out.icmpv6_type = 0;
    out.packet_len = ctx.len();
    true
}

/// Kept as a BPF subprogram (`#[inline(never)]`): writes directly into `out` to
/// avoid keeping a 40-byte `Ipv6Hdr`, scratch addresses, and a `sret` return
/// buffer live across subprogram calls on the 512-byte eBPF stack.
#[inline(never)]
fn parse_egress_v6(ctx: &SkBuffContext, out: &mut EgressPacket) -> bool {
    let Ok(version_flow) = ctx.load::<[u8; 4]>(0) else {
        return false;
    };
    if u32::from_be_bytes(version_flow) >> 28 != u32::from(NETWORK_FAMILY_V6) {
        return false;
    }
    let Ok(mut next_header) = ctx.load::<u8>(6) else {
        return false;
    };
    let Ok(src) = ctx.load::<[u8; NETWORK_ADDRESS_BYTES]>(8) else {
        return false;
    };
    let Ok(dst) = ctx.load::<[u8; NETWORK_ADDRESS_BYTES]>(24) else {
        return false;
    };
    out.src = src;
    out.dst = dst;
    // §6.8: walk at most `IPV6_EXT_HEADER_HOPS` extension headers. The transport
    // offset stays a bounded constant expression; malformed/truncated headers
    // fail the bounded `ctx.load` and abort the parse (fail closed in enforce).
    let mut transport_offset = mem::size_of::<Ipv6Hdr>();
    let mut hops: u8 = 0;
    let mut fragmented = false;
    let mut transport_known = true;
    loop {
        let next = next_header;
        let header_len = match next {
            // Hop-by-Hop Options, Routing, Destination Options: (len + 1) * 8.
            0 | 43 | 60 => {
                if hops >= IPV6_EXT_HEADER_HOPS {
                    transport_known = false;
                    break;
                }
                let Ok(following) = ctx.load::<u8>(transport_offset) else {
                    return false;
                };
                let Ok(length) = ctx.load::<u8>(transport_offset + 1) else {
                    return false;
                };
                next_header = following;
                (usize::from(length) + 1) * 8
            }
            // Authentication Header: (len + 2) * 4.
            51 => {
                if hops >= IPV6_EXT_HEADER_HOPS {
                    transport_known = false;
                    break;
                }
                let Ok(following) = ctx.load::<u8>(transport_offset) else {
                    return false;
                };
                let Ok(length) = ctx.load::<u8>(transport_offset + 1) else {
                    return false;
                };
                next_header = following;
                (usize::from(length) + 2) * 4
            }
            // Fragment header: fixed eight bytes. A non-zero fragment offset has
            // no L4 header, so only the IP policy applies.
            44 => {
                if hops >= IPV6_EXT_HEADER_HOPS {
                    transport_known = false;
                    break;
                }
                let Ok(following) = ctx.load::<u8>(transport_offset) else {
                    return false;
                };
                let Ok(fragment) = ctx.load::<[u8; 2]>(transport_offset + 2) else {
                    return false;
                };
                if u16::from_be_bytes(fragment) & 0xfff8 != 0 {
                    fragmented = true;
                }
                next_header = following;
                8
            }
            _ => break,
        };
        let Some(next_offset) = transport_offset.checked_add(header_len) else {
            return false;
        };
        transport_offset = next_offset;
        hops += 1;
    }
    let protocol = if transport_known { next_header } else { 0 };
    let (src_port, dst_port, tcp_flags, icmpv6_type) = if transport_known && !fragmented {
        let (src_port, dst_port, tcp_flags) =
            skb_transport_metadata(ctx, transport_offset, protocol);
        let icmpv6_type = if protocol == IPV6_PROTOCOL_ICMPV6 {
            ctx.load::<u8>(transport_offset).ok().unwrap_or(0)
        } else {
            0
        };
        (src_port, dst_port, tcp_flags, icmpv6_type)
    } else {
        (0, 0, 0, 0)
    };
    let mut family = NETWORK_FAMILY_V6;
    let mut embedded_dst = [0u8; 4];
    if embedded_ipv4(&out.dst, &mut embedded_dst) {
        family = NETWORK_FAMILY_V4;
        out.dst = canonical_ipv4(embedded_dst);
        let mut embedded_src = [0u8; 4];
        out.src = if embedded_ipv4(&out.src, &mut embedded_src) {
            canonical_ipv4(embedded_src)
        } else {
            [0u8; NETWORK_ADDRESS_BYTES]
        };
    }
    let proto = if fragmented {
        STYX_PROTO_UNKNOWN
    } else {
        wire_protocol(protocol)
    };
    out.family = family;
    out.proto = proto;
    out.protocol = protocol;
    out.src_port = src_port;
    out.dst_port = dst_port;
    out.tcp_flags = tcp_flags;
    out.icmpv6_type = icmpv6_type;
    out.packet_len = ctx.len();
    true
}

/// Kept as a BPF subprogram (`#[inline(never)]`): its header-prefix loads would
/// otherwise grow the IPv6 parser frame, and three arguments fit the BPF
/// subprogram ABI.
#[inline(never)]
fn skb_transport_metadata(ctx: &SkBuffContext, offset: usize, protocol: u8) -> (u16, u16, u8) {
    if protocol == NETWORK_PROTOCOL_TCP {
        if let Ok(tcp) = ctx.load::<TcpPrefix>(offset) {
            return (
                u16::from_be_bytes(tcp.src_port),
                u16::from_be_bytes(tcp.dst_port),
                tcp.flags,
            );
        }
    } else if protocol == STYX_PROTO_UDP {
        if let Ok(udp) = ctx.load::<UdpPrefix>(offset) {
            return (
                u16::from_be_bytes(udp.src_port),
                u16::from_be_bytes(udp.dst_port),
                0,
            );
        }
    }
    (0, 0, 0)
}

/// IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`) embedded
/// address. `::` and `::1` keep their IPv6 meaning and are not normalised.
/// Kept as a BPF subprogram (`#[inline(never)]`) for stack-frame separation of
/// the 16-byte address copies from the rest of the IPv6 parser. Writes the
/// extracted IPv4 bytes into `out` and returns `bool` (`r0` stays a scalar so
/// LLVM never shifts uninitialized `Option<[u8; 4]>` payload bits into `r0`).
#[inline(never)]
fn embedded_ipv4(address: &[u8; NETWORK_ADDRESS_BYTES], out: &mut [u8; 4]) -> bool {
    let mapped =
        address[0..10].iter().all(|byte| *byte == 0) && address[10] == 0xff && address[11] == 0xff;
    if mapped {
        *out = [address[12], address[13], address[14], address[15]];
        return true;
    }
    if address[0..12].iter().all(|byte| *byte == 0) {
        let ipv4 = [address[12], address[13], address[14], address[15]];
        if ipv4 != [0, 0, 0, 0] && ipv4 != [0, 0, 0, 1] {
            *out = ipv4;
            return true;
        }
    }
    false
}

#[inline(always)]
const fn canonical_ipv4(address: [u8; 4]) -> [u8; NETWORK_ADDRESS_BYTES] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, address[0], address[1], address[2], address[3],
    ]
}

#[inline(always)]
const fn wire_protocol(protocol: u8) -> u8 {
    if protocol == NETWORK_PROTOCOL_TCP {
        STYX_PROTO_TCP
    } else if protocol == STYX_PROTO_UDP {
        STYX_PROTO_UDP
    } else {
        STYX_PROTO_UNKNOWN
    }
}

#[inline(always)]
pub(super) fn ipv4_octets(packet: &EgressPacket) -> [u8; 4] {
    [
        packet.dst[12],
        packet.dst[13],
        packet.dst[14],
        packet.dst[15],
    ]
}
