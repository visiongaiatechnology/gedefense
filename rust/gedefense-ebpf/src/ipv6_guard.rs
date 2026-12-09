//! P1 (2026-12-08, CVE-2026-139281 mitigation): eBPF-side adapter around the
//! pure bounded IPv6 extension-header decision in `gedefense-common`.
//!
//! The common crate owns the chain walk and its host tests; this file only
//! supplies bounded XDP/TC word readers. Every fragment header, unsupported
//! extension header or over-long chain is dropped before the kernel's stateful
//! conntrack path sees the frame. ICMPv6 (58) remains a clean terminal protocol
//! so NDP/PMTU keeps working.

use aya_ebpf::programs::{TcContext, XdpContext};
use gedefense_common::walk_ipv6_guard;

pub(crate) use gedefense_common::{Ipv6Guard, IPV6_NEXT_FRAGMENT};

use crate::net_parse::ptr_at;

/// Guard entry point for XDP frames. `offset` points at the IPv6 header;
/// `header_next` is its `next_header`.
pub(crate) fn xdp_ipv6_guard(ctx: &XdpContext, offset: usize, header_next: u8) -> Ipv6Guard {
    let packet_len = ctx.data_end().saturating_sub(ctx.data()) as usize;
    let transport_offset = offset.saturating_add(40);
    walk_ipv6_guard(header_next, packet_len, transport_offset, |word_offset| {
        let word = ptr_at::<[u8; 2]>(ctx, word_offset).ok()?;
        // SAFETY: ptr_at proves the complete two-byte prefix lies inside
        // data..data_end.
        Some(unsafe { *word })
    })
}

/// Guard entry point for TC frames. `offset` points at the IPv6 header;
/// `header_next` is its `next_header`.
pub(crate) fn tc_ipv6_guard(ctx: &TcContext, offset: usize, header_next: u8) -> Ipv6Guard {
    let packet_len = ctx.len() as usize;
    let transport_offset = offset.saturating_add(40);
    walk_ipv6_guard(header_next, packet_len, transport_offset, |word_offset| {
        ctx.load::<[u8; 2]>(word_offset).ok()
    })
}
