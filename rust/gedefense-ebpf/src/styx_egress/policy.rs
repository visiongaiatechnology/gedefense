//! StyX egress policy evaluation and cgroup scope resolution (child module of
//! `styx_egress`): bounded cgroup attribution, mandatory veto, allow/DNS/block
//! order, default verdict and the legacy 5.2.0 path. Decision order, counters
//! and wire records are unchanged from the monolithic module.

use super::dns::dns_pinning_violated;
use super::parse::{ipv4_octets, EgressPacket, IPV6_PROTOCOL_ICMPV6};
use crate::maps::{
    ALLOWLIST_V4, ALLOWLIST_V6, BLOCKLIST_V4, BLOCKLIST_V6, CELL_EGRESS_ALLOW_V4,
    CELL_EGRESS_ALLOW_V6, CELL_EGRESS_MODE, EGRESS_EVENTS, STYX_ALLOW_GLOBAL_V4,
    STYX_ALLOW_GLOBAL_V6, STYX_BLOCK_V4, STYX_BLOCK_V6, STYX_RESOLVED,
};
use crate::net_parse::{Ipv4Hdr, Ipv6Hdr};
use crate::util::MAX_CGROUP_ANCESTOR_LEVELS;
use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_skb_ancestor_cgroup_id, bpf_skb_cgroup_id,
    },
    maps::lpm_trie::Key,
    programs::SkBuffContext,
    EbpfContext,
};
use gedefense_common::{
    EgressDropEvent, ACTION_DROP, EXEC_COMM_BYTES, NETWORK_ADDRESS_BYTES, NETWORK_FAMILY_V4,
    NETWORK_FAMILY_V6, STYX_FLAG_ALLOW_HOST_ALLOWLIST, STYX_FLAG_ALLOW_METADATA, STYX_MODE_ENFORCE,
    STYX_MODE_MASK, STYX_MODE_MONITOR, STYX_VERDICT_ALLOW, STYX_VERDICT_AUDIT_DROP,
    STYX_VERDICT_DEFAULT_DENY, STYX_VERDICT_DNS_PIN, STYX_VERDICT_DROP, STYX_VERDICT_METADATA_VETO,
};

const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;

/// 5.2.0 egress verdict path, kept byte-identical for the default `off` state:
/// allowlist PASS, threat-intel blocklist DROP (with the existing event), else PASS.
/// Kept as a BPF subprogram (`#[inline(never)]`) for stack-frame separation.
#[inline(never)]
pub(super) fn legacy_inspect_egress(ctx: &SkBuffContext) -> Result<bool, ()> {
    let version: u8 = ctx.load(0).map_err(|_| ())?;
    match version >> 4 {
        NETWORK_FAMILY_V4 => inspect_egress_v4(ctx),
        NETWORK_FAMILY_V6 => inspect_egress_v6(ctx),
        _ => Err(()),
    }
}

/// Enforcing cgroup scope of one skb (§6.4).
#[derive(Clone, Copy)]
pub(super) struct EgressScope {
    /// First ancestor with a cell policy, or the skb cgroup when no cell policy
    /// matched (then the global mode applies). 0 = no cgroup at all.
    pub(super) cell_cgroup: u64,
    /// Raw `CELL_EGRESS_MODE` byte (mode in bits 0..2, flags above); `None`
    /// means the global default applies.
    mode_flags: Option<u8>,
}

#[inline(always)]
pub(super) fn scope_mode_flags(scope: &EgressScope, global_mode: u8, global_flags: u8) -> (u8, u8) {
    match scope.mode_flags {
        Some(raw) => (raw & STYX_MODE_MASK, raw & !STYX_MODE_MASK),
        None => (global_mode, global_flags),
    }
}

/// §6.4: attribute an skb to its enforcing cgroup scope. Positive results are
/// cached in `STYX_RESOLVED` per skb cgroup together with the core epoch. The
/// resolution walk is bounded to level 0..63 like the existing LSM ancestor
/// walk. Negative results are deliberately not cached: a cell policy installed
/// on an existing ancestor must take effect immediately instead of after the
/// next core restart (the walk is bounded by the real cgroup depth, the kernel
/// returns 0 for levels below the current cgroup).
///
/// Kept as a BPF subprogram (`#[inline(never)]`): the cgroup-attribution state
/// and the LPM key temporaries must not share the hot-path stack frame of the
/// event emission, otherwise the 512-byte eBPF stack limit is exceeded.
#[inline(never)]
pub(super) fn resolve_egress_scope(ctx: &SkBuffContext, epoch: u32) -> EgressScope {
    let skb_cgroup = unsafe { bpf_skb_cgroup_id(ctx.as_ptr().cast()) };
    if skb_cgroup == 0 {
        return EgressScope {
            cell_cgroup: 0,
            mode_flags: None,
        };
    }
    if let Some(cached) = unsafe { STYX_RESOLVED.get(&skb_cgroup) } {
        let cached_epoch = u32::from_le_bytes([cached[8], cached[9], cached[10], cached[11]]);
        if cached_epoch == epoch {
            let cell = u64::from_le_bytes([
                cached[0], cached[1], cached[2], cached[3], cached[4], cached[5], cached[6],
                cached[7],
            ]);
            if let Some(mode_flags) = unsafe { CELL_EGRESS_MODE.get(&cell) } {
                // Re-read the mode byte so STYX_MODE_SET/DEL takes effect for
                // already-cached cgroups without waiting for an epoch change.
                return EgressScope {
                    cell_cgroup: cell,
                    mode_flags: Some(*mode_flags),
                };
            }
        }
    }
    let mut level: i32 = 0;
    while level < MAX_CGROUP_ANCESTOR_LEVELS {
        let ancestor = unsafe { bpf_skb_ancestor_cgroup_id(ctx.as_ptr().cast(), level) };
        if ancestor == 0 {
            break;
        }
        if let Some(mode_flags) = unsafe { CELL_EGRESS_MODE.get(&ancestor) } {
            cache_egress_resolution(skb_cgroup, ancestor, epoch, *mode_flags);
            return EgressScope {
                cell_cgroup: ancestor,
                mode_flags: Some(*mode_flags),
            };
        }
        level += 1;
    }
    EgressScope {
        cell_cgroup: skb_cgroup,
        mode_flags: None,
    }
}

#[inline(always)]
fn cache_egress_resolution(skb_cgroup: u64, cell_cgroup: u64, epoch: u32, mode_flags: u8) {
    // §4 value layout: [cell_cgroup LE 8][epoch LE 4][mode+flags 2][pad 2].
    let mut cached = [0u8; 16];
    cached[0..8].copy_from_slice(&cell_cgroup.to_le_bytes());
    cached[8..12].copy_from_slice(&epoch.to_le_bytes());
    cached[12] = mode_flags & STYX_MODE_MASK;
    cached[13] = mode_flags & !STYX_MODE_MASK;
    // Cache pressure only costs the next packet one bounded walk; ABI-2 has no
    // dedicated health counter for a failed resolve-cache insertion.
    let _ = STYX_RESOLVED.insert(&skb_cgroup, &cached, 0);
}

/// Final verdict for one packet plus whether it is actually dropped.
#[derive(Clone, Copy)]
pub(super) struct EgressDecision {
    pub(super) verdict: u8,
    /// True when the packet is dropped: new enforcement in enforce mode, or the
    /// pre-existing threat-intel blocklist (which keeps its 5.2.0 behaviour).
    pub(super) drop: bool,
    /// True when the drop is caused by new Point-3 enforcement (veto, DNS pin,
    /// default deny) and therefore feeds EGRESS_POLICY_DROPS.
    pub(super) policy_drop: bool,
}

impl EgressDecision {
    const fn allow() -> Self {
        Self {
            verdict: STYX_VERDICT_ALLOW,
            drop: false,
            policy_drop: false,
        }
    }
}

/// Kept as a BPF subprogram (`#[inline(never)]`): the LPM key temporaries of the
/// individual policy lookups would otherwise inflate the main program frame
/// beyond the 512-byte eBPF stack limit.
#[inline(never)]
pub(super) fn evaluate_egress_policy(
    packet: &EgressPacket,
    scope: &EgressScope,
    mode: u8,
    flags: u8,
    global_flags: u8,
) -> EgressDecision {
    let enforce = mode == STYX_MODE_ENFORCE;
    let loopback = is_loopback(packet);

    // §6.7: mandatory veto before every allow rule. Loopback is exempt (§6.7);
    // the ICMPv6 ND exception is applied inside `egress_vetoed`.
    if !loopback && egress_vetoed(packet, flags) {
        return EgressDecision {
            verdict: STYX_VERDICT_METADATA_VETO,
            drop: enforce,
            policy_drop: enforce,
        };
    }

    // §6.8: DNS/DoT pinning. Only configured resolver destinations may be
    // reached on 53/853, and only with DNS_RESOLVER on the cell or globally.
    if !loopback && dns_pinning_violated(packet, flags, global_flags) {
        return EgressDecision {
            verdict: STYX_VERDICT_DNS_PIN,
            drop: enforce,
            policy_drop: enforce,
        };
    }

    // §6.9a: per-cell allow, longest prefix match.
    if cell_allow_matches(scope.cell_cgroup, packet) {
        return EgressDecision::allow();
    }
    // §6.9b/§6.9c: global allow and the pre-existing host allowlist apply only
    // when the cgroup opted in with ALLOW_HOST_ALLOWLIST.
    if flags & STYX_FLAG_ALLOW_HOST_ALLOWLIST != 0
        && (global_allow_matches(packet) || legacy_allowlist_matches(packet))
    {
        return EgressDecision::allow();
    }
    // §6.9d: the pre-existing threat-intel blocklist keeps the exact 5.2.0
    // behaviour (DROP plus the unchanged EgressDropEvent wire format) in every
    // mode, so enabling Point-3 telemetry never weakens it.
    if legacy_blocklist_matches(packet) {
        emit_egress_drop(packet.family, packet.protocol, legacy_destination(packet));
        return EgressDecision {
            verdict: STYX_VERDICT_DROP,
            drop: true,
            policy_drop: false,
        };
    }
    // Loopback is never default-denied: local IPC must keep working (no lockout,
    // §1.2). It is evaluated after the blocklist so operator blocklist prefixes
    // that cover 127/8 or ::1 keep their pre-existing effect.
    if loopback {
        return EgressDecision::allow();
    }
    // §6.10: default depends on the mode. Monitor never drops, enforce fails
    // closed; OFF with flow logging records the packet without blocking.
    if enforce {
        return EgressDecision {
            verdict: STYX_VERDICT_DEFAULT_DENY,
            drop: true,
            policy_drop: true,
        };
    }
    if mode == STYX_MODE_MONITOR {
        return EgressDecision {
            verdict: STYX_VERDICT_AUDIT_DROP,
            drop: false,
            policy_drop: false,
        };
    }
    EgressDecision::allow()
}

/// §6.7: mandatory veto against `STYX_BLOCK_*` (the core seeds metadata,
/// link-local and multicast prefixes). `ALLOW_METADATA` only exempts targets
/// outside link-local/multicast scopes: metadata endpoints inside fe80::/10 or
/// a multicast scope remain vetoed.
#[inline(always)]
fn egress_vetoed(packet: &EgressPacket, flags: u8) -> bool {
    if is_nd_exception(packet) {
        return false;
    }
    let blocked = match packet.family {
        NETWORK_FAMILY_V4 => STYX_BLOCK_V4
            .get(&Key::new(32, ipv4_octets(packet)))
            .is_some(),
        NETWORK_FAMILY_V6 => STYX_BLOCK_V6.get(&Key::new(128, packet.dst)).is_some(),
        _ => false,
    };
    if !blocked {
        return false;
    }
    (flags & STYX_FLAG_ALLOW_METADATA) == 0 || is_link_local_or_multicast(packet)
}

/// §6.9a: per-cell allow trie. Key (§4): [cgroup LE 8][addr 4][dst_port BE 2]
/// [proto 1][pad 1]; prefix 64 = any destination, 96 = cgroup+IP, 112 = +port,
/// 120 = +protocol. A single lookup returns the longest matching prefix.
#[inline(always)]
fn cell_allow_matches(cell_cgroup: u64, packet: &EgressPacket) -> bool {
    if cell_cgroup == 0 {
        return false;
    }
    match packet.family {
        NETWORK_FAMILY_V4 => {
            let mut key = [0u8; 16];
            key[0..8].copy_from_slice(&cell_cgroup.to_le_bytes());
            key[8..12].copy_from_slice(&ipv4_octets(packet));
            key[12..14].copy_from_slice(&packet.dst_port.to_be_bytes());
            key[14] = packet.proto;
            CELL_EGRESS_ALLOW_V4.get(&Key::new(120, key)).is_some()
        }
        NETWORK_FAMILY_V6 => {
            // Phase 1 v6 cell key (§4): [cgroup LE 8][addr 16], no port/proto
            // slot. The core installs v6 rules as CIDR-only entries.
            let mut key = [0u8; 24];
            key[0..8].copy_from_slice(&cell_cgroup.to_le_bytes());
            key[8..24].copy_from_slice(&packet.dst);
            CELL_EGRESS_ALLOW_V6.get(&Key::new(192, key)).is_some()
        }
        _ => false,
    }
}

/// §6.9b: global host allowlist. Key (§4): [addr][dst_port BE 2][proto 1][pad];
/// prefix 32 = any port/proto, 48 = +port, 56 = +protocol.
#[inline(always)]
fn global_allow_matches(packet: &EgressPacket) -> bool {
    match packet.family {
        NETWORK_FAMILY_V4 => {
            let mut key = [0u8; 8];
            key[0..4].copy_from_slice(&ipv4_octets(packet));
            key[4..6].copy_from_slice(&packet.dst_port.to_be_bytes());
            key[6] = packet.proto;
            STYX_ALLOW_GLOBAL_V4.get(&Key::new(56, key)).is_some()
        }
        NETWORK_FAMILY_V6 => {
            let mut key = [0u8; 20];
            key[0..16].copy_from_slice(&packet.dst);
            key[16..18].copy_from_slice(&packet.dst_port.to_be_bytes());
            key[18] = packet.proto;
            STYX_ALLOW_GLOBAL_V6.get(&Key::new(152, key)).is_some()
        }
        _ => false,
    }
}

#[inline(always)]
fn legacy_allowlist_matches(packet: &EgressPacket) -> bool {
    match packet.family {
        NETWORK_FAMILY_V4 => ALLOWLIST_V4
            .get(&Key::new(32, ipv4_octets(packet)))
            .is_some(),
        NETWORK_FAMILY_V6 => ALLOWLIST_V6.get(&Key::new(128, packet.dst)).is_some(),
        _ => false,
    }
}

#[inline(always)]
fn legacy_blocklist_matches(packet: &EgressPacket) -> bool {
    match packet.family {
        NETWORK_FAMILY_V4 => BLOCKLIST_V4
            .get(&Key::new(32, ipv4_octets(packet)))
            .is_some_and(|action| *action == ACTION_DROP),
        NETWORK_FAMILY_V6 => BLOCKLIST_V6
            .get(&Key::new(128, packet.dst))
            .is_some_and(|action| *action == ACTION_DROP),
        _ => false,
    }
}

/// Legacy `EgressDropEvent` destination convention (wire format unchanged):
/// IPv4 in the first four bytes, IPv6 in all sixteen.
#[inline(always)]
fn legacy_destination(packet: &EgressPacket) -> [u8; NETWORK_ADDRESS_BYTES] {
    let mut destination = [0u8; NETWORK_ADDRESS_BYTES];
    if packet.family == NETWORK_FAMILY_V4 {
        destination[0..4].copy_from_slice(&ipv4_octets(packet));
    } else {
        destination = packet.dst;
    }
    destination
}

#[inline(always)]
fn is_loopback(packet: &EgressPacket) -> bool {
    match packet.family {
        NETWORK_FAMILY_V4 => packet.dst[12] == 127,
        NETWORK_FAMILY_V6 => packet.dst[0..15].iter().all(|byte| *byte == 0) && packet.dst[15] == 1,
        _ => false,
    }
}

#[inline(always)]
fn is_ipv6_link_local(address: &[u8; NETWORK_ADDRESS_BYTES]) -> bool {
    address[0] == 0xfe && (address[1] & 0xc0) == 0x80
}

#[inline(always)]
fn is_link_local_or_multicast(packet: &EgressPacket) -> bool {
    match packet.family {
        NETWORK_FAMILY_V4 => {
            let first = packet.dst[12];
            (first == 169 && packet.dst[13] == 254) || (224..=239).contains(&first)
        }
        NETWORK_FAMILY_V6 => is_ipv6_link_local(&packet.dst) || packet.dst[0] == 0xff,
        _ => false,
    }
}

/// §6.7/§4: NS/NA towards a link-local IPv6 address is exempt from the seeded
/// fe80::/10 veto, otherwise IPv6 neighbour discovery would be vetoed. Only the
/// two neighbour-discovery types are exempt; from a socket this is a local,
/// non-routable scope (kernel-generated ND does not pass the cgroup hook).
#[inline(always)]
fn is_nd_exception(packet: &EgressPacket) -> bool {
    packet.family == NETWORK_FAMILY_V6
        && packet.protocol == IPV6_PROTOCOL_ICMPV6
        && (packet.icmpv6_type == ICMPV6_NEIGHBOR_SOLICITATION
            || packet.icmpv6_type == ICMPV6_NEIGHBOR_ADVERTISEMENT)
        && is_ipv6_link_local(&packet.dst)
}

#[inline(always)]
fn inspect_egress_v4(ctx: &SkBuffContext) -> Result<bool, ()> {
    let header: Ipv4Hdr = ctx.load(0).map_err(|_| ())?;
    if header.version_ihl >> 4 != NETWORK_FAMILY_V4 || header.version_ihl & 0x0f < 5 {
        return Err(());
    }
    let key = Key::new(32, header.dst);
    if ALLOWLIST_V4.get(&key).is_some() {
        return Ok(false);
    }
    if let Some(action) = BLOCKLIST_V4.get(&key) {
        if *action == ACTION_DROP {
            emit_egress_drop(
                NETWORK_FAMILY_V4,
                header.protocol,
                [
                    header.dst[0],
                    header.dst[1],
                    header.dst[2],
                    header.dst[3],
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            return Ok(true);
        }
    }
    Ok(false)
}

#[inline(always)]
fn inspect_egress_v6(ctx: &SkBuffContext) -> Result<bool, ()> {
    let header: Ipv6Hdr = ctx.load(0).map_err(|_| ())?;
    if u32::from_be_bytes(header.version_flow) >> 28 != u32::from(NETWORK_FAMILY_V6) {
        return Err(());
    }
    let key = Key::new(128, header.dst);
    if ALLOWLIST_V6.get(&key).is_some() {
        return Ok(false);
    }
    if let Some(action) = BLOCKLIST_V6.get(&key) {
        if *action == ACTION_DROP {
            emit_egress_drop(NETWORK_FAMILY_V6, header.next_header, header.dst);
            return Ok(true);
        }
    }
    Ok(false)
}

#[inline(always)]
fn emit_egress_drop(family: u8, protocol: u8, destination: [u8; NETWORK_ADDRESS_BYTES]) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; EXEC_COMM_BYTES]);
    let event = EgressDropEvent {
        pid: (pid_tgid >> 32) as u32,
        uid: uid_gid as u32,
        family,
        protocol,
        action: ACTION_DROP,
        reserved: 0,
        destination,
        comm,
    };
    let _ = EGRESS_EVENTS.output::<EgressDropEvent>(&event, 0);
}
