//! StyX egress enforcement and flow telemetry (eBPF half) - Welle 6 split of
//! the former monolithic `styx_egress.rs`.
//!
//! `#[cgroup_skb(egress)]` entry program `gedefense_egress` plus the ordered
//! decision pipeline. Child modules hold the bounded packet parser (`parse`),
//! the cgroup scope and policy/legacy evaluation (`policy`), DNS/DoT pinning
//! (`dns`) and the per-flow aggregation/ring emission (`flow`). Program/map
//! names, section names, map ABI and the decision order are unchanged.

use crate::ingress_xdp::lockdown_flags;
use crate::maps::{
    EGRESS_DROPS_TOTAL, EGRESS_PARSE_ERRORS, EGRESS_POLICY_DROPS, LOCKDOWN_DROPS,
    LOCKDOWN_WITNESS_PASSES, STYX_GLOBAL,
};
use crate::util::increment_counter;
use aya_ebpf::{macros::cgroup_skb, programs::SkBuffContext};
use gedefense_common::{
    LOCKDOWN_FLAG_ALLOW_LOOPBACK, LOCKDOWN_FLAG_DROP_ALL, NETWORK_FAMILY_V4, NETWORK_FAMILY_V6,
    STYX_FLAG_LOG_FLOWS, STYX_MODE_ENFORCE, STYX_MODE_MONITOR, STYX_MODE_OFF,
};

mod dns;
mod flow;
mod parse;
mod policy;

pub(crate) use parse::{parse_egress_packet, EgressPacket};

use flow::observe_flow;
use policy::{
    evaluate_egress_policy, legacy_inspect_egress, resolve_egress_scope, scope_mode_flags,
};

// ---------------------------------------------------------------------------
// Point 3 (Phase 1): per-cgroup egress enforcement and flow telemetry.
//
// Contract: docs/POINT3-EGRESS-BEACON.md §3.1/§3.2 (FlowEvent wire record),
// §4 (map ABI) and §6 (ordered decision pipeline). The map names, key/value
// byte layouts, max_entries and flags below are ABI-2 and are looked up by
// name from rust/gedefense-core; do not rename or reshape them.
// ---------------------------------------------------------------------------

/// Index of the single global mode word in `STYX_GLOBAL`.
const STYX_GLOBAL_INDEX: u32 = 0;
/// `u64 = epoch(low 32) | flags << 32 | mode << 40` (§4), see §3.1 for the bits.
const STYX_GLOBAL_FLAGS_SHIFT: u64 = 32;
const STYX_GLOBAL_MODE_SHIFT: u64 = 40;
const STYX_GLOBAL_MODE_MASK: u64 = 0x07;
const STYX_GLOBAL_FLAGS_MASK: u64 = 0xff;

/// §4 cgroup-egress fastpath: `Some(0)` = DROP, `Some(1)` = PASS because of
/// the `ALLOW_LOOPBACK` exception, `None` = no active lockdown (legacy path).
/// A packet whose fixed L3 header cannot be read is DROPped while locked down
/// (fail-closed, §4); only a proven loopback packet may pass.
#[inline(always)]
fn lockdown_egress_verdict(ctx: &SkBuffContext) -> Option<i32> {
    let flags = lockdown_flags()?;
    if (flags & LOCKDOWN_FLAG_DROP_ALL) == 0 {
        return None;
    }
    if (flags & LOCKDOWN_FLAG_ALLOW_LOOPBACK) != 0 && lockdown_loopback_packet(ctx) == Some(true) {
        increment_counter(&LOCKDOWN_WITNESS_PASSES);
        return Some(1);
    }
    increment_counter(&LOCKDOWN_DROPS);
    Some(0)
}

/// Minimal L3 loopback proof for §4 `ALLOW_LOOPBACK`: `127.0.0.0/8` and `::1`
/// on both endpoints (a non-loopback source cannot tunnel through the
/// exception). `None` = truncated/unparseable header. Kept as a BPF subprogram
/// (`#[inline(never)]`) so the 2x16/2x4 address temporaries own their own
/// stack frame instead of the hot path (512-byte eBPF stack limit).
#[inline(never)]
fn lockdown_loopback_packet(ctx: &SkBuffContext) -> Option<bool> {
    let version: u8 = ctx.load(0).ok()?;
    match version >> 4 {
        NETWORK_FAMILY_V4 => {
            let src: [u8; 4] = ctx.load(12).ok()?;
            let dst: [u8; 4] = ctx.load(16).ok()?;
            Some(src[0] == 127 && dst[0] == 127)
        }
        NETWORK_FAMILY_V6 => {
            let src: [u8; 16] = ctx.load(8).ok()?;
            let dst: [u8; 16] = ctx.load(24).ok()?;
            Some(ipv6_loopback(&src) && ipv6_loopback(&dst))
        }
        _ => None,
    }
}

/// True for the IPv6 loopback address `::1`.
#[inline(always)]
fn ipv6_loopback(address: &[u8; 16]) -> bool {
    let mut index = 0usize;
    while index < 15 {
        if address[index] != 0 {
            return false;
        }
        index += 1;
    }
    address[15] == 1
}

#[cgroup_skb(egress)]
pub fn gedefense_egress(ctx: SkBuffContext) -> i32 {
    // S21: a task group tainted by repeated credential/honey reads loses its
    // egress until the short taint window expires. This is intentionally
    // independent of the StyX mode: the low-and-slow reader may be a local
    // process whose target is a loopback sink, which the normal egress policy
    // deliberately allows. Only an explicit repeated-read taint can reach this
    // branch; single reads and trusted credential readers never arm it.
    if crate::low_slow::low_slow_tainted() {
        increment_counter(&EGRESS_DROPS_TOTAL);
        increment_counter(&EGRESS_POLICY_DROPS);
        return 0;
    }
    // Point 5 (§4): lockdown precedes the Point-3 STYX_GLOBAL lookup and every
    // other egress decision. Only a proven loopback packet may pass while
    // ALLOW_LOOPBACK is set; everything else (including parse failures) drops.
    if let Some(verdict) = lockdown_egress_verdict(&ctx) {
        return verdict;
    }
    match inspect_egress(&ctx) {
        // 0 = DROP, 1 = PASS (pre-existing return contract, §6.11).
        Ok(true) => 0,
        Ok(false) | Err(()) => 1,
    }
}

/// Ordered Point-3 egress pipeline (§6). `Ok(true)` means DROP, `Ok(false)`
/// means PASS. `Err(())` is only produced by the byte-identical 5.2.0 fallback
/// path for malformed L3 frames (PASS, as before).
#[inline(always)]
fn inspect_egress(ctx: &SkBuffContext) -> Result<bool, ()> {
    // §6.1: one array lookup on the hot path. A missing global word means the
    // core has not initialised Point 3, so behave exactly like 5.2.0.
    let global = match STYX_GLOBAL.get(STYX_GLOBAL_INDEX) {
        Some(value) => *value,
        None => return legacy_inspect_egress(ctx),
    };
    let global_mode = decode_global_mode(global);
    let global_flags = decode_global_flags(global);
    if global_mode == STYX_MODE_OFF && (global_flags & STYX_FLAG_LOG_FLOWS) == 0 {
        // Default deployment after upgrade: byte-identical 5.2.0 verdicts, no
        // IPv4-mapped normalisation, no flow telemetry, no new counters. The
        // only added cost is the array lookup above (§12).
        return legacy_inspect_egress(ctx);
    }
    let epoch = (global & u64::from(u32::MAX)) as u32;

    // §6.2: L3 parse. A malformed frame is only dropped when the resolved scope
    // enforces; otherwise it stays on the pre-existing PASS path.
    let mut packet = EgressPacket::zeroed();
    if !parse_egress_packet(ctx, &mut packet) {
        increment_counter(&EGRESS_PARSE_ERRORS);
        let scope = resolve_egress_scope(ctx, epoch);
        let (mode, _flags) = scope_mode_flags(&scope, global_mode, global_flags);
        if mode == STYX_MODE_ENFORCE {
            increment_counter(&EGRESS_DROPS_TOTAL);
            return Ok(true);
        }
        return Ok(false);
    }

    // §6.3/§6.4: IPv4-mapped/compatible normalisation happened in the parser;
    // attribute the skb to its enforcing cgroup scope (bounded ancestor walk).
    let scope = resolve_egress_scope(ctx, epoch);
    let (mode, flags) = scope_mode_flags(&scope, global_mode, global_flags);
    // §6.7-§6.10: mandatory veto, DNS pinning, allow order, default verdict.
    let decision = evaluate_egress_policy(&packet, &scope, mode, flags, global_flags);

    // §6.5: aggregate per flow and emit bounded FlowEvents - never one event per
    // packet. Telemetry is on when the cgroup (or global scope) logs flows, and
    // always in monitor/enforce mode.
    if (flags & STYX_FLAG_LOG_FLOWS) != 0
        || (global_flags & STYX_FLAG_LOG_FLOWS) != 0
        || mode >= STYX_MODE_MONITOR
    {
        observe_flow(ctx, &packet, scope.cell_cgroup, decision.verdict);
    }

    if decision.drop {
        increment_counter(&EGRESS_DROPS_TOTAL);
        if decision.policy_drop {
            increment_counter(&EGRESS_POLICY_DROPS);
        }
        return Ok(true);
    }
    Ok(false)
}

#[inline(always)]
fn decode_global_mode(global: u64) -> u8 {
    ((global >> STYX_GLOBAL_MODE_SHIFT) & STYX_GLOBAL_MODE_MASK) as u8
}

#[inline(always)]
fn decode_global_flags(global: u64) -> u8 {
    ((global >> STYX_GLOBAL_FLAGS_SHIFT) & STYX_GLOBAL_FLAGS_MASK) as u8
}

/// V6.3.0 AP-6: true when the global StyX word enables flow observation. The
/// ingress RX observer follows the same switch as the egress flow telemetry, so
/// an operator who disables StyX logging never collects RX flows silently.
#[inline(always)]
pub(crate) fn styx_flow_observation_enabled() -> bool {
    let Some(global) = STYX_GLOBAL.get(STYX_GLOBAL_INDEX) else {
        return false;
    };
    let mode = decode_global_mode(*global);
    let flags = decode_global_flags(*global);
    mode != STYX_MODE_OFF || (flags & STYX_FLAG_LOG_FLOWS) != 0
}
