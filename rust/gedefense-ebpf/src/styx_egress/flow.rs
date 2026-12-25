//! Per-flow aggregation and bounded `FlowEvent` emission for StyX egress
//! (child module of `styx_egress`): per-CPU LRU windows, S12 telemetry budget
//! check, ring-buffer records; thresholds and wire layout are unchanged.

use super::parse::{ipv4_octets, EgressPacket};
use crate::maps::{
    FLOW_AGG_INSERT_FAILURES, FLOW_AGG_V4, FLOW_AGG_V6, FLOW_EVENTS, FLOW_EVENTS_EMITTED,
    FLOW_RING_DROPS,
};
use crate::util::{increment_counter, NS_PER_SECOND};
use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_socket_uid, bpf_ktime_get_ns,
    },
    maps::LruPerCpuHashMap,
    programs::SkBuffContext,
    EbpfContext,
};
use gedefense_common::{
    FlowEvent, EXEC_COMM_BYTES, NETWORK_FAMILY_V4, NETWORK_FAMILY_V6, STYX_DIR_EGRESS,
    STYX_PROTO_TCP,
};

/// Flow aggregation emission thresholds (§6.5). The aggregation window is reset
/// after every emission, so the emitted `packets`/`tx_bytes` are deltas since
/// the previous event (or since the first packet of the flow).
const FLOW_EMIT_BYTES: u64 = 64 * 1024;
const FLOW_EMIT_PACKETS: u32 = 256;

/// Offset of the aggregation value fields inside the fixed `[u8; 40]` value (§4):
/// [first_ts 8][last_ts 8][tx 8][packets 4][pid 4][tcp_flags 1][verdict 1][pad 6].
const FLOW_AGG_FIRST_TS: usize = 0;
const FLOW_AGG_LAST_TS: usize = 8;
const FLOW_AGG_TX: usize = 16;
const FLOW_AGG_PACKETS: usize = 24;
const FLOW_AGG_PID: usize = 28;
const FLOW_AGG_TCP_FLAGS: usize = 32;
const FLOW_AGG_VERDICT: usize = 33;

/// §6.5: aggregate one egress packet into the per-flow LRU map and emit a
/// bounded FlowEvent once a threshold is crossed (first packet of the flow,
/// epoch-second change, >= 64 KiB or >= 256 packets since the last event).
/// No event is ever emitted per packet.
///
/// Kept as a BPF subprogram (`#[inline(never)]`) to keep the flow-aggregation
/// scratch state out of the main program's stack frame.
#[inline(never)]
pub(super) fn observe_flow(
    ctx: &SkBuffContext,
    packet: &EgressPacket,
    cell_cgroup: u64,
    verdict: u8,
) {
    match packet.family {
        NETWORK_FAMILY_V4 => {
            let mut key = [0u8; 16];
            key[0..8].copy_from_slice(&cell_cgroup.to_le_bytes());
            key[8..12].copy_from_slice(&ipv4_octets(packet));
            key[12..14].copy_from_slice(&packet.dst_port.to_be_bytes());
            key[14] = packet.proto;
            observe_flow_aggregate(&FLOW_AGG_V4, &key, ctx, packet, cell_cgroup, verdict);
        }
        NETWORK_FAMILY_V6 => {
            let mut key = [0u8; 32];
            key[0..8].copy_from_slice(&cell_cgroup.to_le_bytes());
            key[8..24].copy_from_slice(&packet.dst);
            key[24..26].copy_from_slice(&packet.dst_port.to_be_bytes());
            key[26] = packet.proto;
            observe_flow_aggregate(&FLOW_AGG_V6, &key, ctx, packet, cell_cgroup, verdict);
        }
        _ => {}
    }
}

/// Inlined into its caller: BPF subprograms only receive five argument
/// registers, and this helper needs six. The caller's frame plus this state
/// still stays below the 512-byte eBPF stack limit.
#[inline(always)]
fn observe_flow_aggregate<K>(
    map: &LruPerCpuHashMap<K, [u8; 40]>,
    key: &K,
    ctx: &SkBuffContext,
    packet: &EgressPacket,
    cell_cgroup: u64,
    verdict: u8,
) {
    let now = unsafe { bpf_ktime_get_ns() };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if let Some(value_ptr) = map.get_ptr_mut(key) {
        // SAFETY: the per-CPU map owns this value for the current CPU and no
        // other CPU can observe the in-place mutation until the program returns.
        let value = unsafe { &mut *value_ptr };
        let last_ts = read_agg_u64(value, FLOW_AGG_LAST_TS);
        let tx_bytes =
            read_agg_u64(value, FLOW_AGG_TX).saturating_add(u64::from(packet.packet_len));
        let packets = read_agg_u32(value, FLOW_AGG_PACKETS).saturating_add(1);
        write_agg_u64(value, FLOW_AGG_LAST_TS, now);
        write_agg_u64(value, FLOW_AGG_TX, tx_bytes);
        write_agg_u32(value, FLOW_AGG_PACKETS, packets);
        value[FLOW_AGG_TCP_FLAGS] |= packet.tcp_flags;
        value[FLOW_AGG_VERDICT] = verdict;
        let second_changed = last_ts / NS_PER_SECOND != now / NS_PER_SECOND;
        if !second_changed && tx_bytes < FLOW_EMIT_BYTES && packets < FLOW_EMIT_PACKETS {
            return;
        }
        let stored_pid = read_agg_u32(value, FLOW_AGG_PID);
        let tcp_flags = value[FLOW_AGG_TCP_FLAGS];
        emit_flow_event(
            ctx,
            cell_cgroup,
            packet,
            tx_bytes,
            packets,
            tcp_flags,
            verdict,
            stored_pid,
            now,
        );
        // Start a new aggregation window: the next FlowEvent reports the delta.
        write_agg_u64(value, FLOW_AGG_FIRST_TS, now);
        write_agg_u64(value, FLOW_AGG_TX, 0);
        write_agg_u32(value, FLOW_AGG_PACKETS, 0);
        value[FLOW_AGG_TCP_FLAGS] = packet.tcp_flags;
    } else {
        // §6.5: first packet of a new aggregate - emit immediately and start the
        // window at zero so the next event needs a threshold.
        let mut value = [0u8; 40];
        write_agg_u64(&mut value, FLOW_AGG_FIRST_TS, now);
        write_agg_u64(&mut value, FLOW_AGG_LAST_TS, now);
        write_agg_u64(&mut value, FLOW_AGG_TX, 0);
        write_agg_u32(&mut value, FLOW_AGG_PACKETS, 0);
        write_agg_u32(&mut value, FLOW_AGG_PID, pid);
        value[FLOW_AGG_TCP_FLAGS] = packet.tcp_flags;
        value[FLOW_AGG_VERDICT] = verdict;
        if map.insert(key, &value, 0).is_ok() {
            emit_flow_event(
                ctx,
                cell_cgroup,
                packet,
                u64::from(packet.packet_len),
                1,
                packet.tcp_flags,
                verdict,
                pid,
                now,
            );
        } else {
            increment_counter(&FLOW_AGG_INSERT_FAILURES);
        }
    }
}

/// Emits one native-endian 104-byte `FlowEvent` (§3.2). The struct is shared
/// with the core decoder, so the wire layout is the `repr(C)` layout; the
/// helper skips records the decoder would reject instead of emitting garbage.
/// Inlined into its caller: BPF subprograms only receive five argument
/// registers, and this helper needs more; the 104-byte record is written
/// directly into the ring-buffer reservation and never copied onto the stack.
#[inline(always)]
fn emit_flow_event(
    ctx: &SkBuffContext,
    cell_cgroup: u64,
    packet: &EgressPacket,
    tx_bytes: u64,
    packets: u32,
    tcp_flags: u8,
    verdict: u8,
    pid: u32,
    ts_ns: u64,
) {
    if packets == 0 || ts_ns == 0 {
        return;
    }
    // `decode_styx_flow_event` rejects family 4 with a non-canonical or
    // unspecified destination; never produce such a record.
    if packet.family == NETWORK_FAMILY_V4 && ipv4_octets(packet) == [0, 0, 0, 0] {
        return;
    }
    let uid = unsafe { bpf_get_socket_uid(ctx.as_ptr().cast()) };
    // V6.3.0 AP-9 (S12): both aggregate call sites of this single emitter pass
    // the per-(class, cgroup, uid) flow token bucket before a ring slot is
    // reserved. A suppressed record is counted, never silently lost, and the
    // packet verdict above is unaffected (this hook only reports).
    if !crate::sec_crit::telemetry_budget_allow(
        gedefense_common::SEC_CRIT_BUCKET_FLOW,
        cell_cgroup,
        uid,
    ) {
        crate::sec_crit::telemetry_note_suppressed(gedefense_common::SEC_CRIT_BUCKET_FLOW);
        return;
    }
    let comm = bpf_get_current_comm().unwrap_or([0u8; EXEC_COMM_BYTES]);
    // Write the record directly into the ring-buffer reservation: a 104-byte
    // stack copy would exceed the 512-byte eBPF stack together with the parse
    // state, and the reservation is the exact destination the record needs.
    if let Some(mut entry) = FLOW_EVENTS.reserve::<FlowEvent>(0) {
        let event = entry.as_mut_ptr();
        // SAFETY: the reservation is exactly `size_of::<FlowEvent>()` bytes and
        // aligned for the struct. Every field is written through the raw pointer
        // before the entry is submitted; no reference to uninitialised memory is
        // created and the entry is submitted before this scope ends.
        unsafe {
            core::ptr::addr_of_mut!((*event).cgroup_id).write(cell_cgroup);
            core::ptr::addr_of_mut!((*event).ts_ns).write(ts_ns);
            core::ptr::addr_of_mut!((*event).tx_bytes).write(tx_bytes);
            core::ptr::addr_of_mut!((*event).rx_bytes).write(0);
            core::ptr::addr_of_mut!((*event).pid).write(pid);
            core::ptr::addr_of_mut!((*event).uid).write(uid);
            core::ptr::addr_of_mut!((*event).dst).write(packet.dst);
            core::ptr::addr_of_mut!((*event).src).write(packet.src);
            core::ptr::addr_of_mut!((*event).dst_port).write(packet.dst_port);
            core::ptr::addr_of_mut!((*event).src_port).write(packet.src_port);
            core::ptr::addr_of_mut!((*event).packets).write(packets);
            core::ptr::addr_of_mut!((*event).proto).write(packet.proto);
            core::ptr::addr_of_mut!((*event).family).write(packet.family);
            core::ptr::addr_of_mut!((*event).direction).write(STYX_DIR_EGRESS);
            core::ptr::addr_of_mut!((*event).tcp_flags).write(if packet.proto == STYX_PROTO_TCP {
                tcp_flags
            } else {
                0
            });
            core::ptr::addr_of_mut!((*event).verdict).write(verdict);
            core::ptr::addr_of_mut!((*event).reserved).write([0u8; 3]);
            core::ptr::addr_of_mut!((*event).comm).write(comm);
        }
        entry.submit(0);
        increment_counter(&FLOW_EVENTS_EMITTED);
    } else {
        // Ring full: visibility loss is reported through the health counter, the
        // enforcement verdict above is unaffected.
        increment_counter(&FLOW_RING_DROPS);
    }
}

#[inline(always)]
fn read_agg_u32(value: &[u8; 40], offset: usize) -> u32 {
    u32::from_le_bytes([
        value[offset],
        value[offset + 1],
        value[offset + 2],
        value[offset + 3],
    ])
}

#[inline(always)]
fn read_agg_u64(value: &[u8; 40], offset: usize) -> u64 {
    u64::from_le_bytes([
        value[offset],
        value[offset + 1],
        value[offset + 2],
        value[offset + 3],
        value[offset + 4],
        value[offset + 5],
        value[offset + 6],
        value[offset + 7],
    ])
}

#[inline(always)]
fn write_agg_u32(value: &mut [u8; 40], offset: usize, new_value: u32) {
    let bytes = new_value.to_le_bytes();
    value[offset] = bytes[0];
    value[offset + 1] = bytes[1];
    value[offset + 2] = bytes[2];
    value[offset + 3] = bytes[3];
}

#[inline(always)]
fn write_agg_u64(value: &mut [u8; 40], offset: usize, new_value: u64) {
    let bytes = new_value.to_le_bytes();
    value[offset] = bytes[0];
    value[offset + 1] = bytes[1];
    value[offset + 2] = bytes[2];
    value[offset + 3] = bytes[3];
    value[offset + 4] = bytes[4];
    value[offset + 5] = bytes[5];
    value[offset + 6] = bytes[6];
    value[offset + 7] = bytes[7];
}
