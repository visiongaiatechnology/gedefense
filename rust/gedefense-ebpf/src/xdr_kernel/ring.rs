//! XDR kernel map/ring definitions and shared probe emitter (child module of
//! `xdr_kernel`): the seven `#[map]` statics (same names, types and sizes),
//! per-CPU drop bump, event-wire size asserts and `emit_kernel_probe` with the
//! S12 kernel-probe telemetry budget check.

use super::normalize_comm;
use crate::sec_crit::{
    telemetry_budget_allow, telemetry_current_cgroup_id, telemetry_note_suppressed,
};
use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    },
    macros::map,
    maps::{LruHashMap, PerCpuArray, RingBuf},
};
use gedefense_common::{
    ExecArgvEvent, KernelProbeEvent, EXEC_ARGV_EVENT_RING_BYTES, EXEC_ARGV_EVENT_WIRE_BYTES,
    KERNEL_PROBE_DETAIL_BYTES, KERNEL_PROBE_EVENT_RING_BYTES, KERNEL_PROBE_EVENT_WIRE_BYTES,
    SEC_CRIT_BUCKET_KERNEL_PROBE,
};

#[map]
pub(crate) static EXEC_ARGV_SCRATCH: PerCpuArray<ExecArgvEvent> =
    PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static PENDING_EXEC_ARGV: LruHashMap<u32, ExecArgvEvent> =
    LruHashMap::with_max_entries(4_096, 0);
#[map]
pub(crate) static PENDING_COLD_OPEN: LruHashMap<u32, u8> = LruHashMap::with_max_entries(2_048, 0);
#[map]
pub(crate) static EXEC_ARGV_EVENTS: RingBuf =
    RingBuf::with_byte_size(EXEC_ARGV_EVENT_RING_BYTES, 0);
#[map]
pub(crate) static KERNEL_PROBE_EVENTS: RingBuf =
    RingBuf::with_byte_size(KERNEL_PROBE_EVENT_RING_BYTES, 0);
#[map]
pub(crate) static EXEC_ARGV_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_PROBE_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
pub(super) fn bump_xdr_drop(counter_map: &PerCpuArray<u64>) {
    if let Some(counter) = counter_map.get_ptr_mut(0) {
        // SAFETY: per-CPU index 0 belongs exclusively to the executing CPU.
        unsafe { *counter = (*counter).saturating_add(1) };
    }
}

const _: () = assert!(core::mem::size_of::<ExecArgvEvent>() == EXEC_ARGV_EVENT_WIRE_BYTES);
const _: () = assert!(core::mem::size_of::<KernelProbeEvent>() == KERNEL_PROBE_EVENT_WIRE_BYTES);

#[inline(always)]
pub(crate) fn emit_kernel_probe(
    kind: u8,
    action: u8,
    target_pid: u32,
    detail_code: u32,
    detail_bytes: &[u8],
) {
    let ts_ns = unsafe { bpf_ktime_get_ns() };
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    if ts_ns == 0 || pid == 0 {
        return;
    }
    let uid_gid = bpf_get_current_uid_gid();
    // V6.3.0 AP-9 (S12): kernel-probe telemetry is bulk telemetry; a flooding
    // cgroup/uid is throttled per class and the refusal is counted.
    if !telemetry_budget_allow(
        SEC_CRIT_BUCKET_KERNEL_PROBE,
        telemetry_current_cgroup_id(),
        uid_gid as u32,
    ) {
        telemetry_note_suppressed(SEC_CRIT_BUCKET_KERNEL_PROBE);
        return;
    }
    let comm = normalize_comm(bpf_get_current_comm().unwrap_or([0u8; 16]));
    let mut detail = [0u8; KERNEL_PROBE_DETAIL_BYTES];
    let mut dlen = 0usize;
    while dlen < KERNEL_PROBE_DETAIL_BYTES && dlen < detail_bytes.len() {
        let Some(&b) = detail_bytes.get(dlen) else {
            break;
        };
        if b == 0 {
            break;
        }
        detail[dlen] = b;
        dlen += 1;
    }
    let event = KernelProbeEvent {
        ts_ns,
        pid,
        uid: uid_gid as u32,
        target_pid,
        detail_code,
        kind,
        action,
        detail_len: dlen as u8,
        reserved: 0,
        comm,
        detail,
    };
    if let Some(mut entry) = KERNEL_PROBE_EVENTS.reserve::<KernelProbeEvent>(0) {
        unsafe { entry.as_mut_ptr().write(event) };
        entry.submit(0);
    } else {
        bump_xdr_drop(&KERNEL_PROBE_DROPS);
    }
}
