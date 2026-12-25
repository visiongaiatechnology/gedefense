//! Titan exec/library gate events and verdict accounting (child module of
//! `titan_exec`): the native-endian 88-byte `TitanExecEvent` ring record, the
//! `-EPERM`/audit completion and the mandatory READ_FAILURE audit record; wire
//! layout and counters are unchanged.

use super::TitanScope;
use crate::maps::{
    TITAN_EXEC_EVENTS, TITAN_EXEC_EVENTS_EMITTED, TITAN_EXEC_POLICY_AUDITS,
    TITAN_EXEC_POLICY_DENIES, TITAN_EXEC_READ_FAILURES, TITAN_EXEC_RING_DROPS,
};
use crate::util::{increment_counter, EPERM};
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
};
use gedefense_common::{
    TitanExecEvent, EXEC_COMM_BYTES, TITAN_EXEC_ACTION_AUDIT, TITAN_EXEC_ACTION_DENY,
    TITAN_EXEC_MODE_OBSERVE, TITAN_EXEC_REASON_READ_FAILURE,
};

/// Turns the §4.2 reason into the kernel verdict and the audit/deny event.
#[inline(always)]
pub(super) fn titan_finish(
    hook: u8,
    scope: TitanScope,
    reason: Option<u8>,
    dev: u32,
    inode_mode: u32,
    ino: u64,
    generation: u32,
    prot: u32,
    ctime_mismatch: bool,
) -> i32 {
    let reason = match reason {
        Some(reason) => reason,
        None => return 0,
    };
    let action = if scope.mode == TITAN_EXEC_MODE_OBSERVE {
        TITAN_EXEC_ACTION_AUDIT
    } else {
        TITAN_EXEC_ACTION_DENY
    };
    // §3.2 event flags: bit0 ctime mismatch observed, bit1 scope snapshot.
    let flags = (ctime_mismatch as u8) | ((scope.matched as u8) << 1);
    emit_titan_exec_event(
        hook,
        action,
        reason,
        scope.cgroup_id,
        dev,
        inode_mode,
        ino,
        generation,
        prot,
        flags,
    );
    if action == TITAN_EXEC_ACTION_DENY {
        increment_counter(&TITAN_EXEC_POLICY_DENIES);
        -EPERM
    } else {
        increment_counter(&TITAN_EXEC_POLICY_AUDITS);
        0
    }
}

/// Records an offsets/read failure and fails open (§4.2). The event proof is
/// mandatory: READ_FAILURE + AUDIT is the only §3.2 record where a zero
/// identity is allowed, so it is representable even when no inode was read.
#[inline(always)]
pub(super) fn titan_read_failure(hook: u8, prot: u32) -> i32 {
    increment_counter(&TITAN_EXEC_READ_FAILURES);
    emit_titan_exec_event(
        hook,
        TITAN_EXEC_ACTION_AUDIT,
        TITAN_EXEC_REASON_READ_FAILURE,
        0,
        0,
        0,
        0,
        0,
        prot,
        0,
    );
    0
}

/// Emits one native-endian 88-byte `TitanExecEvent` (§3.2). The record is
/// written directly into the ring-buffer reservation: a stack copy would add
/// 88 bytes to the 512-byte eBPF stack frame that already holds the read chain.
#[inline(always)]
fn emit_titan_exec_event(
    hook: u8,
    action: u8,
    reason: u8,
    cgroup_id: u64,
    dev: u32,
    inode_mode: u32,
    ino: u64,
    generation: u32,
    prot: u32,
    flags: u8,
) {
    let ts_ns = unsafe { bpf_ktime_get_ns() };
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = pid_tgid as u32;
    // The core decoder rejects pid/ts 0 records; never produce one.
    if pid == 0 || ts_ns == 0 {
        return;
    }
    let tgid = (pid_tgid >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; EXEC_COMM_BYTES]);
    if let Some(mut entry) = TITAN_EXEC_EVENTS.reserve::<TitanExecEvent>(0) {
        let event = entry.as_mut_ptr();
        // SAFETY: the reservation is exactly size_of::<TitanExecEvent>() bytes
        // and 8-aligned; every field is written through the raw pointer before
        // the entry is submitted, and the entry is submitted before scope end.
        unsafe {
            core::ptr::addr_of_mut!((*event).cgroup_id).write(cgroup_id);
            core::ptr::addr_of_mut!((*event).ts_ns).write(ts_ns);
            core::ptr::addr_of_mut!((*event).dev).write(dev);
            core::ptr::addr_of_mut!((*event).inode_mode).write(inode_mode);
            core::ptr::addr_of_mut!((*event).ino).write(ino);
            core::ptr::addr_of_mut!((*event).generation).write(generation);
            core::ptr::addr_of_mut!((*event).pid).write(pid);
            core::ptr::addr_of_mut!((*event).tgid).write(tgid);
            core::ptr::addr_of_mut!((*event).uid).write(uid_gid as u32);
            core::ptr::addr_of_mut!((*event).gid).write((uid_gid >> 32) as u32);
            core::ptr::addr_of_mut!((*event).prot).write(prot);
            // §4.1 has no file.f_flags offset, so the field stays 0 (unknown);
            // the core decoder does not interpret it.
            core::ptr::addr_of_mut!((*event).f_flags).write(0);
            core::ptr::addr_of_mut!((*event).hook).write(hook);
            core::ptr::addr_of_mut!((*event).action).write(action);
            core::ptr::addr_of_mut!((*event).reason).write(reason);
            core::ptr::addr_of_mut!((*event).flags).write(flags);
            core::ptr::addr_of_mut!((*event).comm).write(comm);
            core::ptr::addr_of_mut!((*event).reserved).write([0u8; 8]);
        }
        entry.submit(0);
        increment_counter(&TITAN_EXEC_EVENTS_EMITTED);
    } else {
        // Ring full: visibility loss is reported, the verdict is unaffected.
        increment_counter(&TITAN_EXEC_RING_DROPS);
    }
}
