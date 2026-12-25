//! Execve argument capture for kernel XDR (child module of `xdr_kernel`):
//! `gedefense_sys_enter_execve`/`gedefense_sys_enter_execveat` bounded
//! filename+argv capture into per-CPU scratch/pending maps and
//! `flush_pending_exec_argv`, called by the crate-root exec tracepoint.

use super::ring::{
    bump_xdr_drop, EXEC_ARGV_DROPS, EXEC_ARGV_EVENTS, EXEC_ARGV_SCRATCH, PENDING_COLD_OPEN,
    PENDING_EXEC_ARGV,
};
use super::{
    normalize_comm, COLD_EXEC_FILENAME, EXEC_SLOT_ARG1_END, EXEC_SLOT_ARG2_END, EXEC_SLOT_ARG3_END,
    EXEC_SLOT_ARG4_END, EXEC_SLOT_FILENAME_END,
};
use crate::sec_crit::{
    telemetry_budget_allow, telemetry_current_cgroup_id, telemetry_note_suppressed,
};
use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::tracepoint,
    programs::TracePointContext,
};
use gedefense_common::{ExecArgvEvent, SEC_CRIT_BUCKET_EXEC_ARGV};

#[inline(always)]
fn read_user_slot(user_ptr: u64, dst: &mut [u8]) {
    if let Some(first) = dst.first_mut() {
        *first = 0;
    }
    if user_ptr == 0 {
        return;
    }
    if unsafe { bpf_probe_read_user_str_bytes(user_ptr as *const u8, dst) }.is_err() {
        if let Some(first) = dst.first_mut() {
            *first = 0;
        }
    }
}

#[tracepoint]
pub fn gedefense_sys_enter_execve(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_execve_at_offsets(&ctx, 16, 24);
    0
}

#[tracepoint]
pub fn gedefense_sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_execve_at_offsets(&ctx, 24, 32);
    0
}

#[inline(always)]
fn try_sys_enter_execve_at_offsets(
    ctx: &TracePointContext,
    filename_offset: usize,
    argv_offset: usize,
) -> Option<()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return None;
    }
    let filename_ptr: u64 = unsafe { ctx.read_at(filename_offset).ok()? };
    let argv_ptr: u64 = unsafe { ctx.read_at(argv_offset).ok()? };
    if filename_ptr == 0 {
        return None;
    }
    let scratch_ptr = EXEC_ARGV_SCRATCH.get_ptr_mut(0)?;
    // SAFETY: per-CPU scratch element index 0 is owned by the current CPU.
    let event = unsafe { &mut *scratch_ptr };
    let uid_gid = bpf_get_current_uid_gid();
    event.pid = pid;
    event.ppid = 0;
    event.uid = uid_gid as u32;
    event.gid = (uid_gid >> 32) as u32;
    event.filename_len = EXEC_SLOT_FILENAME_END as u16;
    event.argv_len = EXEC_SLOT_ARG4_END as u16;
    event.reserved = 0;
    event.comm = normalize_comm(bpf_get_current_comm().ok()?);

    read_user_slot(filename_ptr, &mut event.buf[0..EXEC_SLOT_FILENAME_END]);
    if event.buf[0] == 0 {
        let _ = PENDING_COLD_OPEN.insert(&tid, &COLD_EXEC_FILENAME, 0);
    }

    let p1 = if argv_ptr != 0 {
        unsafe { bpf_probe_read_user((argv_ptr.wrapping_add(8)) as *const u64) }.unwrap_or(0)
    } else {
        0
    };
    read_user_slot(
        p1,
        &mut event.buf[EXEC_SLOT_FILENAME_END..EXEC_SLOT_ARG1_END],
    );

    let p2 = if argv_ptr != 0 && p1 != 0 {
        unsafe { bpf_probe_read_user((argv_ptr.wrapping_add(16)) as *const u64) }.unwrap_or(0)
    } else {
        0
    };
    read_user_slot(p2, &mut event.buf[EXEC_SLOT_ARG1_END..EXEC_SLOT_ARG2_END]);

    let p3 = if argv_ptr != 0 && p2 != 0 {
        unsafe { bpf_probe_read_user((argv_ptr.wrapping_add(24)) as *const u64) }.unwrap_or(0)
    } else {
        0
    };
    read_user_slot(p3, &mut event.buf[EXEC_SLOT_ARG2_END..EXEC_SLOT_ARG3_END]);

    let p4 = if argv_ptr != 0 && p3 != 0 {
        unsafe { bpf_probe_read_user((argv_ptr.wrapping_add(32)) as *const u64) }.unwrap_or(0)
    } else {
        0
    };
    read_user_slot(p4, &mut event.buf[EXEC_SLOT_ARG3_END..EXEC_SLOT_ARG4_END]);

    // Stash per-TID until `sched_process_exec` confirms execve succeeded (eliminates
    // `-ENOENT` PATH-search noise and captures the post-exec `comm`).
    let _ = PENDING_EXEC_ARGV.insert(&tid, event, 0);
    Some(())
}

#[inline(always)]
pub(crate) fn flush_pending_exec_argv(tid: u32, comm: [u8; 16]) {
    let Some(pending) = (unsafe { PENDING_EXEC_ARGV.get(&tid) }) else {
        return;
    };
    // V6.3.0 AP-9 (S12): bulk telemetry passes the per-(class, cgroup, uid)
    // token bucket before a ring slot is reserved. A flooding cgroup is
    // throttled (counted), every other workload keeps its normal rate, and the
    // dedicated critical rings are unaffected by this path. The bucket is only
    // charged once a record actually exists (the pending lookup above), so a
    // flush without a pending exec cannot consume a token.
    let uid = bpf_get_current_uid_gid() as u32;
    if !telemetry_budget_allow(
        SEC_CRIT_BUCKET_EXEC_ARGV,
        telemetry_current_cgroup_id(),
        uid,
    ) {
        telemetry_note_suppressed(SEC_CRIT_BUCKET_EXEC_ARGV);
        let _ = PENDING_EXEC_ARGV.remove(&tid);
        return;
    }
    let Some(scratch_ptr) = EXEC_ARGV_SCRATCH.get_ptr_mut(0) else {
        let _ = PENDING_EXEC_ARGV.remove(&tid);
        return;
    };
    let scratch = unsafe { &mut *scratch_ptr };
    *scratch = *pending;
    scratch.comm = normalize_comm(comm);
    let _ = PENDING_EXEC_ARGV.remove(&tid);
    if let Some(mut entry) = EXEC_ARGV_EVENTS.reserve::<ExecArgvEvent>(0) {
        unsafe { entry.as_mut_ptr().write(*scratch) };
        entry.submit(0);
    } else {
        bump_xdr_drop(&EXEC_ARGV_DROPS);
    }
}
