//! Process-lifecycle coupling of the `io_uring` untrusted TGID mark
//! (`FIND-004`, child module of `kernel_hooks`).
//!
//! - [`try_sched_process_fork`] — `tp/sched/sched_process_fork` runs in the
//!   parent's context. When the parent TGID is marked untrusted, the forked
//!   child inherits an io_uring ring fd, so it must inherit the mark as well
//!   (otherwise the child would bypass the file/socket/bprm containment hooks).
//! - [`try_sched_process_exit`] — `tp/sched/sched_process_exit` removes a
//!   per-thread mark entry on every thread exit and removes the process-wide
//!   mark plus the bounded BPF_GUARD helper tracking exactly when the final
//!   task of the thread group exits. That is the moment the kernel may recycle
//!   the TGID, so a recycled pid can never inherit a stale `-EPERM`.
//!
//! Both bodies are silent map maintenance: they emit no ring record (fork/exit
//! are system-wide high-frequency events and would flood the 64 KiB ring), they
//! never deny and they never read a user pointer. Whether a mark may be planted
//! at all is decided centrally by [`super::mark_untrusted`], which requires the
//! core-published lifecycle capability.

use aya_ebpf::{helpers::bpf_get_current_pid_tgid, programs::TracePointContext};
use gedefense_common::{
    exit_cleanup, fork_mark_target, KERNEL_HOOK_OFFSET_SCHED_EXIT_GROUP_DEAD,
    KERNEL_HOOK_OFFSET_SCHED_FORK_CHILD_PID,
};

use super::emit::increment_counter;
use super::layout::{hooks_active, offset_at, read_payload_u32};
use super::window::forget_tgid;
use super::{
    current_tgid, hooks_lifecycle, mark_untrusted, marked_untrusted, IO_URING_UNTRUSTED_TGIDS,
    KERNEL_HOOK_READ_FAILURES,
};

/// Reads the exit tracepoint's `group_dead` bool field. `None` when the field is
/// not published by this kernel's tracepoint layout (the plan then degrades to
/// the leader-only cleanup in [`exit_cleanup`]) or the read faults. An unknown
/// slot is deliberately not counted as a read failure on every process exit:
/// that would be pure telemetry noise on kernels without the field while the
/// conservative plan already applies.
#[inline(always)]
fn group_dead_flag(ctx: &TracePointContext) -> Option<bool> {
    let offset = offset_at(KERNEL_HOOK_OFFSET_SCHED_EXIT_GROUP_DEAD);
    if offset == 0 {
        return None;
    }
    match unsafe { ctx.read_at::<u8>(offset as usize) } {
        Ok(value) => Some(value != 0),
        Err(_) => {
            increment_counter(&KERNEL_HOOK_READ_FAILURES);
            None
        }
    }
}

/// `sched_process_fork`: a marked parent's child inherits the untrusted mark.
#[inline(always)]
pub(crate) fn try_sched_process_fork(ctx: &TracePointContext) -> Option<()> {
    if !hooks_active() || !hooks_lifecycle() {
        return None;
    }
    let parent_tgid = current_tgid();
    if parent_tgid == 0 {
        increment_counter(&KERNEL_HOOK_READ_FAILURES);
        return None;
    }
    // The overwhelmingly common case — an unmarked parent — costs one bounded
    // map lookup and no payload read.
    if !marked_untrusted(parent_tgid) {
        return Some(());
    }
    let child_pid = read_payload_u32(ctx, KERNEL_HOOK_OFFSET_SCHED_FORK_CHILD_PID)?;
    if let Some(target) = fork_mark_target(true, parent_tgid, child_pid) {
        mark_untrusted(target);
    }
    Some(())
}

/// `sched_process_exit`: lifecycle cleanup of the mark and its bounded helper
/// tracking. Runs regardless of the armed state so a mark planted while armed
/// cannot survive a later disarm/re-arm as a stale entry.
#[inline(always)]
pub(crate) fn try_sched_process_exit(ctx: &TracePointContext) -> Option<()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    if pid == 0 || tgid == 0 {
        increment_counter(&KERNEL_HOOK_READ_FAILURES);
        return None;
    }
    let plan = exit_cleanup(group_dead_flag(ctx), pid, tgid);
    if plan.remove_tid != 0 {
        // Inert TID entry of a thread-clone child of a marked parent.
        let _ = IO_URING_UNTRUSTED_TGIDS.remove(&plan.remove_tid);
    }
    if let Some(group) = plan.remove_tgid {
        let _ = IO_URING_UNTRUSTED_TGIDS.remove(&group);
        // The attach-time guard's helper-risk tracking is keyed by the loader
        // TGID; drop it with the process-wide mark so a reused TGID cannot
        // inherit a previous loader's risk bitmap/ids. The maps belong to the
        // same eBPF object (`crate::bpf_guard`), so this is a direct bounded
        // map write, not a dependency on a second object.
        let _ = crate::bpf_guard::BPF_GUARD_HELPER_BITMAP.remove(&group);
        let _ = crate::bpf_guard::BPF_GUARD_HELPER_IDS.remove(&group);
        // A recycled TGID must not inherit a previous process's per-TGID
        // sampling window (suppressed io_uring submit/uring_cmd evidence).
        forget_tgid(group);
    }
    Some(())
}
