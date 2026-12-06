//! Per-TGID sampling window of the high-frequency AP-4 hooks (`submit_req`,
//! `uring_cmd`; child module of `kernel_hooks`): one bounded LRU keyed by
//! `(tgid, kind)`; a suppressed invocation is intentional sampling, not a drop.

use aya_ebpf::helpers::bpf_ktime_get_ns;
use gedefense_common::{
    KERNEL_HOOK_KIND_IO_URING_SUBMIT, KERNEL_HOOK_KIND_LSM_URING_CMD, KERNEL_HOOK_WINDOW_NS,
};

use super::emit::increment_counter;
use super::{KERNEL_HOOK_READ_FAILURES, KERNEL_HOOK_WINDOWS};

/// One-event-per-TGID-per-window gate (LRU bounded). A suppressed invocation is
/// intentional sampling, not a ring drop.
#[inline(always)]
pub(crate) fn window_allows(tgid: u32, kind: u8) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };
    if now == 0 {
        increment_counter(&KERNEL_HOOK_READ_FAILURES);
        return false;
    }
    let key = ((tgid as u64) << 8) | (kind as u64);
    let previous = unsafe { KERNEL_HOOK_WINDOWS.get(&key) }
        .copied()
        .unwrap_or(0);
    if previous != 0 && now.wrapping_sub(previous) < KERNEL_HOOK_WINDOW_NS {
        return false;
    }
    let _ = KERNEL_HOOK_WINDOWS.insert(&key, &now, 0);
    true
}

/// Forgets both per-TGID sampling windows of the high-frequency kinds. Called
/// from the FIND-004 lifecycle cleanup when the process-wide mark is dropped, so
/// a recycled TGID cannot inherit a previous process's suppression window (which
/// would silently sample away the first submit/uring_cmd evidence of the new
/// process).
#[inline(always)]
pub(crate) fn forget_tgid(tgid: u32) {
    if tgid == 0 {
        return;
    }
    let base = (tgid as u64) << 8;
    let _ = KERNEL_HOOK_WINDOWS.remove(&(base | KERNEL_HOOK_KIND_IO_URING_SUBMIT as u64));
    let _ = KERNEL_HOOK_WINDOWS.remove(&(base | KERNEL_HOOK_KIND_LSM_URING_CMD as u64));
}
