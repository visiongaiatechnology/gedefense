//! S21 low-and-slow credential/honey-read taint (kernel half).
//!
//! The `sys_enter_openat` credential probe emits a bounded observe record for
//! repeated opens of common user-space credential/honey names (for example
//! `aws_credentials`, `clipboard`, `input_`, `.env`, `id_rsa`). Two opens within
//! a short window arm a per-TGID taint entry. The egress cgroup hook drops the
//! tainted task's traffic until the taint expires, so a detected low-and-slow
//! reader cannot keep sending small beacons while the control plane handles the
//! incident.
//!
//! This is deliberately separate from the fixed-inode CRED_GUARD policy: those
//! inodes are denied, whereas user-space honey/credential patterns are
//! observe-only at open time and become a short-lived containment taint only
//! after repetition. A single read by a legitimate tool must not sever its
//! egress. The map is keyed by TGID so all threads of the tainted process are
//! covered; the entry expires after 120 seconds and is bounded to 4096 entries.

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::map,
    maps::LruHashMap,
};

/// Maximum number of simultaneously tainted task groups.
const LOW_SLOW_TAINT_ENTRIES: u32 = 4_096;
/// Repeated opens inside this window count toward the taint threshold.
const LOW_SLOW_OPEN_WINDOW_NS: u64 = 10 * 1_000_000_000;
/// Two staged opens are enough to distinguish a reader from a single lookup.
const LOW_SLOW_OPEN_THRESHOLD: u32 = 2;
/// Taint lifetime after the threshold was reached.
const LOW_SLOW_TAINT_TTL_NS: u64 = 120 * 1_000_000_000;

/// TGID -> `[count LE u32][reserved u32][expiry_ns LE u64]`.
#[map]
pub(crate) static LOW_SLOW_TAINT: LruHashMap<u32, [u8; 16]> =
    LruHashMap::with_max_entries(LOW_SLOW_TAINT_ENTRIES, 0);

/// Records one sensitive-name open and arms the taint after the threshold.
///
/// Runs in the `openat` tracepoint on the current task. The map is an LRU with
/// a fixed entry budget, so a flood of distinct TGIDs can only evict old taint
/// entries; it can never grow the map or allocate memory.
#[inline(always)]
pub(crate) fn note_low_slow_open() {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let now = unsafe { bpf_ktime_get_ns() };
    if tgid == 0 || now == 0 {
        return;
    }
    let mut count: u32 = 1;
    let mut expiry: u64 = now.saturating_add(LOW_SLOW_OPEN_WINDOW_NS);
    if let Some(pointer) = LOW_SLOW_TAINT.get_ptr_mut(&tgid) {
        // SAFETY: the LRU map owns this value for the current CPU for the
        // duration of this program invocation.
        let value = unsafe { &mut *pointer };
        let old_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
        let old_expiry = u64::from_le_bytes([
            value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15],
        ]);
        if now < old_expiry {
            count = old_count.saturating_add(1);
        }
    }
    if count >= LOW_SLOW_OPEN_THRESHOLD {
        expiry = now.saturating_add(LOW_SLOW_TAINT_TTL_NS);
    }
    let mut value = [0u8; 16];
    value[0..4].copy_from_slice(&count.to_le_bytes());
    value[8..16].copy_from_slice(&expiry.to_le_bytes());
    let _ = LOW_SLOW_TAINT.insert(&tgid, &value, 0);
}

/// True while the current task group carries a live low-and-slow taint.
#[inline(always)]
pub(crate) fn low_slow_tainted() -> bool {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if tgid == 0 {
        return false;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    // SAFETY: LRU map lookup is read-only for the current program invocation.
    let Some(value) = (unsafe { LOW_SLOW_TAINT.get(&tgid) }) else {
        return false;
    };
    let count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
    let expiry = u64::from_le_bytes([
        value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15],
    ]);
    count >= LOW_SLOW_OPEN_THRESHOLD && now != 0 && now < expiry
}
