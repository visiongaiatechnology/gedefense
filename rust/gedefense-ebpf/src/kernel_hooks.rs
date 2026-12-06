//! V6.3.0 AP-4 — `io_uring`/LKM hook sensors (eBPF half).
//!
//! Programs (each one checks the [`KERNEL_HOOK_STATE`] armed word first, emits
//! at most one bounded [`KernelHookEvent`] per invocation and never allocates;
//! the three io_uring LSM hooks additionally deny `-EPERM` for an untrusted or
//! marked TGID when the opt-in enforce flag is set):
//!
//! - [`gedefense_io_uring_create`] `#[tracepoint]` on
//!   `io_uring/io_uring_create`: ring fd + setup flags (flags carry the
//!   `IORING_SETUP_SQPOLL`/`IOPOLL` bits a syscall-only sensor cannot see); in
//!   enforce mode an unverified creator is marked in `IO_URING_UNTRUSTED_TGIDS`,
//! - [`gedefense_io_uring_register`] `#[tracepoint]` on
//!   `io_uring/io_uring_register`: registration opcode + nr_files,
//! - [`gedefense_io_uring_submit_req`] `#[tracepoint]` on
//!   `io_uring/io_uring_submit_req`: per-TGID sampled (one aggregate record per
//!   one-second window) because a busy ring submits thousands of requests per
//!   second and would otherwise flood the 64 KiB ring; requests that are
//!   suppressed are not counted as drops,
//! - [`gedefense_module_load`] `#[tracepoint]` on `module/module_load`: kernel
//!   taint mask + module name; a non-zero taint mask is reported as
//!   [`KERNEL_HOOK_KIND_LKM_TAINT`] instead of `MODULE_LOAD`,
//! - [`gedefense_init_module`], [`gedefense_finit_module`],
//!   [`gedefense_delete_module`] `#[kprobe]`: pre-stealth capture of the
//!   load/unload syscall *before* a rootkit can unlink the module from
//!   `mod_list`. The core only attaches these when the symbol exists in
//!   `/proc/kallsyms` (compiler clones such as `.isra.N` included),
//! - [`gedefense_lsm_uring_override_creds`], [`gedefense_lsm_uring_sqpoll`],
//!   [`gedefense_lsm_uring_cmd`] `#[lsm]`: BTF-optional LSM hooks that exist
//!   only on kernels which expose them. They defer to the previous LSM verdict;
//!   observe mode emits the audit record, enforce mode returns `-EPERM` for an
//!   untrusted/marked TGID. The follow-up `file_open`/`socket_create`/
//!   `bprm_check_security` hooks extend that containment to a marked TGID,
//! - [`gedefense_sched_process_fork`] `#[tracepoint]` on
//!   `sched/sched_process_fork` and [`gedefense_sched_process_exit`]
//!   `#[tracepoint]` on `sched/sched_process_exit` (FIND-004): lifecycle
//!   coupling of the untrusted TGID mark. The fork record propagates a marked
//!   parent's mark to its child (a forked child inherits the io_uring fd); the
//!   exit record removes the per-thread entry on every thread exit and the
//!   process-wide mark/helper tracking exactly when the final task of a thread
//!   group exits, so a recycled PID can never inherit a stale `-EPERM`. Both
//!   programs are silent map maintenance: they emit no ring record and never
//!   deny (fork/exit are system-wide high-frequency events). Marks are only
//!   planted while the core published [`KERNEL_HOOK_FLAG_LIFECYCLE`] — a mark
//!   without a cleanup path is the PID-reuse DoS this coupling removes.
//!
//! # Layout handling (honest degradation)
//!
//! Tracepoint context layouts are kernel-version specific. The core reads the
//! kernel's `/sys/kernel/tracing/events/.../format` files at load time and
//! publishes the byte offsets of the fields this contract carries into the
//! [`KERNEL_HOOK_OFFSETS`] array ([`KERNEL_HOOK_OFFSET_*`] slots). Every payload
//! read is a bounded `bpf_probe_read_kernel` at one of those offsets; a slot
//! value of `0` means "unknown on this kernel" and the program emits the event
//! identity-only (pid/tgid/uid/comm/timestamp) plus one read-failure counter
//! increment. It never reads a guessed offset.
//!
//! # Verifier discipline
//!
//! No static `&[&str]` tables, no allocation, no unbounded loops: every loop is
//! a fixed 16/20-iteration loop or a 2-way if-chain. The `__data_loc` module
//! name is resolved as `record pointer + (data_loc & 0xffff)` with a hard
//! [`KERNEL_HOOK_MAX_RECORD_OFFSET`] bound, which the verifier accepts as a
//! bounded variable-offset probe read (validated on a 6.18 kernel). The
//! per-TGID sampling window lives in one bounded LRU map keyed by
//! `(tgid, kind)`.

use crate::sec_crit::{sec_crit_emit, SEC_CRIT_KIND_LKM_LOAD};
use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{kprobe, lsm, map, tracepoint},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::{LsmContext, ProbeContext, TracePointContext},
};
use gedefense_common::{
    exec_inode_key, kernel_hook_state_enforce, kernel_hook_state_lifecycle, KernelHookEvent,
    IO_URING_TRUSTED_INODES_ENTRIES, IO_URING_TRUST_VALUE, IO_URING_UNTRUSTED_TGIDS_ENTRIES,
    KERNEL_HOOK_ACTION_DENY, KERNEL_HOOK_COMM_BYTES, KERNEL_HOOK_EVENT_RING_BYTES,
    KERNEL_HOOK_EVENT_WIRE_BYTES, KERNEL_HOOK_KIND_LSM_URING_CMD,
    KERNEL_HOOK_KIND_LSM_URING_OVERRIDE_CREDS, KERNEL_HOOK_KIND_LSM_URING_SQPOLL,
    KERNEL_HOOK_KIND_MODULE_DELETE, KERNEL_HOOK_KIND_MODULE_FINIT, KERNEL_HOOK_KIND_MODULE_LOAD,
    KERNEL_HOOK_OFFSET_SLOTS, KERNEL_HOOK_WINDOW_ENTRIES, SEC_CRIT_ACTION_ENFORCE,
    SEC_CRIT_ACTION_OBSERVE, SEC_CRIT_SOURCE_KERNEL_HOOKS,
};

use emit::{emit_event, emit_event_with_action, increment_counter, normalize_comm};
use io_uring::{try_io_uring_create, try_io_uring_register, try_io_uring_submit_req};
use layout::hooks_active;
use lifecycle::{try_sched_process_exit, try_sched_process_fork};
use modules::{try_module_kprobe, try_module_load};
use window::window_allows;

mod emit;
mod io_uring;
mod layout;
mod lifecycle;
mod modules;
mod window;

#[map]
pub(crate) static KERNEL_HOOK_STATE: Array<u64> = Array::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_HOOK_EVENTS: RingBuf =
    RingBuf::with_byte_size(KERNEL_HOOK_EVENT_RING_BYTES, 0);
/// Tracepoint field byte offsets derived by the core from the kernel's format
/// files (slot constants in `gedefense-common`).
#[map]
pub(crate) static KERNEL_HOOK_OFFSETS: Array<u32> =
    Array::with_max_entries(KERNEL_HOOK_OFFSET_SLOTS, 0);
/// Per-TGID sampling window for the high-frequency hooks (`submit_req`,
/// `uring_cmd`). Key: `(tgid << 8) | kind`; value: last emit timestamp (ns).
#[map]
pub(crate) static KERNEL_HOOK_WINDOWS: LruHashMap<u64, u64> =
    LruHashMap::with_max_entries(KERNEL_HOOK_WINDOW_ENTRIES, 0);
/// Verified io_uring worker executable identities (16-byte `exec_inode_key`).
#[map]
pub(crate) static IO_URING_TRUSTED_INODES: LruHashMap<[u8; 16], u8> =
    LruHashMap::with_max_entries(IO_URING_TRUSTED_INODES_ENTRIES, 0);
/// TGIDs marked as untrusted by a ring creation; later LSM hooks deny them.
#[map]
pub(crate) static IO_URING_UNTRUSTED_TGIDS: LruHashMap<u32, u8> =
    LruHashMap::with_max_entries(IO_URING_UNTRUSTED_TGIDS_ENTRIES, 0);

#[map]
pub(crate) static KERNEL_HOOK_EVENTS_EMITTED: PerCpuArray<u64> =
    PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_HOOK_RING_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_HOOK_READ_FAILURES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_HOOK_MODULE_LOADS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map]
pub(crate) static KERNEL_HOOK_RING_CREATES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const _: () = assert!(core::mem::size_of::<KernelHookEvent>() == KERNEL_HOOK_EVENT_WIRE_BYTES);
const _: () = assert!(
    core::mem::align_of::<KernelHookEvent>() <= 8,
    "ring record must stay 8-aligned"
);
const _: () = assert!(KERNEL_HOOK_OFFSET_SLOTS == 10);

/// V6.3.0 AP-9 (S12): duplicates one module load/unload record into the
/// independent high-priority ring (`source = KERNEL_HOOKS`,
/// `kind = LKM_LOAD`, `action = OBSERVE`). `extra[0..4]` carries the LE u32
/// kernel taint mask and `extra[4..8]` up to four printable module-name bytes
/// (zero padded; the full name stays in the family ring). `detail_code` keeps
/// the caller's family detail (taints on `module/load`, fd/flags on the
/// syscall kprobes), so the control plane can still tell the record apart.
/// Reads the hook state word once; absent/foreign words are disarmed.
#[inline(always)]
fn hooks_state_word() -> Option<u64> {
    KERNEL_HOOK_STATE.get(0).copied()
}

/// The additive prevention flag; false for every old/foreign/absent word.
#[inline(always)]
pub(super) fn hooks_enforce() -> bool {
    match hooks_state_word() {
        Some(word) => kernel_hook_state_enforce(word),
        None => false,
    }
}

/// True only when the core published the FIND-004 lifecycle cleanup capability
/// (it attached `sched_process_exit`). Untrusted marks are planted only then:
/// without the cleanup path a mark could outlive its process and deny an
/// unrelated process that reuses the pid. Old cores never set the flag.
#[inline(always)]
pub(super) fn hooks_lifecycle() -> bool {
    match hooks_state_word() {
        Some(word) => kernel_hook_state_lifecycle(word),
        None => false,
    }
}

/// Current task group id (0 when the helper fails).
#[inline(always)]
pub(super) fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

/// Resolves the trust decision for the current executable.
/// `None` = identity unresolved (BTF offsets missing); never deny on that alone.
#[inline(always)]
pub(super) fn current_ring_trust() -> Option<bool> {
    let (dev, ino) = crate::exec_inode::current_exe_dev_ino();
    if dev == 0 || ino == 0 {
        return None;
    }
    let key = exec_inode_key(dev, ino);
    let trusted = unsafe { IO_URING_TRUSTED_INODES.get(&key) }
        .copied()
        .unwrap_or(0);
    Some(trusted == IO_URING_TRUST_VALUE)
}

/// True when a previous ring creation marked this TGID as untrusted.
#[inline(always)]
pub(super) fn marked_untrusted(tgid: u32) -> bool {
    if tgid == 0 {
        return false;
    }
    unsafe { IO_URING_UNTRUSTED_TGIDS.get(&tgid) }
        .copied()
        .unwrap_or(0)
        != 0
}

/// Marks one TGID as untrusted. Only called while enforcement is active; the
/// bounded LRU map evicts the oldest marks first. FIND-004: a mark is only
/// planted when the lifecycle cleanup capability is published in the state
/// word, so no mark can outlive its process (no PID-reuse false deny). Without
/// the capability the caller still emits the DENY evidence; only the follow-up
/// mark-based containment is disabled.
#[inline(always)]
pub(super) fn mark_untrusted(tgid: u32) -> bool {
    if tgid == 0 || !hooks_lifecycle() {
        return false;
    }
    IO_URING_UNTRUSTED_TGIDS.insert(&tgid, &1u8, 0).is_ok()
}

/// Shared LSM verdict for the three uring hooks: defer to the previous LSM
/// program, allow a trusted/unknown identity, deny an untrusted or marked
/// process with `-EPERM` only in enforce mode, and emit the identity record.
#[inline(always)]
fn uring_lsm_verdict(ctx: &LsmContext, previous_index: usize, kind: u8) -> i32 {
    let previous: i32 = ctx.arg(previous_index);
    if previous != 0 {
        return previous;
    }
    if !hooks_active() {
        return 0;
    }
    let tgid = current_tgid();
    if tgid == 0 {
        increment_counter(&KERNEL_HOOK_READ_FAILURES);
        return 0;
    }
    let trust = current_ring_trust();
    if hooks_enforce() && (trust == Some(false) || marked_untrusted(tgid)) {
        mark_untrusted(tgid);
        emit_event_with_action(kind, KERNEL_HOOK_ACTION_DENY, 0, &[]);
        let comm = normalize_comm(bpf_get_current_comm().unwrap_or([0u8; KERNEL_HOOK_COMM_BYTES]));
        sec_crit_emit(
            SEC_CRIT_SOURCE_KERNEL_HOOKS,
            SEC_CRIT_KIND_LKM_LOAD,
            SEC_CRIT_ACTION_ENFORCE,
            0,
            0,
            0,
            comm,
            [0u8; 8],
        );
        return -1;
    }
    // Observe/trusted: keep the existing, sampled audit record.
    if kind != KERNEL_HOOK_KIND_LSM_URING_CMD || window_allows(tgid, kind) {
        emit_event(kind, 0, &[]);
    }
    0
}

/// Follow-up-hook verdict for a marked untrusted TGID. The process stays blocked
/// until it exits or the Go containment path terminates it; no per-open event is
/// emitted (the ring-creation record already carries the identity).
#[inline(always)]
fn marked_tgid_denied() -> i32 {
    if !hooks_enforce() {
        return 0;
    }
    let tgid = current_tgid();
    if tgid == 0 {
        return 0;
    }
    if marked_untrusted(tgid) {
        return -1;
    }
    0
}

#[inline(always)]
fn sec_crit_duplicate_lkm(taints: u32, name: &[u8]) {
    let mut extra = [0u8; 8];
    extra[0..4].copy_from_slice(&taints.to_le_bytes());
    let mut index = 0usize;
    while index < 4 {
        let Some(&byte) = name.get(index) else {
            break;
        };
        if byte == 0 {
            break;
        }
        extra[4 + index] = if (0x20..=0x7e).contains(&byte) {
            byte
        } else {
            b'?'
        };
        index += 1;
    }
    let comm = normalize_comm(bpf_get_current_comm().unwrap_or([0u8; KERNEL_HOOK_COMM_BYTES]));
    sec_crit_emit(
        SEC_CRIT_SOURCE_KERNEL_HOOKS,
        SEC_CRIT_KIND_LKM_LOAD,
        SEC_CRIT_ACTION_OBSERVE,
        taints,
        0,
        0,
        comm,
        extra,
    );
}

#[tracepoint]
pub fn gedefense_io_uring_create(ctx: TracePointContext) -> u32 {
    let _ = try_io_uring_create(&ctx);
    0
}

#[tracepoint]
pub fn gedefense_io_uring_register(ctx: TracePointContext) -> u32 {
    let _ = try_io_uring_register(&ctx);
    0
}

#[tracepoint]
pub fn gedefense_io_uring_submit_req(ctx: TracePointContext) -> u32 {
    let _ = try_io_uring_submit_req(&ctx);
    0
}

/// `tp/sched/sched_process_fork` (FIND-004): propagate a marked parent's
/// untrusted mark to a forked child so an inherited io_uring fd is contained.
/// Silent map maintenance only; emits no ring record.
#[tracepoint]
pub fn gedefense_sched_process_fork(ctx: TracePointContext) -> u32 {
    let _ = try_sched_process_fork(&ctx);
    0
}

/// `tp/sched/sched_process_exit` (FIND-004): remove the marked TGID (and its
/// bounded helper tracking) when the final task of the thread group exits, and
/// remove the exiting task's per-thread entry on every exit. Silent map
/// maintenance only; emits no ring record.
#[tracepoint]
pub fn gedefense_sched_process_exit(ctx: TracePointContext) -> u32 {
    let _ = try_sched_process_exit(&ctx);
    0
}

#[tracepoint]
pub fn gedefense_module_load(ctx: TracePointContext) -> u32 {
    let _ = try_module_load(&ctx);
    0
}

#[kprobe]
pub fn gedefense_init_module(ctx: ProbeContext) -> u32 {
    let _ = try_module_kprobe(&ctx, KERNEL_HOOK_KIND_MODULE_LOAD, false, false);
    0
}

#[kprobe]
pub fn gedefense_finit_module(ctx: ProbeContext) -> u32 {
    // fd is only carried when the core attached a direct-argument symbol (see
    // KERNEL_HOOK_FLAG_FINIT_DIRECT_ARGS); on a syscall wrapper the first
    // argument is a pt_regs pointer and must never be reported as a fd.
    let _ = try_module_kprobe(&ctx, KERNEL_HOOK_KIND_MODULE_FINIT, true, false);
    0
}

#[kprobe]
pub fn gedefense_delete_module(ctx: ProbeContext) -> u32 {
    let _ = try_module_kprobe(&ctx, KERNEL_HOOK_KIND_MODULE_DELETE, false, true);
    0
}

/// `security_uring_override_creds(const struct cred *new)`: one real argument,
/// the previous LSM verdict is the trailing `retval` argument.
#[lsm(hook = "uring_override_creds")]
pub fn gedefense_lsm_uring_override_creds(ctx: LsmContext) -> i32 {
    uring_lsm_verdict(&ctx, 1, KERNEL_HOOK_KIND_LSM_URING_OVERRIDE_CREDS)
}

/// `security_uring_sqpoll(void)`: no real argument, the previous LSM verdict is
/// the only context slot.
#[lsm(hook = "uring_sqpoll")]
pub fn gedefense_lsm_uring_sqpoll(ctx: LsmContext) -> i32 {
    uring_lsm_verdict(&ctx, 0, KERNEL_HOOK_KIND_LSM_URING_SQPOLL)
}

/// `security_uring_cmd(struct io_uring_cmd *ioucmd)`: the command structure is
/// kernel-private (no stable byte offset), so only the hook invocation + task
/// identity are carried. Sampled per TGID because passthrough users issue
/// commands per I/O.
#[lsm(hook = "uring_cmd")]
pub fn gedefense_lsm_uring_cmd(ctx: LsmContext) -> i32 {
    uring_lsm_verdict(&ctx, 1, KERNEL_HOOK_KIND_LSM_URING_CMD)
}

/// Follow-up hooks: once a ring creation marked an untrusted TGID, the marked
/// process cannot open files, create sockets or exec until containment acts.
#[lsm(hook = "file_open")]
pub fn gedefense_lsm_io_uring_file_open(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    marked_tgid_denied()
}

#[lsm(hook = "socket_create")]
pub fn gedefense_lsm_io_uring_socket_create(ctx: LsmContext) -> i32 {
    // security_socket_create(int family, int type, int protocol, int kern):
    // four real arguments, so the previous LSM verdict is the trailing slot 4.
    // Reading slot 1 here would treat SOCK_STREAM/SOCK_DGRAM/SOCK_RAW as a
    // verdict and would break every socket() on a host with BPF-LSM enabled.
    let previous: i32 = ctx.arg(4);
    if previous != 0 {
        return previous;
    }
    marked_tgid_denied()
}

#[lsm(hook = "bprm_check_security")]
pub fn gedefense_lsm_io_uring_bprm_check(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    marked_tgid_denied()
}
