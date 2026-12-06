//! V6.3.0 AP-4 — `io_uring` bypass closure and LKM hooks (`KERNEL_HOOK_*`).
//!
//! Loads, attaches and drains the `KERNEL_HOOK_EVENTS` ring produced by
//! `rust/gedefense-ebpf/src/kernel_hooks.rs`:
//!
//! - `tp/io_uring/io_uring_create|io_uring_register|io_uring_submit_req`
//!   (io_uring requests can bypass the syscall tracepoints a classic sensor
//!   watches, but they still create rings/registrations and submit requests),
//! - `tp/module/module_load` plus `init_module`/`finit_module`/`delete_module`
//!   kprobes for pre-stealth capture before a rootkit can unlink the module
//!   from `mod_list`,
//! - BTF-optional LSM hooks (`uring_override_creds`, `uring_sqpoll`,
//!   `uring_cmd`) where the running kernel exposes them.
//!
//! The hooks are observe-only by default for the XDR response engine: they
//! produce `XDR.IO_URING_ANOMALY` / `XDR.LKM_LOAD` evidence and never kill. AP
//! 6.4.1 adds plumbing only: the control plane synchronizes verified worker
//! inodes and the additive enforce bit; the kernel half then denies an
//! untrusted/marked TGID. The core itself derives no kill; the control plane
//! records evidence first and its containment path decides on a pidfd signal.
//!
//! # Attach ladder (each step is optional and honest)
//!
//! 1. mandatory maps are taken first; a stale object (missing map) fails the
//!    whole core load loudly,
//! 2. the kernel's tracepoint `format` files are read to derive the byte offsets
//!    of the payload fields and published into `KERNEL_HOOK_OFFSETS`; if a file
//!    is unreadable its slots stay `0` and the programs emit identity-only
//!    records (read failures are counted, never faked),
//! 3. each io_uring tracepoint is attached independently (`io_uring=1` when at
//!    least one attached),
//! 4. `module/module_load` is attached independently (`module_trace=1`),
//! 5. the three module-syscall kprobes are only attempted when their symbol
//!    exists in `/proc/kallsyms` (compiler clones such as `.isra.N` and the
//!    `__do_sys_*`/`__se_sys_*`/`__x64_sys_*` variants included); `kprobes` is
//!    the count of attached probes. The core also records whether a probe
//!    attached to a direct-argument symbol, because the syscall wrapper receives
//!    `struct pt_regs *` and its first argument must never be reported as a
//!    module fd/name,
//! 6. the LSM hooks are only attempted when BPF-LSM is active and the LSM BTF is
//!    available; `lsm_extra` is the count of attached hooks,
//! 7. the FIND-004 lifecycle tracepoints (`sched/sched_process_exit` and
//!    `sched/sched_process_fork`) are attached independently; the exit rung is
//!    what unlocks untrusted-mark planting (without it the kernel half would
//!    only emit DENY evidence, never a mark that could outlive its process),
//! 8. the state word is armed last, so no event can be produced before the
//!    layout and the ladder are final.
//!
//! # FIND-004 lifecycle coupling
//!
//! The io_uring untrusted mark used to be a pure TGID entry: it had no exit
//! cleanup (a recycled pid inherited a silent `-EPERM`) and no fork propagation
//! (a child that inherited the ring fd inherited no mark). The core now derives
//! the `child_pid`/`group_dead` offsets from the kernel's tracepoint format
//! files, attaches both lifecycle tracepoints independently and publishes the
//! additive [`KERNEL_HOOK_FLAG_LIFECYCLE`] flag only when the exit rung
//! attached. A missing exit tracepoint disables mark planting (honest
//! evidence-only degradation, logged loudly); a missing fork tracepoint only
//! degrades child propagation (also logged). Neither case is ever reported as
//! attached, and no mark can be planted without a cleanup path.

mod attach;
mod drain;
mod layout;

use self::drain::*;
use self::layout::*;
use aya::{
    maps::{Array as AyaArray, HashMap as AyaHashMap, MapData, PerCpuArray, RingBuf},
    programs::{KProbe, Lsm, TracePoint},
    Btf, Ebpf,
};
use gedefense_common::{
    decode_kernel_hook_event, exec_inode_key, kernel_hook_state_word, KernelHookEvent,
    IO_URING_TRUSTED_INODES_ENTRIES, IO_URING_TRUST_VALUE, KERNEL_HOOK_DETAIL_BYTES,
    KERNEL_HOOK_FLAG_DELETE_DIRECT_ARGS, KERNEL_HOOK_FLAG_ENFORCE,
    KERNEL_HOOK_FLAG_FINIT_DIRECT_ARGS, KERNEL_HOOK_FLAG_LIFECYCLE,
    KERNEL_HOOK_MAX_DRAIN_PAYLOAD_BYTES, KERNEL_HOOK_MAX_EVENTS_PER_DRAIN,
    KERNEL_HOOK_OFFSET_IO_URING_CREATE_FD, KERNEL_HOOK_OFFSET_IO_URING_CREATE_FLAGS,
    KERNEL_HOOK_OFFSET_IO_URING_REGISTER_NR_FILES, KERNEL_HOOK_OFFSET_IO_URING_REGISTER_OPCODE,
    KERNEL_HOOK_OFFSET_IO_URING_SUBMIT_OPCODE, KERNEL_HOOK_OFFSET_MODULE_LOAD_NAME,
    KERNEL_HOOK_OFFSET_MODULE_LOAD_TAINTS, KERNEL_HOOK_OFFSET_SCHED_EXIT_GROUP_DEAD,
    KERNEL_HOOK_OFFSET_SCHED_FORK_CHILD_PID, KERNEL_HOOK_OFFSET_SLOTS,
    KERNEL_HOOK_TRUST_MAX_SYNC_ENTRIES,
};
use std::{
    error::Error,
    fs,
    io::{BufRead as _, Read as _},
};

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Index of the single state word in `KERNEL_HOOK_STATE`.
const KERNEL_HOOK_STATE_INDEX: u32 = 0;

/// `tp/io_uring/*`: program name, tracefs category, tracepoint name.
const IO_URING_TRACEPOINTS: [(&str, &str, &str); 3] = [
    ("gedefense_io_uring_create", "io_uring", "io_uring_create"),
    (
        "gedefense_io_uring_register",
        "io_uring",
        "io_uring_register",
    ),
    (
        "gedefense_io_uring_submit_req",
        "io_uring",
        "io_uring_submit_req",
    ),
];

/// `tp/module/module_load`.
const MODULE_TRACEPOINT: (&str, &str, &str) = ("gedefense_module_load", "module", "module_load");

/// FIND-004 lifecycle tracepoints (program name, tracefs category, event).
///
/// Both are attached independently of each other and of every other rung. The
/// exit rung is required to plant untrusted marks (cleanup path); the fork rung
/// propagates a mark to forked children. `sched/sched_process_exit` and
/// `sched/sched_process_fork` exist on every modern kernel, so a failure here
/// means the BPF object/program is unavailable, not a layout limitation.
const LIFECYCLE_TRACEPOINTS: [(&str, &str, &str); 2] = [
    (
        "gedefense_sched_process_exit",
        "sched",
        "sched_process_exit",
    ),
    (
        "gedefense_sched_process_fork",
        "sched",
        "sched_process_fork",
    ),
];

/// One module-syscall kprobe: program name, upstream symbol base name and the
/// state flag that records a direct-argument attach tier.
struct ModuleProbe {
    program: &'static str,
    base: &'static str,
    direct_args_flag: u8,
}

const MODULE_KPROBES: [ModuleProbe; 3] = [
    ModuleProbe {
        program: "gedefense_init_module",
        base: "init_module",
        direct_args_flag: 0,
    },
    ModuleProbe {
        program: "gedefense_finit_module",
        base: "finit_module",
        direct_args_flag: KERNEL_HOOK_FLAG_FINIT_DIRECT_ARGS,
    },
    ModuleProbe {
        program: "gedefense_delete_module",
        base: "delete_module",
        direct_args_flag: KERNEL_HOOK_FLAG_DELETE_DIRECT_ARGS,
    },
];

/// BTF-optional LSM hooks: program name, kernel hook name.
const LSM_HOOKS: [(&str, &str); 6] = [
    ("gedefense_lsm_uring_override_creds", "uring_override_creds"),
    ("gedefense_lsm_uring_sqpoll", "uring_sqpoll"),
    ("gedefense_lsm_uring_cmd", "uring_cmd"),
    // Follow-up hooks: a marked untrusted ring creator is denied file, socket
    // and exec operations until the control plane contains it.
    ("gedefense_lsm_io_uring_file_open", "file_open"),
    ("gedefense_lsm_io_uring_socket_create", "socket_create"),
    ("gedefense_lsm_io_uring_bprm_check", "bprm_check_security"),
];

/// Tracefs event roots, newest mount point first (`tracefs` may be mounted at
/// `/sys/kernel/tracing` or, on older systems, below debugfs).
const TRACEFS_EVENT_ROOTS: [&str; 2] = [
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];
/// Bounded format-file read (a real tracepoint format is well under 4 KiB).
const MAX_FORMAT_BYTES: u64 = 16 * 1024;

const KALLSYMS_PATH: &str = "/proc/kallsyms";
const MAX_KALLSYMS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KALLSYMS_LINES: usize = 1_500_000;
/// Upper bound on the symbol candidates tried per kprobe.
const MAX_KPROBE_SYMBOL_CANDIDATES: usize = 6;

/// Core-side owner of the io_uring/LKM hook maps/ring.
pub(crate) struct KernelHooksCore {
    events: RingBuf<MapData>,
    state: AyaArray<MapData, u64>,
    offsets: AyaArray<MapData, u32>,
    emitted: PerCpuArray<MapData, u64>,
    ring_drops: PerCpuArray<MapData, u64>,
    read_failures: PerCpuArray<MapData, u64>,
    module_loads: PerCpuArray<MapData, u64>,
    ring_creates: PerCpuArray<MapData, u64>,
    /// Random per-boot epoch; the state word carries its low 32 bits and the
    /// operator-visible epoch is the full 64-bit value (16 hex characters).
    epoch: u64,
    /// Producer flags published in the state word (kprobe attach tiers).
    flags: u8,
    /// Verified worker inodes accepted by the io_uring LSM hooks.
    trusted_inodes: AyaHashMap<MapData, [u8; 16], u8>,
    /// Number of inodes currently present in `trusted_inodes`.
    trust_entries: u64,
    /// Additive prevention bit; false (observe) unless the control plane opts in.
    enforce: bool,
    enabled: bool,
    io_uring_attached: bool,
    module_trace_attached: bool,
    kprobes_attached: u8,
    lsm_attached: u8,
    /// FIND-004: the exit-cleanup rung attached (required for mark planting).
    lifecycle_exit_attached: bool,
    /// FIND-004: the fork-propagation rung attached (child mark propagation).
    lifecycle_fork_attached: bool,
    rejected: u64,
    last_ring_drops: u64,
    /// Last observed kernel-side payload read-failure count (drain telemetry).
    last_read_failures: u64,
}

impl KernelHooksCore {
    /// Takes the mandatory `KERNEL_HOOK_*` maps, publishes the tracepoint
    /// layout, attaches the hook ladder and arms the state word.
    ///
    /// A stale object fails loudly (missing map); an unsupported hook only
    /// degrades the corresponding status flag — never a fake claim.
    pub(crate) fn load(
        ebpf: &mut Ebpf,
        btf: Option<&Btf>,
        bpf_lsm_active: bool,
    ) -> Result<Self, BoxError> {
        let events = RingBuf::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_EVENTS"))
                .ok_or("KERNEL_HOOK_EVENTS missing")?,
        )?;
        let state = AyaArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_STATE"))
                .ok_or("KERNEL_HOOK_STATE missing")?,
        )?;
        let offsets = AyaArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_OFFSETS"))
                .ok_or("KERNEL_HOOK_OFFSETS missing")?,
        )?;
        let emitted = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_EVENTS_EMITTED"))
                .ok_or("KERNEL_HOOK_EVENTS_EMITTED missing")?,
        )?;
        let ring_drops = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_RING_DROPS"))
                .ok_or("KERNEL_HOOK_RING_DROPS missing")?,
        )?;
        let read_failures = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_READ_FAILURES"))
                .ok_or("KERNEL_HOOK_READ_FAILURES missing")?,
        )?;
        let module_loads = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_MODULE_LOADS"))
                .ok_or("KERNEL_HOOK_MODULE_LOADS missing")?,
        )?;
        let ring_creates = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("KERNEL_HOOK_RING_CREATES"))
                .ok_or("KERNEL_HOOK_RING_CREATES missing")?,
        )?;
        let trusted_inodes = AyaHashMap::try_from(
            ebpf.take_map(&crate::chameleon::map_name("IO_URING_TRUSTED_INODES"))
                .ok_or("IO_URING_TRUSTED_INODES missing")?,
        )?;

        let mut core = Self {
            events,
            state,
            offsets,
            emitted,
            ring_drops,
            read_failures,
            module_loads,
            ring_creates,
            epoch: random_epoch(),
            flags: 0,
            trusted_inodes,
            trust_entries: 0,
            enforce: false,
            enabled: false,
            io_uring_attached: false,
            module_trace_attached: false,
            kprobes_attached: 0,
            lsm_attached: 0,
            lifecycle_exit_attached: false,
            lifecycle_fork_attached: false,
            rejected: 0,
            last_ring_drops: 0,
            last_read_failures: 0,
        };
        core.attach_io_uring_tracepoints(ebpf);
        core.attach_module_tracepoint(ebpf);
        core.attach_module_kprobes(ebpf);
        core.attach_lsm_hooks(ebpf, btf, bpf_lsm_active);
        // FIND-004: the lifecycle coupling runs after the kprobe rung because it
        // contributes the additive state flag; a missing rung degrades honestly
        // (no mark planting without the exit cleanup, logged).
        core.attach_lifecycle_tracepoints(ebpf);
        // Publish the layout after the ladder so the kprobe tier flags are final,
        // then arm: no event can be produced with a half-derived layout.
        core.publish_layout(&derive_layout())?;
        core.set_armed(true)?;
        eprintln!(
            "GeDefense io_uring/LKM hooks: enabled={} io_uring={} module_trace={} kprobes={} lsm_extra={} lifecycle_exit={} lifecycle_fork={} flags={:#04x}",
            core.enabled,
            core.io_uring_attached,
            core.module_trace_attached,
            core.kprobes_attached,
            core.lsm_attached,
            core.lifecycle_exit_attached,
            core.lifecycle_fork_attached,
            core.flags
        );
        Ok(core)
    }

    /// Random per-boot epoch rendered as 16 lowercase hex characters.
    pub(crate) fn epoch(&self) -> String {
        format!("{:016x}", self.epoch)
    }

    /// Drains up to [`KERNEL_HOOK_MAX_EVENTS_PER_DRAIN`] records as
    /// `<dropped>|<record>[,<record>…]`; `empty` when nothing is pending.
    pub(crate) fn take_events(&mut self) -> Result<String, BoxError> {
        let mut records: Vec<String> = Vec::with_capacity(KERNEL_HOOK_MAX_EVENTS_PER_DRAIN);
        let mut payload_bytes = 0usize;
        let rejected_before = self.rejected;
        while records.len() < KERNEL_HOOK_MAX_EVENTS_PER_DRAIN {
            let Some(item) = self.events.next() else {
                break;
            };
            let Some(event) = decode_kernel_hook_event(&item) else {
                self.rejected = self.rejected.saturating_add(1);
                continue;
            };
            let record = encode_event_text(&event);
            let separator = usize::from(!records.is_empty());
            if payload_bytes
                .saturating_add(separator)
                .saturating_add(record.len())
                .saturating_add(24) // drop-prefix headroom
                > KERNEL_HOOK_MAX_DRAIN_PAYLOAD_BYTES
            {
                // Defensive: a bounded 9-field record is mathematically far below
                // the budget; this branch only guards a future record-width change.
                eprintln!(
                    "kernel hooks drain budget exhausted at {} record(s); remainder stays queued",
                    records.len()
                );
                break;
            }
            payload_bytes = payload_bytes
                .saturating_add(separator)
                .saturating_add(record.len());
            records.push(record);
        }
        if self.rejected > rejected_before {
            eprintln!(
                "kernel hooks rejected {} malformed record(s) in this drain (total {})",
                self.rejected.saturating_sub(rejected_before),
                self.rejected
            );
        }
        let ring_drops = Self::per_cpu_sum(&self.ring_drops)?;
        let dropped = ring_drops.saturating_sub(self.last_ring_drops);
        self.last_ring_drops = ring_drops;
        // Kernel-side payload read failures mean a tracepoint layout slot was
        // unknown or a probe read faulted: the events in this batch are
        // identity-only (honest degraded detail). Report the delta once per
        // drain instead of per record.
        let read_failures = Self::per_cpu_sum_or_zero(&self.read_failures);
        if read_failures > self.last_read_failures {
            eprintln!(
                "kernel hooks: {} kernel-side payload read failure(s) since the last drain; affected records carry identity only",
                read_failures.saturating_sub(self.last_read_failures)
            );
            self.last_read_failures = read_failures;
        }
        if records.is_empty() {
            if dropped == 0 && self.rejected == rejected_before {
                return Ok("empty".to_owned());
            }
            return Ok(format!("{dropped}|"));
        }
        Ok(format!("{dropped}|{}", records.join(",")))
    }
}

impl KernelHooksCore {
    /// `KERNEL_HOOK_TRUST_CLEAR` removes every verified worker inode.
    pub(crate) fn trust_clear(&mut self) -> Result<String, BoxError> {
        let keys: Vec<[u8; 16]> = self
            .trusted_inodes
            .keys()
            .filter_map(Result::ok)
            .take(IO_URING_TRUSTED_INODES_ENTRIES as usize)
            .collect();
        for key in keys {
            let _ = self.trusted_inodes.remove(&key);
        }
        self.trust_entries = 0;
        Ok("cleared".to_owned())
    }

    /// `KERNEL_HOOK_TRUST_SYNC <dev8:ino16,...>` adds up to
    /// [`KERNEL_HOOK_TRUST_MAX_SYNC_ENTRIES`] verified inode identities. The
    /// control plane clears first and chunks larger sets.
    pub(crate) fn trust_sync(&mut self, payload: &str) -> Result<String, BoxError> {
        let keys = parse_trust_pairs(payload, KERNEL_HOOK_TRUST_MAX_SYNC_ENTRIES)?;
        for key in keys {
            self.trusted_inodes.insert(&key, &IO_URING_TRUST_VALUE, 0)?;
        }
        self.trust_entries = self
            .trusted_inodes
            .keys()
            .filter_map(Result::ok)
            .take(IO_URING_TRUSTED_INODES_ENTRIES as usize)
            .count() as u64;
        Ok(format!("synced:{}", self.trust_entries))
    }

    /// `KERNEL_HOOK_ENFORCE_SET <0|1>` -> `observe` / `enforce`.
    pub(crate) fn enforce_set(&mut self, token: &str) -> Result<String, BoxError> {
        let enforce = match token {
            "0" => false,
            "1" => true,
            _ => return Err("KERNEL_HOOK_ENFORCE_SET accepts 0 or 1".into()),
        };
        self.enforce = enforce;
        let armed = self.enabled;
        self.set_armed(armed)?;
        Ok(if enforce { "enforce" } else { "observe" }.to_owned())
    }

    /// `KERNEL_HOOK_TRUST_STATUS` -> bounded `enforce=<0|1>:trusted=<n>:epoch=<hex>`.
    pub(crate) fn trust_status(&self) -> String {
        format!(
            "enforce={}:trusted={}:epoch={}",
            u8::from(self.enforce),
            self.trust_entries,
            self.epoch()
        )
    }
}

/// Strict `dev8:ino16` pair parser shared by the io_uring trust commands.
pub(super) fn parse_trust_pairs(payload: &str, limit: usize) -> Result<Vec<[u8; 16]>, BoxError> {
    if payload.is_empty() || payload.len() > limit.saturating_mul(26) || payload.contains(' ') {
        return Err("trust sync payload is empty, oversized or contains whitespace".into());
    }
    let mut keys = Vec::with_capacity(limit.min(64));
    for token in payload.split(',') {
        if keys.len() >= limit {
            return Err(format!("trust sync exceeds {limit} entries").into());
        }
        let (dev_hex, ino_hex) = token
            .split_once(':')
            .ok_or("trust sync entry is not dev:ino")?;
        if dev_hex.len() != 8 || ino_hex.len() != 16 {
            return Err("trust sync entry has a non-canonical dev/ino width".into());
        }
        let dev =
            u32::from_str_radix(dev_hex, 16).map_err(|_| "trust sync entry has a non-hex dev")?;
        let ino =
            u64::from_str_radix(ino_hex, 16).map_err(|_| "trust sync entry has a non-hex ino")?;
        if dev == 0 || ino == 0 {
            return Err("trust sync entry has a zero dev/ino".into());
        }
        keys.push(exec_inode_key(dev, ino));
    }
    Ok(keys)
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    #[test]
    fn trust_pair_parser_is_strict_and_bounded() {
        let key = parse_trust_pairs("00000008:0000000000001234", 8).expect("valid pair");
        assert_eq!(key.len(), 1);
        assert_eq!(key[0], exec_inode_key(8, 0x1234));
        for invalid in [
            "",
            " 00000008:0000000000001234",
            "0000008:0000000000001234",
            "00000008:000000000000123",
            "00000000:0000000000001234",
            "00000008:0000000000000000",
            "00000008:zzzzzzzzzzzzzzzz",
            "00000008:0000000000001234 ",
        ] {
            assert!(
                parse_trust_pairs(invalid, 8).is_err(),
                "accepted {invalid:?}"
            );
        }
        let two = "00000008:0000000000001234,00000009:0000000000005678";
        assert_eq!(parse_trust_pairs(two, 8).expect("two pairs").len(), 2);
        assert!(parse_trust_pairs(two, 1).is_err());
    }
}

#[cfg(test)]
mod tests;
