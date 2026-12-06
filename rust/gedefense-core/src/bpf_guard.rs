//! V6.3.0 AP-2 — attach-time eBPF guard (`BPF_GUARD_*`).
//!
//! Loads and drains the `BPF_GUARD_EVENTS` ring produced by
//! `rust/gedefense-ebpf/src/bpf_guard.rs`:
//! - `lsm/bpf_prog` (`security_bpf_prog`): every BPF program fd creation,
//! - `tp/syscalls/sys_enter_bpf`: the loader's command/program type at attach,
//! - BTF/kallsyms-gated `kprobe/check_helper_call`: the raw 32-bit helper ids
//!   from `bpf_insn->imm` before `do_misc_fixups()`, aggregated into a
//!   per-loader helper-risk bitmap (`bpf_probe_write_user`,
//!   `bpf_override_return`, `bpf_send_signal`).
//!
//! The guard is observe-only by default for the XDR response engine: it
//! produces `XDR.BPF_ANOMALY` / `XDR.BPF_ROOTKIT_HELPER` evidence and never
//! kills on a single helper hit. AP 6.4.1 adds plumbing only: the control plane
//! synchronizes verified loader inodes and the additive enforce bit; the kernel
//! half may then return `-EPERM` for an untrusted/high-risk loader. Own-PID and
//! PermitV1-tolerated loaders are filtered by the control plane, not silently by
//! the kernel.
//!
//! Attach ladder (each step is optional and honest):
//! 1. the LSM hook is only attached when BPF-LSM is active and the LSM BTF is
//!    available; a failure reports `lsm=0`,
//! 2. the syscall tracepoint is attached best-effort; a failure reports `tp=0`,
//! 3. the verifier kprobe is only attempted when `check_helper_call` exists in
//!    `/proc/kallsyms` (including compiler clones such as
//!    `check_helper_call.isra.0`) or in the vmlinux BTF FUNC table; a failure
//!    reports `kprobe=0` — never a fake claim.
//!
//! Every counter is read from a per-CPU map, the drain is bounded to
//! [`BPF_GUARD_MAX_EVENTS_PER_DRAIN`] records and
//! [`BPF_GUARD_MAX_DRAIN_PAYLOAD_BYTES`] bytes, and a stale object (missing
//! mandatory map) fails the whole core load loudly.

mod attach;
mod drain;
mod helpers;

use self::helpers::*;
use aya::{
    maps::{Array as AyaArray, HashMap as AyaHashMap, MapData, PerCpuArray, RingBuf},
    programs::{KProbe, Lsm, TracePoint},
    Btf, Ebpf,
};
use gedefense_common::{
    bpf_guard_state_word_with_enforce, decode_bpf_guard_event, exec_inode_key, BpfGuardEvent,
    BPF_GUARD_HELPER_BITMAP_ENTRIES, BPF_GUARD_HELPER_IDS_ENTRIES, BPF_GUARD_HELPER_IDS_PER_EVENT,
    BPF_GUARD_MAX_DRAIN_PAYLOAD_BYTES, BPF_GUARD_MAX_EVENTS_PER_DRAIN, BPF_GUARD_TRUSTED_LOADER,
    BPF_GUARD_TRUSTED_LOADERS_ENTRIES, BPF_GUARD_TRUST_MAX_SYNC_ENTRIES,
};
use std::{
    error::Error,
    fs,
    io::{BufRead as _, Read as _},
};

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Index of the single state word in `BPF_GUARD_STATE`.
const BPF_GUARD_STATE_INDEX: u32 = 0;
/// LSM program name + kernel hook name (ABI with the eBPF object).
const BPF_GUARD_LSM_PROGRAM: &str = "gedefense_bpf_prog_guard";
const BPF_GUARD_LSM_HOOK: &str = "bpf_prog";
/// Syscall tracepoint program name + tracefs category/event.
const BPF_GUARD_TP_PROGRAM: &str = "gedefense_bpf_syscall";
const BPF_GUARD_TP_CATEGORY: &str = "syscalls";
const BPF_GUARD_TP_NAME: &str = "sys_enter_bpf";
/// Verifier kprobe program name + the upstream kernel symbol it targets.
const BPF_GUARD_HELPER_PROGRAM: &str = "gedefense_check_helper_call";
const BPF_GUARD_HELPER_SYMBOL: &str = "check_helper_call";
/// Bounded kallsyms scan (a hardened host may make the file unreadable; that is
/// handled by the BTF fallback, never by a claimed attach).
const KALLSYMS_PATH: &str = "/proc/kallsyms";
const MAX_KALLSYMS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KALLSYMS_LINES: usize = 1_500_000;
const MAX_PROBE_SYMBOL_CANDIDATES: usize = 4;

// BTF constants reused from the shared vmlinux parser (same file/bounds).
use crate::btf_offsets::{
    BTF_HEADER_BYTES, BTF_MAGIC, BTF_VERSION, MAX_VMLINUX_BTF_BYTES, VMLINUX_BTF_PATH,
};

/// Core-side owner of the attach-time eBPF guard maps/ring.
pub(crate) struct BpfGuardCore {
    events: RingBuf<MapData>,
    state: AyaArray<MapData, u64>,
    /// Per-loader helper-risk bitmap (`LruHashMap<u32, u32>` in the object).
    helper_bitmap: AyaHashMap<MapData, u32, u32>,
    /// Verified loader inode identities (`LruHashMap<[u8;16], u8>` in the object).
    trusted_loaders: AyaHashMap<MapData, [u8; 16], u8>,
    /// Number of loader identities currently present in `trusted_loaders`.
    trust_entries: u64,
    /// Additive prevention bit; false (observe) unless the control plane opts in.
    enforce: bool,
    /// Per-loader deduplicated raw risk helper ids (`LruHashMap<u32, [u16;4]>`).
    helper_ids: AyaHashMap<MapData, u32, [u16; BPF_GUARD_HELPER_IDS_PER_EVENT]>,
    emitted: PerCpuArray<MapData, u64>,
    ring_drops: PerCpuArray<MapData, u64>,
    read_failures: PerCpuArray<MapData, u64>,
    program_loads: PerCpuArray<MapData, u64>,
    helper_risk: PerCpuArray<MapData, u64>,
    /// Random per-boot epoch. The state word carries the low 32 bits; the
    /// operator-visible epoch is the full 64-bit value (16 hex chars).
    epoch: u64,
    enabled: bool,
    lsm_attached: bool,
    tp_attached: bool,
    kprobe_attached: bool,
    rejected: u64,
    last_ring_drops: u64,
}

impl BpfGuardCore {
    /// Takes the mandatory `BPF_GUARD_*` maps, attaches the LSM/TP/kprobe
    /// programs when the kernel supports them and arms the state word.
    ///
    /// A stale object fails loudly (missing map); an unsupported hook only
    /// degrades the corresponding status flag to 0.
    pub(crate) fn load(
        ebpf: &mut Ebpf,
        btf: Option<&Btf>,
        bpf_lsm_active: bool,
    ) -> Result<Self, BoxError> {
        let events = RingBuf::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_EVENTS"))
                .ok_or("BPF_GUARD_EVENTS missing")?,
        )?;
        let state = AyaArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_STATE"))
                .ok_or("BPF_GUARD_STATE missing")?,
        )?;
        let helper_bitmap = AyaHashMap::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_HELPER_BITMAP"))
                .ok_or("BPF_GUARD_HELPER_BITMAP missing")?,
        )?;
        let helper_ids = AyaHashMap::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_HELPER_IDS"))
                .ok_or("BPF_GUARD_HELPER_IDS missing")?,
        )?;
        let trusted_loaders = AyaHashMap::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_TRUSTED_LOADERS"))
                .ok_or("BPF_TRUSTED_LOADERS missing")?,
        )?;
        let emitted = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_EVENTS_EMITTED"))
                .ok_or("BPF_GUARD_EVENTS_EMITTED missing")?,
        )?;
        let ring_drops = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_RING_DROPS"))
                .ok_or("BPF_GUARD_RING_DROPS missing")?,
        )?;
        let read_failures = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_READ_FAILURES"))
                .ok_or("BPF_GUARD_READ_FAILURES missing")?,
        )?;
        let program_loads = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_PROGRAM_LOADS"))
                .ok_or("BPF_GUARD_PROGRAM_LOADS missing")?,
        )?;
        let helper_risk = PerCpuArray::try_from(
            ebpf.take_map(&crate::chameleon::map_name("BPF_GUARD_HELPER_RISK"))
                .ok_or("BPF_GUARD_HELPER_RISK missing")?,
        )?;

        let mut core = Self {
            events,
            state,
            helper_bitmap,
            helper_ids,
            trusted_loaders,
            trust_entries: 0,
            enforce: false,
            emitted,
            ring_drops,
            read_failures,
            program_loads,
            helper_risk,
            epoch: random_epoch(),
            enabled: false,
            lsm_attached: false,
            tp_attached: false,
            kprobe_attached: false,
            rejected: 0,
            last_ring_drops: 0,
        };
        core.attach_lsm(ebpf, btf, bpf_lsm_active);
        core.attach_tracepoint(ebpf);
        core.attach_helper_kprobe(ebpf);
        // Arm last: the eBPF programs ignore every event until the state word is
        // magic/ABI-valid and armed.
        core.set_armed(true)?;
        eprintln!(
            "GeDefense attach-time eBPF guard: enabled={} lsm={} tp={} kprobe={}",
            core.enabled, core.lsm_attached, core.tp_attached, core.kprobe_attached
        );
        Ok(core)
    }

    /// Random per-boot epoch rendered as 16 lowercase hex chars.
    pub(crate) fn epoch(&self) -> String {
        format!("{:016x}", self.epoch)
    }

    /// Reports whether this daemon's own `lsm/bpf_prog` guard hook attached.
    pub(crate) fn lsm_attached(&self) -> bool {
        self.lsm_attached
    }
}

impl BpfGuardCore {
    /// `BPF_GUARD_TRUST_CLEAR` removes every verified loader inode.
    pub(crate) fn trust_clear(&mut self) -> Result<String, BoxError> {
        let keys: Vec<[u8; 16]> = self
            .trusted_loaders
            .keys()
            .filter_map(Result::ok)
            .take(BPF_GUARD_TRUSTED_LOADERS_ENTRIES as usize)
            .collect();
        for key in keys {
            let _ = self.trusted_loaders.remove(&key);
        }
        self.trust_entries = 0;
        Ok("cleared".to_owned())
    }

    /// `BPF_GUARD_TRUST_SYNC <dev8:ino16,...>` adds up to
    /// [`BPF_GUARD_TRUST_MAX_SYNC_ENTRIES`] verified loader identities.
    pub(crate) fn trust_sync(&mut self, payload: &str) -> Result<String, BoxError> {
        let keys = parse_trust_pairs(payload, BPF_GUARD_TRUST_MAX_SYNC_ENTRIES)?;
        for key in keys {
            self.trusted_loaders
                .insert(&key, &BPF_GUARD_TRUSTED_LOADER, 0)?;
        }
        self.trust_entries = self
            .trusted_loaders
            .keys()
            .filter_map(Result::ok)
            .take(BPF_GUARD_TRUSTED_LOADERS_ENTRIES as usize)
            .count() as u64;
        Ok(format!("synced:{}", self.trust_entries))
    }

    /// `BPF_GUARD_ENFORCE_SET <0|1>` -> `observe` / `enforce`.
    pub(crate) fn enforce_set(&mut self, token: &str) -> Result<String, BoxError> {
        let enforce = match token {
            "0" => false,
            "1" => true,
            _ => return Err("BPF_GUARD_ENFORCE_SET accepts 0 or 1".into()),
        };
        self.enforce = enforce;
        let armed = self.enabled;
        self.set_armed(armed)?;
        Ok(if enforce { "enforce" } else { "observe" }.to_owned())
    }

    /// `BPF_GUARD_TRUST_STATUS` -> bounded `enforce=<0|1>:trusted=<n>:epoch=<hex>`.
    pub(crate) fn trust_status(&self) -> String {
        format!(
            "enforce={}:trusted={}:epoch={}",
            u8::from(self.enforce),
            self.trust_entries,
            self.epoch()
        )
    }
}

/// Strict `dev8:ino16` pair parser shared by the BPF trust commands.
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
