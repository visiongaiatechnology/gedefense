//! Inode allowlist, ctime and UNTRUSTED-path decision engine of the Titan
//! exec/library gate (child module of `titan_exec`). The helpers are
//! `#[inline(always)]` exactly as in the monolithic module and fail safe on any
//! read failure; the §4.2 decision order is unchanged.

use super::{
    titan_probe, TitanContainment, TitanFile, TitanGlobal, TitanOffsets, TitanPolicy,
    TitanUntrusted, PROT_EXEC, PROT_WRITE, TITAN_CTIME_NSEC_WIDTH_32,
    TITAN_EXEC_POLICY_ACTION_ALLOW, TITAN_EXEC_POLICY_ACTION_OFFSET,
    TITAN_EXEC_POLICY_CTIME_OFFSET, TITAN_EXEC_POLICY_FLAGS_OFFSET,
    TITAN_EXEC_POLICY_FLAG_REQUIRE_CTIME, TITAN_EXEC_STATE_FLAG_CTIME_CHECK, TITAN_S_IWOTH,
    TITAN_UNTRUSTED_ANCESTOR_LEVELS, TITAN_UNTRUSTED_PATH_BYTES, UNTRUSTED_ROOT_DEV_SHM,
    UNTRUSTED_ROOT_TMP, UNTRUSTED_ROOT_VAR_TMP,
};
use crate::maps::TITAN_EXEC_POLICY;
use crate::util::NS_PER_SECOND;
use aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes;
use gedefense_common::{
    strip_ctime_queried_flag, TITAN_EXEC_HOOK_MMAP, TITAN_EXEC_MODE_STRICT,
    TITAN_EXEC_MODE_UNTRUSTED, TITAN_EXEC_REASON_ANON_NO_JIT, TITAN_EXEC_REASON_CTIME_MISMATCH,
    TITAN_EXEC_REASON_FS_HARD, TITAN_EXEC_REASON_MEMFD, TITAN_EXEC_REASON_NON_ROOT_OWNER,
    TITAN_EXEC_REASON_NOT_ALLOWLISTED, TITAN_EXEC_REASON_TMPFS, TITAN_EXEC_REASON_UNLINKED,
    TITAN_EXEC_REASON_UNTRUSTED_PATH, TITAN_EXEC_REASON_WORLD_WRITABLE_PATH, TITAN_EXEC_REASON_WX,
};

/// Policy key = `s_dev u32 LE | i_ino u64 LE | pad[4]` (§4). A zero identity can
/// never match a policy entry because the core rejects zero dev/ino on write.
#[inline(always)]
pub(super) fn titan_policy(file: &TitanFile, global: &TitanGlobal) -> TitanPolicy {
    let mut policy = TitanPolicy {
        allow: false,
        require_ctime: false,
        ctime_ns: 0,
    };
    if file.dev == 0 || file.ino == 0 {
        return policy;
    }
    let mut key = [0u8; 16];
    key[0..4].copy_from_slice(&file.dev.to_le_bytes());
    key[4..12].copy_from_slice(&file.ino.to_le_bytes());
    if let Some(value) = unsafe { TITAN_EXEC_POLICY.get(&key) } {
        if value[TITAN_EXEC_POLICY_ACTION_OFFSET] == TITAN_EXEC_POLICY_ACTION_ALLOW {
            policy.allow = true;
            policy.require_ctime =
                (value[TITAN_EXEC_POLICY_FLAGS_OFFSET] & TITAN_EXEC_POLICY_FLAG_REQUIRE_CTIME) != 0
                    && (global.flags & TITAN_EXEC_STATE_FLAG_CTIME_CHECK) != 0;
            let ctime = &value[TITAN_EXEC_POLICY_CTIME_OFFSET..TITAN_EXEC_POLICY_CTIME_OFFSET + 8];
            policy.ctime_ns = u64::from_le_bytes([
                ctime[0], ctime[1], ctime[2], ctime[3], ctime[4], ctime[5], ctime[6], ctime[7],
            ]);
        }
    }
    policy
}

/// `i_ctime` (sec, nsec) as nanoseconds since the Unix epoch. The nsec half is
/// read with the core-provided width (4 B on the 6.18/7.0 split-inode layout,
/// 8 B for the historical `timespec64` pair) and zero-extended; the sum is
/// saturated so a corrupt timestamp can never wrap into a "match". `None` is a
/// read failure, not a mismatch: callers fail open with READ_FAILURES (§4.2).
#[inline(always)]
pub(super) fn titan_ctime_mismatch(
    file: &TitanFile,
    offsets: &TitanOffsets,
    expected_ns: u64,
) -> Option<bool> {
    let sec: u64 = titan_probe(file.inode, offsets.ctime_sec)?;
    let nsec: u64 = if offsets.ctime_nsec_width == TITAN_CTIME_NSEC_WIDTH_32 {
        u64::from(strip_ctime_queried_flag(titan_probe::<u32>(
            file.inode,
            offsets.ctime_nsec,
        )?))
    } else {
        titan_probe::<u64>(file.inode, offsets.ctime_nsec)?
    };
    // `tv_nsec` is always in [0, 1e9); anything else is a corrupt read.
    if nsec >= NS_PER_SECOND {
        return None;
    }
    // Saturation without `u64::saturating_mul`: Rust's u64 saturating multiply
    // is lowered to the 128-bit `__multi3` builtin on the BPF target (unsupported
    // by bpf-linker). The division guard folds to a compile-time constant, so the
    // multiply below cannot overflow and `saturating_add` keeps the contract.
    let seconds_ns = if sec > u64::MAX / NS_PER_SECOND {
        u64::MAX
    } else {
        sec * NS_PER_SECOND
    };
    let actual_ns = seconds_ns.saturating_add(nsec);
    Some(actual_ns != expected_ns)
}

/// §4.2 ABI 2: normalizes the untrusted path check. `prctl`/relative/`//`-prefixed
/// exec paths must not evade the drop-root prefixes; every non-absolute filename
/// is treated as untrusted because the kernel resolves it against the (mutable)
/// working directory.
#[inline(always)]
fn titan_path_denied(path: &[u8]) -> bool {
    let mut index = 0usize;
    while index < path.len() && path[index] == b'/' {
        index += 1;
    }
    if index == 0 {
        return true;
    }
    let rest = &path[index..];
    rest.starts_with(UNTRUSTED_ROOT_TMP)
        || rest.starts_with(UNTRUSTED_ROOT_VAR_TMP)
        || rest.starts_with(UNTRUSTED_ROOT_DEV_SHM)
}

/// §4.2 ABI 2: file-side UNTRUSTED facts (owner + world-writable file and the
/// four ancestor directories). The walk starts at the containing directory
/// (`file.f_path.dentry.d_parent`), not at the file's own dentry, so all four
/// levels describe ancestors (FIND-011 off-by-one fix).
#[inline(always)]
pub(super) fn titan_untrusted_file(
    file: &TitanFile,
    offsets: &TitanOffsets,
) -> Option<TitanUntrusted> {
    let mut facts = TitanUntrusted::default();
    let owner: u32 = titan_probe(file.inode, offsets.inode_uid)?;
    facts.non_root_owner = owner != 0;
    if file.inode_mode as u16 & TITAN_S_IWOTH != 0 {
        facts.world_writable_path = true;
    }
    let mut dentry: u64 = titan_probe(file.file_ptr, offsets.file_f_path_dentry)?;
    dentry = titan_probe(dentry, offsets.dentry_parent)?;
    let mut level = 0u8;
    while level < TITAN_UNTRUSTED_ANCESTOR_LEVELS && !facts.world_writable_path {
        if dentry == 0 {
            break;
        }
        let inode: u64 = titan_probe(dentry, offsets.dentry_inode)?;
        if inode != 0 {
            let mode: u16 = titan_probe(inode, offsets.inode_mode)?;
            if mode & TITAN_S_IWOTH != 0 {
                facts.world_writable_path = true;
            }
        }
        dentry = titan_probe(dentry, offsets.dentry_parent)?;
        level += 1;
    }
    Some(facts)
}

/// §4.2 ABI 2: lifts the three UNTRUSTED-mode facts with bounded reads only.
/// `None` is a read failure and keeps the §4.2 fail-safe contract (allow + a
/// READ_FAILURE audit event that the control plane counts and alarms on).
#[inline(always)]
pub(super) fn titan_untrusted(
    bprm: u64,
    file: &TitanFile,
    offsets: &TitanOffsets,
) -> Option<TitanUntrusted> {
    let mut facts = titan_untrusted_file(file, offsets)?;
    let filename: u64 = titan_probe(bprm, offsets.bprm_filename)?;
    if filename == 0 {
        return None;
    }
    let mut path = [0u8; TITAN_UNTRUSTED_PATH_BYTES];
    let path = unsafe { bpf_probe_read_kernel_str_bytes(filename as *const u8, &mut path).ok()? };
    facts.path_denied = titan_path_denied(path);
    Some(facts)
}

/// §4.2 verdict: `Some(reason)` means the gate acts on this ground (audit in
/// OBSERVE, deny in CONTAIN/STRICT); `None` means allow silently. Modes OFF and
/// scope-OFF never reach this function. UNTRUSTED (mode 4, ABI 2) applies the
/// three drop-root/owner gates on top of the CONTAIN containment rules; the
/// configured inode allowlist lifts them exactly like the CONTAIN rules.
#[inline(always)]
pub(super) fn titan_decide(
    mode: u8,
    jit_allow: bool,
    hook: u8,
    prot: u32,
    anon: bool,
    containment: TitanContainment,
    untrusted: TitanUntrusted,
    offsets: &TitanOffsets,
    policy_allow: bool,
    ctime_mismatch: bool,
) -> Option<u8> {
    // Anonymous executable mappings carry no file/inode identity. They are only
    // permitted through a per-cgroup JIT_ALLOW scope (§4.2); a W|X rule is not
    // applied here because §3.2 cannot represent an identity-less WX record.
    if anon {
        return if jit_allow {
            None
        } else {
            Some(TITAN_EXEC_REASON_ANON_NO_JIT)
        };
    }
    // §4.2 CONTAIN/STRICT: W|X file mappings are always a ground; an inode
    // policy ALLOW never lifts a W^X violation.
    if hook == TITAN_EXEC_HOOK_MMAP && prot & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC) {
        return Some(TITAN_EXEC_REASON_WX);
    }
    if ctime_mismatch {
        return Some(TITAN_EXEC_REASON_CTIME_MISMATCH);
    }
    if mode == TITAN_EXEC_MODE_STRICT {
        return if policy_allow {
            None
        } else {
            Some(TITAN_EXEC_REASON_NOT_ALLOWLISTED)
        };
    }
    // §4.2 UNTRUSTED (ABI 2): the CONTAIN rules plus the drop-path gates. A
    // configured TITAN_EXEC_POLICY allow entry lifts all three, so legitimate
    // operator-approved binaries keep working. This runs before the shared
    // containment block below so the event names the most specific ground.
    if mode == TITAN_EXEC_MODE_UNTRUSTED && !policy_allow {
        if untrusted.path_denied {
            return Some(TITAN_EXEC_REASON_UNTRUSTED_PATH);
        }
        if untrusted.non_root_owner {
            return Some(TITAN_EXEC_REASON_NON_ROOT_OWNER);
        }
        if untrusted.world_writable_path {
            return Some(TITAN_EXEC_REASON_WORLD_WRITABLE_PATH);
        }
    }
    // OBSERVE and CONTAIN share the containment rules. An inode-policy ALLOW
    // only lifts the file-system/unlinked-inode rules (§4.2 documented exception).
    if policy_allow {
        return None;
    }
    if containment.nlink == 0 {
        return Some(if containment.fs_magic == offsets.tmpfs_magic {
            TITAN_EXEC_REASON_MEMFD
        } else {
            TITAN_EXEC_REASON_UNLINKED
        });
    }
    if containment.fs_magic == offsets.tmpfs_magic {
        return Some(TITAN_EXEC_REASON_TMPFS);
    }
    if containment.fs_magic == offsets.devtmpfs_magic
        || containment.fs_magic == offsets.proc_magic
        || containment.fs_magic == offsets.sysfs_magic
    {
        return Some(TITAN_EXEC_REASON_FS_HARD);
    }
    None
}
