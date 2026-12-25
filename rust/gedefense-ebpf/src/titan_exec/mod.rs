//! Titan exec/library gate (eBPF half) - Welle 6 split of the former monolithic
//! `titan_exec.rs`.
//!
//! `#[lsm(hook = "bprm_check_security")] gedefense_titan_exec_bprm` and
//! `#[lsm(hook = "mmap_file")] gedefense_titan_exec_mmap` live in `hooks`.
//! This root keeps the §4.1 offset-table/read chain and shared types, while
//! `allowlist` holds the inode-policy/ctime/UNTRUSTED decision engine and
//! `events` the 88-byte ring record plus verdict counters. Program/map names,
//! section names, map ABI and decision semantics are unchanged.

use crate::maps::{TITAN_EXEC_MODE, TITAN_EXEC_OFFSETS, TITAN_EXEC_STATE};
use crate::util::MAX_CGROUP_ANCESTOR_LEVELS;
use aya_ebpf::helpers::{
    bpf_get_current_ancestor_cgroup_id, bpf_get_current_cgroup_id, bpf_probe_read_kernel,
};
use gedefense_common::{
    kernel_s_dev_to_stat_u32, TITAN_EXEC_HOOK_BPRM, TITAN_EXEC_MODE_UNTRUSTED,
    TITAN_EXEC_OFFSETS_ABI, TITAN_EXEC_OFFSETS_MAGIC, TITAN_EXEC_SCOPE_FLAG_JIT_ALLOW,
    TITAN_EXEC_STATE_ABI, TITAN_EXEC_STATE_MAGIC,
};

mod allowlist;
mod events;
mod hooks;

// ---------------------------------------------------------------------------
// Point 1 (Phase 1): Titan exec/library gate.
//
// Contract: docs/POINT1-TITAN-EXEC-GATE.md §4 (map ABI-2) and §4.2 (decision
// semantics). The map names, key/value byte layouts and max_entries below are
// looked up by name from rust/gedefense-core; do not rename or reshape them.
//
// The verifier forbids variable offsets on a BPF context, so the LSM ctx slots
// are fixed compile-time hook ABI values (`LSM_HOOK` definitions) and the
// core-provided §4.1 argument indices are used to *validate* that ABI before
// any decision. Kernel structures are read exclusively through
// `bpf_probe_read_kernel` with runtime offsets from `TITAN_EXEC_OFFSETS`: the
// pointer is treated as a scalar and the helper performs the bounded read.
// ---------------------------------------------------------------------------

/// Maximum number of per-cgroup exec-gate scopes (§4).
pub(crate) const MAX_TITAN_EXEC_SCOPES: u32 = 4_096;
/// Maximum number of inode-policy entries (§4).
pub(crate) const MAX_TITAN_EXEC_POLICIES: u32 = 65_536;
/// `TITAN_EXEC_OFFSETS` entry count (§4.1: 28 used, 28..47 reserved).
pub(crate) const TITAN_EXEC_OFFSETS_ENTRIES: u32 = 48;
/// `TITAN_EXEC_EVENTS` ring size: 1 MiB (§4).
pub(crate) const TITAN_EXEC_EVENT_RING_BYTES: u32 = 1 << 20;
/// `TITAN_EXEC_STATE` has exactly one word at index 0 (§4).
const TITAN_EXEC_STATE_INDEX: u32 = 0;
/// `TITAN_EXEC_STATE` bit layout (§4): epoch 0..31, mode 32..39, flags 40..47,
/// abi 48..55, magic 56..63.
const TITAN_EXEC_STATE_MODE_SHIFT: u64 = 32;
const TITAN_EXEC_STATE_FLAGS_SHIFT: u64 = 40;
const TITAN_EXEC_STATE_ABI_SHIFT: u64 = 48;
const TITAN_EXEC_STATE_MAGIC_SHIFT: u64 = 56;
const TITAN_EXEC_STATE_BYTE_MASK: u64 = 0xff;
/// STATE flag bit2 `ctime_check_enabled` (§4); part of the REQUIRE_CTIME
/// source agreed with the core (STATE bit2 AND policy value flag bit0).
const TITAN_EXEC_STATE_FLAG_CTIME_CHECK: u8 = 1 << 2;
/// `TITAN_EXEC_MODE` value layout agreed with the core (§4 is otherwise
/// ambiguous with `JIT_ALLOW = 1<<0`): mode bits 2..3, scope flag bit0.
const TITAN_EXEC_SCOPE_MODE_SHIFT: u8 = 2;
const TITAN_EXEC_SCOPE_MODE_MASK: u8 = 0x03;
/// `TITAN_EXEC_POLICY` value layout (§4): action u8, flags u8, reserved u16,
/// ctime_ns u64 LE at byte 4 (packed 1+1+2 = 4, then 8 bytes, then pad 4).
const TITAN_EXEC_POLICY_ACTION_ALLOW: u8 = 1;
const TITAN_EXEC_POLICY_FLAG_REQUIRE_CTIME: u8 = 1 << 0;
const TITAN_EXEC_POLICY_ACTION_OFFSET: usize = 0;
const TITAN_EXEC_POLICY_FLAGS_OFFSET: usize = 1;
const TITAN_EXEC_POLICY_CTIME_OFFSET: usize = 4;
/// uapi `PROT_*` bits relevant to the mmap gate.
const PROT_WRITE: u32 = 0x2;
const PROT_EXEC: u32 = 0x4;
/// Defensive upper bound for the core-provided structure sizes (§4.1 indexes
/// 25..27); a value above it can only come from a partial/stale offsets map.
const TITAN_EXEC_MAX_STRUCT_SIZE: u32 = 65_536;
/// UNTRUSTED mode (§4.2 ABI 2): first 15 path bytes are enough to recognise the
/// three drop-root prefixes (`/tmp/`, `/var/tmp/`, `/dev/shm/`); the read is a
/// bounded kernel string helper, never a pointer dereference.
const TITAN_UNTRUSTED_PATH_BYTES: usize = 16;
/// Bounded `dentry -> d_parent` ancestor walk of the UNTRUSTED mode. Four levels
/// cover the documented drop layouts (`/tmp/dir/file`, `/var/www/uploads/x`)
/// without an unbounded loop; deeper nesting is caught by the drop-root prefix
/// check and the non-root-owner rule.
const TITAN_UNTRUSTED_ANCESTOR_LEVELS: u8 = 4;
/// `S_IWOTH`: a world-writable executable or any world-writable directory among
/// the first four ancestors is exactly the shared drop-path pattern (/tmp,
/// /var/tmp, /dev/shm, a 0777 upload directory); the sticky bit is irrelevant
/// for the refusal because both variants are untrusted for execution.
const TITAN_S_IWOTH: u16 = 0o002;
const UNTRUSTED_ROOT_TMP: &[u8] = b"tmp/";
const UNTRUSTED_ROOT_VAR_TMP: &[u8] = b"var/tmp/";
const UNTRUSTED_ROOT_DEV_SHM: &[u8] = b"dev/shm/";

/// `TITAN_EXEC_OFFSETS` index enum (§4.1): the core resolves these from vmlinux
/// BTF and validates them; eBPF re-checks everything it dereferences.
const TITAN_OFF_MAGIC: u32 = 0;
const TITAN_OFF_ABI: u32 = 1;
const TITAN_OFF_BPRM_FILE: u32 = 2;
const TITAN_OFF_FILE_INODE: u32 = 3;
const TITAN_OFF_INODE_INO: u32 = 4;
const TITAN_OFF_INODE_SB: u32 = 5;
const TITAN_OFF_INODE_NLINK: u32 = 6;
const TITAN_OFF_INODE_MODE: u32 = 7;
const TITAN_OFF_INODE_GEN: u32 = 8;
const TITAN_OFF_SB_DEV: u32 = 9;
const TITAN_OFF_SB_MAGIC: u32 = 10;
const TITAN_OFF_INODE_CTIME_SEC: u32 = 11;
const TITAN_OFF_INODE_CTIME_NSEC: u32 = 12;
const TITAN_OFF_BPRM_NARGS: u32 = 13;
const TITAN_OFF_MMAP_NARGS: u32 = 14;
const TITAN_OFF_MMAP_FILE_ARG: u32 = 15;
const TITAN_OFF_MMAP_PROT_ARG: u32 = 16;
const TITAN_OFF_TMPFS_MAGIC: u32 = 18;
const TITAN_OFF_DEVTMPFS_MAGIC: u32 = 19;
const TITAN_OFF_PROC_MAGIC: u32 = 20;
const TITAN_OFF_SYSFS_MAGIC: u32 = 21;
const TITAN_OFF_BPRM_RETVAL_SLOT: u32 = 23;
const TITAN_OFF_MMAP_RETVAL_SLOT: u32 = 24;
const TITAN_OFF_INODE_SIZE: u32 = 25;
const TITAN_OFF_FILE_SIZE: u32 = 26;
const TITAN_OFF_BPRM_SIZE: u32 = 27;
/// Kernels 6.18/7.0 split `i_ctime` into `i_ctime_sec` (8 B) plus
/// `i_ctime_nsec` (4 B); older kernels keep the `timespec64` pair (8 B each).
/// The core reports the nsec half's width in this §4.1 entry (4 or 8).
const TITAN_OFF_INODE_CTIME_NSEC_WIDTH: u32 = 28;
/// §4.1 ABI 2 (6.2.0): UNTRUSTED-mode facts — `linux_binprm.filename`,
/// `inode.i_uid`, `file.f_path.dentry`, `dentry.d_parent`, `dentry.d_inode` and
/// the `struct dentry` size.
const TITAN_OFF_BPRM_FILENAME: u32 = 29;
const TITAN_OFF_INODE_I_UID: u32 = 30;
const TITAN_OFF_FILE_F_PATH_DENTRY: u32 = 31;
const TITAN_OFF_DENTRY_D_PARENT: u32 = 32;
const TITAN_OFF_DENTRY_D_INODE: u32 = 33;
const TITAN_OFF_DENTRY_SIZE: u32 = 34;
const TITAN_CTIME_NSEC_WIDTH_32: u32 = 4;
const TITAN_CTIME_NSEC_WIDTH_64: u32 = 8;
/// LSM ctx slots of the two hooks: compile-time kernel ABI, validated against
/// the core's §4.1 argument indices (BPRM_NARGS/MMAP_NARGS/…_ARG_IDX) first.
const TITAN_LSM_BPRM_FILE_ARG: usize = 0;
const TITAN_LSM_BPRM_PREVIOUS_ARG: usize = 1;
const TITAN_LSM_MMAP_FILE_ARG: usize = 0;
const TITAN_LSM_MMAP_PROT_ARG: usize = 2;
const TITAN_LSM_MMAP_PREVIOUS_ARG: usize = 4;
const TITAN_BPRM_NARGS: u32 = 1;
const TITAN_MMAP_NARGS: u32 = 4;
/// The previous-LSM return value is always the slot right after the hook args.
const _: () = assert!(TITAN_LSM_BPRM_PREVIOUS_ARG == TITAN_BPRM_NARGS as usize);
const _: () = assert!(TITAN_LSM_MMAP_PREVIOUS_ARG == TITAN_MMAP_NARGS as usize);

// ---------------------------------------------------------------------------
// Point 1 (Phase 1): Titan exec/library gate — §4.2 decision engine.
//
// Failure contract (§4.2): every offsets/read failure is fail-safe (allow 0),
// but never silent: TITAN_EXEC_READ_FAILURES increases and one AUDIT event with
// reason READ_FAILURE is emitted. The only deny value is -EPERM (same LSM
// semantics as the pre-existing socket_create cell gate).
// ---------------------------------------------------------------------------

/// Global gate state decoded from `TITAN_EXEC_STATE` (§4).
#[derive(Clone, Copy)]
struct TitanGlobal {
    mode: u8,
    flags: u8,
}

/// Per-cgroup gate scope resolved from `TITAN_EXEC_MODE` (§4/§4.2).
#[derive(Clone, Copy)]
struct TitanScope {
    mode: u8,
    jit_allow: bool,
    cgroup_id: u64,
    /// True when the mode came from a per-cgroup scope instead of the global word.
    matched: bool,
}

/// File/inode identity of the executable under evaluation. The `inode`/`sb`
/// pointers stay internal to the read chain (the event carries no pointers);
/// `dev`/`ino` are the §4 policy key.
#[derive(Clone, Copy)]
struct TitanFile {
    dev: u32,
    inode_mode: u32,
    ino: u64,
    generation: u32,
    inode: u64,
    sb: u64,
    /// `struct file *` itself: needed for `f_path.dentry` in UNTRUSTED mode.
    file_ptr: u64,
}

/// §4.2 ABI 2 UNTRUSTED-mode facts of one executable. All three are lifted by a
/// configured `TITAN_EXEC_POLICY` allow entry, exactly like the CONTAIN rules.
#[derive(Clone, Copy, Default)]
struct TitanUntrusted {
    /// `bprm->filename` starts with `/tmp/`, `/var/tmp/` or `/dev/shm/`.
    path_denied: bool,
    /// `inode.i_uid != 0` (the file itself is not root-owned).
    non_root_owner: bool,
    /// The file or one of its first four ancestor directories is world-writable.
    world_writable_path: bool,
}

/// CONTAIN rules need the link count and the super-block magic; STRICT does not.
#[derive(Clone, Copy)]
struct TitanContainment {
    nlink: u32,
    fs_magic: u32,
}

/// Decoded `TITAN_EXEC_POLICY` value (§4); only action == ALLOW counts.
#[derive(Clone, Copy)]
struct TitanPolicy {
    allow: bool,
    require_ctime: bool,
    ctime_ns: u64,
}

/// Runtime offset table re-read from `TITAN_EXEC_OFFSETS` (§4.1).
#[derive(Clone, Copy)]
pub(crate) struct TitanOffsets {
    pub(crate) bprm_file: u32,
    pub(crate) file_inode: u32,
    pub(crate) inode_ino: u32,
    pub(crate) inode_sb: u32,
    inode_nlink: u32,
    pub(crate) inode_mode: u32,
    inode_gen: u32,
    pub(crate) sb_dev: u32,
    sb_magic: u32,
    ctime_sec: u32,
    ctime_nsec: u32,
    /// Width of the nsec half in bytes (4 or 8, §4.1 index 28).
    ctime_nsec_width: u32,
    tmpfs_magic: u32,
    devtmpfs_magic: u32,
    proc_magic: u32,
    sysfs_magic: u32,
    /// §4.1 ABI 2 (UNTRUSTED mode) offsets.
    bprm_filename: u32,
    inode_uid: u32,
    pub(crate) file_f_path_dentry: u32,
    pub(crate) dentry_parent: u32,
    pub(crate) dentry_inode: u32,
    dentry_size: u32,
}

/// Reads one `TITAN_EXEC_OFFSETS` entry; an absent array slot is a read failure.
#[inline(always)]
fn titan_offset(index: u32) -> Option<u32> {
    TITAN_EXEC_OFFSETS.get(index).copied()
}

/// Reads and validates the §4.1 offset table. Returns `None` for every
/// partial/stale/inconsistent table, so callers fail open with a READ_FAILURE
/// event instead of reading a kernel structure at a guessed offset.
#[inline(always)]
pub(crate) fn titan_offsets() -> Option<TitanOffsets> {
    if titan_offset(TITAN_OFF_MAGIC)? != TITAN_EXEC_OFFSETS_MAGIC {
        return None;
    }
    if titan_offset(TITAN_OFF_ABI)? != TITAN_EXEC_OFFSETS_ABI {
        return None;
    }
    let bprm_size = titan_offset(TITAN_OFF_BPRM_SIZE)?;
    let file_size = titan_offset(TITAN_OFF_FILE_SIZE)?;
    let inode_size = titan_offset(TITAN_OFF_INODE_SIZE)?;
    // §4.1 index 28: only the two documented nsec widths are valid. A missing or
    // unknown width would make the ctime comparison read a neighbouring field.
    let ctime_nsec_width = titan_offset(TITAN_OFF_INODE_CTIME_NSEC_WIDTH)?;
    if ctime_nsec_width != TITAN_CTIME_NSEC_WIDTH_32
        && ctime_nsec_width != TITAN_CTIME_NSEC_WIDTH_64
    {
        return None;
    }
    let offsets = TitanOffsets {
        bprm_file: titan_offset(TITAN_OFF_BPRM_FILE)?,
        file_inode: titan_offset(TITAN_OFF_FILE_INODE)?,
        inode_ino: titan_offset(TITAN_OFF_INODE_INO)?,
        inode_sb: titan_offset(TITAN_OFF_INODE_SB)?,
        inode_nlink: titan_offset(TITAN_OFF_INODE_NLINK)?,
        inode_mode: titan_offset(TITAN_OFF_INODE_MODE)?,
        inode_gen: titan_offset(TITAN_OFF_INODE_GEN)?,
        sb_dev: titan_offset(TITAN_OFF_SB_DEV)?,
        sb_magic: titan_offset(TITAN_OFF_SB_MAGIC)?,
        ctime_sec: titan_offset(TITAN_OFF_INODE_CTIME_SEC)?,
        ctime_nsec: titan_offset(TITAN_OFF_INODE_CTIME_NSEC)?,
        ctime_nsec_width,
        tmpfs_magic: titan_offset(TITAN_OFF_TMPFS_MAGIC)?,
        devtmpfs_magic: titan_offset(TITAN_OFF_DEVTMPFS_MAGIC)?,
        proc_magic: titan_offset(TITAN_OFF_PROC_MAGIC)?,
        sysfs_magic: titan_offset(TITAN_OFF_SYSFS_MAGIC)?,
        bprm_filename: titan_offset(TITAN_OFF_BPRM_FILENAME)?,
        inode_uid: titan_offset(TITAN_OFF_INODE_I_UID)?,
        file_f_path_dentry: titan_offset(TITAN_OFF_FILE_F_PATH_DENTRY)?,
        dentry_parent: titan_offset(TITAN_OFF_DENTRY_D_PARENT)?,
        dentry_inode: titan_offset(TITAN_OFF_DENTRY_D_INODE)?,
        dentry_size: titan_offset(TITAN_OFF_DENTRY_SIZE)?,
    };
    // Every runtime offset must place the complete field inside the structure
    // size the core resolved from BTF; a zero/garbage size is invalid as well.
    if bprm_size > TITAN_EXEC_MAX_STRUCT_SIZE
        || file_size > TITAN_EXEC_MAX_STRUCT_SIZE
        || inode_size > TITAN_EXEC_MAX_STRUCT_SIZE
        || !titan_field_fits(offsets.bprm_file, 8, bprm_size)
        || !titan_field_fits(offsets.file_inode, 8, file_size)
        || !titan_field_fits(offsets.inode_ino, 8, inode_size)
        || !titan_field_fits(offsets.inode_sb, 8, inode_size)
        || !titan_field_fits(offsets.inode_nlink, 4, inode_size)
        || !titan_field_fits(offsets.inode_mode, 2, inode_size)
        || !titan_field_fits(offsets.inode_gen, 4, inode_size)
        || !titan_field_fits(offsets.ctime_sec, 8, inode_size)
        || !titan_field_fits(
            offsets.ctime_nsec,
            u64::from(offsets.ctime_nsec_width),
            inode_size,
        )
        // §4.1 ABI 2 (UNTRUSTED mode): the six new entries must fit the real
        // structure sizes and the dentry size must be a plausible struct.
        || !titan_field_fits(offsets.bprm_filename, 8, bprm_size)
        || !titan_field_fits(offsets.inode_uid, 4, inode_size)
        || !titan_field_fits(offsets.file_f_path_dentry, 8, file_size)
        || offsets.dentry_size == 0
        || offsets.dentry_size > TITAN_EXEC_MAX_STRUCT_SIZE
        || !titan_field_fits(offsets.dentry_parent, 8, offsets.dentry_size)
        || !titan_field_fits(offsets.dentry_inode, 8, offsets.dentry_size)
        // §4.1 has no super_block size entry; bound the two fields defensively.
        || offsets.sb_dev > TITAN_EXEC_MAX_STRUCT_SIZE
        || offsets.sb_magic > TITAN_EXEC_MAX_STRUCT_SIZE
    {
        return None;
    }
    Some(offsets)
}

#[inline(always)]
fn titan_field_fits(offset: u32, width: u64, size: u32) -> bool {
    u64::from(offset).saturating_add(width) <= u64::from(size)
}

/// The kernel-side LSM ctx ABI is compile-time (the verifier has to know each
/// slot); the core's §4.1 argument indices are the mandate to run. If they do
/// not describe exactly this ABI, the gate fails open instead of enforcing a
/// decision made from the wrong slot.
#[inline(always)]
fn titan_arguments_match(hook: u8) -> bool {
    if hook == TITAN_EXEC_HOOK_BPRM {
        titan_offset(TITAN_OFF_BPRM_NARGS) == Some(TITAN_BPRM_NARGS)
            && titan_offset(TITAN_OFF_BPRM_RETVAL_SLOT) == Some(TITAN_LSM_BPRM_PREVIOUS_ARG as u32)
    } else {
        titan_offset(TITAN_OFF_MMAP_NARGS) == Some(TITAN_MMAP_NARGS)
            && titan_offset(TITAN_OFF_MMAP_FILE_ARG) == Some(TITAN_LSM_MMAP_FILE_ARG as u32)
            && titan_offset(TITAN_OFF_MMAP_PROT_ARG) == Some(TITAN_LSM_MMAP_PROT_ARG as u32)
            && titan_offset(TITAN_OFF_MMAP_RETVAL_SLOT) == Some(TITAN_LSM_MMAP_PREVIOUS_ARG as u32)
    }
}

/// Decodes `TITAN_EXEC_STATE`; `None` for an absent/uninitialised word and for
/// a magic/ABI mismatch or an out-of-range mode (§4: fail-safe, counter).
#[inline(always)]
fn titan_global() -> Option<TitanGlobal> {
    let word = *TITAN_EXEC_STATE.get(TITAN_EXEC_STATE_INDEX)?;
    let magic = ((word >> TITAN_EXEC_STATE_MAGIC_SHIFT) & TITAN_EXEC_STATE_BYTE_MASK) as u8;
    let abi = ((word >> TITAN_EXEC_STATE_ABI_SHIFT) & TITAN_EXEC_STATE_BYTE_MASK) as u8;
    let mode = ((word >> TITAN_EXEC_STATE_MODE_SHIFT) & TITAN_EXEC_STATE_BYTE_MASK) as u8;
    let flags = ((word >> TITAN_EXEC_STATE_FLAGS_SHIFT) & TITAN_EXEC_STATE_BYTE_MASK) as u8;
    if magic != TITAN_EXEC_STATE_MAGIC
        || abi != TITAN_EXEC_STATE_ABI
        || mode > TITAN_EXEC_MODE_UNTRUSTED
    {
        return None;
    }
    Some(TitanGlobal { mode, flags })
}

/// Resolves the effective mode/flags: first ancestor scope hit wins (cell-root
/// scope, children inherit §4.2), otherwise the global mode. The walk reuses
/// the bounded Level 0..63 pattern of the pre-existing socket_create hook.
#[inline(always)]
fn titan_scope(global_mode: u8) -> TitanScope {
    let mut level: i32 = 0;
    while level < MAX_CGROUP_ANCESTOR_LEVELS {
        let cgroup_id = unsafe { bpf_get_current_ancestor_cgroup_id(level) };
        if cgroup_id == 0 {
            break;
        }
        if let Some(raw) = unsafe { TITAN_EXEC_MODE.get(&cgroup_id) } {
            return TitanScope {
                mode: (*raw >> TITAN_EXEC_SCOPE_MODE_SHIFT) & TITAN_EXEC_SCOPE_MODE_MASK,
                jit_allow: (*raw & TITAN_EXEC_SCOPE_FLAG_JIT_ALLOW) != 0,
                cgroup_id,
                matched: true,
            };
        }
        level += 1;
    }
    TitanScope {
        mode: global_mode,
        jit_allow: false,
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        matched: false,
    }
}

/// Reads a kernel structure field through `bpf_probe_read_kernel`. The kernel
/// pointer is deliberately kept as a scalar (`u64`) and only the helper turns
/// the computed address into a real kernel access — that is the verifier-safe
/// pattern for runtime offsets (§4.1).
#[inline(always)]
pub(crate) fn titan_probe<T>(base: u64, offset: u32) -> Option<T> {
    let address = base.wrapping_add(u64::from(offset)) as *const T;
    unsafe { bpf_probe_read_kernel(address).ok() }
}

/// `linux_binprm -> file -> inode` identity chain for `bprm_check_security`.
#[inline(always)]
fn titan_read_bprm(bprm: u64, offsets: &TitanOffsets) -> Option<TitanFile> {
    let file = titan_probe::<u64>(bprm, offsets.bprm_file)?;
    if file == 0 {
        return None;
    }
    titan_read_file(file, offsets)
}

/// `struct file -> f_inode -> struct inode -> i_sb` identity chain.
#[inline(always)]
fn titan_read_file(file: u64, offsets: &TitanOffsets) -> Option<TitanFile> {
    let inode = titan_probe::<u64>(file, offsets.file_inode)?;
    if inode == 0 {
        return None;
    }
    let sb = titan_probe::<u64>(inode, offsets.inode_sb)?;
    if sb == 0 {
        return None;
    }
    let ino = titan_probe::<u64>(inode, offsets.inode_ino)?;
    let inode_mode = titan_probe::<u16>(inode, offsets.inode_mode)? as u32;
    let generation = titan_probe::<u32>(inode, offsets.inode_gen)?;
    let dev = kernel_s_dev_to_stat_u32(titan_probe::<u32>(sb, offsets.sb_dev)?);
    Some(TitanFile {
        dev,
        inode_mode,
        ino,
        generation,
        inode,
        sb,
        file_ptr: file,
    })
}

#[inline(always)]
fn titan_read_containment(file: &TitanFile, offsets: &TitanOffsets) -> Option<TitanContainment> {
    Some(TitanContainment {
        nlink: titan_probe::<u32>(file.inode, offsets.inode_nlink)?,
        fs_magic: titan_probe::<u32>(file.sb, offsets.sb_magic)?,
    })
}
