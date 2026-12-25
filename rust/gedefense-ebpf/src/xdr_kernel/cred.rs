//! Kernel XDR credential/honey/symlink probes (child module of `xdr_kernel`):
//! pre-DAC `openat`/`openat2` probes and bounded low-and-slow credential pattern
//! recognition, `symlink`/`symlinkat` probes on sensitive paths and the cold-path
//! `getname_flags` kretprobe. Detection predicates and event emission are
//! unchanged from the monolithic module.

use super::ring::{emit_kernel_probe, PENDING_COLD_OPEN, PENDING_EXEC_ARGV};
use super::{
    COLD_EXEC_FILENAME, COLD_PATH_CRED_OPENAT, COLD_PATH_SYMLINK, EXEC_SLOT_FILENAME_END,
    PATH_PROBE_BYTES,
};
use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
        bpf_probe_read_user_str_bytes,
    },
    macros::{kretprobe, tracepoint},
    programs::{RetProbeContext, TracePointContext},
};
use gedefense_common::{
    KERNEL_PROBE_ACTION_AUDIT, KERNEL_PROBE_KIND_CRED_OPENAT, KERNEL_PROBE_KIND_LOW_SLOW_OPEN,
    KERNEL_PROBE_KIND_SYMLINK,
};

#[inline(always)]
fn eq_at(buf: &[u8], off: usize, lit: &[u8]) -> bool {
    if off > PATH_PROBE_BYTES || off + lit.len() > buf.len() {
        return false;
    }
    let mut i = 0usize;
    while i < lit.len() {
        let Some(&a) = buf.get(off + i) else {
            return false;
        };
        let Some(&b) = lit.get(i) else {
            return false;
        };
        if a != b {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
fn at_nul_or_end(buf: &[u8], off: usize) -> bool {
    matches!(buf.get(off), None | Some(&0))
}

/// Advance over one `/` or `./` separator without a loop so BPF verifier
/// sees strictly bounded offsets without state explosion (F-07).
#[inline(always)]
fn skip_one_sep(buf: &[u8], pos: usize) -> usize {
    if pos < buf.len() && matches!(buf.get(pos), Some(&b'/')) {
        return pos + 1;
    }
    if pos + 1 < buf.len()
        && matches!(buf.get(pos), Some(&b'.'))
        && matches!(buf.get(pos + 1), Some(&b'/'))
    {
        return pos + 2;
    }
    pos
}

#[inline(always)]
fn skip_two_seps(buf: &[u8], pos: usize) -> usize {
    let p = skip_one_sep(buf, pos);
    skip_one_sep(buf, p)
}

#[inline(always)]
fn is_cred_open_sensitive(path_bytes: &[u8]) -> bool {
    is_cred_open_sensitive_dfd(-100, path_bytes)
}

#[inline(always)]
fn is_cred_open_sensitive_dfd(dfd: i64, path_bytes: &[u8]) -> bool {
    let Some(&first) = path_bytes.first() else {
        return false;
    };
    if first == 0 {
        return false;
    }
    if first == b'/' {
        let p1 = skip_two_seps(path_bytes, 1);
        if !eq_at(path_bytes, p1, b"etc/") {
            return false;
        }
        let p2 = skip_two_seps(path_bytes, p1 + 4);
        if eq_at(path_bytes, p2, b"shadow") || eq_at(path_bytes, p2, b"gshadow") {
            return true;
        }
        if !eq_at(path_bytes, p2, b"vgt/") {
            return false;
        }
        let p3 = skip_two_seps(path_bytes, p2 + 4);
        if !eq_at(path_bytes, p3, b"gedefense/") {
            return false;
        }
        let p4 = skip_two_seps(path_bytes, p3 + 10);
        return eq_at(path_bytes, p4, b"secrets/");
    }
    // dirfd-relative opens (`openat(etc_fd, "shadow")` / `"./shadow"` / `"secrets/..."`)
    // carry non-AT_FDCWD (-100) descriptor and relative spelling; flag sensitive basenames
    // so dirfd openings cannot silently evade pre-DAC credential telemetry (F-07).
    if dfd == -100 {
        return false;
    }
    let rel = skip_two_seps(path_bytes, 0);
    (eq_at(path_bytes, rel, b"shadow") && at_nul_or_end(path_bytes, rel + 6))
        || (eq_at(path_bytes, rel, b"gshadow") && at_nul_or_end(path_bytes, rel + 7))
        || eq_at(path_bytes, rel, b"secrets/")
        || eq_at(path_bytes, rel, b"shadow-")
        || eq_at(path_bytes, rel, b"gshadow-")
}

#[tracepoint]
pub fn gedefense_openat_cred_probe(ctx: TracePointContext) -> u32 {
    let _ = try_openat_cred_probe(&ctx);
    0
}

#[tracepoint]
pub fn gedefense_openat2_cred_probe(ctx: TracePointContext) -> u32 {
    let _ = try_openat_cred_probe(&ctx);
    0
}

#[inline(always)]
fn try_openat_cred_probe(ctx: &TracePointContext) -> Option<()> {
    let dfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let filename_ptr: u64 = unsafe { ctx.read_at(24).ok()? };
    if filename_ptr == 0 {
        return None;
    }
    if crate::exec_inode::is_own_daemon_exec()
        || matches!(
            crate::exec_inode::current_exec_trust(),
            Some((_, flags)) if (flags & crate::exec_inode::EXEC_INODE_CRED_FLAG) != 0
        )
    {
        return None;
    }
    let mut path = [0u8; PATH_PROBE_BYTES];
    let path_bytes =
        match unsafe { bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut path) } {
            Ok(bytes) => bytes,
            Err(_) => {
                // Cold userspace `.rodata` string pages often fault inside `getname_flags`;
                // defer this single syscall to the kretprobe instead of guessing in user space.
                let tid = bpf_get_current_pid_tgid() as u32;
                if tid != 0 {
                    let _ = PENDING_COLD_OPEN.insert(&tid, &COLD_PATH_CRED_OPENAT, 0);
                }
                return None;
            }
        };
    if is_cred_open_sensitive_dfd(dfd, path_bytes) {
        emit_kernel_probe(
            KERNEL_PROBE_KIND_CRED_OPENAT,
            KERNEL_PROBE_ACTION_AUDIT,
            0,
            0,
            path_bytes,
        );
        return Some(());
    }
    let path_len = path_bytes.len();
    if let Some((code, label)) = low_slow_credential_pattern(&path, path_len) {
        // S21: observe repeated user-space credential/honey reads and arm the
        // bounded egress taint after the second open. The event itself is audit
        // only; the control plane correlates it and owns incident/response
        // semantics. This runs for files outside the fixed CRED_GUARD inodes.
        crate::low_slow::note_low_slow_open();
        emit_kernel_probe(
            KERNEL_PROBE_KIND_LOW_SLOW_OPEN,
            KERNEL_PROBE_ACTION_AUDIT,
            0,
            code,
            label,
        );
    }
    Some(())
}

/// Branchless ASCII lowercase comparison at a fixed offset.
/// `needle` must already be lowercase ASCII; letters compare case-insensitively
/// via `| 0x20`, non-letters compare verbatim. This avoids verifier state
/// explosion from nested sliding loops.
#[inline(always)]
fn eq_ci_at(buf: &[u8; PATH_PROBE_BYTES], start: usize, needle: &[u8]) -> bool {
    let mut index = 0usize;
    while index < needle.len() {
        let pos = start + index;
        if pos >= PATH_PROBE_BYTES {
            return false;
        }
        let b = buf[pos];
        let want = needle[index];
        if want >= b'a' && want <= b'z' {
            if (b | 0x20) != want {
                return false;
            }
        } else if b != want {
            return false;
        }
        index += 1;
    }
    true
}

/// Finds the start index of the basename (one past the last `/`) by scanning
/// backwards from `len` and breaking on the first `/`. Because the matching
/// branch exits the loop immediately, the eBPF verifier explores O(N) paths
/// instead of O(2^N).
#[inline(always)]
fn basename_offset(buf: &[u8; PATH_PROBE_BYTES], len: usize) -> usize {
    let mut i = if len > PATH_PROBE_BYTES {
        PATH_PROBE_BYTES
    } else {
        len
    };
    while i > 0 {
        i -= 1;
        if buf[i] == b'/' {
            return i + 1;
        }
    }
    0
}

/// Recognises the bounded S21 credential/honey filename families using an
/// O(N) backward basename scan + fixed-offset prefix checks so the eBPF
/// verifier stays well below its instruction/state ceiling.
#[inline(always)]
fn low_slow_credential_pattern(
    buf: &[u8; PATH_PROBE_BYTES],
    len: usize,
) -> Option<(u32, &'static [u8])> {
    let base = basename_offset(buf, len);
    if eq_ci_at(buf, base, b"aws_credentials") {
        return Some((1, b"aws_credentials"));
    }
    if base >= 5 && eq_ci_at(buf, base - 5, b".aws/") && eq_ci_at(buf, base, b"credentials") {
        return Some((1, b"aws_credentials"));
    }
    if eq_ci_at(buf, base, b"clipboard") {
        return Some((2, b"clipboard"));
    }
    if eq_ci_at(buf, base, b"input_") {
        return Some((3, b"input"));
    }
    if eq_ci_at(buf, base, b".env") {
        return Some((4, b".env"));
    }
    if eq_ci_at(buf, base, b"id_rsa") {
        return Some((5, b"id_rsa"));
    }
    if eq_ci_at(buf, base, b"id_ed25519") {
        return Some((6, b"id_ed25519"));
    }
    None
}

#[tracepoint]
pub fn gedefense_symlinkat_sensitive(ctx: TracePointContext) -> u32 {
    let _ = try_symlinkat_sensitive(&ctx);
    0
}

#[inline(always)]
fn is_sensitive_cred_path(path_bytes: &[u8]) -> bool {
    if !matches!(path_bytes.first(), Some(&b'/')) {
        return false;
    }
    let p1 = skip_two_seps(path_bytes, 1);
    if eq_at(path_bytes, p1, b"root/") {
        let p2 = skip_two_seps(path_bytes, p1 + 5);
        return eq_at(path_bytes, p2, b".ssh");
    }
    if !eq_at(path_bytes, p1, b"etc") {
        return false;
    }
    if at_nul_or_end(path_bytes, p1 + 3) {
        return true;
    }
    if !matches!(path_bytes.get(p1 + 3), Some(&b'/')) {
        return false;
    }
    let p2 = skip_two_seps(path_bytes, p1 + 4);
    if at_nul_or_end(path_bytes, p2) {
        return true;
    }
    if eq_at(path_bytes, p2, b"shadow")
        || eq_at(path_bytes, p2, b"gshadow")
        || eq_at(path_bytes, p2, b"passwd")
        || eq_at(path_bytes, p2, b"sudoers")
        || eq_at(path_bytes, p2, b"cron")
        || eq_at(path_bytes, p2, b"pam.d")
    {
        return true;
    }
    if eq_at(path_bytes, p2, b"vgt/") {
        let p3 = skip_two_seps(path_bytes, p2 + 4);
        return eq_at(path_bytes, p3, b"gedefense");
    }
    false
}

#[tracepoint]
pub fn gedefense_symlink_sensitive(ctx: TracePointContext) -> u32 {
    let _ = try_symlink_two_ptrs(&ctx, 16, 24);
    0
}

#[inline(always)]
fn try_symlinkat_sensitive(ctx: &TracePointContext) -> Option<()> {
    try_symlink_two_ptrs(ctx, 16, 32)
}

#[inline(always)]
fn try_symlink_two_ptrs(
    ctx: &TracePointContext,
    oldname_offset: usize,
    newname_offset: usize,
) -> Option<()> {
    let oldname_ptr: u64 = unsafe { ctx.read_at(oldname_offset).ok()? };
    let newname_ptr: u64 = unsafe { ctx.read_at(newname_offset).ok()? };
    let mut path = [0u8; PATH_PROBE_BYTES];
    if oldname_ptr != 0 {
        match unsafe { bpf_probe_read_user_str_bytes(oldname_ptr as *const u8, &mut path) } {
            Ok(old_bytes) => {
                if is_sensitive_cred_path(old_bytes) {
                    emit_kernel_probe(
                        KERNEL_PROBE_KIND_SYMLINK,
                        KERNEL_PROBE_ACTION_AUDIT,
                        0,
                        0,
                        old_bytes,
                    );
                    return Some(());
                }
            }
            Err(_) => {
                let tid = bpf_get_current_pid_tgid() as u32;
                if tid != 0 {
                    let _ = PENDING_COLD_OPEN.insert(&tid, &COLD_PATH_SYMLINK, 0);
                }
            }
        }
    }
    if newname_ptr != 0 {
        if let Ok(new_bytes) =
            unsafe { bpf_probe_read_user_str_bytes(newname_ptr as *const u8, &mut path) }
        {
            if is_sensitive_cred_path(new_bytes) {
                emit_kernel_probe(
                    KERNEL_PROBE_KIND_SYMLINK,
                    KERNEL_PROBE_ACTION_AUDIT,
                    0,
                    0,
                    new_bytes,
                );
                return Some(());
            }
        }
    }
    None
}

#[kretprobe]
pub fn gedefense_getname_flags_ret(ctx: RetProbeContext) -> u32 {
    let _ = try_getname_flags_ret(&ctx);
    0
}

#[inline(always)]
fn try_getname_flags_ret(ctx: &RetProbeContext) -> Option<()> {
    let tid = bpf_get_current_pid_tgid() as u32;
    if tid == 0 {
        return None;
    }
    let kind_tag = unsafe { PENDING_COLD_OPEN.get(&tid).copied() }?;
    let _ = PENDING_COLD_OPEN.remove(&tid);
    let filename_struct: u64 = ctx.ret();
    if filename_struct == 0 {
        return None;
    }
    // `struct filename` begins with `struct __filename_head { const char *name; ... }`.
    // `bpf_probe_read_kernel` safely faults and returns `Err` on `ERR_PTR(-errno)`.
    let name_ptr: u64 = unsafe { bpf_probe_read_kernel(filename_struct as *const u64).ok()? };
    if name_ptr == 0 {
        return None;
    }
    let mut path = [0u8; PATH_PROBE_BYTES];
    let path_bytes =
        unsafe { bpf_probe_read_kernel_str_bytes(name_ptr as *const u8, &mut path).ok()? };
    match kind_tag {
        COLD_PATH_CRED_OPENAT => {
            if crate::exec_inode::is_own_daemon_exec()
                || matches!(
                    crate::exec_inode::current_exec_trust(),
                    Some((_, flags)) if (flags & crate::exec_inode::EXEC_INODE_CRED_FLAG) != 0
                )
            {
                return None;
            }
            if is_cred_open_sensitive(path_bytes) {
                emit_kernel_probe(
                    KERNEL_PROBE_KIND_CRED_OPENAT,
                    KERNEL_PROBE_ACTION_AUDIT,
                    0,
                    0,
                    path_bytes,
                );
            } else {
                let path_len = path_bytes.len();
                if let Some((code, label)) = low_slow_credential_pattern(&path, path_len) {
                    crate::low_slow::note_low_slow_open();
                    emit_kernel_probe(
                        KERNEL_PROBE_KIND_LOW_SLOW_OPEN,
                        KERNEL_PROBE_ACTION_AUDIT,
                        0,
                        code,
                        label,
                    );
                } else {
                    return None;
                }
            }
        }
        COLD_PATH_SYMLINK => {
            if !is_sensitive_cred_path(path_bytes) {
                return None;
            }
            emit_kernel_probe(
                KERNEL_PROBE_KIND_SYMLINK,
                KERNEL_PROBE_ACTION_AUDIT,
                0,
                0,
                path_bytes,
            );
        }
        COLD_EXEC_FILENAME => {
            if let Some(pending_ptr) = PENDING_EXEC_ARGV.get_ptr_mut(&tid) {
                // SAFETY: map element pointer is valid within this eBPF hook execution.
                let pending = unsafe { &mut *pending_ptr };
                if pending.buf[0] == 0 {
                    let mut i = 0usize;
                    while i < EXEC_SLOT_FILENAME_END && i < path_bytes.len() {
                        let Some(&b) = path_bytes.get(i) else {
                            break;
                        };
                        pending.buf[i] = b;
                        i += 1;
                    }
                    if i < EXEC_SLOT_FILENAME_END {
                        pending.buf[i] = 0;
                    }
                }
            }
        }
        _ => {}
    }
    Some(())
}
