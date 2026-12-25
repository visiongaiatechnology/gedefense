//! The two Titan LSM hooks (child module of `titan_exec`):
//! `gedefense_titan_exec_bprm` on `bprm_check_security` and
//! `gedefense_titan_exec_mmap` on `mmap_file`. Entry/exit semantics and the
//! previous-LSM deferral are unchanged; they call the shared offset/read chain
//! (`super`), the inode-policy/UNTRUSTED decision engine (`allowlist`) and the
//! event/verdict completion (`events`).

use super::allowlist::{
    titan_ctime_mismatch, titan_decide, titan_policy, titan_untrusted, titan_untrusted_file,
};
use super::events::{titan_finish, titan_read_failure};
use super::{
    titan_arguments_match, titan_global, titan_offsets, titan_read_bprm, titan_read_containment,
    titan_read_file, titan_scope, TitanContainment, TitanUntrusted, PROT_EXEC,
    TITAN_EXEC_HOOK_BPRM, TITAN_LSM_BPRM_FILE_ARG, TITAN_LSM_BPRM_PREVIOUS_ARG,
    TITAN_LSM_MMAP_FILE_ARG, TITAN_LSM_MMAP_PREVIOUS_ARG, TITAN_LSM_MMAP_PROT_ARG,
};
use crate::maps::TITAN_EXEC_CTIME_REJECTS;
use crate::util::increment_counter;
use aya_ebpf::{macros::lsm, programs::LsmContext};
use gedefense_common::{
    TITAN_EXEC_HOOK_MMAP, TITAN_EXEC_MODE_OFF, TITAN_EXEC_MODE_STRICT, TITAN_EXEC_MODE_UNTRUSTED,
};

#[lsm(hook = "bprm_check_security")]
pub fn gedefense_titan_exec_bprm(ctx: LsmContext) -> i32 {
    try_titan_exec_bprm(ctx)
}

#[inline(always)]
fn try_titan_exec_bprm(ctx: LsmContext) -> i32 {
    // Defer to a previously attached LSM program exactly like the kernel chain.
    let previous: i32 = ctx.arg(TITAN_LSM_BPRM_PREVIOUS_ARG);
    if previous != 0 {
        return previous;
    }
    let global = match titan_global() {
        Some(global) => global,
        None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
    };
    // §4.2: a default-OFF gate returns before any structure read or event.
    if global.mode == TITAN_EXEC_MODE_OFF {
        return 0;
    }
    let offsets = match titan_offsets() {
        Some(offsets) => offsets,
        None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
    };
    if !titan_arguments_match(TITAN_EXEC_HOOK_BPRM) {
        return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0);
    }
    let scope = titan_scope(global.mode);
    if scope.mode == TITAN_EXEC_MODE_OFF {
        return 0;
    }
    let bprm: u64 = ctx.arg(TITAN_LSM_BPRM_FILE_ARG);
    if bprm == 0 {
        return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0);
    }
    let file = match titan_read_bprm(bprm, &offsets) {
        Some(file) => file,
        None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
    };
    // §4.2 STRICT does not use the containment facts; skip those two reads.
    let containment = if scope.mode == TITAN_EXEC_MODE_STRICT {
        TitanContainment {
            nlink: 1,
            fs_magic: 0,
        }
    } else {
        match titan_read_containment(&file, &offsets) {
            Some(containment) => containment,
            None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
        }
    };
    let policy = titan_policy(&file, &global);
    // §4.2 ABI 2: UNTRUSTED-mode path/owner/world-writable facts. Unavailable
    // facts are a READ_FAILURE (visible audit + counter), never a silent allow.
    let untrusted = if scope.mode == TITAN_EXEC_MODE_UNTRUSTED {
        match titan_untrusted(bprm, &file, &offsets) {
            Some(untrusted) => untrusted,
            None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
        }
    } else {
        TitanUntrusted::default()
    };
    let mut ctime_mismatch = false;
    if policy.require_ctime {
        match titan_ctime_mismatch(&file, &offsets, policy.ctime_ns) {
            Some(mismatch) => {
                ctime_mismatch = mismatch;
                if mismatch {
                    increment_counter(&TITAN_EXEC_CTIME_REJECTS);
                }
            }
            None => return titan_read_failure(TITAN_EXEC_HOOK_BPRM, 0),
        }
    }
    let reason = titan_decide(
        scope.mode,
        scope.jit_allow,
        TITAN_EXEC_HOOK_BPRM,
        0,
        false,
        containment,
        untrusted,
        &offsets,
        policy.allow && !ctime_mismatch,
        ctime_mismatch,
    );
    titan_finish(
        TITAN_EXEC_HOOK_BPRM,
        scope,
        reason,
        file.dev,
        file.inode_mode,
        file.ino,
        file.generation,
        0,
        ctime_mismatch,
    )
}

#[lsm(hook = "mmap_file")]
pub fn gedefense_titan_exec_mmap(ctx: LsmContext) -> i32 {
    try_titan_exec_mmap(ctx)
}

#[inline(always)]
fn try_titan_exec_mmap(ctx: LsmContext) -> i32 {
    // Defer to a previously attached LSM program exactly like the kernel chain.
    let previous: i32 = ctx.arg(TITAN_LSM_MMAP_PREVIOUS_ARG);
    if previous != 0 {
        return previous;
    }
    // §4.2 performance rule: the requested protection is a ctx scalar slot and
    // must be read before any map/kernel read; non-executable mappings (the vast
    // majority of library mappings) leave the hook immediately. The slot is
    // declared `unsigned long` in the hook proto, so it is read as the full
    // 8-byte argument and then truncated to the uapi `PROT_*` bit width — a
    // 4-byte context read of an 8-byte proto argument is not portable across
    // verifier versions.
    let prot_raw: u64 = ctx.arg(TITAN_LSM_MMAP_PROT_ARG);
    let prot = prot_raw as u32;
    if prot & PROT_EXEC == 0 {
        return 0;
    }
    let global = match titan_global() {
        Some(global) => global,
        None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
    };
    if global.mode == TITAN_EXEC_MODE_OFF {
        return 0;
    }
    let offsets = match titan_offsets() {
        Some(offsets) => offsets,
        None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
    };
    if !titan_arguments_match(TITAN_EXEC_HOOK_MMAP) {
        return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot);
    }
    let scope = titan_scope(global.mode);
    if scope.mode == TITAN_EXEC_MODE_OFF {
        return 0;
    }
    let file: u64 = ctx.arg(TITAN_LSM_MMAP_FILE_ARG);
    if file == 0 {
        // Anonymous executable mapping: no file/inode identity (§3.2 exception).
        let reason = titan_decide(
            scope.mode,
            scope.jit_allow,
            TITAN_EXEC_HOOK_MMAP,
            prot,
            true,
            TitanContainment {
                nlink: 1,
                fs_magic: 0,
            },
            TitanUntrusted::default(),
            &offsets,
            false,
            false,
        );
        return titan_finish(TITAN_EXEC_HOOK_MMAP, scope, reason, 0, 0, 0, 0, prot, false);
    }
    let file = match titan_read_file(file, &offsets) {
        Some(file) => file,
        None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
    };
    let containment = if scope.mode == TITAN_EXEC_MODE_STRICT {
        TitanContainment {
            nlink: 1,
            fs_magic: 0,
        }
    } else {
        match titan_read_containment(&file, &offsets) {
            Some(containment) => containment,
            None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
        }
    };
    let policy = titan_policy(&file, &global);
    let mut ctime_mismatch = false;
    if policy.require_ctime {
        match titan_ctime_mismatch(&file, &offsets, policy.ctime_ns) {
            Some(mismatch) => {
                ctime_mismatch = mismatch;
                if mismatch {
                    increment_counter(&TITAN_EXEC_CTIME_REJECTS);
                }
            }
            None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
        }
    }
    // UNTRUSTED path facts apply to executable mappings as well: an
    // `mmap(PROT_EXEC)` of a non-root-owned or drop-path file is the same
    // capability as executing it (FIND-011).
    let untrusted = match titan_untrusted_file(&file, &offsets) {
        Some(untrusted) => untrusted,
        None => return titan_read_failure(TITAN_EXEC_HOOK_MMAP, prot),
    };
    let reason = titan_decide(
        scope.mode,
        scope.jit_allow,
        TITAN_EXEC_HOOK_MMAP,
        prot,
        false,
        containment,
        untrusted,
        &offsets,
        policy.allow && !ctime_mismatch,
        ctime_mismatch,
    );
    titan_finish(
        TITAN_EXEC_HOOK_MMAP,
        scope,
        reason,
        file.dev,
        file.inode_mode,
        file.ino,
        file.generation,
        prot,
        ctime_mismatch,
    )
}
