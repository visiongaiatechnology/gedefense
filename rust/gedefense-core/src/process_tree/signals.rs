//! M2.3 bounded signaling: the hard protection allowlist, pidfd identity
//! verification and the tree/descendant `SIGSTOP`/`SIGKILL` operations.

use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{process_control::valid_rule_token, BoxError};

use super::tree::{
    collect_descendants_live, collect_tree_live, is_verified_trusted_entry, proc_start_ticks,
    read_process_table, ProcEntry,
};

fn resolve_exe(pid: i32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Canonical path prefixes of kernel/system executables the hard protection
/// allowlist may shield. The comm name is process-controlled
/// (`prctl(PR_SET_NAME)`), so it is never a protection key on its own.
const PROTECTED_EXE_PREFIXES: &[&str] =
    &["/usr/lib/systemd/", "/lib/systemd/", "/opt/vgt/gedefense/"];
const PROTECTED_EXE_PATHS: &[&str] = &[
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/bin/udevadm",
    "/usr/sbin/udevadm",
];

/// Pure path shape of a protectable system executable. Used by tests and by
/// [`verified_root_owned_executable`] after canonicalisation.
fn protected_exe_shape(exe: &Path) -> bool {
    let text = exe.to_string_lossy();
    PROTECTED_EXE_PREFIXES
        .iter()
        .any(|prefix| text.starts_with(prefix))
        || PROTECTED_EXE_PATHS.iter().any(|path| text == *path)
}

/// A process is protected only when its `/proc/<pid>/exe` link resolves to a
/// regular, root-owned executable without group/world write permissions and
/// its canonical path is a system executable path. The spoofable `comm` name
/// is deliberately not an input.
fn verified_root_owned_executable(exe: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = fs::metadata(exe) else {
        return false;
    };
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return false;
    }
    let Ok(canonical) = fs::canonicalize(exe) else {
        return false;
    };
    protected_exe_shape(&canonical)
}

/// Pure hard protection predicate: PID 1..4, own core, kernel threads handled by
/// [`protected_proc_entry`], and verified root-owned system executables. The
/// unprivileged `comm` field is never sufficient because it is forgeable with
/// `prctl(PR_SET_NAME)`.
fn protected_comm_or_exe(pid: i32, _comm: &str, exe: Option<&Path>, own_pid: i32) -> bool {
    if pid <= 4 || pid == own_pid {
        return true;
    }
    let Some(exe) = exe else {
        return false;
    };
    verified_root_owned_executable(exe)
}

/// Pure hard protection predicate for a live `/proc/<pid>` entry: PID 1..4,
/// kernel threads (`ppid == 2`), own core, systemd*/sshd/gedefense tasks, and
/// every process running one of the protected system executables. Unreadable
/// `/proc/<pid>/exe` on a non-kernel userspace process (`ppid != 2`, expected
/// for `uid != 0` when `CAP_SYS_PTRACE` is absent) does not shield malware.
pub(crate) fn protected_proc_entry(entry: &ProcEntry, exe: Option<&Path>, own_pid: i32) -> bool {
    entry.ppid == 2 || protected_comm_or_exe(entry.pid, &entry.comm, exe, own_pid)
}

#[cfg(test)]
pub(crate) fn protected_target(pid: i32, _comm: &str, exe: Option<&Path>, own_pid: i32) -> bool {
    if pid <= 4 || pid == own_pid {
        return true;
    }
    let Some(exe) = exe else {
        return false;
    };
    protected_exe_shape(exe)
}

/// Pure check over a `/proc` snapshot: true when any member of `pgid` satisfies
/// [`protected_proc_entry`]. Keeps rapid kernel-side bursts in system daemons
/// (such as `systemd-udevd`) from ever receiving a `SIGSTOP`.
pub(crate) fn group_has_protected_target<F>(
    pgid: i32,
    table: &[ProcEntry],
    own_pid: i32,
    mut exe_lookup: F,
) -> bool
where
    F: FnMut(i32) -> Option<PathBuf>,
{
    if pgid <= 1 {
        return true;
    }
    table.iter().any(|entry| {
        entry.pgrp == pgid && protected_proc_entry(entry, exe_lookup(entry.pid).as_deref(), own_pid)
    })
}

/// Freeze scope chosen for a kernel ransomware event (FIND-003).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RansomFreezeScope {
    Exempt,
    Group,
    DescendantsOnly,
}

/// Pure mixed-PGID freeze classifier (FIND-003): a single trusted or protected
/// sibling in `pgid` must NEVER exempt an untrusted triggering `tgid` or an
/// untrusted member. Mixed PGIDs isolate `tgid` and its PPID descendants so
/// innocent siblings keep running while the rogue subtree is frozen.
pub(crate) fn classify_ransom_freeze_scope<FT, FP>(
    tgid: i32,
    pgid: i32,
    table: &[ProcEntry],
    pooled_worker: bool,
    mut is_trusted: FT,
    mut is_protected: FP,
) -> RansomFreezeScope
where
    FT: FnMut(&ProcEntry) -> bool,
    FP: FnMut(&ProcEntry) -> bool,
{
    if pgid <= 1 {
        return RansomFreezeScope::Exempt;
    }
    let trigger = table
        .iter()
        .find(|entry| entry.pid == tgid && entry.pgrp == pgid);
    if let Some(entry) = trigger {
        if is_protected(entry) {
            return RansomFreezeScope::Exempt;
        }
        if is_trusted(entry)
            && table
                .iter()
                .filter(|member| member.pgrp == pgid)
                .all(|member| is_trusted(member) || is_protected(member))
        {
            return RansomFreezeScope::Exempt;
        }
    }
    if pooled_worker
        || table.iter().any(|member| {
            member.pgrp == pgid
                && member.pid != tgid
                && (is_trusted(member) || is_protected(member))
        })
    {
        RansomFreezeScope::DescendantsOnly
    } else {
        RansomFreezeScope::Group
    }
}

/// Live `/proc` freeze-scope classifier for `ransom::watcher`.
pub(crate) fn resolve_ransom_freeze_scope(
    tgid: i32,
    pgid: i32,
    trusted: &[&str],
    pooled_worker: bool,
) -> Result<RansomFreezeScope, BoxError> {
    if pgid <= 1 {
        return Ok(RansomFreezeScope::Exempt);
    }
    let table = read_process_table()?;
    let own_pid = std::process::id() as i32;
    Ok(classify_ransom_freeze_scope(
        tgid,
        pgid,
        &table,
        pooled_worker,
        |entry| is_verified_trusted_entry(entry, trusted),
        |entry| protected_proc_entry(entry, resolve_exe(entry.pid).as_deref(), own_pid),
    ))
}

/// Reads the bounded `/proc` snapshot and checks whether any member of `pgid`
/// is protected.
pub(crate) fn process_group_has_protected_target(pgid: i32) -> Result<bool, BoxError> {
    let table = read_process_table()?;
    let own_pid = std::process::id() as i32;
    Ok(group_has_protected_target(
        pgid,
        &table,
        own_pid,
        resolve_exe,
    ))
}

fn is_benign_kill_error(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT))
}

/// M2.2 isolated freeze for pooled daemon workers: freezes only `root_pid` and
/// its verified PPID descendants via pidfd `SIGSTOP`, keeping pool siblings alive.
pub(crate) fn stop_process_descendants(root_pid: i32, rule: &str) -> Result<(), BoxError> {
    if root_pid <= 4 || root_pid == std::process::id() as i32 {
        return Err("protected PID".into());
    }
    if !valid_rule_token(rule) {
        return Err("invalid rule token".into());
    }
    let table = read_process_table()?;
    let members = collect_descendants_live(root_pid, &table)?;
    let own_pid = std::process::id() as i32;
    let mut stopped = 0u32;
    for member in &members {
        let exe = resolve_exe(member.pid);
        if protected_proc_entry(member, exe.as_deref(), own_pid) {
            continue;
        }
        if pidfd_sig_verified(member.pid, member.start_ticks, libc::SIGSTOP).is_ok() {
            stopped += 1;
        }
    }
    if stopped == 0 {
        return Err("isolated worker freeze signaled no process".into());
    }
    Ok(())
}

/// Signals one identity-verified PID with the requested signal through pidfd.
fn pidfd_sig_verified(pid: i32, expected_start: u64, sig: i32) -> Result<(), BoxError> {
    if proc_start_ticks(pid)? != expected_start {
        return Err("PID identity mismatch before pidfd_open".into());
    }
    // SAFETY: pidfd_open is called with a validated positive PID and flags=0.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as i32 };
    if pidfd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let result = (|| {
        if proc_start_ticks(pid)? != expected_start {
            return Err("PID identity mismatch after pidfd_open".into());
        }
        // SAFETY: pidfd is identity-checked and a null siginfo is supported.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    })();
    // SAFETY: pidfd is owned by this function and closed exactly once.
    unsafe { libc::close(pidfd) };
    result
}

/// Signals exactly one identity-verified PID with `SIGKILL` through pidfd. The
/// start time is checked before and after `pidfd_open`; a vanished process is a
/// benign skip, any other failure is reported.
fn pidfd_sigkill_verified(pid: i32, expected_start: u64) -> Result<(), BoxError> {
    pidfd_sig_verified(pid, expected_start, libc::SIGKILL)
}

/// Pure kill-gate exemption check (FIND-014): verified maintenance chains,
/// systemd infrastructure services, and panel maintenance chains are exempt
/// ONLY for `XDR.RANSOM_RENAME_STORM`. Entropy-burst and memfd-exec rules stay
/// fully armed and kill-eligible.
pub(crate) fn maintenance_kill_exemption_reason(
    rule: &str,
    maintenance_verified: bool,
    systemd_verified: bool,
    panel_verified: bool,
) -> Option<&'static str> {
    if rule != "XDR.RANSOM_RENAME_STORM" {
        return None;
    }
    if maintenance_verified {
        return Some("kill tree root is protected: verified system maintenance chain");
    }
    if systemd_verified {
        return Some("kill tree root is protected: verified systemd infrastructure service");
    }
    if panel_verified {
        return Some("kill tree root is protected: verified panel maintenance chain");
    }
    None
}

/// M2.3: bounded, identity-checked process-tree/group `SIGKILL`. The root must
/// satisfy the pre-existing objective-evidence contract for `SIGKILL`; members
/// are protected by the compiled allowlist and by the double start-time check.
/// Returns the number of signaled processes.
pub(crate) fn signal_process_tree(
    root_pid: i32,
    expected_start: u64,
    rule: &str,
) -> Result<u32, BoxError> {
    if root_pid <= 4 || root_pid == std::process::id() as i32 {
        return Err("protected PID".into());
    }
    if !valid_rule_token(rule) {
        return Err("invalid rule token".into());
    }
    if proc_start_ticks(root_pid)? != expected_start {
        return Err("PID identity mismatch before tree collection".into());
    }
    // FIND-014 / P0: only `XDR.RANSOM_RENAME_STORM` may exempt a verified
    // maintenance chain, systemd infrastructure service, or panel maintenance
    // chain. Entropy-burst and memfd-exec rules remain fully armed.
    #[rustfmt::skip]
    let exemption = maintenance_kill_exemption_reason(
        rule,
        rule == "XDR.RANSOM_RENAME_STORM" && crate::process_tree::maintenance_chain_verified(root_pid).unwrap_or(false),
        rule == "XDR.RANSOM_RENAME_STORM" && crate::process_tree::protected_systemd_service(root_pid),
        rule == "XDR.RANSOM_RENAME_STORM" && crate::process_tree::panel_maintenance_verified(root_pid).unwrap_or(false),
    );
    if let Some(reason) = exemption {
        return Err(reason.into());
    }
    if !crate::process_control::objective_kill_evidence_for_root(root_pid, rule) {
        return Err("kill rejected: objective evidence missing".into());
    }
    let table = read_process_table()?;
    let members = collect_tree_live(root_pid, &table)?;
    let own_pid = std::process::id() as i32;
    // FIND-003 (VGT-AUDIT-20261206-6410): verify the root itself *before* any
    // child is signaled. Previously a protected root was only noticed while the
    // loop reached it, after its unprotected children had already been killed.
    let Some(root_entry) = members.iter().find(|member| member.pid == root_pid) else {
        return Err("tree root is missing from the collected tree".into());
    };
    let root_exe = resolve_exe(root_pid);
    if protected_proc_entry(root_entry, root_exe.as_deref(), own_pid) {
        return Err("kill tree root is protected".into());
    }
    if rule == "XDR.RANSOM_RENAME_STORM"
        && super::panel_maintenance_verified(root_pid).unwrap_or(false)
    {
        return Err("kill tree root is protected (verified panel maintenance)".into());
    }
    // FIND-018: the tree snapshot must not have raced a PID reuse between the
    // caller's identity proof and the actual signaling.
    if proc_start_ticks(root_pid)? != expected_start {
        return Err("PID identity mismatch after tree collection".into());
    }
    // SAFETY: getpgrp has no arguments and cannot fail.
    let own_pgrp = unsafe { libc::getpgrp() };
    let mut killed = 0u32;
    let mut skipped = 0u32;
    for member in &members {
        if member.pgrp == own_pgrp && member.pid == own_pid {
            skipped += 1;
            continue;
        }
        let exe = resolve_exe(member.pid);
        if protected_proc_entry(member, exe.as_deref(), own_pid) {
            if member.pid == root_pid {
                return Err("kill tree root is protected".into());
            }
            skipped += 1;
            continue;
        }
        match pidfd_sigkill_verified(member.pid, member.start_ticks) {
            Ok(()) => killed += 1,
            Err(error) => {
                let benign = error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(is_benign_kill_error);
                if benign {
                    skipped += 1;
                } else if member.pid == root_pid {
                    return Err(format!("tree root kill failed: {error}").into());
                } else {
                    eprintln!(
                        "GeDefense tree kill skipped pid={} comm={} error={error}",
                        member.pid, member.comm
                    );
                    skipped += 1;
                }
            }
        }
    }
    eprintln!(
        "GeDefense process tree killed root={root_pid} rule={rule} killed={killed} skipped={skipped}"
    );
    if killed == 0 {
        return Err("tree kill signaled no process".into());
    }
    Ok(killed)
}
