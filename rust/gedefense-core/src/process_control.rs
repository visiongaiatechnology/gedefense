//! Privileged process response primitives of the Rust core.
//!
//! 6.1.x: single-PID response via `pidfd_send_signal` with a double-checked
//! `/proc/<pid>/stat` start-time identity (`XDR_STOP`, `XDR_CONT`/`XDR_RESUME`,
//! `XDR_KILL`).
//!
//! 6.2.0 ABI (M2.3, endpoint P1): the kill family is extended by a *bounded
//! process-tree/process-group* response (implementation in [`crate::process_tree`]).
//! Wire commands (exactly):
//!
//! ```text
//! XDR_KILL_TREE <pid> <start_ticks> <rule>     -> "killed:<n>"
//! XDR_GROUP_STOP <pgid> <rule>                 -> "stopped"
//! XDR_GROUP_CONT <pgid> <rule>                 -> "resumed"
//! ```
//!
//! `pid`/`start_ticks`/`pgid` are strict decimal tokens, `rule` uses the
//! pre-existing `valid_rule_token` alphabet, `n` is the number of processes
//! that received `SIGKILL` (root included). The tree response is bounded
//! (`MAX_TREE_SIGNALS` members, `MAX_TREE_DEPTH` levels, `MAX_TREE_PROCESSES`
//! snapshot); exceeding a budget is an error (fail-closed), never a partially
//! silent partial kill. Every target is re-verified by start ticks before and
//! after `pidfd_open`, so PID reuse can only lose a kill, never hit an
//! unrelated process. `XDR_GROUP_STOP`/`XDR_GROUP_CONT` are the reversible
//! immediate-freeze pair of the M2.2 ransomware broker; the own process group
//! is always refused.
//!
//! Hard protection allowlist (compiled in, the root is an error instead of a
//! silent skip): PID 1..4, the core itself, `systemd`/`systemd-*`, `sshd`,
//! every `gedefense-*` task, kernel threads (unreadable `/proc/<pid>/exe`) and
//! processes running the protected system executables.

use crate::BoxError;
use std::{
    ffi::CString,
    fs,
    os::{fd::AsRawFd, unix::net::UnixStream},
};

pub(super) fn valid_rule_token(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() <= 64
        && rule
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Pure rename-storm evidence rule for the live `/proc` facts. A verified
/// systemd infrastructure service can never be kill-evidence, even if its
/// `/proc/<pid>/stat` is readable while `/proc/<pid>/exe` is not. The comm is
/// intentionally not part of this rule.
fn rename_storm_evidence(exe: &str, stat_readable: bool, protected_systemd: bool) -> bool {
    !protected_systemd && (!exe.is_empty() || stat_readable)
}

/// Objective evidence contract for `SIGKILL` (unchanged from 6.1.x; the tree
/// broker re-validates it for the tree root): the rule name decides which
/// `/proc` fact must be verifiable before a kill.
pub(crate) fn objective_kill_evidence_for_root(pid: i32, rule: &str) -> bool {
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    match rule {
        "XDR.MEMFD_EXEC" => exe.contains("/memfd:") || exe.starts_with("memfd:"),
        "XDR.EXE_DELETED" => exe.ends_with(" (deleted)"),
        "XDR.TEMP_EXEC" => {
            exe.starts_with("/tmp/") || exe.starts_with("/var/tmp/") || exe.starts_with("/dev/shm/")
        }
        "XDR.RANSOM_ENTROPY_BURST" | "XDR.RANSOM_RENAME_STORM" => {
            // The ransomware broker already correlated the kernel sample; the
            // kill evidence is the live root identity that was checked above.
            // A verified systemd infrastructure service is excluded explicitly
            // so the stat fallback cannot turn an unreadable exe into a kill
            // authorization for the daemons that caused the 2026-12-08
            // self-DoS.
            let protected = rule == "XDR.RANSOM_RENAME_STORM"
                && crate::process_tree::protected_systemd_service(pid);
            rename_storm_evidence(
                &exe,
                fs::metadata(format!("/proc/{pid}/stat")).is_ok(),
                protected,
            )
        }
        "KD.LINUX.DESTRUCTIVE" => {
            let command = fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).replace('\0', " "))
                .unwrap_or_default();
            command.contains("rm -rf /")
                || command.contains("mkfs.")
                || command.contains("of=/dev/")
        }
        _ => false,
    }
}

pub(super) fn pidfd_signal(
    pid: i32,
    expected_start: u64,
    signal: i32,
    rule: &str,
) -> Result<(), BoxError> {
    if pid <= 4 || pid == std::process::id() as i32 {
        return Err("protected PID".into());
    }
    if !valid_rule_token(rule) {
        return Err("invalid rule token".into());
    }
    if signal != libc::SIGSTOP && signal != libc::SIGKILL && signal != libc::SIGCONT {
        return Err("unsupported signal".into());
    }
    if let Some(entry) = crate::process_tree::read_proc_entry(pid) {
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
        if crate::process_tree::protected_proc_entry(
            &entry,
            exe.as_deref(),
            std::process::id() as i32,
        ) {
            return Err("protected PID".into());
        }
    }
    if crate::process_tree::proc_start_ticks(pid)? != expected_start {
        return Err("PID identity mismatch before pidfd_open".into());
    }
    // SAFETY: pidfd_open is called with a validated positive PID and flags=0.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as i32 };
    if pidfd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let result = (|| {
        if crate::process_tree::proc_start_ticks(pid)? != expected_start {
            return Err("PID identity mismatch after pidfd_open".into());
        }
        if signal == libc::SIGKILL && !objective_kill_evidence_for_root(pid, rule) {
            return Err("kill rejected: objective evidence missing".into());
        }
        // SAFETY: pidfd is identity-checked, signal is caller-restricted to
        // SIGSTOP/SIGKILL/SIGCONT, and a null siginfo is supported by the syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    })();
    // SAFETY: pidfd is owned by this function and is not used after close.
    unsafe {
        libc::close(pidfd);
    }
    result
}

pub(super) fn lookup_identity(user: &str) -> Result<(u32, u32), BoxError> {
    let name = CString::new(user)?;
    // SAFETY: name is NUL-terminated; copied UID/GID values outlive libc state.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        return Err(format!("control user {user:?} does not exist").into());
    }
    // SAFETY: null was checked above.
    Ok(unsafe { ((*entry).pw_uid, (*entry).pw_gid) })
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PeerCredentials {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) pid: i32,
}

pub(super) fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, BoxError> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::zeroed();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the output buffer matches ucred and returned size is verified.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err("unexpected SO_PEERCRED response size".into());
    }
    // SAFETY: getsockopt succeeded and returned the exact ucred size.
    let cred = unsafe { cred.assume_init() };
    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

pub(super) fn peer_uid(stream: &UnixStream) -> Result<u32, BoxError> {
    Ok(peer_credentials(stream)?.uid)
}

fn cgroup_service_unit(cgroup_text: &str) -> Option<&str> {
    for line in cgroup_text.lines() {
        let member = if let Some(rest) = line.strip_prefix("0::") {
            rest.trim()
        } else if let Some((_, rest)) = line.split_once(":name=systemd:") {
            rest.trim()
        } else {
            continue;
        };
        if let Some(last) = member.rsplit('/').next() {
            if last.ends_with(".service") {
                return Some(last);
            }
        }
    }
    None
}

pub(crate) fn verify_core_ipc_peer_facts(
    cred: PeerCredentials,
    control_uid: u32,
    exe: Option<&str>,
    cmdline: &[u8],
    peer_cgroup: &str,
    core_in_systemd: bool,
) -> Result<(), BoxError> {
    if cred.uid != control_uid {
        return Err(format!("rejected IPC peer uid={}", cred.uid).into());
    }
    if cred.pid <= 0 {
        return Err(format!("rejected IPC peer pid={}", cred.pid).into());
    }
    if let Some(exe_path) = exe {
        if exe_path.is_empty() || exe_path.ends_with(" (deleted)") {
            return Err("rejected IPC peer without a live executable".into());
        }
        let exe_name = std::path::Path::new(exe_path)
            .file_name()
            .and_then(|name| name.to_str());
        if exe_name != Some("gedefense-control") {
            return Err("rejected IPC peer executable outside gedefense-control".into());
        }
    }
    let mut args = cmdline
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty());
    let Some(first) = args.next() else {
        return Err("rejected IPC peer with empty cmdline".into());
    };
    let argv0 = String::from_utf8_lossy(first);
    let argv0_name = std::path::Path::new(argv0.as_ref())
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned);
    if exe.is_none() && argv0_name.as_deref() != Some("gedefense-control") {
        return Err("rejected IPC peer argv0 outside gedefense-control".into());
    }
    if std::iter::once(first)
        .chain(args)
        .any(|arg| arg == b"--capture-helper" || arg.starts_with(b"--capture-helper="))
    {
        return Err("rejected IPC peer running capture-helper mode".into());
    }
    let unit = cgroup_service_unit(peer_cgroup);
    if unit == Some("gedefense-capture-helper.service") {
        return Err("rejected IPC peer from capture-helper systemd unit".into());
    }
    // When /proc/<pid>/exe is unreadable due to cross-UID ptrace restrictions
    // (core drops CAP_SYS_PTRACE while control runs under UID gedefense),
    // require the kernel-enforced gedefense-control.service cgroup unit.
    if (core_in_systemd || exe.is_none()) && unit != Some("gedefense-control.service") {
        return Err("rejected IPC peer outside gedefense-control.service".into());
    }
    if !core_in_systemd && matches!(unit, Some(u) if u != "gedefense-control.service") {
        return Err("rejected IPC peer from unexpected systemd service".into());
    }
    Ok(())
}

pub(crate) fn verify_core_ipc_peer(
    stream: &UnixStream,
    control_uid: u32,
) -> Result<PeerCredentials, BoxError> {
    let cred = peer_credentials(stream)?;
    if cred.uid != control_uid {
        return Err(format!("rejected IPC peer uid={}", cred.uid).into());
    }
    if cred.pid <= 0 {
        return Err(format!("rejected IPC peer pid={}", cred.pid).into());
    }
    let exe = match fs::read_link(format!("/proc/{}/exe", cred.pid)) {
        Ok(path) => Some(path.to_string_lossy().into_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(error) => return Err(format!("IPC peer exe lookup failed: {error}").into()),
    };
    let cmdline = fs::read(format!("/proc/{}/cmdline", cred.pid))
        .map_err(|error| format!("IPC peer cmdline lookup failed: {error}"))?;
    let peer_cgroup = fs::read_to_string(format!("/proc/{}/cgroup", cred.pid))
        .map_err(|error| format!("IPC peer cgroup lookup failed: {error}"))?;
    let core_in_systemd = fs::read_to_string("/proc/self/cgroup")
        .map(|text| cgroup_service_unit(&text) == Some("gedefense-core.service"))
        .unwrap_or(false);
    verify_core_ipc_peer_facts(
        cred,
        control_uid,
        exe.as_deref(),
        &cmdline,
        &peer_cgroup,
        core_in_systemd,
    )?;
    Ok(cred)
}

#[cfg(test)]
mod rename_storm_evidence_tests {
    use super::rename_storm_evidence;

    #[test]
    fn unreadable_exe_is_still_evidence_for_ordinary_processes() {
        assert!(rename_storm_evidence("", true, false));
        assert!(rename_storm_evidence("/usr/bin/curl", false, false));
    }

    #[test]
    fn verified_systemd_service_is_never_rename_storm_kill_evidence() {
        assert!(!rename_storm_evidence("", true, true));
        assert!(!rename_storm_evidence("/usr/bin/udevadm", true, true));
        // The comm alone is not an input; only the verified cgroup/euid flag is.
        assert!(!rename_storm_evidence(
            "/usr/bin/systemd-networkd",
            true,
            true
        ));
    }
}

#[cfg(test)]
mod core_ipc_peer_tests {
    use super::{verify_core_ipc_peer_facts, PeerCredentials};

    #[test]
    fn allows_verified_gedefense_control_peer() {
        let cred = PeerCredentials {
            uid: 998,
            gid: 998,
            pid: 4242,
        };
        assert!(verify_core_ipc_peer_facts(
            cred,
            998,
            Some("/opt/vgt/gedefense/releases/6.4.3/bin/gedefense-control"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0--config=/etc/vgt/gedefense/gedefense.toml\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_ok());

        // Cross-UID non-ptraceable peer: /proc/<pid>/exe returned PermissionDenied,
        // so verified UID + argv0 + kernel-enforced gedefense-control.service cgroup must suffice.
        assert!(verify_core_ipc_peer_facts(
            cred,
            998,
            None,
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0--config=/etc/vgt/gedefense/gedefense.toml\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_ok());
    }

    #[test]
    fn rejects_wrong_uid_capture_helper_and_wrong_unit() {
        let base = PeerCredentials {
            uid: 998,
            gid: 998,
            pid: 4242,
        };
        // Wrong UID (e.g. dedicated gedefense-capture user).
        assert!(verify_core_ipc_peer_facts(
            PeerCredentials { uid: 997, ..base },
            998,
            Some("/opt/vgt/gedefense/current/bin/gedefense-control"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_err());

        // Capture-helper argv even if UID matched.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            Some("/opt/vgt/gedefense/current/bin/gedefense-control"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0--capture-helper\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_err());

        // Capture-helper unit even if exe/cmdline spoofed.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            Some("/opt/vgt/gedefense/current/bin/gedefense-control"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0",
            "0::/system.slice/gedefense-capture-helper.service\n",
            true,
        )
        .is_err());

        // Unrelated process / shell running under control UID.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            Some("/usr/bin/bash"),
            b"/bin/bash\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_err());

        // Deleted executable.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            Some("/opt/vgt/gedefense/current/bin/gedefense-control (deleted)"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_err());

        // Outside systemd control service when core is systemd-managed.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            Some("/opt/vgt/gedefense/current/bin/gedefense-control"),
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0",
            "0::/user.slice/user-998.slice/session-1.scope\n",
            true,
        )
        .is_err());

        // Unreadable exe (PermissionDenied) must fail closed outside gedefense-control.service
        // even when core itself is not systemd-managed, or when argv0 is not gedefense-control.
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            None,
            b"/opt/vgt/gedefense/current/bin/gedefense-control\0",
            "0::/user.slice/user-998.slice/session-1.scope\n",
            false,
        )
        .is_err());
        assert!(verify_core_ipc_peer_facts(
            base,
            998,
            None,
            b"/bin/bash\0",
            "0::/system.slice/gedefense-control.service\n",
            true,
        )
        .is_err());
    }
}
