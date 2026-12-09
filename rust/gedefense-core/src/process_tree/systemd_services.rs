//! Verified protection for packaged systemd core services when an unprivileged
//! helper cannot read `/proc/<pid>/exe`.
//!
//! A root process with euid != 0 (or a service that deliberately sets
//! `PR_SET_DUMPABLE=0`) makes `/proc/<pid>/exe` unreadable for a caller without
//! `CAP_SYS_PTRACE`. Refusing every such process would leave `comm` as the only
//! identity, and `comm` is spoofable via `prctl(PR_SET_NAME)`.
//!
//! Instead this module verifies a *kernel-owned* fact that a local attacker
//! cannot forge: the process cgroup path. Only exact packaged systemd core
//! units below `/system.slice/` are accepted, and the process must run as root
//! or as a system account. An unprivileged attacker can neither move itself into
//! a system service cgroup nor create one; a root attacker has already won.

use super::CORE_SYSTEMD_INFRASTRUCTURE_UNITS;
use std::{fs, io::Read as _};

const MAX_PROC_BYTES: u64 = 4096;

fn read_bounded(path: &str) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_PROC_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_PROC_BYTES {
        return None;
    }
    Some(text)
}

fn effective_uid(pid: i32) -> Option<u32> {
    let status = read_bounded(&format!("/proc/{pid}/status"))?;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _real = fields.next()?;
        return fields.next()?.parse::<u32>().ok();
    }
    None
}

/// Returns the service unit from a cgroup-v2 path, but only when the path is a
/// genuine `/system.slice/...` path and the unit is in the closed set.
pub(crate) fn systemd_service_unit_from_cgroup(path: &str) -> Option<&'static str> {
    let rest = path.strip_prefix("/system.slice/")?;
    if rest.is_empty() || path.len() > 1024 {
        return None;
    }
    let mut segments = rest.split('/');
    let unit = segments.next()?;
    let known = CORE_SYSTEMD_INFRASTRUCTURE_UNITS
        .iter()
        .copied()
        .find(|candidate| *candidate == unit)?;
    // Only the service cgroup itself or a real systemd scope below it is
    // accepted. A foreign service name that merely contains a protected unit as
    // a later segment is rejected.
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." || !segment.ends_with(".scope") {
            return None;
        }
    }
    Some(known)
}

/// Unit-specific euid contract: daemons that systemd runs as root must be root;
/// the network/resolver/time services normally use distro system accounts, so a
/// bounded system UID is accepted for them. A regular login UID (>= 1000) never
/// qualifies even if it somehow lived in a system-slice path.
fn systemd_service_euid_allowed(unit: &str, euid: u32) -> bool {
    match unit {
        "systemd-networkd.service" | "systemd-resolved.service" | "systemd-timesyncd.service" => {
            euid == 0 || (1..1000).contains(&euid)
        }
        _ => euid == 0,
    }
}

/// Pure decision over one cgroup snapshot. Kept pure so the security contract is
/// testable without a live cgroup namespace.
pub(crate) fn protected_systemd_service_from(cgroup: &str, euid: u32) -> bool {
    let Some(unit) = systemd_service_unit_from_cgroup(cgroup) else {
        return false;
    };
    systemd_service_euid_allowed(unit, euid)
}

fn cgroup_v2_path(pid: i32) -> Option<String> {
    let text = read_bounded(&format!("/proc/{pid}/cgroup"))?;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        if hierarchy == "0" && controllers.is_empty() {
            return Some(path.to_owned());
        }
    }
    None
}

/// Live protected-service probe: cgroup path is read from the kernel's
/// `/proc/<pid>/cgroup`, euid from `/proc/<pid>/status`. Both are bounded and
/// fail closed. The spoofable `comm` is deliberately not read.
pub(crate) fn protected_systemd_service(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    let Some(path) = cgroup_v2_path(pid) else {
        return false;
    };
    let Some(euid) = effective_uid(pid) else {
        return false;
    };
    protected_systemd_service_from(&path, euid)
}
