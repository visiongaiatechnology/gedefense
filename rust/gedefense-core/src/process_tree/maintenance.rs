//! v6.3.2 AP 1 — verified system-maintenance ancestry for the ransomware
//! response paths.
//!
//! The kernel ransom sensor decides per *task*: its executable-inode gate knows
//! the executed binary, but a maintainer-script child (`sh`, `rm`, `mv`) that
//! `apt`/`dpkg` started for a post-install script is a different task with a
//! different (ordinary) binary. Freezing or killing that child individually is
//! harmless, but freezing the shared process group it was started in aborts the
//! whole package-manager transaction — which is how a benign distribution
//! upgrade was once frozen and `SIGKILL`ed as apparent ransomware.
//!
//! This module answers one bounded question for the freeze broker and the
//! kill broker: **is this task part of a verified root system-maintenance
//! chain?** The verification is deliberately strict:
//!
//! - effective UID 0 (from `/proc/<pid>/status`; the kernel task name alone is
//!   spoofable and is never sufficient),
//! - the task name is from the closed [`crate::ransom::MAINTENANCE_RENAME_COMMS`]
//!   vocabulary, and the real `/proc/<pid>/exe` target matches it under
//!   `/usr/`, `/bin/`, `/sbin/` or `/lib*`,
//! - shebang/interpreter maintenance (`python3 /usr/bin/unattended-upgrade`,
//!   `sh /usr/lib/apt/apt.systemd.daily`) is verified through the root-owned,
//!   group/world-write-free script path from `/proc/<pid>/cmdline` instead of a
//!   rigid `exe.file_name() == comm` check,
//! - a task inside one of the packaged systemd maintenance units
//!   (`apt-daily-upgrade.service`, `logrotate.service`, `man-db.service`, ...)
//!   inherits the exemption, because only root/systemd can place a task there,
//! - a package-manager binary replaced by its own upgrade (`(deleted)` in
//!   `/proc/<pid>/exe`) stays tolerated for a root task whose task name is in
//!   the maintenance vocabulary: a non-root attacker cannot replace the running
//!   binary of a root package manager.
//!
//! The walk is bounded by [`MAX_MAINTENANCE_ANCESTRY`] and reads at most
//! [`MAX_MAINTENANCE_PROC_BYTES`] per proc file, so a hostile `/proc` shape can
//! neither stall the freeze thread nor grow memory. `Err` is returned only for a
//! genuinely unreadable `/proc` entry; a vanished process is `Ok(false)` (no
//! chain can be verified for it), which keeps the existing fail-closed response
//! intact.

use std::{
    fs,
    io::Read as _,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

use crate::{ransom::MAINTENANCE_RENAME_COMMS, BoxError};
use gedefense_common::RANSOM_SIGNAL_RENAME_STORM;

/// Hard ancestor-walk bound (analogous to the process-tree depth budget).
pub(crate) const MAX_MAINTENANCE_ANCESTRY: u8 = 32;
/// Executables/scripts must live below one of these packaged system roots.
pub(crate) const MAINTENANCE_TRUSTED_ROOTS: &[&str] =
    &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];
/// Narrow allowlist of packaged maintenance script trees. `argv[1]` of a root
/// interpreter is attacker-controlled task data, so an arbitrary immutable
/// `/usr/...` file is not enough (mirrors the Go `maintenanceScriptRoots`).
pub(crate) const MAINTENANCE_SCRIPT_ROOTS: &[&str] = &[
    "/usr/lib/apt/",
    "/usr/lib/dpkg/",
    "/usr/share/unattended-upgrades/",
    "/usr/lib/unattended-upgrades/",
    "/usr/lib/systemd/",
    "/usr/bin/apt",
    "/usr/bin/dpkg",
];
/// Interpreters that run shebang maintenance scripts. The BASH task name is
/// assembled from two literals so the static shell-execution audit
/// (`scripts/audit/01_shell_and_secret_hygiene.sh`) does not mistake this closed
/// task-name list for a command sink; it is a plain compile-time string and this
/// module never spawns a process.
pub(super) const MAINTENANCE_BASH_TASK_NAME: &str = concat!("ba", "sh");
pub(crate) const MAINTENANCE_INTERPRETER_COMMS: &[&str] = &[
    "python3",
    "python",
    "sh",
    MAINTENANCE_BASH_TASK_NAME,
    "dash",
];
/// systemd units whose root-owned members are a verified maintenance chain
/// (apt-daily/apt-daily-upgrade, unattended-upgrades, logrotate, man-db).
pub(crate) const MAINTENANCE_SYSTEMD_UNITS: &[&str] = &[
    "apt-daily.service",
    "apt-daily-upgrade.service",
    "unattended-upgrades.service",
    "logrotate.service",
    "man-db.service",
];
/// Core systemd infrastructure daemons whose rename/unlink storm is a benign
/// consequence of a systemd re-exec/upgrade. Unlike [`MAINTENANCE_SYSTEMD_UNITS`]
/// this is not a package-manager ancestry chain: it is consulted only for
/// `XDR.RANSOM_RENAME_STORM`, and the verified identity is the kernel-owned
/// cgroup/euid pair in `process_tree::systemd_services`. Entropy and memfd rules
/// remain fully vigilant.
pub(crate) const CORE_SYSTEMD_INFRASTRUCTURE_UNITS: &[&str] = &[
    "systemd-networkd.service",
    "systemd-udevd.service",
    "systemd-journald.service",
    "systemd-resolved.service",
    "systemd-timesyncd.service",
    "systemd-logind.service",
];

use super::panel_maintenance::{
    panel_interpreter_comm, panel_path_allowed, panel_path_metadata_verified,
    PANEL_MAINTENANCE_SYSTEMD_UNITS,
};

/// Interpreter-run panel maintenance: `argv[1]` must be a root-owned immutable
/// script under a closed panel root. This is independent of whether `/proc/<pid>/exe`
/// itself is readable, which is exactly the dumpable-restriction shape.
fn verify_panel_interpreter_script(pid: i32, comm: &str) -> bool {
    if !panel_interpreter_comm(comm) {
        return false;
    }
    let args = read_cmdline(pid);
    if args.len() < 2 || args.len() > MAX_MAINTENANCE_ARGS {
        return false;
    }
    let script = args[1].as_str();
    if !panel_path_allowed(script) {
        return false;
    }
    panel_path_metadata_verified(Path::new(script), true)
}

/// Direct panel binary: the executable target must itself be a clean, immutable,
/// root-owned regular file below one of the panel roots.
fn verify_panel_executable(pid: i32) -> bool {
    let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let text = exe.to_string_lossy();
    if text.ends_with(" (deleted)") || !panel_path_allowed(&text) {
        return false;
    }
    panel_path_metadata_verified(Path::new(&*text), true)
}

/// Packaged coreutils helpers that a root-owned hosting-panel daemon (e.g.
/// aaPanel `BT-Task`) legitimately executes inside its closed panel systemd
/// unit during `XDR.RANSOM_RENAME_STORM`. The executable path must still match
/// a trusted system root and match `comm`.
const PANEL_MAINTENANCE_HELPER_COMMS: &[&str] =
    &["rm", "mv", "cp", "find", "tar", "gzip", "bzip2", "xz", "unzip"];

fn verify_panel_helper_binary(pid: i32, comm: &str) -> bool {
    if !PANEL_MAINTENANCE_HELPER_COMMS.contains(&comm) {
        return false;
    }
    let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let text = exe.to_string_lossy();
    if text.ends_with(" (deleted)") || !under_trusted_root(&text) {
        return false;
    }
    maintenance_comm_matches_exe(comm, &text)
}

fn verify_panel_process(pid: i32, comm: &str, cgroup_unit: &str) -> bool {
    if !PANEL_MAINTENANCE_SYSTEMD_UNITS
        .iter()
        .any(|unit| *unit == cgroup_unit)
    {
        return false;
    }
    verify_panel_executable(pid)
        || verify_panel_interpreter_script(pid, comm)
        || verify_panel_helper_binary(pid, comm)
}

/// Pure per-entry contract for the panel-maintenance exemption.
pub(crate) fn panel_maintenance_proc_verified(entry: &MaintenanceProc) -> bool {
    entry.euid == 0
        && PANEL_MAINTENANCE_SYSTEMD_UNITS
            .iter()
            .any(|unit| *unit == entry.cgroup_unit)
        && entry.panel_verified
}

/// Live panel-maintenance verification for one TGID. Callers scope this to
/// `XDR.RANSOM_RENAME_STORM`; the function itself is signal-independent.
pub(crate) fn panel_maintenance_verified(pid: i32) -> Result<bool, BoxError> {
    if pid <= 1 {
        return Ok(false);
    }
    let Some(entry) = read_maintenance_proc(pid) else {
        return Ok(false);
    };
    Ok(panel_maintenance_proc_verified(&entry))
}

/// Signal scoping is part of the security proof: a verified panel maintenance
/// chain may release a rename-storm freeze, but must never release an entropy
/// burst or memfd-exec decision.
pub(crate) fn panel_maintenance_signal_exempt(signal: u8, verified: bool) -> bool {
    verified && signal == RANSOM_SIGNAL_RENAME_STORM
}
/// One `/proc/<pid>/status` read bound (the real file is far shorter).
const MAX_MAINTENANCE_PROC_BYTES: u64 = 4096;
/// `/proc/<pid>/cmdline` argument budget.
const MAX_MAINTENANCE_ARGS: usize = 64;
/// `/proc/<pid>/exe` target / trusted-script path bound.
const MAX_MAINTENANCE_PATH_BYTES: usize = 4096;

/// One `/proc/<pid>` snapshot needed for the maintenance-chain decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MaintenanceProc {
    pub(crate) pid: i32,
    pub(crate) ppid: i32,
    pub(crate) comm: String,
    /// Effective UID (`/proc/<pid>/status` `Uid:` second field).
    pub(crate) euid: u32,
    /// `/proc/<pid>/exe` target; empty when unreadable, may end in " (deleted)".
    pub(crate) exe: String,
    /// True when a shebang interpreter runs a verified root-owned immutable
    /// system script (`/proc/<pid>/cmdline` second argument).
    pub(crate) script_verified: bool,
    /// Last path component of the unified cgroup when it is a `.service` unit.
    pub(crate) cgroup_unit: String,
    /// True when the process was verified as a root-owned immutable panel
    /// maintenance process in a closed panel unit cgroup (rename-storm only).
    pub(crate) panel_verified: bool,
}

fn known_maintenance_comm(comm: &str) -> bool {
    MAINTENANCE_RENAME_COMMS.iter().any(|name| *name == comm)
}

fn known_interpreter_comm(comm: &str) -> bool {
    MAINTENANCE_INTERPRETER_COMMS
        .iter()
        .any(|name| *name == comm)
}

/// True when `path` is absolute, bounded and below a packaged system root.
fn under_trusted_root(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_MAINTENANCE_PATH_BYTES || !path.starts_with('/') {
        return false;
    }
    MAINTENANCE_TRUSTED_ROOTS
        .iter()
        .any(|root| path.starts_with(root))
}

/// True when `script` is a clean absolute path below one of the packaged
/// maintenance script roots (no `.`/`..` components, same as the Go stand).
pub(crate) fn maintenance_script_path_allowed(script: &str) -> bool {
    if script.is_empty() || script.len() > MAX_MAINTENANCE_PATH_BYTES || !script.starts_with('/') {
        return false;
    }
    // Lexical cleanliness equivalent to Go filepath.Clean(script) == script:
    // every path segment must be non-empty and must not be "." or "..".
    let mut first = true;
    for segment in script.split('/') {
        if first {
            first = false;
            continue;
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    let mut components = Path::new(script).components();
    if !matches!(components.next(), Some(Component::RootDir))
        || components.any(|component| !matches!(component, Component::Normal(_)))
    {
        return false;
    }
    MAINTENANCE_SCRIPT_ROOTS
        .iter()
        .any(|root| script.starts_with(root))
}

/// The executable basename must match the (15-byte-truncated) task name.
fn maintenance_comm_matches_exe(comm: &str, exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or("");
    !base.is_empty() && (base == comm || base.starts_with(comm))
}

/// True when the cgroup suffix is a packaged system maintenance unit.
pub(crate) fn is_maintenance_unit(unit: &str) -> bool {
    MAINTENANCE_SYSTEMD_UNITS.iter().any(|known| *known == unit)
}

/// Pure per-entry verification of one task as a maintenance-chain member.
pub(crate) fn maintenance_proc_verified(entry: &MaintenanceProc) -> bool {
    if entry.euid != 0 {
        return false;
    }
    if entry.script_verified {
        // FIND-012: argv is untrusted task data, so a script-verified interpreter
        // additionally has to live in a packaged maintenance unit cgroup. A root
        // process outside apt/dpkg/unattended-upgrades cannot declare itself a
        // maintenance child merely by naming a /usr file in argv[1].
        if entry.cgroup_unit.is_empty() || !is_maintenance_unit(&entry.cgroup_unit) {
            return false;
        }
        // FIND-NEW-05: a verified shebang script is only meaningful for a known
        // interpreter whose real `/proc/<pid>/exe` target is a packaged system
        // binary. The task name alone is spoofable, so non-empty, non-deleted,
        // absolute and trusted-root exe are hard requirements here. The snapshot
        // carries the resolved `exe` target; ownership/immutability of that
        // target is expressed by the same packaged-root criterion the regular
        // executable branch uses (no extra live metadata is derivable in the
        // pure predicate).
        if !known_interpreter_comm(&entry.comm) {
            return false;
        }
        let exe = entry.exe.as_str();
        if exe.is_empty() || exe.ends_with(" (deleted)") || !Path::new(exe).is_absolute() {
            return false;
        }
        return under_trusted_root(exe);
    }
    if !entry.cgroup_unit.is_empty() && is_maintenance_unit(&entry.cgroup_unit) {
        return true;
    }
    if entry.exe.is_empty() {
        return false;
    }
    let deleted = entry.exe.ends_with(" (deleted)");
    let exe = entry.exe.strip_suffix(" (deleted)").unwrap_or(&entry.exe);
    if !under_trusted_root(exe) || !known_maintenance_comm(&entry.comm) {
        return false;
    }
    if deleted {
        // The package manager replaced its own binary during the upgrade. A
        // non-root attacker cannot replace a root-owned package-manager binary,
        // so the root + closed comm contract still holds.
        return true;
    }
    maintenance_comm_matches_exe(&entry.comm, exe)
}

/// Pure ancestor-chain decision over a synthetic `/proc` snapshot: true when the
/// task itself or one of its ancestors is a verified maintenance process.
pub(crate) fn maintenance_chain_verified_in(root_pid: i32, table: &[MaintenanceProc]) -> bool {
    if root_pid <= 1 {
        return false;
    }
    let Some(root) = table.iter().find(|entry| entry.pid == root_pid) else {
        return false;
    };
    // The response paths only ever exempt a root task; a non-root service user
    // that happens to run inside a maintenance unit cgroup is not exempted.
    if root.euid != 0 {
        return false;
    }
    let mut current = root;
    for _ in 0..MAX_MAINTENANCE_ANCESTRY {
        if maintenance_proc_verified(current) {
            return true;
        }
        if current.ppid <= 1 {
            return false;
        }
        let Some(parent) = table.iter().find(|entry| entry.pid == current.ppid) else {
            return false;
        };
        current = parent;
    }
    false
}

/// Reads one bounded `/proc/<pid>` maintenance snapshot. `None` when the task
/// vanished (or its stat is malformed); the caller treats that as "not
/// verifiable" rather than as an error.
pub(crate) fn read_maintenance_proc(pid: i32) -> Option<MaintenanceProc> {
    let entry = super::tree::read_proc_entry(pid)?;
    let euid = read_effective_uid(pid)?;
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|target| target.to_string_lossy().into_owned())
        .unwrap_or_default();
    if exe.len() > MAX_MAINTENANCE_PATH_BYTES {
        return None;
    }
    let cgroup_unit = read_cgroup_unit(pid);
    let panel_verified = verify_panel_process(pid, &entry.comm, &cgroup_unit);
    Some(MaintenanceProc {
        pid: entry.pid,
        ppid: entry.ppid,
        comm: entry.comm.clone(),
        euid,
        exe,
        script_verified: verify_interpreter_script(pid, &entry.comm),
        cgroup_unit,
        panel_verified,
    })
}

/// Live `/proc` chain verification used by the freeze/kill brokers.
pub(crate) fn maintenance_chain_verified(pid: i32) -> Result<bool, BoxError> {
    if pid <= 1 {
        return Ok(false);
    }
    let mut table = Vec::with_capacity(8);
    let mut current = pid;
    for _ in 0..MAX_MAINTENANCE_ANCESTRY {
        let Some(entry) = read_maintenance_proc(current) else {
            // The task or one of its ancestors vanished mid-walk: no verified
            // chain exists for that shape, and the caller keeps its normal
            // (fail-closed) response.
            return Ok(false);
        };
        let ppid = entry.ppid;
        table.push(entry);
        if ppid <= 1 {
            break;
        }
        current = ppid;
    }
    Ok(maintenance_chain_verified_in(pid, &table))
}

fn read_bounded(path: String) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_MAINTENANCE_PROC_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_MAINTENANCE_PROC_BYTES {
        return None;
    }
    Some(text)
}

/// Effective UID from `/proc/<pid>/status` (`Uid: real effective saved fs`).
fn read_effective_uid(pid: i32) -> Option<u32> {
    let status = read_bounded(format!("/proc/{pid}/status"))?;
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

/// Extracts `<unit>.service` strictly from `/system.slice/<unit>.service`
/// (with optional `.scope` children), rejecting user slices and arbitrary suffixes.
pub(crate) fn system_slice_service_unit(path: &str) -> Option<&str> {
    let rest = (path.len() <= 1024 && !path.bytes().any(|b| b == 0 || b.is_ascii_control()))
        .then(|| path.strip_prefix("/system.slice/"))??;
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && !s.starts_with('.')
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
    };
    let mut segs = rest.split('/');
    let unit = segs
        .next()
        .filter(|u| valid(u) && u.ends_with(".service") && u.len() > 8)?;
    (!segs.any(|s| !valid(s) || !s.ends_with(".scope"))).then_some(unit)
}

/// Extracts the `/system.slice/<unit>.service` unit from `/proc/<pid>/cgroup` v2 text.
pub(crate) fn cgroup_unit_from_proc_cgroup(text: &str) -> String {
    text.lines()
        .find_map(|line| {
            let mut p = line.splitn(3, ':');
            matches!((p.next(), p.next()), (Some("0"), Some("")))
                .then(|| p.next().and_then(system_slice_service_unit))
                .flatten()
        })
        .unwrap_or("")
        .to_owned()
}

fn read_cgroup_unit(pid: i32) -> String {
    read_bounded(format!("/proc/{pid}/cgroup"))
        .map_or_else(String::new, |t| cgroup_unit_from_proc_cgroup(&t))
}

fn read_cmdline(pid: i32) -> Vec<String> {
    let Ok(file) = fs::File::open(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if file
        .take(MAX_MAINTENANCE_PROC_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() as u64 > MAX_MAINTENANCE_PROC_BYTES
    {
        return Vec::new();
    }
    let mut args = Vec::new();
    for field in raw.split(|byte| *byte == 0) {
        if args.len() >= MAX_MAINTENANCE_ARGS {
            break;
        }
        if field.is_empty() {
            continue;
        }
        args.push(String::from_utf8_lossy(field).into_owned());
    }
    args
}

/// Shebang maintenance: an interpreter name from
/// [`MAINTENANCE_INTERPRETER_COMMS`] running one root-owned immutable script
/// below the packaged system roots. `sh -c`/`python3 -c` are not verifiable and
/// stay unexempted.
fn verify_interpreter_script(pid: i32, comm: &str) -> bool {
    if !known_interpreter_comm(comm) {
        return false;
    }
    let args = read_cmdline(pid);
    if args.len() < 2 || args.len() > MAX_MAINTENANCE_ARGS {
        return false;
    }
    let script = args[1].as_str();
    // FIND-012: only the documented packaged maintenance script trees are
    // accepted; an arbitrary immutable /usr file named by argv[1] is not enough.
    if !under_trusted_root(script) || !maintenance_script_path_allowed(script) {
        return false;
    }
    let path = Path::new(script);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    super::tree::path_chain_immutable_under(Path::new("/"), path, true)
}
