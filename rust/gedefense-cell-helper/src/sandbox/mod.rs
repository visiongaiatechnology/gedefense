//! Sandbox backend: spawn/kill one ephemeral parser cell (POINT2 spec §4).
//!
//! Parent: raw `clone(2)` (`CLONE_NEWNS|NEWPID|NEWIPC|NEWUTS|NEWNET`, never
//! glibc `fork`, so no atfork handlers in a multi-threaded helper), pre-built
//! plan/seccomp program, `CLOEXEC` sync pipe (EOF = parser exec succeeded,
//! 4 bytes = child error). Child (allocation-free): `PR_SET_PDEATHSIG`, private
//! mount tree, tmpfs root 0755 + `/tmp`,`/home/parser`,`/run`, minimal `/dev`,
//! read-only parser/library binds, `/proc` `hidepid=2`, validated input
//! materialised read-only, `pivot_root` (fallback `chroot`), stdio `/dev/null`,
//! export FD 3, permanent `nobody` credentials, cleared caps, rlimits,
//! `umask(077)`, `PR_SET_NO_NEW_PRIVS`, then raw `fork(2)`: PID 1 reaps, its
//! child installs the filter and only `execve`s the pinned binary. Input is
//! copied from the validated FD into the private tmpfs (0640
//! `gedefense:gedefense` staging is unreadable for `nobody`) and bound
//! read-only. X11 refused (`capability-missing`); only a verified Wayland/
//! PipeWire socket is bound read-only. Library dirs stay exec-allowed: the ELF
//! interpreter is `open_exec`-checked. Classic BPF cannot inspect `sockaddr`.

use crate::types::{
    is_hex, CellHandle, CellSpec, ErrorCode, Limits, DEFAULT_CELL_GID, DEFAULT_CELL_UID,
    HARD_MAX_INPUT_BYTES, MAX_ARGV,
};
use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const EXPORT_FD: RawFd = 3;
const ERR_FD: RawFd = 200;
const SYNC_TIMEOUT_MS: u64 = 15_000;
const REAP_TIMEOUT_MS: u64 = 5_000;
const CELL_INPUT: &str = "/input/document.bin";
const E_SECCOMP: u32 = 2;
const E_EXEC: u32 = 3;
const NOEXEC: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

// Split child modules: namespaces/limits/seccomp hold the plan, bounds and
// child-exec stages; `start` is the FIND-001 cgroup start barrier and
// `tests` the root-gated integration coverage.
mod limits;
mod namespaces;
mod seccomp;
mod start;
#[cfg(test)]
mod tests;
use limits::*;
use namespaces::*;
use seccomp::*;
pub(crate) use start::start;

const CLONE_FLAGS: libc::c_int = libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWNET
    | libc::SIGCHLD;
const RESERVED_ENV: [&str; 10] = [
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "PIPEWIRE_REMOTE",
    "GEDEFENSE_EXPORT_FD",
    "GEDEFENSE_INPUT_FD",
];

#[derive(Default, Debug, PartialEq, Eq)]
struct Display {
    wayland: Option<PathBuf>,
    pipewire: Option<PathBuf>,
}
impl Display {
    fn any(&self) -> bool {
        self.wayland.is_some() || self.pipewire.is_some()
    }
}
enum Op {
    Mkdir(CString, u32),
    CreateFile(CString),
    Symlink(CString, CString),
    Tmpfs(CString, CString, libc::c_ulong),
    Chown(CString, u32, u32),
    Proc(CString),
    Dir(CString, CString),
    File {
        src: CString,
        dst: CString,
        ro: bool,
        exec: bool,
    },
}
struct Plan {
    ops: Vec<Op>,
    args: Vec<CString>,
    envs: Vec<CString>,
    binary: CString,
    newroot: CString,
    input_target: CString,
    seccomp: Vec<libc::sock_filter>,
    input: OwnedFd,
    export: OwnedFd,
    input_size: u64,
    uid: u32,
    gid: u32,
    limits: Limits,
    err_w: RawFd,
    pipe_r: RawFd,
    gate_r: RawFd,
}

fn cp(p: &Path) -> Result<CString, ErrorCode> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| ErrorCode::Internal)
}
fn clean_abs(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn kill_reap(pid: libc::pid_t) -> bool {
    let deadline = Instant::now() + Duration::from_millis(REAP_TIMEOUT_MS);
    let mut status: libc::c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid
            || (r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub(crate) fn parse_proc_stat_start_ticks(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    stat.get(close + 2..)?
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}
pub(crate) fn proc_start_ticks(pid: libc::pid_t) -> Result<u64, ErrorCode> {
    if pid <= 0 {
        return Err(ErrorCode::Internal);
    }
    let text =
        std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| ErrorCode::Internal)?;
    parse_proc_stat_start_ticks(&text).ok_or(ErrorCode::Internal)
}
pub(crate) fn verify_pid_identity(pid: libc::pid_t, expected_start: u64) -> bool {
    pid > 0 && expected_start > 0 && proc_start_ticks(pid).ok() == Some(expected_start)
}
fn open_verified_pidfd(pid: libc::pid_t, expected_start: u64) -> Option<RawFd> {
    if !verify_pid_identity(pid, expected_start) {
        return None;
    }
    let pidfd = unsafe {
        libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) as RawFd
    };
    if pidfd < 0 {
        return None;
    }
    if !verify_pid_identity(pid, expected_start) {
        unsafe { libc::close(pidfd) };
        return None;
    }
    Some(pidfd)
}
pub(crate) fn signal_verified_pidfd(
    pid: libc::pid_t,
    expected_start: u64,
    signal: libc::c_int,
) -> bool {
    let Some(pidfd) = open_verified_pidfd(pid, expected_start) else {
        return false;
    };
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd as libc::c_long,
            signal as libc::c_long,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_long,
        ) == 0
    };
    unsafe { libc::close(pidfd) };
    sent
}
pub(super) fn terminate_handle(handle: &mut CellHandle) -> bool {
    if handle.pid <= 0 {
        if handle.pidfd >= 0 {
            unsafe { libc::close(handle.pidfd) };
            handle.pidfd = -1;
        }
        handle.pid_start_ticks = 0;
        return true;
    }
    if handle.pidfd >= 0 {
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                handle.pidfd as libc::c_long,
                libc::SIGKILL as libc::c_long,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_long,
            );
            libc::close(handle.pidfd);
        }
        handle.pidfd = -1;
    } else if handle.pid_start_ticks > 0 {
        let _ = signal_verified_pidfd(handle.pid, handle.pid_start_ticks, libc::SIGKILL);
    }
    let dead = kill_reap(handle.pid);
    if dead {
        handle.pid = -1;
        handle.pid_start_ticks = 0;
    }
    dead
}
fn cleanup_root(root_dir: &Path) {
    if !clean_abs(root_dir) {
        return;
    }
    let root = root_dir.join("root");
    if let Ok(c) = cp(&root) {
        unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
    }
    let _ = std::fs::remove_dir_all(&root);
}
/// Spawn one parser cell. Returned PID is PID 1 of the cell (host view); the
/// lifecycle layer owns cgroup/freeze/state and overrides the handle fields.
/// Spawn one parser cell up to the start barrier: namespaces, mount tree,
/// credentials and the pinned input are ready, but PID 1 waits for
/// [`start`]. The lifecycle layer must attach the verified cgroup first.
pub fn spawn(spec: &CellSpec) -> Result<CellHandle, ErrorCode> {
    let mut plan = build_plan(spec)?;
    let mut pipe = [0 as RawFd; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(ErrorCode::SandboxUnavailable);
    }
    let pipe_r = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let pipe_w = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
    let mut gate = [0 as RawFd; 2];
    if unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(ErrorCode::SandboxUnavailable);
    }
    let gate_r = unsafe { OwnedFd::from_raw_fd(gate[0]) };
    let gate_w = unsafe { OwnedFd::from_raw_fd(gate[1]) };
    plan.err_w = pipe_w.as_raw_fd();
    plan.pipe_r = pipe_r.as_raw_fd();
    plan.gate_r = gate_r.as_raw_fd();
    let child = unsafe {
        libc::syscall(
            libc::SYS_clone,
            CLONE_FLAGS as libc::c_long,
            0 as libc::c_long,
            0 as libc::c_long,
            0 as libc::c_long,
            0 as libc::c_long,
        ) as libc::pid_t
    };
    if child == 0 {
        // The child keeps the read end (raw fd in the plan) and must close the
        // gate write end so the parent's release write can never be self-served.
        drop(gate_w);
        std::mem::forget(gate_r);
        unsafe { child_main(&plan) }
    }
    if child < 0 {
        return Err(ErrorCode::SandboxUnavailable);
    }
    drop(pipe_w);
    drop(gate_r);
    let pid_start_ticks = proc_start_ticks(child).unwrap_or(0);
    let pidfd = if pid_start_ticks > 0 {
        open_verified_pidfd(child, pid_start_ticks).unwrap_or(-1)
    } else {
        -1
    };
    Ok(CellHandle {
        pid: child,
        pid_start_ticks,
        pidfd,
        uuid: spec.uuid.clone(),
        generation: spec.generation,
        cgroup_id: 0,
        cgroup_path: PathBuf::new(),
        root_dir: spec.root_dir.clone(),
        export_fd: spec.export_fd,
        export_path: spec.export_path.clone(),
        started_at: 0,
        expires_at: 0,
        gate_fd: gate_w.into_raw_fd(),
        sync_fd: pipe_r.into_raw_fd(),
    })
}

/// Kill + reap one cell (idempotent) and drop its private tmpfs directory.
pub fn kill(handle: &mut CellHandle) -> Result<(), ErrorCode> {
    if handle.pid <= 0 {
        if handle.pidfd >= 0 {
            unsafe { libc::close(handle.pidfd) };
            handle.pidfd = -1;
        }
        return Err(ErrorCode::UnknownCell);
    }
    if handle.gate_fd >= 0 {
        unsafe { libc::close(handle.gate_fd) };
        handle.gate_fd = -1;
    }
    if handle.sync_fd >= 0 {
        unsafe { libc::close(handle.sync_fd) };
        handle.sync_fd = -1;
    }
    let dead = terminate_handle(handle);
    cleanup_root(&handle.root_dir);
    if dead {
        Ok(())
    } else {
        Err(ErrorCode::BurnFailed)
    }
}
