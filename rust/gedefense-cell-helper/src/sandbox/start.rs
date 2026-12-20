//! FIND-001 start barrier (child module of `sandbox`): PID 1 waits for the
//! trusted parent to attach the verified cgroup before it forks/execs the parser.

use super::*;

/// Blocks until the trusted parent releases the start gate. The gate is
/// CLOEXEC, read-only in the child, and bounded by the same 15 s sync budget.
pub(super) unsafe fn wait_gate(read_fd: RawFd) -> bool {
    if read_fd < 0 {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(SYNC_TIMEOUT_MS);
    let mut byte = [0u8; 1];
    loop {
        let ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        if ms == 0 {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd: read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = libc::poll(&mut pfd, 1, ms);
        if pr < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if pr <= 0 {
            return false;
        }
        let n = libc::read(read_fd, byte.as_mut_ptr().cast(), 1);
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return n == 1;
    }
}

/// Releases the start gate and waits for the parser `execve` result. This is
/// called only after the lifecycle layer verified the cgroup attachment.
pub fn start(handle: &mut CellHandle) -> Result<(), ErrorCode> {
    if handle.pid <= 0 || handle.gate_fd < 0 || handle.sync_fd < 0 {
        return Err(ErrorCode::SandboxUnavailable);
    }
    let gate_fd = handle.gate_fd;
    let sync_fd = handle.sync_fd;
    handle.gate_fd = -1;
    handle.sync_fd = -1;
    let released = unsafe { libc::write(gate_fd, b"G".as_ptr().cast(), 1) };
    let release_error = if released != 1 {
        std::io::Error::last_os_error()
    } else {
        std::io::Error::from_raw_os_error(0)
    };
    unsafe { libc::close(gate_fd) };
    if released != 1 {
        let _ = terminate_handle(handle);
        cleanup_root(&handle.root_dir);
        return Err(match release_error.raw_os_error() {
            Some(libc::EPIPE) => ErrorCode::SandboxUnavailable,
            _ => ErrorCode::Internal,
        });
    }
    let sync = sync_wait(sync_fd);
    unsafe { libc::close(sync_fd) };
    if let Err(error) = sync {
        let _ = terminate_handle(handle);
        cleanup_root(&handle.root_dir);
        return Err(error);
    }
    Ok(())
}
