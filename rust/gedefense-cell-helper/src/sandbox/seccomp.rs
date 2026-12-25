//! Child-side execution stage of a parser cell: inherit the error pipe,
//! apply the prepared mount plan in the fresh namespaces, drop credentials
//! and rlimits, wait for the FIND-001 cgroup gate, install the seccomp
//! filter and `execve` the pinned parser (PID 1 then reaps and exits).
//! Child error codes travel to the parent through the sync pipe.

use super::*;

pub(super) unsafe fn fail(code: u32) -> ! {
    libc::write(ERR_FD, code.to_le_bytes().as_ptr().cast(), 4);
    libc::_exit(126)
}
/// Child entry point; never returns (final `execve` or `_exit`).
pub(super) unsafe fn child_main(plan: &Plan) -> ! {
    if libc::prctl(
        libc::PR_SET_PDEATHSIG,
        libc::SIGKILL as libc::c_ulong,
        0,
        0,
        0,
    ) != 0
        || libc::dup2(plan.err_w, ERR_FD) < 0
    {
        libc::_exit(126);
    }
    libc::fcntl(ERR_FD, libc::F_SETFD, libc::FD_CLOEXEC);
    if plan.err_w != ERR_FD {
        libc::close(plan.err_w);
    }
    if plan.pipe_r != ERR_FD {
        libc::close(plan.pipe_r);
    }
    if libc::mount(
        std::ptr::null(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        fail(11);
    }
    for (i, op) in plan.ops.iter().enumerate() {
        if !run_op(op) {
            fail(20 + i as u32);
        }
    }
    if !materialize_input(plan) {
        fail(13);
    }
    if !bind(&plan.input_target, &plan.input_target) || !remount(&plan.input_target, true) {
        fail(14);
    }
    if !pivot(plan) {
        fail(15);
    }
    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
    if devnull < 0 {
        fail(16);
    }
    for fd in 0..3 {
        if libc::dup2(devnull, fd) < 0 {
            fail(17);
        }
    }
    if devnull > 2 {
        libc::close(devnull);
    }
    if libc::dup2(plan.export.as_raw_fd(), EXPORT_FD) < 0 {
        fail(18);
    }
    libc::fcntl(EXPORT_FD, libc::F_SETFD, 0);
    if !creds(plan) {
        fail(19);
    }
    if !rlimits(plan) {
        fail(25);
    }
    libc::umask(0o077);
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        fail(22);
    }
    let mut argv: [*const libc::c_char; 40] = [std::ptr::null(); 40];
    let mut envp: [*const libc::c_char; 40] = [std::ptr::null(); 40];
    if plan.args.len() >= argv.len() || plan.envs.len() >= envp.len() {
        fail(26);
    }
    for (i, a) in plan.args.iter().enumerate() {
        argv[i] = a.as_ptr();
    }
    for (i, e) in plan.envs.iter().enumerate() {
        envp[i] = e.as_ptr();
    }
    // FIND-001 start barrier: PID 1 has completed its namespace/mount/credential
    // setup but must not fork/exec the parser before the trusted parent attached
    // this PID to the target cgroup v2. cgroup membership is inherited by the
    // forked parser, so attach-before-fork closes the race instead of moving the
    // already-forked parser afterwards (which cgroup v2 never does). Consume the
    // gate before the descriptor sweep closes the inherited read end.
    if !super::start::wait_gate(plan.gate_r) {
        fail(27);
    }
    libc::close(plan.gate_r);
    for fd in 4..1024 {
        if fd != ERR_FD {
            libc::close(fd);
        }
    }
    let parser = libc::syscall(libc::SYS_fork) as libc::pid_t; // PID 1 = reaper
    if parser < 0 {
        fail(23);
    }
    if parser == 0 {
        if libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        ) != 0
        {
            fail(24);
        }
        if crate::seccomp::install_program(&plan.seccomp).is_err() {
            fail(E_SECCOMP);
        }
        libc::execve(plan.binary.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail(E_EXEC);
    }
    for fd in 3..1024 {
        if fd != ERR_FD {
            libc::close(fd);
        }
    }
    if crate::seccomp::install_program(&plan.seccomp).is_err() {
        fail(E_SECCOMP);
    }
    libc::close(ERR_FD);
    let mut status: libc::c_int = 0;
    loop {
        let w = libc::wait4(-1, &mut status, 0, std::ptr::null_mut());
        if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
    libc::_exit(0)
}
/// EOF = parser exec succeeded; 4 bytes = child error code.
pub(super) fn sync_wait(read_fd: RawFd) -> Result<(), ErrorCode> {
    let deadline = Instant::now() + Duration::from_millis(SYNC_TIMEOUT_MS);
    let mut buf = [0u8; 4];
    let mut got = 0usize;
    while got < buf.len() {
        let ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        if ms == 0 {
            return Err(ErrorCode::SandboxUnavailable);
        }
        let mut pfd = libc::pollfd {
            fd: read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, ms) };
        if pr < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if pr <= 0 {
            return Err(ErrorCode::SandboxUnavailable);
        }
        let n = unsafe { libc::read(read_fd, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if n <= 0 {
            return if got == 0 {
                Ok(())
            } else {
                Err(ErrorCode::SandboxUnavailable)
            };
        }
        got += n as usize;
    }
    let code = u32::from_le_bytes(buf);
    Err(match code {
        E_SECCOMP | E_EXEC => ErrorCode::SandboxUnavailable,
        13 => ErrorCode::InputInvalid,
        _ => ErrorCode::SandboxUnavailable,
    })
}
