//! Resource and input bounds for a parser cell: hostile-spec validation,
//! export/input descriptor checks, high-FD duplication for the child, and
//! `setrlimit(2)` enforcement. Numeric ceilings come from `types::Limits`.

use super::*;

pub(super) fn validate_spec(spec: &CellSpec) -> Result<(), ErrorCode> {
    if !is_hex(&spec.uuid, 32) {
        return Err(ErrorCode::BadRequest);
    }
    spec.limits.validate()?;
    if !clean_abs(&spec.root_dir) || !clean_abs(&spec.binary) || !clean_abs(&spec.input_path) {
        return Err(ErrorCode::ProfileInvalid);
    }
    let md = std::fs::symlink_metadata(&spec.binary).map_err(|_| ErrorCode::ProfileInvalid)?;
    if md.file_type().is_symlink() || !md.is_file() || md.uid() != 0 || md.mode() & 0o111 == 0 {
        return Err(ErrorCode::ProfileInvalid);
    }
    if spec.argv.is_empty()
        || spec.argv.len() > MAX_ARGV
        || spec.argv.iter().any(|a| a.is_empty() || a.len() > 4096)
    {
        return Err(ErrorCode::ProfileInvalid);
    }
    if spec
        .argv
        .iter()
        .map(|a| a.matches("{input}").count())
        .sum::<usize>()
        > 1
    {
        return Err(ErrorCode::ProfileInvalid);
    }
    Ok(())
}
pub(super) fn check_export_fd(fd: RawFd) -> Result<(), ErrorCode> {
    let fl = if fd < 0 {
        -1
    } else {
        unsafe { libc::fcntl(fd, libc::F_GETFL) }
    };
    if fl < 0 || fl & libc::O_ACCMODE == libc::O_RDONLY {
        Err(ErrorCode::Internal)
    } else {
        Ok(())
    }
}
pub(super) fn open_input(spec: &CellSpec) -> Result<OwnedFd, ErrorCode> {
    let Some(preopened) = spec.input_fd.as_ref() else {
        return Err(ErrorCode::InputInvalid);
    };
    let fd = unsafe { libc::fcntl(preopened.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(ErrorCode::InputInvalid);
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let size = spec.input_size;
    let ok = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } == 0
        && unsafe { libc::fstat(fd, &mut st) } == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFREG
        && st.st_size as u64 == size
        && size > 0
        && size <= HARD_MAX_INPUT_BYTES;
    if !ok {
        unsafe { libc::close(fd) };
        return Err(ErrorCode::InputInvalid);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
/// Dup above the child's fixed low numbers, keeping it inheritable.
pub(super) fn dup_high(fd: RawFd) -> Result<OwnedFd, ErrorCode> {
    let mut d = unsafe { libc::fcntl(fd, libc::F_DUPFD, 100) };
    if d == ERR_FD {
        let d2 = unsafe { libc::fcntl(fd, libc::F_DUPFD, ERR_FD + 1) };
        unsafe { libc::close(d) };
        d = d2;
    }
    if d < 0 {
        return Err(ErrorCode::Internal);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(d) })
}

pub(super) unsafe fn rlimits(plan: &Plan) -> bool {
    let l = plan.limits;
    let lim = |cur: u64| libc::rlimit {
        rlim_cur: cur as libc::rlim_t,
        rlim_max: cur as libc::rlim_t,
    };
    libc::setrlimit(libc::RLIMIT_NOFILE, &lim(64)) == 0
        && libc::setrlimit(libc::RLIMIT_NPROC, &lim(64)) == 0
        && libc::setrlimit(libc::RLIMIT_CORE, &lim(0)) == 0
        && libc::setrlimit(libc::RLIMIT_FSIZE, &lim(l.max_export_bytes)) == 0
        && libc::setrlimit(libc::RLIMIT_CPU, &lim(l.ttl_seconds.saturating_add(5))) == 0
        && libc::setrlimit(libc::RLIMIT_AS, &lim(l.max_rss_bytes)) == 0
}
