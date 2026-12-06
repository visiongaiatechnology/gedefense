// STATUS: DIAMANT VGT SUPREME
// SCM_RIGHTS descriptor transport (VGT5 protocol). Split from protocol.rs to keep both files reviewable.
#![allow(dead_code)]

use super::*;

/// `SO_PEERCRED` UID check (Linux).

pub fn peer_uid(fd: RawFd) -> Result<u32, ErrorCode> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid buffers sized for `struct ucred`; SO_PEERCRED fills exactly one.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(ErrorCode::BadRequest);
    }
    Ok(cred.uid)
}
/// Send exactly one FD via `SCM_RIGHTS` together with `data`.
pub fn send_fd(fd: RawFd, fd_to_send: RawFd, data: &[u8]) -> Result<(), ErrorCode> {
    if data.is_empty() || data.len() > MAX_RESPONSE_BYTES {
        return Err(ErrorCode::Internal);
    }
    // SAFETY: all pointers refer to stack storage valid for the syscall duration;
    // CMSG_SPACE sizes the control buffer exactly for one RawFd.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(ErrorCode::Internal);
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(
            &fd_to_send as *const RawFd,
            libc::CMSG_DATA(cmsg) as *mut RawFd,
            1,
        );
        if libc::sendmsg(fd, &msg, 0) < 0 {
            return Err(ErrorCode::Internal);
        }
    }
    Ok(())
}
/// Receive exactly one FD via `SCM_RIGHTS` plus the accompanying data bytes.
pub fn recv_fd(fd: RawFd, max_data: usize) -> Result<(RawFd, Vec<u8>), ErrorCode> {
    let cap = max_data.min(MAX_RESPONSE_BYTES).max(1);
    let mut data = vec![0u8; cap];
    // SAFETY: buffers are valid; kernel fills iov/control and reports lengths.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len();
        let n = libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(ErrorCode::Internal);
        }
        let mut received: Option<RawFd> = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                if (*cmsg).cmsg_len < libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize {
                    return Err(ErrorCode::BadRequest);
                }
                received = Some(std::ptr::read_unaligned(
                    libc::CMSG_DATA(cmsg) as *const RawFd
                ));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        data.truncate(n as usize);
        received.map(|f| (f, data)).ok_or(ErrorCode::BadRequest)
    }
}
