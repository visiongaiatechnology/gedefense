//! VGT5 Unix-socket listener and per-connection framing loop: bounded line
//! reads, HMAC/peer/ts/replay authentication, dispatch hand-off and bounded
//! responses with optional FD transfer (`SCM_RIGHTS`).

use super::cli::Cli;
use super::dispatch::dispatch;
use crate::ipc_io::{read_line_bounded, send_err};
use crate::lifecycle::{self, CellRegistry, TimeSample};
use crate::protocol::{self, ReplayCache};
use crate::types::{ErrorCode, Profile};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

pub(crate) fn setup_listener(
    path: &Path,
    owner_uid: u32,
    gid: u32,
) -> Result<UnixListener, ErrorCode> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| ErrorCode::Internal)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            use std::os::unix::fs::FileTypeExt;
            if !md.file_type().is_socket() {
                return Err(ErrorCode::Internal);
            }
            std::fs::remove_file(path).map_err(|_| ErrorCode::Internal)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ErrorCode::Internal),
    }
    let listener = UnixListener::bind(path).map_err(|_| ErrorCode::Internal)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|_| ErrorCode::Internal)?;
    use std::os::unix::ffi::OsStrExt;
    let cpath =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| ErrorCode::Internal)?;
    // SAFETY: valid NUL-terminated path; chown(2) result is checked.
    if unsafe { libc::chown(cpath.as_ptr(), owner_uid, gid) } != 0 {
        return Err(ErrorCode::Internal);
    }
    Ok(listener)
}

pub(crate) fn handle_connection(
    stream: UnixStream,
    key: &[u8],
    profiles: &[Profile],
    cli: &Cli,
    registry: &mut CellRegistry,
    peer_uid: u32,
    replay: &mut ReplayCache,
) -> Result<(), ErrorCode> {
    let peer = protocol::peer_uid(stream.as_raw_fd())?;
    let mut writer = stream.try_clone().map_err(|_| ErrorCode::Internal)?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let mut reader = std::io::BufReader::new(&stream);
    for _ in 0..protocol::MAX_REQUESTS_PER_CONNECTION {
        let line = match read_line_bounded(&mut reader)? {
            Some(line) => line,
            None => return Ok(()),
        };
        if line.len() > protocol::MAX_REQUEST_BYTES {
            return send_err(&mut writer, "0000000000000000", ErrorCode::BadRequest, key);
        }
        let line_str = String::from_utf8_lossy(&line);
        let id = protocol::request_id_or_zeros(&line_str);
        let req = match protocol::parse_request(
            &line_str,
            key,
            peer,
            peer_uid,
            lifecycle::wall_s(),
            replay,
        ) {
            Ok(req) => req,
            Err(code) => {
                send_err(&mut writer, &id, code, key)?;
                if matches!(
                    code,
                    ErrorCode::BadMac | ErrorCode::Stale | ErrorCode::Replay
                ) {
                    return Ok(());
                }
                continue;
            }
        };
        let reply = match dispatch(&req, profiles, cli, registry) {
            Ok(reply) => reply,
            Err(code) => {
                send_err(&mut writer, &req.id, code, key)?;
                continue;
            }
        };
        let response = match (&reply.raw, reply.fd) {
            (Some(raw), _) => protocol::encode_ok_raw(&req.id, raw, key)?,
            (None, _) => protocol::encode_ok(&req.id, &reply.fields, key)?,
        };
        match reply.fd {
            Some(fd) => protocol::send_fd(writer.as_raw_fd(), fd, &response)?,
            None => writer
                .write_all(&response)
                .map_err(|_| ErrorCode::Internal)?,
        }
        // Reap expired cells inside the connection loop too so a busy or
        // long-lived client cannot stall TTL enforcement (LIN-M05).
        let burned = registry.expire_due(TimeSample::now());
        if burned > 0 {
            eprintln!("ttl-burn: {} cell(s)", burned);
        }
    }
    Ok(())
}
