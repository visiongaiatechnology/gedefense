//! Bounded request framing and error replies of the cell-helper socket loop.

use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;

use crate::protocol;
use crate::types::ErrorCode;

pub(crate) fn send_err(
    writer: &mut UnixStream,
    id: &str,
    code: ErrorCode,
    key: &[u8],
) -> Result<(), ErrorCode> {
    writer
        .write_all(&protocol::encode_err(id, code, key)?)
        .map_err(|_| ErrorCode::Internal)
}
/// Read one newline-terminated request line, bounded to `MAX_REQUEST_BYTES`+1.
pub(crate) fn read_line_bounded<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, ErrorCode> {
    let mut out: Vec<u8> = Vec::with_capacity(256);
    loop {
        let chunk = reader.fill_buf().map_err(|_| ErrorCode::BadRequest)?;
        if chunk.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        let pos = chunk.iter().position(|b| *b == b'\n');
        let take = pos.map(|p| p + 1).unwrap_or(chunk.len());
        if out.len() + take > protocol::MAX_REQUEST_BYTES + 1 {
            return Err(ErrorCode::BadRequest);
        }
        out.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if pos.is_some() {
            return Ok(Some(out));
        }
    }
}
