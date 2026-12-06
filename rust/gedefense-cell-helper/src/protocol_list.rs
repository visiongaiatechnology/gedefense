// STATUS: DIAMANT VGT SUPREME
// CELL_LIST payload codec (VGT5 protocol). Split from protocol.rs to keep both files reviewable.
#![allow(dead_code)]

use super::*;

pub fn encode_list_payload(rows: &[Vec<(&str, String)>]) -> Result<Vec<u8>, ErrorCode> {
    let mut out = format!("count={}", rows.len()).into_bytes();
    for row in rows {
        out.push(b'\n');
        out.extend_from_slice(&encode_fields(row)?);
    }
    if out.len() > MAX_RESPONSE_PAYLOAD {
        return Err(ErrorCode::Internal);
    }
    Ok(out)
}
/// Parse a `CELL_LIST` payload (count must match row count).
pub fn parse_list_payload(payload: &[u8]) -> Result<Vec<BTreeMap<String, String>>, ErrorCode> {
    let text = std::str::from_utf8(payload).map_err(|_| ErrorCode::BadRequest)?;
    let mut lines = text.split('\n');
    let count = check_num(
        lines
            .next()
            .ok_or(ErrorCode::BadRequest)?
            .strip_prefix("count=")
            .ok_or(ErrorCode::BadRequest)?,
        0,
        64,
    )?;
    let mut rows = Vec::new();
    for row in lines {
        let mut fields = BTreeMap::new();
        for part in row.split('\u{1f}') {
            let (k, v) = part.split_once('=').ok_or(ErrorCode::BadRequest)?;
            fields.insert(k.to_string(), v.to_string());
        }
        rows.push(fields);
    }
    if rows.len() as u64 != count {
        return Err(ErrorCode::BadRequest);
    }
    Ok(rows)
}
