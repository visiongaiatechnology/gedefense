//! VGT5 line protocol (POINT2 spec §3): Unix socket, HMAC-SHA-512, ±30 s,
//! replay cache, SCM_RIGHTS for exactly one export FD. No JSON/TOML.
//!
//! ```text
//! req : "VGT5" ␟ id-hex16 ␟ ts ␟ COMMAND ␟ b64url(payload) ␟ mac-hex128 \n
//! resp: "VGT5R" ␟ id-hex16 ␟ OK|ERR ␟ b64url(payload) ␟ mac-hex128 \n
//! mac(req) = HMAC-SHA-512(key, MAC_DOMAIN_V2 || "VGT5" ␟ id ␟ ts ␟ command ␟ b64payload)
//! mac(resp)= HMAC-SHA-512(key, MAC_DOMAIN_V2 || "VGT5R" ␟ id ␟ status ␟ b64payload)
//! ```
//! `CELL_LIST` payload = `count=N\n` + one 8-field `k=v` row per cell.
//! `id-hex16` = 16 hex chars; MAC = 128 hex chars (URL_SAFE_NO_PAD canonical).
#![allow(dead_code)] // client-parity helpers (`encode_request`, `parse_response`) are test/tooling-only

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::os::fd::RawFd;

use crate::types::{
    is_hex, is_payload_value, ErrorCode, HARD_MAX_INPUT_BYTES, MAX_TTL_SECONDS, MIN_TTL_SECONDS,
};

pub const SEP: u8 = 0x1f;
/// Versioned cross-language MAC domain (must match control/parser_cells_client.go).
pub const MAC_DOMAIN_V2: &[u8] = b"VGT-GEDEFENSE-CELL-MAC-V2\x00";
pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_RESPONSE_BYTES: usize = 65536;
pub const TIME_WINDOW_SECS: u64 = 30;
pub const REPLAY_CACHE_CAPACITY: usize = 4096;
pub const MAX_REQUESTS_PER_CONNECTION: usize = 64;
pub const MAX_REQUEST_PAYLOAD: usize = 4096;
pub const MAX_RESPONSE_PAYLOAD: usize = 48 * 1024;
const MAX_RSS_WIRE: u64 = 16 * 1024 * 1024 * 1024;
const MAX_PIDS_WIRE: u64 = 1024;

type HmacSha512 = Hmac<Sha512>;

macro_rules! commands {
    ($( $variant:ident => $wire:literal ),* $(,)?) => {
/// Closed VGT5 command set.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Command { $( $variant ),* }
        impl Command {
            pub const ALL: [Command; 8] = [ $( Command::$variant ),* ];
            pub fn as_str(self) -> &'static str { match self { $( Command::$variant => $wire ),* } }
            pub fn from_str(s: &str) -> Option<Command> {
                Command::ALL.iter().copied().find(|c| c.as_str() == s)
            }
        }
    };
}
commands! {
    CellCapabilities => "CELL_CAPABILITIES", CellCreate => "CELL_CREATE", CellList => "CELL_LIST",
    CellFreeze => "CELL_FREEZE", CellUnfreeze => "CELL_UNFREEZE", CellBurn => "CELL_BURN",
    CellExportRead => "CELL_EXPORT_READ", CellHealth => "CELL_HEALTH",
}
/// Authenticated, fully validated request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub ts: u64,
    pub command: Command,
    pub fields: BTreeMap<String, String>,
}
impl Request {
    pub fn get(&self, name: &str) -> Result<&str, ErrorCode> {
        self.fields
            .get(name)
            .map(|s| s.as_str())
            .ok_or(ErrorCode::BadRequest)
    }
    pub fn get_u64(&self, name: &str) -> Result<u64, ErrorCode> {
        self.get(name)?
            .parse::<u64>()
            .map_err(|_| ErrorCode::BadRequest)
    }
}
/// Bounded ID-based replay cache (FIFO eviction, spec §3).
#[derive(Clone, Debug)]
pub struct ReplayCache {
    seen: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}
impl ReplayCache {
    pub fn new(cap: usize) -> Self {
        ReplayCache {
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }
    /// Returns `true` on first sight, `false` for a replayed ID.
    pub fn check_and_insert(&mut self, id: &str) -> bool {
        if self.seen.contains(id) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(id.to_string());
        self.order.push_back(id.to_string());
        true
    }
    pub fn len(&self) -> usize {
        self.order.len()
    }
}
fn mac_parts(key: &[u8], parts: &[&[u8]]) -> Result<HmacSha512, ErrorCode> {
    let mut mac = HmacSha512::new_from_slice(key).map_err(|_| ErrorCode::Internal)?;
    mac.update(MAC_DOMAIN_V2);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            mac.update(&[SEP]);
        }
        mac.update(part);
    }
    Ok(mac)
}
fn mac_hex(key: &[u8], parts: &[&[u8]]) -> Result<String, ErrorCode> {
    Ok(hex::encode(mac_parts(key, parts)?.finalize().into_bytes()))
}
fn verify_mac(key: &[u8], parts: &[&[u8]], mac_hex_value: &str) -> Result<(), ErrorCode> {
    if !is_hex(mac_hex_value, 128) {
        return Err(ErrorCode::BadMac);
    }
    let mut raw = [0u8; 64];
    hex::decode_to_slice(mac_hex_value, &mut raw).map_err(|_| ErrorCode::BadMac)?;
    mac_parts(key, parts)?
        .verify_slice(&raw)
        .map_err(|_| ErrorCode::BadMac)
}
fn encode_fields(fields: &[(&str, String)]) -> Result<Vec<u8>, ErrorCode> {
    let mut out = Vec::with_capacity(256);
    for (i, (k, v)) in fields.iter().enumerate() {
        let key_ok = k
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !is_payload_value(v) || !key_ok {
            return Err(ErrorCode::Internal);
        }
        if i > 0 {
            out.push(SEP);
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
    }
    Ok(out)
}
/// Encode a canonical request line (test/tooling parity, ends with `\n`).
pub fn encode_request(
    id: &str,
    ts: u64,
    command: Command,
    fields: &[(&str, String)],
    key: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if !is_hex(id, 16) {
        return Err(ErrorCode::Internal);
    }
    let b64 = URL_SAFE_NO_PAD.encode(&encode_fields(fields)?);
    let ts_s = ts.to_string();
    let mac = mac_hex(
        key,
        &[
            b"VGT5",
            id.as_bytes(),
            ts_s.as_bytes(),
            command.as_str().as_bytes(),
            b64.as_bytes(),
        ],
    )?;
    let line = format!(
        "VGT5\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\n",
        id,
        ts_s,
        command.as_str(),
        b64,
        mac
    );
    if line.len() > MAX_REQUEST_BYTES {
        return Err(ErrorCode::BadRequest);
    }
    Ok(line.into_bytes())
}
/// Parse + authenticate one request (peer UID must be pre-resolved, see [`peer_uid`]).
pub fn parse_request(
    line: &str,
    key: &[u8],
    peer_uid: u32,
    expected_uid: u32,
    now: u64,
    replay: &mut ReplayCache,
) -> Result<Request, ErrorCode> {
    if peer_uid != expected_uid || line.len() > MAX_REQUEST_BYTES || line.bytes().any(|b| b == 0) {
        return Err(ErrorCode::BadRequest);
    }
    let line = line.trim_end_matches(['\n', '\r']);
    let parts: Vec<&str> = line.split('\u{1f}').collect();
    // Token 4 (payload) may be empty for commands without fields.
    if parts.len() != 6 || [0usize, 1, 2, 3, 5].iter().any(|i| parts[*i].is_empty()) {
        return Err(ErrorCode::BadRequest);
    }
    let (id, b64) = (parts[1], parts[4]);
    if parts[0] != "VGT5" || !is_hex(id, 16) {
        return Err(ErrorCode::BadRequest);
    }
    let ts = parse_u64(parts[2])?;
    let command = Command::from_str(parts[3]).ok_or(ErrorCode::UnknownCommand)?;
    if b64.len() > MAX_REQUEST_PAYLOAD * 2
        || !b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ErrorCode::BadRequest);
    }
    let payload = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| ErrorCode::BadRequest)?;
    if URL_SAFE_NO_PAD.encode(&payload) != b64 || payload.len() > MAX_REQUEST_PAYLOAD {
        return Err(ErrorCode::BadRequest);
    }
    verify_mac(
        key,
        &[
            b"VGT5",
            id.as_bytes(),
            parts[2].as_bytes(),
            parts[3].as_bytes(),
            b64.as_bytes(),
        ],
        parts[5],
    )?;
    if now.abs_diff(ts) > TIME_WINDOW_SECS {
        return Err(ErrorCode::Stale);
    }
    let fields = parse_payload(&payload, command)?;
    if !replay.check_and_insert(id) {
        return Err(ErrorCode::Replay);
    }
    Ok(Request {
        id: id.to_string(),
        ts,
        command,
        fields,
    })
}
fn parse_u64(s: &str) -> Result<u64, ErrorCode> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErrorCode::BadRequest);
    }
    s.parse::<u64>().map_err(|_| ErrorCode::BadRequest)
}
fn check_num(value: &str, min: u64, max: u64) -> Result<u64, ErrorCode> {
    let n = parse_u64(value)?;
    if n < min || n > max {
        return Err(ErrorCode::BadRequest);
    }
    Ok(n)
}
fn parse_payload(payload: &[u8], command: Command) -> Result<BTreeMap<String, String>, ErrorCode> {
    let text = std::str::from_utf8(payload).map_err(|_| ErrorCode::BadRequest)?;
    let mut fields = BTreeMap::new();
    if !text.is_empty() {
        for part in text.split('\u{1f}') {
            let (k, v) = part.split_once('=').ok_or(ErrorCode::BadRequest)?;
            if k.is_empty() || v.contains('=') || !is_payload_value(v) {
                return Err(ErrorCode::BadRequest);
            }
            if fields.insert(k.to_string(), v.to_string()).is_some() {
                return Err(ErrorCode::BadRequest);
            }
        }
    }
    validate_fields(command, &fields)?;
    Ok(fields)
}
fn validate_fields(command: Command, fields: &BTreeMap<String, String>) -> Result<(), ErrorCode> {
    let required: &[&str] = match command {
        Command::CellCapabilities | Command::CellList | Command::CellHealth => &[],
        Command::CellCreate => &[
            "profile",
            "input_token",
            "input_sha256",
            "input_size",
            "ttl_seconds",
            "max_rss_bytes",
            "max_pids",
        ],
        Command::CellFreeze | Command::CellUnfreeze => &["uuid", "generation", "cgroup_id"],
        Command::CellBurn => &["uuid", "generation", "cgroup_id", "evidence_id", "reason"],
        Command::CellExportRead => &["uuid", "generation"],
    };
    if fields.len() != required.len() || !required.iter().all(|n| fields.contains_key(*n)) {
        return Err(ErrorCode::BadRequest);
    }
    match command {
        Command::CellCreate => {
            let profile = fields["profile"].as_str();
            if profile.len() > 64
                || !profile
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            {
                return Err(ErrorCode::BadRequest);
            }
            if !is_hex(&fields["input_token"], 32) || !is_hex(&fields["input_sha256"], 64) {
                return Err(ErrorCode::BadRequest);
            }
            check_num(&fields["input_size"], 1, HARD_MAX_INPUT_BYTES)?;
            check_num(&fields["ttl_seconds"], MIN_TTL_SECONDS, MAX_TTL_SECONDS)?;
            check_num(&fields["max_rss_bytes"], 1, MAX_RSS_WIRE)?;
            check_num(&fields["max_pids"], 1, MAX_PIDS_WIRE)?;
        }
        Command::CellFreeze
        | Command::CellUnfreeze
        | Command::CellBurn
        | Command::CellExportRead => {
            if !is_hex(&fields["uuid"], 32) {
                return Err(ErrorCode::BadRequest);
            }
            check_num(&fields["generation"], 1, u64::MAX)?;
            if command != Command::CellExportRead {
                check_num(&fields["cgroup_id"], 1, u64::MAX)?;
            }
            if command == Command::CellBurn
                && (fields["evidence_id"].len() > 128 || fields["reason"].len() > 64)
            {
                return Err(ErrorCode::BadRequest);
            }
        }
        Command::CellCapabilities | Command::CellList | Command::CellHealth => {}
    }
    Ok(())
}
/// Best-effort request ID for an ERR reply when the line itself is invalid.
pub fn request_id_or_zeros(line: &str) -> String {
    line.split('\u{1f}')
        .nth(1)
        .filter(|s| is_hex(s, 16))
        .unwrap_or("0000000000000000")
        .to_string()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Err,
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Err => "ERR",
        }
    }
}
/// Parsed response (client tests / Go parity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub id: String,
    pub status: Status,
    pub raw_payload: Vec<u8>,
    pub fields: BTreeMap<String, String>,
}
pub fn encode_ok(id: &str, fields: &[(&str, String)], key: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    encode_line(id, Status::Ok, &encode_fields(fields)?, key)
}
pub fn encode_err(id: &str, code: ErrorCode, key: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    encode_line(
        id,
        Status::Err,
        &encode_fields(&[("code", code.as_str().to_string())])?,
        key,
    )
}
/// Encode an OK response with a pre-built raw payload (e.g. `CELL_LIST` rows).
pub fn encode_ok_raw(id: &str, raw_payload: &[u8], key: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if raw_payload.len() > MAX_RESPONSE_PAYLOAD || raw_payload.contains(&0) {
        return Err(ErrorCode::Internal);
    }
    encode_line(id, Status::Ok, raw_payload, key)
}
fn encode_line(id: &str, status: Status, payload: &[u8], key: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if !is_hex(id, 16) {
        return Err(ErrorCode::Internal);
    }
    let b64 = URL_SAFE_NO_PAD.encode(payload);
    let mac = mac_hex(
        key,
        &[
            b"VGT5R",
            id.as_bytes(),
            status.as_str().as_bytes(),
            b64.as_bytes(),
        ],
    )?;
    let line = format!(
        "VGT5R\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\n",
        id,
        status.as_str(),
        b64,
        mac
    );
    if line.len() > MAX_RESPONSE_BYTES {
        return Err(ErrorCode::Internal);
    }
    Ok(line.into_bytes())
}
/// Parse + authenticate a response line (unit tests / integration parity).
pub fn parse_response(line: &str, key: &[u8]) -> Result<Response, ErrorCode> {
    if line.len() > MAX_RESPONSE_BYTES || line.bytes().any(|b| b == 0) {
        return Err(ErrorCode::BadRequest);
    }
    let line = line.trim_end_matches(['\n', '\r']);
    let parts: Vec<&str> = line.split('\u{1f}').collect();
    if parts.len() != 5 || parts.iter().any(|p| p.is_empty()) || parts[0] != "VGT5R" {
        return Err(ErrorCode::BadRequest);
    }
    let id = parts[1];
    if !is_hex(id, 16) {
        return Err(ErrorCode::BadRequest);
    }
    let status = match parts[2] {
        "OK" => Status::Ok,
        "ERR" => Status::Err,
        _ => return Err(ErrorCode::BadRequest),
    };
    let b64 = parts[3];
    let payload = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| ErrorCode::BadRequest)?;
    if URL_SAFE_NO_PAD.encode(&payload) != b64 || payload.len() > MAX_RESPONSE_PAYLOAD {
        return Err(ErrorCode::BadRequest);
    }
    verify_mac(
        key,
        &[b"VGT5R", id.as_bytes(), parts[2].as_bytes(), b64.as_bytes()],
        parts[4],
    )?;
    let text = std::str::from_utf8(&payload).map_err(|_| ErrorCode::BadRequest)?;
    let mut fields = BTreeMap::new();
    if !text.is_empty() {
        for part in text.split('\u{1f}') {
            let (k, v) = part.split_once('=').ok_or(ErrorCode::BadRequest)?;
            fields.insert(k.to_string(), v.to_string());
        }
    }
    if status == Status::Err {
        let code = fields.get("code").ok_or(ErrorCode::BadRequest)?;
        if ErrorCode::from_str(code).is_none() {
            return Err(ErrorCode::BadRequest);
        }
    }
    Ok(Response {
        id: id.to_string(),
        status,
        raw_payload: payload,
        fields,
    })
}
/// Build a `CELL_LIST` raw payload: `count=N\n` + one row per cell (8 fields).
/// `CELL_LIST` payload codec (VGT5 protocol helper module).
#[path = "protocol_list.rs"]
mod list;
pub use list::{encode_list_payload, parse_list_payload};

/// SCM_RIGHTS descriptor transport (VGT5 protocol helper module).
#[path = "protocol_fd.rs"]
mod fd;
pub use fd::{peer_uid, recv_fd, send_fd};

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod tests;
