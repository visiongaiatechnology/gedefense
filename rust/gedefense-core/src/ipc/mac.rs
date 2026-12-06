//! VGT4 core-IPC message authentication (AP 5 / B1c).
//!
//! The canonical construction is byte-identical to `control/coreipc_auth.go` and
//! is pinned by a cross-language test vector on both sides:
//!
//! ```text
//! MAC_input = "VGT-GEDEFENSE-IPC-V2\n" ||
//!             field[0] || 0x1f || field[1] || 0x1f || ... || field[n-1]
//! MAC       = HMAC-SHA-512(key, MAC_input)        (64 bytes, lowercase hex)
//! ```
//!
//! The domain prefix separates this key use from every other GeDefense MAC, so a
//! VGT3 (HMAC-SHA-256, domain-free) tag can never authenticate a VGT4 exchange.
//! There is no SHA-256 fallback: a wrong tag width is rejected before any
//! cryptographic comparison.

use crate::*;

/// Domain separator of the VGT4 core-IPC MAC. Ends with a newline and is followed
/// directly by the first field, so the MAC input cannot be confused with a
/// domain-free legacy tag.
pub(crate) const MAC_DOMAIN: &[u8] = b"VGT-GEDEFENSE-IPC-V2\n";
/// Full HMAC-SHA-512 tag width in bytes (128 hex characters on the wire).
pub(crate) const MAC_BYTES: usize = 64;

// F-20: the IPC MAC covers length-less fields joined by a 0x1f delimiter. That
// encoding is only unambiguous when no field itself contains the delimiter.
// Fields are therefore rejected when they do, which keeps the on-wire format
// compatible with the control plane and makes ("ab","c") and ("a","bc") - or
// any field split that smuggles the separator - impossible to conflate.
pub(crate) const MAC_FIELD_SEPARATOR: u8 = 0x1f;

pub(crate) fn pack_mac_fields(fields: &[&str]) -> Result<Vec<u8>, BoxError> {
    let mut packed = Vec::with_capacity(64);
    for (index, field) in fields.iter().enumerate() {
        if field.as_bytes().contains(&MAC_FIELD_SEPARATOR) {
            return Err("IPC field contains the MAC field separator".into());
        }
        if index > 0 {
            packed.push(MAC_FIELD_SEPARATOR);
        }
        packed.extend_from_slice(field.as_bytes());
    }
    Ok(packed)
}

/// The VGT4 primitive. The alias is local so the crate root does not need a third
/// HMAC alias; `hmac` and `sha2` are already pinned dependencies of this crate.
type HmacSha512 = hmac::Hmac<sha2::Sha512>;

// The retired VGT3 primitive is referenced so the crate-root compatibility alias
// (and the imports it uses) stay part of the build during the migration window.
// It never participates in VGT4 authentication. Remove together with the alias in
// the post-migration cleanup.
#[allow(dead_code)]
type LegacyVgt3HmacSha256 = crate::HmacSha256;

pub(crate) fn authenticated_mac(key: &[u8], fields: &[&str]) -> Result<Vec<u8>, BoxError> {
    let packed = pack_mac_fields(fields)?;
    let mut mac = HmacSha512::new_from_slice(key)?;
    mac.update(MAC_DOMAIN);
    mac.update(&packed);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub(crate) fn verify_mac(key: &[u8], fields: &[&str], encoded_mac: &str) -> Result<(), BoxError> {
    let supplied = hex::decode(encoded_mac)?;
    if supplied.len() != MAC_BYTES {
        // The retired VGT3 tag is 32 bytes. An old or truncated MAC is rejected
        // by width before any cryptographic comparison; there is no fallback.
        return Err("request authentication failed".into());
    }
    let packed = pack_mac_fields(fields)?;
    let mut mac = HmacSha512::new_from_slice(key)?;
    mac.update(MAC_DOMAIN);
    mac.update(&packed);
    mac.verify_slice(&supplied)
        .map_err(|_| "request authentication failed".into())
}
