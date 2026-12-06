//! Injective, bpffs-safe encoding for link attach scopes.
//!
//! Linux bpffs rejects `.` in pin file names with EPERM, while real scopes are
//! dotted (`eth0.10` VLAN interface, `eth0.10.20` nested VLAN) or carry LSM hook
//! names. The scope is therefore encoded before it becomes a pin file name:
//!
//! * `a-z`, `0-9`, `-` pass through unchanged,
//! * `_` becomes `__`,
//! * `.` becomes `_d_`,
//! * every other allowed byte becomes `_xHH` (two lowercase hex digits).
//!
//! The encoding is deterministic, injective (the escape introducer `_` is itself
//! escaped) and never contains `.`, `/` or NUL. Invalid scopes are refused, never
//! sanitized into a different name.

use super::{valid_scope, MAX_SCOPE_BYTES};

/// Bounded encoded length; worst case is four characters per raw byte.
pub(crate) const MAX_ENCODED_SCOPE_BYTES: usize = 4 * MAX_SCOPE_BYTES;

/// Encodes one validated attach scope into a dot-free pin file component.
pub(crate) fn encode_scope(scope: &str) -> Option<String> {
    if scope.is_empty() || scope.len() > MAX_SCOPE_BYTES || !valid_scope(scope) {
        return None;
    }
    let mut encoded = String::with_capacity(scope.len() * 2);
    for byte in scope.bytes() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' | b'-' => encoded.push(byte as char),
            b'_' => encoded.push_str("__"),
            b'.' => encoded.push_str("_d_"),
            other => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                encoded.push_str("_x");
                encoded.push(HEX[(other >> 4) as usize] as char);
                encoded.push(HEX[(other & 0x0f) as usize] as char);
            }
        }
    }
    if encoded.len() > MAX_ENCODED_SCOPE_BYTES || !encoded_scope_is_safe(&encoded) {
        return None;
    }
    Some(encoded)
}

/// True when an encoded scope is a safe, single bpffs file component.
pub(crate) fn encoded_scope_is_safe(encoded: &str) -> bool {
    !encoded.is_empty()
        && encoded.len() <= MAX_ENCODED_SCOPE_BYTES
        && !encoded.contains('.')
        && !encoded.contains('/')
        && !encoded.contains('\0')
        && encoded.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_scopes_encode_safely_and_injectively() {
        let vlan = encode_scope("eth0.10").expect("vlan scope");
        let nested = encode_scope("eth0.10.20").expect("nested vlan scope");
        for encoded in [&vlan, &nested] {
            assert!(
                encoded_scope_is_safe(encoded),
                "unsafe encoded scope {encoded}"
            );
            assert!(!encoded.contains('.'));
        }
        // The raw dotted name and its literal underscore/d form must never collide.
        let literal = encode_scope("eth0_d_10").expect("literal scope");
        assert_ne!(vlan, literal);
        assert_ne!(nested, encode_scope("eth0_10_20").expect("dotted variant"));
        // Every allowed character (including uppercase and @) stays injective.
        let mut corpus = Vec::new();
        for scope in [
            "eth0",
            "eth0.10",
            "eth0.10.20",
            "eth0_d_10",
            "eth0__10",
            "Hook@Name",
            "hook-name_1",
        ] {
            let encoded = encode_scope(scope).expect("allowed scope");
            assert!(
                encoded_scope_is_safe(&encoded),
                "unsafe {scope} -> {encoded}"
            );
            assert!(!corpus.contains(&encoded), "collision at {scope}");
            corpus.push(encoded);
        }
        assert_eq!(corpus.len(), 7);
        assert!(encode_scope(&"x".repeat(MAX_SCOPE_BYTES + 1)).is_none());
        assert!(encode_scope("").is_none());
        assert!(encode_scope("../../etc").is_none());
        assert!(encode_scope("has space").is_none());
    }
}
