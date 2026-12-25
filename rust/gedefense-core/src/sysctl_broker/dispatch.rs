//! IPC command dispatch for `SYSCTL_GET`/`SYSCTL_SET` and
//! `HARDENING_GET`/`HARDENING_SET`.
//! Moved verbatim from the former `sysctl_broker.rs` (Wave 6).

use super::{
    compare_set_hardening_file, compare_set_sysctl, hardening_file_state, read_sysctl_value,
};
use crate::*;

pub(crate) fn dispatch(parts: &[&str]) -> Result<Option<String>, BoxError> {
    let result = match parts {
        ["SYSCTL_GET", key] => read_sysctl_value(key),
        ["SYSCTL_SET", key, expected, desired] => compare_set_sysctl(key, expected, desired),
        ["HARDENING_GET"] => hardening_file_state(),
        ["HARDENING_SET", expected, desired] => compare_set_hardening_file(expected, desired),
        _ => return Ok(None),
    };
    Ok(Some(result?))
}
