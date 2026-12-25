//! Parsing of a recognized persistent hardening profile and best-effort
//! boot-time re-assertion through the allowlisted sysctl compare-set primitive.
//! Moved verbatim from the former `sysctl_broker.rs` (Wave 6).

use super::{
    compare_set_sysctl, hardening_content, hardening_file_state, read_sysctl_value, sysctl_spec,
};
use crate::*;

// Parses a recognized persistent profile into (allowlisted sysctl key, value)
// assignments. Used by the boot-time self-healing pass, which re-asserts the
// persisted intent after systemd-sysctl so later-sorting 99-* files cannot
// silently override GeDefense values.
pub(crate) fn parse_hardening_assignments(
    content: &str,
) -> Result<Vec<(String, String)>, BoxError> {
    let mut assignments: Vec<(String, String)> = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or("persistent hardening line is malformed")?;
        let key = key.trim();
        let value = value.trim();
        let (_, allowed) = sysctl_spec(key).ok_or_else(|| {
            format!("persistent hardening key {key} is not an allowlisted sysctl")
        })?;
        if !allowed.contains(&value) {
            return Err(format!(
                "persistent hardening value for {key} is outside its typed domain"
            )
            .into());
        }
        if assignments.iter().any(|(existing, _)| existing == key) {
            return Err(format!("persistent hardening profile repeats {key}").into());
        }
        assignments.push((key.to_owned(), value.to_owned()));
    }
    if assignments.is_empty() {
        return Err("persistent hardening profile has no assignments".into());
    }
    Ok(assignments)
}

// Best-effort boot-time re-assertion: the persisted profile is applied via the
// same allowlisted compare-set primitive the control plane uses. Failures are
// logged and never prevent the core from starting (availability), but they are
// visible instead of silently leaving the host on distribution defaults.
pub(crate) fn reassert_persisted_hardening() {
    let state = match hardening_file_state() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("persistent hardening state unavailable at startup: {error}");
            return;
        }
    };
    if state == "absent" {
        return;
    }
    let content = match hardening_content(&state) {
        Some(content) => content,
        None => {
            eprintln!("persistent hardening profile {state} is not recognized");
            return;
        }
    };
    let assignments = match parse_hardening_assignments(&content) {
        Ok(assignments) => assignments,
        Err(error) => {
            eprintln!("persistent hardening profile {state} rejected at startup: {error}");
            return;
        }
    };
    let mut reasserted = 0usize;
    for (key, desired) in assignments {
        match read_sysctl_value(&key) {
            Ok(current) if current == desired => {}
            Ok(current) => match compare_set_sysctl(&key, &current, &desired) {
                Ok(_) => {
                    reasserted += 1;
                    eprintln!("persistent hardening re-asserted {key}={desired} (was {current})");
                }
                Err(error) => {
                    eprintln!("persistent hardening re-assertion failed for {key}: {error}")
                }
            },
            Err(error) => eprintln!("persistent hardening live read failed for {key}: {error}"),
        }
    }
    eprintln!(
        "persistent hardening profile {state} held at startup: {reasserted} value(s) re-asserted"
    );
}
