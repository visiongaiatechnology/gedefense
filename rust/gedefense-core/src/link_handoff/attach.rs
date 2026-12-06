//! aya syscall side of the AP 6.4 link-pin handoff.
//!
//! The functions here perform the real attach/adopt/pin work for XDP and LSM
//! links; the deterministic sequences and status vocabulary live in the parent
//! module. Every failure mode is recorded honestly and never claims continuity
//! the kernel cannot provide. Live kernel behaviour is NOT_TESTED in CI (no BPF
//! privileges); see `docs/LINK-PIN-HANDOFF.md`.

use std::{error::Error, fs, path::Path};

use aya::{
    programs::{
        links::{FdLink, PinnedLink},
        xdp::XdpLink,
        Lsm, Xdp, XdpMode,
    },
    Btf, Ebpf,
};

use super::{
    canonical_pin_is_irregular, discover_old_pin, install_temp_path, is_install_temp_of,
    is_legacy_install_temp_of, pin_paths, regular_pin, HandoffCounters, HandoffState, LinkKind,
    OldPinSource, MAX_PIN_ENTRIES,
};

type BoxError = Box<dyn Error + Send + Sync + 'static>;
type XdpAttach = (Option<&'static str>, HandoffState);

/// Attaches XDP with link-pin handoff and the historical driver -> skb fallback.
///
/// A pinned link from the previous instance is updated in place with
/// `BPF_LINK_UPDATE`. When that is unsupported the new program is attached next
/// to the old link first and the old pin is released afterwards. When no pin
/// exists the link is pinned for the next restart. On a host without bpffs the
/// plain attach path is used and reported as `legacy`.
pub(crate) fn attach_xdp(
    ebpf: &mut Ebpf,
    iface: &str,
    links_dir: Option<&Path>,
    counters: &mut HandoffCounters,
) -> Result<XdpAttach, BoxError> {
    let program: &mut Xdp = ebpf
        .program_mut("gedefense_xdp")
        .ok_or("XDP program missing")?
        .try_into()?;
    program.load()?;
    let mut last_state = HandoffState::Unavailable;
    for (mode, token) in [(XdpMode::Driver, "native"), (XdpMode::Skb, "generic")] {
        let attempt = match links_dir {
            Some(dir) => pinned_xdp_attempt(program, iface, mode, dir, counters),
            None => program
                .attach(iface, mode)
                .map(|_| HandoffState::Legacy)
                .map_err(|error| error.to_string()),
        };
        match attempt {
            Ok(state) => return Ok((Some(token), state)),
            Err(error) => {
                last_state = last_state.worst(HandoffState::Legacy);
                match mode {
                    XdpMode::Driver => {
                        eprintln!("native XDP unavailable ({error}); using generic mode");
                    }
                    XdpMode::Skb => {
                        eprintln!(
                            "generic XDP unavailable ({error}); using TC ingress kernel enforcement"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    Ok((None, last_state))
}

fn pinned_xdp_attempt(
    program: &mut Xdp,
    iface: &str,
    mode: XdpMode,
    links_dir: &Path,
    counters: &mut HandoffCounters,
) -> Result<HandoffState, String> {
    let Some((canonical, _install_temp)) = pin_paths(links_dir, LinkKind::Xdp, iface) else {
        return Err("XDP attach scope cannot be pinned".to_owned());
    };
    if canonical_pin_is_irregular(&canonical) {
        // An unexpected node at a pin path is never adopted or deleted. Attach
        // without pin continuity and report `legacy` instead of faking a pin.
        program
            .attach(iface, mode)
            .map_err(|error| error.to_string())?;
        return Ok(HandoffState::Legacy);
    }
    let (old_source, old_path) = discover_old_pin(&canonical);
    if let (true, Some(old_path)) = (old_source.is_some(), old_path.as_deref()) {
        match update_pinned_xdp(program, old_path, &canonical, counters) {
            Ok(state) => {
                cleanup_install_temps(&canonical);
                return Ok(state);
            }
            Err(update_error) => {
                // The old pinned link is still attached and still enforcing;
                // keep it intact while trying the attach-first fallback.
                eprintln!(
                    "pinned XDP link update unavailable ({update_error}); attaching replacement"
                );
            }
        }
    }
    let link_id = program
        .attach(iface, mode)
        .map_err(|error| error.to_string())?;
    let owned = program
        .take_link(link_id)
        .map_err(|error| error.to_string())?;
    let fd: FdLink = owned
        .try_into()
        .map_err(|_| "fresh XDP link is not fd-backed".to_owned())?;
    let (temp_pinned, canonical_pinned) =
        install_new_pin(fd, &canonical, old_source, old_path.as_deref(), counters);
    if canonical_pinned {
        cleanup_install_temps(&canonical);
        return Ok(if old_source.is_some() {
            HandoffState::Adopted
        } else {
            HandoffState::Pinned
        });
    }
    if temp_pinned {
        // The updated/attached link is pinned under a temp name; the next start
        // discovers and repairs it. Continuity is real but not canonical.
        return Ok(HandoffState::Legacy);
    }
    // Pinning consumed the fresh link fd and detached it; re-attach so the host
    // keeps an in-process attachment (the old pinned one, if any, was retained).
    program
        .attach(iface, mode)
        .map_err(|error| error.to_string())?;
    Ok(HandoffState::Legacy)
}

fn update_pinned_xdp(
    program: &mut Xdp,
    source: &Path,
    canonical: &Path,
    counters: &mut HandoffCounters,
) -> Result<HandoffState, String> {
    let pinned = PinnedLink::from_pin(source).map_err(|error| error.to_string())?;
    let link = XdpLink::try_from(FdLink::from(pinned))
        .map_err(|_| "pinned link is not an XDP link".to_owned())?;
    let link_id = program
        .attach_to_link(link)
        .map_err(|error| error.to_string())?;
    let owned = program
        .take_link(link_id)
        .map_err(|error| error.to_string())?;
    counters.replace_ok();
    if source == canonical {
        // The canonical pin already references this link object; dropping the
        // managed fd does not detach a pinned link.
        drop(owned);
        return Ok(HandoffState::Updated);
    }
    // A crashed predecessor left the link under an install-temp pin only: move
    // the updated link onto the canonical pin before dropping the temp one.
    let fd: FdLink = owned
        .try_into()
        .map_err(|_| "updated XDP link is not fd-backed".to_owned())?;
    match fd.pin(canonical) {
        Ok(_pinned) => {
            counters.pin_ok();
            let _ = fs::remove_file(source);
            Ok(HandoffState::Updated)
        }
        Err(_) => {
            counters.pin_fail();
            Ok(HandoffState::Legacy)
        }
    }
}

/// Attaches one or more LSM programs with pin handoff.
///
/// LSM links have no `BPF_LINK_UPDATE` support, so the replacement is attached
/// first (both hooks enforce for a moment, which is fail-safe) and the previous
/// pin is released only after the new link is attached and temp-pinned.
pub(crate) fn attach_lsm(
    ebpf: &mut Ebpf,
    programs: &[(&str, &str)],
    btf: &Btf,
    links_dir: Option<&Path>,
    counters: &mut HandoffCounters,
) -> Result<HandoffState, BoxError> {
    let mut aggregate: Option<HandoffState> = None;
    for (symbol, hook) in programs {
        let resolved = crate::chameleon::program_name(symbol);
        let program: &mut Lsm = ebpf
            .program_mut(&resolved)
            .ok_or_else(|| format!("BPF LSM program {symbol} missing"))?
            .try_into()?;
        program.load(hook, btf)?;
        let state = match links_dir {
            Some(dir) => attach_pinned_lsm(program, dir, hook, counters)?,
            None => {
                program.attach()?;
                HandoffState::Legacy
            }
        };
        aggregate = Some(match aggregate {
            None => state,
            Some(previous) => previous.worst(state),
        });
    }
    Ok(aggregate.unwrap_or(HandoffState::Unavailable))
}

fn attach_pinned_lsm(
    program: &mut Lsm,
    links_dir: &Path,
    hook: &str,
    counters: &mut HandoffCounters,
) -> Result<HandoffState, BoxError> {
    let Some((canonical, _install_temp)) = pin_paths(links_dir, LinkKind::Lsm, hook) else {
        program.attach()?;
        return Ok(HandoffState::Legacy);
    };
    if canonical_pin_is_irregular(&canonical) {
        program.attach()?;
        return Ok(HandoffState::Legacy);
    }
    let (old_source, old_path) = discover_old_pin(&canonical);
    // Attach the new program first: the old pinned LSM link keeps enforcing
    // until it is released below, and LSM programs are additive.
    let link_id = program.attach()?;
    let owned = program.take_link(link_id)?;
    let fd: FdLink = owned.into();
    let (temp_pinned, canonical_pinned) =
        install_new_pin(fd, &canonical, old_source, old_path.as_deref(), counters);
    if canonical_pinned {
        cleanup_install_temps(&canonical);
        return Ok(if old_source.is_some() {
            HandoffState::Adopted
        } else {
            HandoffState::Pinned
        });
    }
    if temp_pinned {
        return Ok(HandoffState::Legacy);
    }
    // The pin attempt consumed the fresh LSM link fd and detached it. Restore an
    // in-process attachment so the hook is not left without a program.
    program.attach()?;
    Ok(HandoffState::Legacy)
}

/// Pins `fd` under a unique temp name, releases the previous pin only after
/// that succeeded, then moves the pin to the canonical path.
///
/// Returns `(temp_pinned, canonical_pinned)`. When only `temp_pinned` is true
/// the link keeps protecting the host across a crash and the next start repairs
/// the pin name; when both are false the caller must restore its attachment.
fn install_new_pin(
    fd: FdLink,
    canonical: &Path,
    old_source: OldPinSource,
    old_path: Option<&Path>,
    counters: &mut HandoffCounters,
) -> (bool, bool) {
    let temp = install_temp_path(canonical);
    let pinned_temp = match fd.pin(&temp) {
        Ok(pinned) => pinned,
        Err(_) => {
            counters.pin_fail();
            return (false, false);
        }
    };
    counters.pin_ok();
    if let (true, Some(old_path)) = (old_source.is_some(), old_path) {
        if fs::remove_file(old_path).is_ok() {
            counters.replace_ok();
        } else {
            counters.replace_fail();
        }
    }
    // Reuse the same link object for the canonical pin: converting the temp
    // PinnedLink back into an FdLink leaves the temp pin file in place, so a
    // failure here cannot detach the new link.
    let fd_again = FdLink::from(pinned_temp);
    match fd_again.pin(canonical) {
        Ok(_pinned) => {
            counters.pin_ok();
            let _ = fs::remove_file(&temp);
            (true, true)
        }
        Err(_) => {
            counters.pin_fail();
            (true, false)
        }
    }
}

/// Removes install-temp pins left behind by crashed predecessors.
///
/// Only regular, non-symlink nodes are removed; both the current dot-free
/// `__tmp_<pid>` form and the legacy `.tmp.<pid>` form are covered.
pub(super) fn cleanup_install_temps(canonical: &Path) {
    let Some(parent) = canonical.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten().take(MAX_PIN_ENTRIES) {
        let path = entry.path();
        if !(is_install_temp_of(&path, canonical) || is_legacy_install_temp_of(&path, canonical)) {
            continue;
        }
        if !regular_pin(&path) {
            continue;
        }
        let _ = fs::remove_file(path);
    }
}
