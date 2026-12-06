//! AP 6.4 — kernel link-pin handoff across core restarts.
//!
//! The privileged core pins XDP and LSM links under `<bpf-pin-root>/links/`.
//! On the next start it adopts the pinned link and either atomically swaps the
//! program with `BPF_LINK_UPDATE` (XDP) or attaches the new program first and
//! only then releases the previous pin (LSM, which has no link-update support).
//! The old attachment therefore stays active until a replacement is proven
//! attached; at no point does the handoff detach first.
//!
//! Everything in this module is pure: path/scope validation, the handoff
//! sequence table, the honest status tokens and their PING projection. The aya
//! syscall side lives in [`attach`]; the live kernel behaviour is NOT_TESTED
//! (see `docs/LINK-PIN-HANDOFF.md`) because CI has no BPF privileges.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

mod attach;
mod scope;

pub(crate) use attach::{attach_lsm, attach_xdp};
pub(crate) use scope::encode_scope;

/// Subdirectory of the pin root that owns link pins.
pub(crate) const LINKS_DIR_NAME: &str = "links";
/// Maximum attach-scope length (interface name or LSM hook) on disk.
pub(crate) const MAX_SCOPE_BYTES: usize = 32;
/// Hard cap for directory scans and temp-pin discovery.
pub(crate) const MAX_PIN_ENTRIES: usize = 64;
/// Infix of a temporary pin created while a new link is handed over.
///
/// Linux bpffs rejects `.` in pin file names, so the temp name is
/// `<canonical>__tmp_<pid>` (dot-free, decimal PID suffix).
pub(crate) const INSTALL_TEMP_INFIX: &str = "__tmp_";
/// Legacy temp infix from before the bpffs fix; only cleaned up defensively.
pub(crate) const LEGACY_INSTALL_TEMP_SUFFIX: &str = ".tmp.";
/// Bound for the additive PING suffix (control planes read it as printable text).
pub(crate) const MAX_PING_SUFFIX_BYTES: usize = 240;

/// Pin-able link families handled by the handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkKind {
    Xdp,
    Lsm,
    Cgroup,
}

impl LinkKind {
    pub(crate) const fn token(self) -> &'static str {
        match self {
            Self::Xdp => "xdp",
            Self::Lsm => "lsm",
            Self::Cgroup => "cgroup",
        }
    }
}

/// Honest handoff outcome for one link family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandoffState {
    /// Existing pinned link adopted and atomically updated (BPF_LINK_UPDATE).
    Updated,
    /// Existing pin taken over via attach-first-then-release-old (no update API).
    Adopted,
    /// Fresh link attached and pinned for the next restart.
    Pinned,
    /// Attached without pin continuity (no bpffs/pin support, or pin failed).
    Legacy,
    /// Nothing pinned and nothing attached.
    Unavailable,
}

impl HandoffState {
    pub(crate) const fn token(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Adopted => "adopted",
            Self::Pinned => "pinned",
            Self::Legacy => "legacy",
            Self::Unavailable => "unavailable",
        }
    }

    /// Higher is worse; aggregation across several hooks uses the worst token.
    const fn severity(self) -> u8 {
        match self {
            Self::Updated => 0,
            Self::Pinned => 1,
            Self::Adopted => 2,
            Self::Legacy => 3,
            Self::Unavailable => 4,
        }
    }

    pub(crate) const fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

/// Bounded handoff counters; saturating so a long-lived host cannot wrap.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HandoffCounters {
    pub(crate) replace_ok: u64,
    pub(crate) replace_fail: u64,
    pub(crate) pin_ok: u64,
    pub(crate) pin_fail: u64,
}

impl HandoffCounters {
    pub(crate) fn replace_ok(&mut self) {
        self.replace_ok = self.replace_ok.saturating_add(1);
    }

    pub(crate) fn replace_fail(&mut self) {
        self.replace_fail = self.replace_fail.saturating_add(1);
    }

    pub(crate) fn pin_ok(&mut self) {
        self.pin_ok = self.pin_ok.saturating_add(1);
    }

    pub(crate) fn pin_fail(&mut self) {
        self.pin_fail = self.pin_fail.saturating_add(1);
    }
}

/// Startup handoff status projected into the core's PING capability suffix.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkHandoffStatus {
    pub(crate) xdp: HandoffState,
    pub(crate) lsm: HandoffState,
    pub(crate) cgroup: HandoffState,
    pub(crate) counters: HandoffCounters,
}

impl LinkHandoffStatus {
    pub(crate) const fn new() -> Self {
        Self {
            xdp: HandoffState::Unavailable,
            lsm: HandoffState::Unavailable,
            cgroup: HandoffState::Unavailable,
            counters: HandoffCounters {
                replace_ok: 0,
                replace_fail: 0,
                pin_ok: 0,
                pin_fail: 0,
            },
        }
    }

    /// Additive PING suffix. Older control planes keep the string opaque; the
    /// existing `+titan-exec:`/`+lockdown:` projections only rewrite their own
    /// tokens and preserve every other suffix verbatim.
    pub(crate) fn ping_suffix(&self) -> String {
        let suffix = format!(
            "+link-handoff:xdp_link={},lsm_link={},cgroup_link={},link_replace_ok={},link_replace_fail={},link_pin_ok={},link_pin_fail={}",
            self.xdp.token(),
            self.lsm.token(),
            self.cgroup.token(),
            self.counters.replace_ok,
            self.counters.replace_fail,
            self.counters.pin_ok,
            self.counters.pin_fail
        );
        debug_assert!(
            suffix.len() <= MAX_PING_SUFFIX_BYTES,
            "link-handoff PING suffix exceeds its bound"
        );
        suffix
    }
}

/// Which previous-instance pin a handoff may adopt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OldPinSource {
    None,
    Canonical,
    Temp,
}

impl OldPinSource {
    pub(crate) const fn is_some(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// One step of a handoff sequence (executed by [`attach`]).
///
/// The enum and the sequence table below are the test-verified contract; the
/// syscall layer expresses the same order directly because aya's link types own
/// their file descriptors (an abstraction over them would obscure that).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandoffStep {
    /// BPF_LINK_UPDATE the existing pinned link in place.
    UpdateExisting,
    /// Attach the freshly loaded program next to the old attachment.
    AttachNew,
    /// Pin the new link under a unique temp name.
    PinTemp,
    /// Remove the previous pin only after the new link is attached and pinned.
    RemoveOldPin,
    /// Pin the new link under the canonical name.
    PinCanonical,
    /// Drop the temp pin once the canonical pin exists.
    RemoveTempPin,
}

#[cfg_attr(not(test), allow(dead_code))]
const SEQ_UPDATE_CANONICAL: &[HandoffStep] = &[HandoffStep::UpdateExisting];
#[cfg_attr(not(test), allow(dead_code))]
const SEQ_UPDATE_TEMP: &[HandoffStep] = &[
    HandoffStep::UpdateExisting,
    HandoffStep::PinCanonical,
    HandoffStep::RemoveOldPin,
];
#[cfg_attr(not(test), allow(dead_code))]
const SEQ_FRESH: &[HandoffStep] = &[HandoffStep::AttachNew, HandoffStep::PinCanonical];
#[cfg_attr(not(test), allow(dead_code))]
const SEQ_REPLACE: &[HandoffStep] = &[
    HandoffStep::AttachNew,
    HandoffStep::PinTemp,
    HandoffStep::RemoveOldPin,
    HandoffStep::PinCanonical,
    HandoffStep::RemoveTempPin,
];

/// Deterministic handoff sequence for one link family.
///
/// `update_supported` is only true for link types whose kernel object has a
/// working `BPF_LINK_UPDATE` (XDP here). Everything else attaches first and
/// releases the old pin afterwards, so a crash at any step leaves at least one
/// active attachment and, where possible, a pin.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn handoff_sequence(
    old: OldPinSource,
    update_supported: bool,
) -> &'static [HandoffStep] {
    match (old, update_supported) {
        (OldPinSource::None, _) => SEQ_FRESH,
        (OldPinSource::Canonical, true) => SEQ_UPDATE_CANONICAL,
        (OldPinSource::Temp, true) => SEQ_UPDATE_TEMP,
        (OldPinSource::Canonical | OldPinSource::Temp, false) => SEQ_REPLACE,
    }
}

/// Validates one attach scope (kernel interface name or LSM hook).
///
/// The scope ends up in a bpffs file name, so path separators, `..`, leading
/// dots, empty names and over-long values are rejected rather than sanitized:
/// a rejected scope simply means "no pin continuity", never a different file.
pub(crate) fn valid_scope(scope: &str) -> bool {
    if scope.is_empty() || scope.len() > MAX_SCOPE_BYTES {
        return false;
    }
    if scope == "." || scope == ".." || scope.starts_with('.') || scope.starts_with('-') {
        return false;
    }
    scope
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
}

/// Canonical link pin path plus its unique install-temp sibling.
pub(crate) fn pin_paths(
    links_dir: &Path,
    kind: LinkKind,
    scope: &str,
) -> Option<(PathBuf, PathBuf)> {
    if !links_dir.is_absolute() || !valid_scope(scope) {
        return None;
    }
    if links_dir
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::RootDir))
    {
        return None;
    }
    let encoded = encode_scope(scope)?;
    let canonical = links_dir.join(format!("{}-{}", kind.token(), encoded));
    let temp = install_temp_path(&canonical);
    Some((canonical, temp))
}

/// Unique per-process temp pin for a new link, e.g. `xdp-eth0__tmp_1234`.
///
/// The name is dot-free and the PID suffix is decimal digits only, so it is a
/// safe bpffs component and can be matched exactly.
pub(crate) fn install_temp_path(canonical: &Path) -> PathBuf {
    let mut name = canonical.as_os_str().to_os_string();
    name.push(INSTALL_TEMP_INFIX);
    name.push(std::process::id().to_string());
    PathBuf::from(name)
}

/// Canonical cgroup link pin path plus its temp sibling.
///
/// The current loader keeps cgroup links on the kernel-persistent
/// `AllowOverride` attach path (no pin), but any future pin must use this helper
/// so the fourth link family can never bypass the dot-free/scope encoding rules.
pub(crate) fn cgroup_pin_paths(links_dir: &Path, scope: &str) -> Option<(PathBuf, PathBuf)> {
    pin_paths(links_dir, LinkKind::Cgroup, scope)
}

/// True when `candidate` is a current install-temp pin of `canonical`.
///
/// The match is exact: same parent directory, exact `canonical__tmp_` prefix and
/// a non-empty decimal PID suffix. A prefix-only or non-numeric match is never
/// accepted, so an unrelated `xdp-eth0x__tmp_1` cannot be treated as ours.
pub(crate) fn is_install_temp_of(candidate: &Path, canonical: &Path) -> bool {
    install_temp_suffix_of(candidate, canonical, INSTALL_TEMP_INFIX)
}

/// True when `candidate` is a legacy `.tmp.<pid>` install temp of `canonical`.
/// Legacy nodes are only discovered/cleaned defensively; new pins never use them.
pub(crate) fn is_legacy_install_temp_of(candidate: &Path, canonical: &Path) -> bool {
    install_temp_suffix_of(candidate, canonical, LEGACY_INSTALL_TEMP_SUFFIX)
}

fn install_temp_suffix_of(candidate: &Path, canonical: &Path, infix: &str) -> bool {
    let (Some(parent), Some(file), Some(canonical_file)) = (
        candidate.parent(),
        candidate.file_name(),
        canonical.file_name(),
    ) else {
        return false;
    };
    if parent != canonical.parent().unwrap_or(Path::new("")) {
        return false;
    }
    let (Some(file), Some(canonical_file)) = (file.to_str(), canonical_file.to_str()) else {
        return false;
    };
    let prefix = format!("{canonical_file}{infix}");
    let Some(suffix) = file.strip_prefix(&prefix) else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

/// Prepares `<pin-root>/links` when the pin root really is a BPF filesystem.
///
/// Returns `None` on every unsupported/failed case: the loader then keeps the
/// legacy attach path and reports `legacy`/`unavailable` instead of claiming a
/// continuity contract the host cannot honour.
pub(crate) fn prepare_links_dir(pin_root: &str) -> Option<PathBuf> {
    let root = crate::self_defense::validate_pin_root(pin_root)?;
    crate::self_defense::prepare_pin_root(&root).ok()?;
    let links = root.join(LINKS_DIR_NAME);
    fs::create_dir_all(&links).ok()?;
    let metadata = fs::symlink_metadata(&links).ok()?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return None;
    }
    Some(links)
}

/// Returns the previous-instance pin candidate for `canonical`, if any.
///
/// A canonical pin wins; otherwise at most one install-temp pin of a crashed
/// predecessor is adopted (bounded directory scan). Non-regular nodes are
/// reported as absent here and refused by the attachment layer.
pub(crate) fn discover_old_pin(canonical: &Path) -> (OldPinSource, Option<PathBuf>) {
    if regular_pin(canonical) {
        return (OldPinSource::Canonical, Some(canonical.to_path_buf()));
    }
    let Some(parent) = canonical.parent() else {
        return (OldPinSource::None, None);
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return (OldPinSource::None, None);
    };
    for entry in entries.flatten().take(MAX_PIN_ENTRIES) {
        let path = entry.path();
        if (is_install_temp_of(&path, canonical) || is_legacy_install_temp_of(&path, canonical))
            && regular_pin(&path)
        {
            return (OldPinSource::Temp, Some(path));
        }
    }
    (OldPinSource::None, None)
}

/// True when the canonical path exists but is not a regular file; such a node
/// is never adopted or deleted (possible tampering) — the caller degrades.
pub(crate) fn canonical_pin_is_irregular(canonical: &Path) -> bool {
    match fs::symlink_metadata(canonical) {
        Ok(metadata) => metadata.file_type().is_symlink() || !metadata.is_file(),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

fn regular_pin(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.is_file() && !metadata.file_type().is_symlink(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod pin_name_tests;
#[cfg(test)]
mod tests;
