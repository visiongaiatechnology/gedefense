use super::*;

/// Health of one expected pin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum PinState {
    Healthy,
    Missing,
    Replaced,
}

/// One expected pin: the file identity the manifest was created with.
pub(super) struct PinEntry {
    pub(super) name: &'static str,
    pub(super) path: PathBuf,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) state: PinState,
}

/// On-disk state of a map pin path before this start installs its pins.
///
/// `NotRegular` covers symlinks, directories and unreadable nodes: such a node
/// is never adopted and never deleted (possible tampering), only reported.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MapPinTarget {
    Missing,
    Regular,
    NotRegular,
}

/// What this start does with one critical map pin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MapPinPlan {
    /// No previous pin: plain `BPF_OBJ_PIN`.
    Fresh,
    /// A pin from a previous core instance exists: replace it atomically where
    /// the filesystem supports rename, with a proven fallback otherwise.
    Replace,
}

/// Aggregate map-pin handoff state projected into the core PING suffix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MapPinState {
    /// Every usable map pin was newly created by this start.
    Fresh,
    /// Existing pins from the previous start were taken over (replaced).
    Adopted,
    /// Some pins could not be installed; the core keeps running degraded.
    Degraded,
    /// No usable pin filesystem, or no map could be pinned at all.
    Unavailable,
}

impl MapPinState {
    pub(super) const fn token(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Adopted => "adopted",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Temp pin sibling used while a pin is replaced.
///
/// Linux bpffs rejects every `.` in a pin file name with EPERM, so the sibling
/// is `NAME__tmp` (no dot at all). The legacy `.{name}.tmp` form is only removed
/// defensively from non-bpffs test/mock filesystems; on a real bpffs it could
/// never have been created.
pub(super) fn pin_temp_path(path: &Path) -> Result<PathBuf, u32> {
    let parent = path.parent().ok_or(CODE_PIN_FAILED)?;
    let name = path.file_name().ok_or(CODE_PIN_FAILED)?.to_string_lossy();
    Ok(parent.join(format!("{name}__tmp")))
}

/// Legacy temp-pin sibling (`.NAME.tmp`) from builds before the bpffs fix.
pub(super) fn legacy_pin_temp_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let name = path.file_name()?.to_string_lossy();
    Some(parent.join(format!(".{name}.tmp")))
}

/// Removes a regular, non-symlink stale pin node; anything else is left for the
/// operator and never touched.
fn remove_regular_pin_node(path: &Path) {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.is_file() && !metadata.file_type().is_symlink() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Removes leftover temp pins from a crashed predecessor. Only regular,
/// non-symlink nodes are touched. The current dot-free temp sibling and the
/// legacy dotted sibling of the canonical pin are both covered, defensively
/// (a real bpffs could never have created the dotted name).
pub(super) fn remove_stale_pin_temp(temp: &Path, canonical: &Path) {
    remove_regular_pin_node(temp);
    if let Some(legacy) = legacy_pin_temp_path(canonical) {
        remove_regular_pin_node(&legacy);
    }
}

/// Validates one single-component bpffs pin file name.
///
/// It rejects empty names, any `/` or NUL, `.`/`..`, a leading dot and values
/// above `NAME_MAX` (200 here, leaving headroom below Linux's 255). Invalid
/// names are refused fail-closed with a bounded event; they are never silently
/// replaced by a different name.
pub(super) fn valid_pin_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains('\n')
}

// -------------------------------------------------------------------- helpers

pub(crate) fn validate_pin_root(pin_root: &str) -> Option<PathBuf> {
    let path = PathBuf::from(pin_root);
    if !path.is_absolute() || path == Path::new("/") {
        return None;
    }
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return None;
    }
    if components.any(|component| !matches!(component, Component::Normal(_))) {
        return None;
    }
    Some(path)
}

/// Creates the pin root and proves it really is a BPF filesystem. A directory
/// on tmpfs/sysfs is not a valid pin target: reporting `pins=unavailable` is
/// honest, silently pinning somewhere else would be a lie.
pub(crate) fn prepare_pin_root(root: &Path) -> Result<(), u32> {
    fs::create_dir_all(root).map_err(|_| CODE_PIN_ROOT_CREATE)?;
    let metadata = fs::symlink_metadata(root).map_err(|_| CODE_PIN_ROOT_CREATE)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(CODE_PIN_ROOT_CREATE);
    }
    let path = CString::new(root.as_os_str().as_bytes()).map_err(|_| CODE_PIN_ROOT_INVALID)?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(CODE_PIN_ROOT_CREATE);
    }
    if stat.f_type as u64 != BPF_FS_MAGIC {
        return Err(CODE_PIN_ROOT_NOT_BPFFS);
    }
    Ok(())
}

/// Classifies the current on-disk state of a map pin path.
pub(super) fn classify_map_pin_target(metadata: Option<&fs::Metadata>) -> MapPinTarget {
    match metadata {
        None => MapPinTarget::Missing,
        Some(metadata) => {
            if metadata.is_file() && !metadata.file_type().is_symlink() {
                MapPinTarget::Regular
            } else {
                MapPinTarget::NotRegular
            }
        }
    }
}

/// Plans the restart action for one pin path; a non-regular node is refused.
pub(super) fn plan_map_pin(target: MapPinTarget) -> Result<MapPinPlan, u32> {
    match target {
        MapPinTarget::Missing => Ok(MapPinPlan::Fresh),
        MapPinTarget::Regular => Ok(MapPinPlan::Replace),
        MapPinTarget::NotRegular => Err(CODE_PIN_REPLACED_TYPE),
    }
}

/// Aggregates per-map installation results into one honest status token.
pub(super) fn map_pin_state(
    usable: bool,
    fresh: usize,
    adopted: usize,
    failed: usize,
) -> MapPinState {
    if !usable || (fresh == 0 && adopted == 0 && failed == 0) {
        return MapPinState::Unavailable;
    }
    if failed > 0 {
        MapPinState::Degraded
    } else if adopted > 0 {
        MapPinState::Adopted
    } else {
        MapPinState::Fresh
    }
}
