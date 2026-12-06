//! Rate-limited, fail-closed pin self-healing.
//!
//! A pin that disappears at runtime (`PinState::Missing`) is restored from the
//! retained aya map handle and reported with `KIND_PIN_RESTORED`. A replaced
//! node (`Replaced`: symlink, directory, foreign inode) is never deleted,
//! overwritten or adopted; it keeps its tamper event and the honest `Replaced`
//! state. Every heal attempt is bounded by a cooldown and only runs after the
//! honest degradation/missing event has already been emitted by `load`/`verify`.

use super::*;
use aya::maps::MapData;

/// Minimum time between two heal attempts; bounded backoff without a timer.
pub(super) const PIN_HEAL_COOLDOWN_MS: u64 = 30_000;

/// On-disk target classification for one expected pin path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HealTarget {
    Missing,
    Regular,
    NotRegular,
}

/// Injectable operations so the heal state machine is testable without bpffs.
pub(super) trait HealIo {
    fn prepare_root(&mut self, root: &Path) -> Result<(), u32>;
    fn target(&self, path: &Path) -> HealTarget;
    fn pin_to(&mut self, name: &'static str, path: &Path) -> Result<(), u32>;
    fn identity(&mut self, path: &Path) -> Result<(u64, u64), u32>;
}

/// One retained, independent aya map handle.
///
/// It is built by duplicating the map fd (`MapData::fd` -> `try_clone_to_owned`
/// -> `MapData::from_fd`), so it survives feature modules taking/dropping the
/// original `Ebpf` map, needs no `unsafe`/raw-fd construction and is available
/// even when the map pin failed during `load()`. That is exactly what
/// self-healing of an initially failed pin needs.
pub(super) struct RetainedPin {
    pub(super) name: &'static str,
    pub(super) path: PathBuf,
    pub(super) data: MapData,
}

/// One successfully restored/adopted pin identity.
pub(super) struct HealRestore {
    pub(super) name: &'static str,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// Bounded outcome of one heal pass.
#[derive(Default)]
pub(super) struct HealReport {
    pub(super) restored: Vec<HealRestore>,
    pub(super) adopted: Vec<HealRestore>,
    pub(super) replaced: Vec<(&'static str, u32)>,
    pub(super) still_missing: usize,
    pub(super) pin_calls: usize,
    pub(super) root_failed: bool,
}

/// Pure(ish) heal state machine over the manifest; all filesystem effects go
/// through [`HealIo`]. Only `Missing` entries are considered; `Replaced` is
/// never touched and only reported.
pub(super) fn heal_missing_pins(
    entries: &mut [PinEntry],
    root: &Path,
    io: &mut dyn HealIo,
) -> HealReport {
    let mut report = HealReport::default();
    if io.prepare_root(root).is_err() {
        report.root_failed = true;
        return report;
    }
    for entry in entries.iter_mut() {
        if entry.state != PinState::Missing {
            continue;
        }
        match io.target(&entry.path) {
            HealTarget::Missing => {
                report.pin_calls += 1;
                if io.pin_to(entry.name, &entry.path).is_err() {
                    report.still_missing += 1;
                    continue;
                }
                match io.identity(&entry.path) {
                    Ok((dev, ino)) => {
                        entry.dev = dev;
                        entry.ino = ino;
                        entry.state = PinState::Healthy;
                        report.restored.push(HealRestore {
                            name: entry.name,
                            dev,
                            ino,
                        });
                    }
                    Err(_) => report.still_missing += 1,
                }
            }
            HealTarget::Regular => {
                // A regular node at the expected path is adopted only when the
                // manifest has no identity for it yet (initial heal after a
                // failed restart install). A known different inode is foreign:
                // never touch it, mark Replaced and keep the evidence.
                match io.identity(&entry.path) {
                    Ok((dev, ino)) if entry.dev == 0 && entry.ino == 0 => {
                        entry.dev = dev;
                        entry.ino = ino;
                        entry.state = PinState::Healthy;
                        report.adopted.push(HealRestore {
                            name: entry.name,
                            dev,
                            ino,
                        });
                    }
                    Ok((dev, ino)) if dev == entry.dev && ino == entry.ino => {
                        entry.state = PinState::Healthy;
                        report.adopted.push(HealRestore {
                            name: entry.name,
                            dev,
                            ino,
                        });
                    }
                    Ok(_) => {
                        entry.state = PinState::Replaced;
                        report.replaced.push((entry.name, CODE_PIN_REPLACED_INODE));
                    }
                    Err(_) => report.still_missing += 1,
                }
            }
            HealTarget::NotRegular => {
                entry.state = PinState::Replaced;
                report.replaced.push((entry.name, CODE_PIN_REPLACED_TYPE));
            }
        }
    }
    report
}

/// Production [`HealIo`] over the retained aya map handles.
pub(super) struct RealHealIo<'a> {
    pub(super) retained: &'a [RetainedPin],
}

impl HealIo for RealHealIo<'_> {
    fn prepare_root(&mut self, root: &Path) -> Result<(), u32> {
        super::prepare_pin_root(root)
    }

    fn target(&self, path: &Path) -> HealTarget {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.is_file() && !metadata.file_type().is_symlink() {
                    HealTarget::Regular
                } else {
                    HealTarget::NotRegular
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HealTarget::Missing,
            Err(_) => HealTarget::NotRegular,
        }
    }

    fn pin_to(&mut self, name: &'static str, path: &Path) -> Result<(), u32> {
        let Some(retained) = self
            .retained
            .iter()
            .find(|candidate| candidate.name == name && candidate.path == path)
        else {
            return Err(CODE_PIN_FAILED);
        };
        retained.data.pin(path).map_err(|_| CODE_PIN_FAILED)
    }

    fn identity(&mut self, path: &Path) -> Result<(u64, u64), u32> {
        super::stat_pin(path)
    }
}
