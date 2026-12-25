//! Persisted hardening-file state: canonical and legacy path resolution,
//! O_NOFOLLOW reads, legacy migration/reconciliation, temporary-file cleanup and
//! the renameat2 wrapper. Moved verbatim from the former `sysctl_broker.rs`
//! (Wave 6).

use super::{
    recognized_hardening_state, HARDENING_DIRECTORY, HARDENING_FILE_NAME,
    HARDENING_TEMPORARY_PREFIX, LEGACY_HARDENING_FILE_NAMES, RENAME_NOREPLACE,
};
use crate::*;

// Reads a GeDefense-managed hardening file through an O_NOFOLLOW descriptor.
// Ok(None) means the file does not exist; an existing file that is unreadable,
// oversized or not managed by GeDefense is an error and never treated as state.
pub(crate) fn read_managed_hardening_file(path: &Path) -> Result<Option<String>, BoxError> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "persistent hardening state {} must not be a symlink",
                path.display()
            )
            .into())
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("persistent hardening state is not a bounded regular file".into());
    }
    let mut content = String::with_capacity(metadata.len() as usize);
    file.read_to_string(&mut content)?;
    recognized_hardening_state(&content)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "persistent hardening state {} is not managed by GeDefense",
                path.display()
            )
            .into()
        })
}

pub(crate) fn hardening_directory() -> std::path::PathBuf {
    std::path::PathBuf::from(HARDENING_DIRECTORY)
}

pub(crate) fn hardening_canonical_path(directory: &Path) -> std::path::PathBuf {
    directory.join(HARDENING_FILE_NAME)
}

// Removes temporary files left behind by an interrupted compare-set. This is
// what prevents a crashed writer from accumulating unmanaged .90-* strays.
pub(crate) fn cleanup_hardening_temporary_files(directory: &Path) -> Result<(), BoxError> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with(HARDENING_TEMPORARY_PREFIX) {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

pub(crate) fn remove_managed_legacy_file(directory: &Path, name: &str) -> Result<(), BoxError> {
    let path = directory.join(name);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

// F-04 state machine: the canonical file is authoritative. A legacy file is
// migrated when the canonical file is absent, accepted-and-removed when the
// canonical file already carries the same managed state, and any unmanaged or
// ambiguous stray fails closed instead of silently overriding the profile.
pub(crate) fn hardening_file_state_in(directory: &Path) -> Result<String, BoxError> {
    let canonical = hardening_canonical_path(directory);
    let canonical_state = read_managed_hardening_file(&canonical)?;
    let mut legacy: Vec<(&'static str, String)> = Vec::new();
    for name in LEGACY_HARDENING_FILE_NAMES {
        if let Some(state) = read_managed_hardening_file(&directory.join(name))? {
            legacy.push((name, state));
        }
    }

    if let Some(state) = canonical_state {
        // Canonical state exists: reconcile every managed legacy stray so it can
        // never sort after (and override) the canonical file at boot.
        for (name, _) in &legacy {
            remove_managed_legacy_file(directory, name)?;
        }
        return Ok(state);
    }

    match legacy.len() {
        0 => Ok("absent".to_owned()),
        1 => {
            let (name, state) = &legacy[0];
            let name = *name;
            let state = state.clone();
            let directory_file = File::open(directory)?;
            let directory_fd = std::os::fd::AsRawFd::as_raw_fd(&directory_file);
            let from = CString::new(name)?;
            let to = CString::new(HARDENING_FILE_NAME)?;
            match renameat2_names(directory_fd, &from, &to, RENAME_NOREPLACE) {
                Ok(()) => {
                    directory_file.sync_all()?;
                    Ok(state)
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A concurrent writer created the canonical file between the
                    // two reads. Re-read it and reconcile the now-stale legacy file.
                    let state = read_managed_hardening_file(&hardening_canonical_path(directory))?
                        .ok_or(
                            "persistent hardening canonical state disappeared during migration",
                        )?;
                    remove_managed_legacy_file(directory, name)?;
                    Ok(state)
                }
                Err(error) => Err(format!(
                    "persistent hardening legacy migration failed for {}: {error}",
                    name
                )
                .into()),
            }
        }
        _ => Err("multiple legacy persistent hardening files present; refusing to guess".into()),
    }
}

pub(crate) fn hardening_file_state() -> Result<String, BoxError> {
    let directory = hardening_directory();
    let state = hardening_file_state_in(&directory)?;
    cleanup_hardening_temporary_files(&directory)?;
    Ok(state)
}

pub(crate) fn hardening_temp_name() -> Result<CString, BoxError> {
    let mut random = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(CString::new(format!(
        "{HARDENING_TEMPORARY_PREFIX}{}.{}",
        std::process::id(),
        hex::encode(random)
    ))?)
}

pub(crate) fn renameat2_names(
    directory_fd: i32,
    from: &CString,
    to: &CString,
    flags: u32,
) -> Result<(), std::io::Error> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory_fd,
            from.as_ptr(),
            directory_fd,
            to.as_ptr(),
            flags,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn hardening_file_state_at(path: &Path) -> Result<String, BoxError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("captured hardening state is invalid".into());
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    recognized_hardening_state(&content)
        .ok_or_else(|| "captured hardening state is unmanaged".into())
}
