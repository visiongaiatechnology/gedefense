//! Atomic compare-set for the managed hardening file: the single canonical
//! renameat2-based apply/rollback path used by GET, SET and rollback.
//! Moved verbatim from the former `sysctl_broker.rs` (Wave 6).

use super::{
    cleanup_hardening_temporary_files, hardening_canonical_path, hardening_content,
    hardening_directory, hardening_file_state_at, hardening_file_state_in, hardening_temp_name,
    renameat2_names, HARDENING_FILE_NAME, RENAME_EXCHANGE, RENAME_NOREPLACE,
};
use crate::*;

pub(crate) fn compare_set_hardening_file(
    expected: &str,
    desired: &str,
) -> Result<String, BoxError> {
    compare_set_hardening_file_in(&hardening_directory(), expected, desired)
}

// Single canonical compare-set implementation for GET/SET/rollback. Tests run it
// against a temporary directory; production always uses /etc/sysctl.d.
pub(crate) fn compare_set_hardening_file_in(
    directory: &Path,
    expected: &str,
    desired: &str,
) -> Result<String, BoxError> {
    if expected != "absent" && hardening_content(expected).is_none() {
        return Err("persistent hardening expected state is invalid".into());
    }
    if desired != "absent" && hardening_content(desired).is_none() {
        return Err("persistent hardening desired state is invalid".into());
    }
    // Migration/reconciliation happens before the compare so a stale legacy file
    // and its canonical successor are never observed as two different states.
    cleanup_hardening_temporary_files(directory)?;
    if hardening_file_state_in(directory)? != expected {
        return Err("persistent hardening compare-set precondition failed".into());
    }
    if expected == desired {
        return Ok(desired.to_owned());
    }
    let directory_file = File::open(directory)?;
    let directory_fd = std::os::fd::AsRawFd::as_raw_fd(&directory_file);
    let target_name = CString::new(HARDENING_FILE_NAME)?;
    let temporary_name = hardening_temp_name()?;
    let temporary_path = directory.join(std::ffi::OsStr::from_bytes(temporary_name.as_bytes()));

    if desired == "absent" {
        renameat2_names(
            directory_fd,
            &target_name,
            &temporary_name,
            RENAME_NOREPLACE,
        )?;
        let captured = hardening_file_state_at(&temporary_path)?;
        if captured != expected {
            let _ = renameat2_names(
                directory_fd,
                &temporary_name,
                &target_name,
                RENAME_NOREPLACE,
            );
            return Err("persistent hardening source changed during removal".into());
        }
        fs::remove_file(&temporary_path)?;
        directory_file.sync_all()?;
        cleanup_hardening_temporary_files(directory)?;
        return Ok("absent".to_owned());
    }

    let content = hardening_content(desired).ok_or("hardening profile is invalid")?;
    {
        let mut temporary = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temporary_path)?;
        temporary.write_all(content.as_bytes())?;
        temporary.sync_all()?;
    }
    let result = (|| {
        if expected == "absent" {
            renameat2_names(
                directory_fd,
                &temporary_name,
                &target_name,
                RENAME_NOREPLACE,
            )?;
            let observed = hardening_file_state_in(directory);
            if observed.ok().as_deref() != Some(desired) {
                // Undo the rename only if it is provably still our temporary file.
                if hardening_file_state_at(&hardening_canonical_path(directory))
                    .ok()
                    .as_deref()
                    == Some(desired)
                {
                    let _ = renameat2_names(
                        directory_fd,
                        &target_name,
                        &temporary_name,
                        RENAME_NOREPLACE,
                    );
                }
                return Err("persistent hardening post-state verification failed".into());
            }
        } else {
            renameat2_names(directory_fd, &temporary_name, &target_name, RENAME_EXCHANGE)?;
            let captured = hardening_file_state_at(&temporary_path)?;
            if captured != expected {
                let _ =
                    renameat2_names(directory_fd, &temporary_name, &target_name, RENAME_EXCHANGE);
                return Err("persistent hardening source changed during replacement".into());
            }
            if hardening_file_state_in(directory).ok().as_deref() != Some(desired) {
                let _ =
                    renameat2_names(directory_fd, &temporary_name, &target_name, RENAME_EXCHANGE);
                return Err("persistent hardening post-state verification failed".into());
            }
            fs::remove_file(&temporary_path)?;
        }
        directory_file.sync_all()?;
        cleanup_hardening_temporary_files(directory)?;
        Ok::<(), BoxError>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result?;
    Ok(desired.to_owned())
}
