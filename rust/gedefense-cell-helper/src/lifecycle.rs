//! Cell registry, state machine, cgroup-v2 control, TTL timer and burn ledger
//! (POINT2 spec §4.5/§4.6/§6). The helper owns all cgroups; Go never writes
//! cgroupfs. Burn is idempotent and generation/UUID-bound; the ledger is
//! append-only (`0x1f`-separated `k=v`, fsync, 1 MiB rotation).
use crate::config;
use crate::export::{self, ExportTarget, SealedExport};
use crate::types::*;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
pub const CGROUP_PREFIX: &str = "parser-";
mod start;
pub const LEDGER_MAX_BYTES: u64 = 1024 * 1024;
const BURN_RETAINED: usize = 8;
/// Wall + monotonic sample (fake-clock friendly; TTL is monotonic-authoritative).
#[derive(Clone, Copy, Debug, Default)]
pub struct TimeSample {
    pub mono_ms: u64,
    pub wall_s: u64,
}
impl TimeSample {
    pub fn now() -> TimeSample {
        TimeSample {
            mono_ms: mono_ms().unwrap_or(0),
            wall_s: wall_s(),
        }
    }
    pub fn at(mono_ms: u64, wall_s: u64) -> TimeSample {
        TimeSample { mono_ms, wall_s }
    }
}
/// Monotonic milliseconds since boot (`CLOCK_MONOTONIC`).
pub fn mono_ms() -> Result<u64, ErrorCode> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(ErrorCode::Internal);
    }
    Ok((ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000)
}
/// Unix seconds (`CLOCK_REALTIME`), saturating to 0 on pre-epoch clocks.
pub fn wall_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
/// Single timerfd wakeup source with absolute monotonic deadlines.
pub struct MonotonicTimer {
    fd: OwnedFd,
}
impl MonotonicTimer {
    pub fn new() -> Result<Self, ErrorCode> {
        // SAFETY: timerfd_create(2) returns a new, exclusively owned descriptor.
        let raw = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(ErrorCode::Internal);
        }
        Ok(MonotonicTimer {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    pub fn arm(&self, deadline_mono_ms: u64) -> Result<(), ErrorCode> {
        let mut spec: libc::itimerspec = unsafe { std::mem::zeroed() };
        spec.it_value.tv_sec = (deadline_mono_ms / 1000) as libc::time_t;
        spec.it_value.tv_nsec = ((deadline_mono_ms % 1000) * 1_000_000) as libc::c_long;
        // SAFETY: valid itimerspec for our own timerfd.
        let rc = unsafe {
            libc::timerfd_settime(
                self.fd.as_raw_fd(),
                libc::TFD_TIMER_ABSTIME,
                &spec,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            Err(ErrorCode::Internal)
        } else {
            Ok(())
        }
    }
    pub fn disarm(&self) -> Result<(), ErrorCode> {
        self.arm(0)
    }
    pub fn consume(&self) -> u64 {
        let mut count: u64 = 0;
        // SAFETY: 8-byte read into a local from our own timerfd; EAGAIN = not ready.
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                &mut count as *mut u64 as *mut libc::c_void,
                8,
            )
        };
        if n == 8 {
            count
        } else {
            0
        }
    }
}
fn cg_write(dir: &Path, file: &str, value: &str) -> Result<(), ErrorCode> {
    fs::write(dir.join(file), value).map_err(|_| ErrorCode::Internal)
}
fn cg_read(dir: &Path, file: &str) -> Result<String, ErrorCode> {
    fs::read_to_string(dir.join(file))
        .map(|s| s.trim().to_string())
        .map_err(|_| ErrorCode::Internal)
}
fn cg_id(dir: &Path) -> Result<u64, ErrorCode> {
    Ok(fs::symlink_metadata(dir)
        .map_err(|_| ErrorCode::Internal)?
        .ino())
}
fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, ErrorCode> {
    let dir_c = CString::new(dir.as_os_str().as_bytes()).map_err(|_| ErrorCode::Internal)?;
    let raw = unsafe {
        libc::open(
            dir_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(ErrorCode::Internal);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(ErrorCode::Internal);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(ErrorCode::Internal);
    }
    let euid = unsafe { libc::geteuid() };
    let sticky_if_group_writable =
        (st.st_mode & 0o020) == 0 || (st.st_mode & (libc::S_ISVTX as libc::mode_t)) != 0;
    if (st.st_mode & 0o002) != 0 || (euid == 0 && (st.st_uid != 0 || !sticky_if_group_writable)) {
        return Err(ErrorCode::Internal);
    }
    Ok(fd)
}
fn open_ledger_append_at(
    dir_fd: RawFd,
    name: &CString,
    exclusive: bool,
) -> Result<(fs::File, libc::stat), ErrorCode> {
    let mut flags =
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if exclusive {
        flags |= libc::O_EXCL;
    }
    let raw = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, 0o640 as libc::mode_t) };
    if raw < 0 {
        return Err(ErrorCode::Internal);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(ErrorCode::Internal);
    }
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_uid != euid
        || (st.st_mode & 0o002) != 0
        || (euid == 0 && (st.st_mode & 0o022) != 0)
    {
        return Err(ErrorCode::Internal);
    }
    Ok((fs::File::from(fd), st))
}
fn split_ledger_path(path: &Path) -> Result<(&Path, CString, CString), ErrorCode> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ErrorCode::Internal)?;
    if name.is_empty() || name == "." || name == ".." {
        return Err(ErrorCode::Internal);
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_c = CString::new(name.as_bytes()).map_err(|_| ErrorCode::Internal)?;
    let rotated_c =
        CString::new(format!("{name}.1").into_bytes()).map_err(|_| ErrorCode::Internal)?;
    Ok((parent, file_c, rotated_c))
}
/// Append-only burn ledger (own bounded text format, one line per event).
pub struct BurnLedger {
    path: PathBuf,
}
impl BurnLedger {
    pub fn open(path: PathBuf) -> Result<Self, ErrorCode> {
        let (parent, file_c, _) = split_ledger_path(&path)?;
        if let Ok(md) = fs::symlink_metadata(parent) {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(ErrorCode::Internal);
            }
        } else {
            fs::create_dir_all(parent).map_err(|_| ErrorCode::Internal)?;
        }
        let dir_fd = open_dir_nofollow(parent)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                file_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let euid = unsafe { libc::geteuid() };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st.st_uid != euid
                || (st.st_mode & 0o002) != 0
                || (euid == 0 && (st.st_mode & 0o022) != 0)
            {
                return Err(ErrorCode::Internal);
            }
            // Also validate direct O_NOFOLLOW open on existing file (refuses symlink races).
            let _ = open_ledger_append_at(dir_fd.as_raw_fd(), &file_c, false)?;
        } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            return Err(ErrorCode::Internal);
        }
        Ok(BurnLedger { path })
    }
    pub fn append(&mut self, entry: &BurnLedgerEntry) -> Result<(), ErrorCode> {
        use std::io::Write;
        let line = entry.to_line();
        let (parent, file_c, rotated_c) = split_ledger_path(&self.path)?;
        let dir_fd = open_dir_nofollow(parent)?;
        let (mut f, st) = open_ledger_append_at(dir_fd.as_raw_fd(), &file_c, false)?;
        let len = u64::try_from(st.st_size).map_err(|_| ErrorCode::Internal)?;
        if len.saturating_add(line.len() as u64) > LEDGER_MAX_BYTES {
            let mut rot_st: libc::stat = unsafe { std::mem::zeroed() };
            let rot_rc = unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    rotated_c.as_ptr(),
                    &mut rot_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rot_rc == 0 {
                if (rot_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(ErrorCode::Internal);
                }
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), rotated_c.as_ptr(), 0) } != 0 {
                    return Err(ErrorCode::Internal);
                }
            } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
                return Err(ErrorCode::Internal);
            }
            if unsafe {
                libc::renameat(
                    dir_fd.as_raw_fd(),
                    file_c.as_ptr(),
                    dir_fd.as_raw_fd(),
                    rotated_c.as_ptr(),
                )
            } != 0
            {
                return Err(ErrorCode::Internal);
            }
            drop(f);
            let (fresh_f, _) = open_ledger_append_at(dir_fd.as_raw_fd(), &file_c, true)?;
            f = fresh_f;
        }
        f.write_all(line.as_bytes())
            .map_err(|_| ErrorCode::Internal)?;
        f.sync_all().map_err(|_| ErrorCode::Internal)
    }
}
pub struct CellEntry {
    pub record: CellRecord,
    pub handle: CellHandle,
    pub input_path: PathBuf,
    pub export: Option<ExportTarget>,
    pub sealed: Option<SealedExport>,
    pub deadline_mono_ms: u64,
    pub frozen: bool,
    pub max_export_bytes: u64,
    pub sealed_seq: u64,
}
/// `CELL_CREATE` request values (syntax-checked by `protocol`).
#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub profile_id: String,
    pub input_token: String,
    pub input_sha256: String,
    pub input_size: u64,
    pub ttl_seconds: u64,
    pub max_rss_bytes: u64,
    pub max_pids: u64,
}
pub struct CellRegistry {
    entries: BTreeMap<String, CellEntry>,
    max_cells: usize,
    cgroup_root: PathBuf,
    cell_root: PathBuf,
    ledger: BurnLedger,
    started_at: u64,
    burned_total: u64,
    last_error: Option<String>,
    generation: u64,
    next_sealed_seq: u64,
    gedefense_gid: Option<u32>,
    fake_cgroup: bool,
}
impl CellRegistry {
    pub fn new(
        cgroup_root: PathBuf,
        cell_root: PathBuf,
        ledger_path: PathBuf,
        max_cells: usize,
        gedefense_gid: Option<u32>,
    ) -> Result<Self, ErrorCode> {
        let md = fs::symlink_metadata(&cgroup_root).map_err(|_| ErrorCode::SandboxUnavailable)?;
        if !md.is_dir() || md.file_type().is_symlink() {
            return Err(ErrorCode::SandboxUnavailable);
        }
        fs::create_dir_all(&cell_root).map_err(|_| ErrorCode::Internal)?;
        Ok(CellRegistry {
            entries: BTreeMap::new(),
            max_cells: max_cells.clamp(1, MAX_ACTIVE_CELLS),
            cgroup_root,
            cell_root,
            ledger: BurnLedger::open(ledger_path)?,
            started_at: wall_s(),
            burned_total: 0,
            last_error: None,
            generation: 1,
            next_sealed_seq: 1,
            gedefense_gid,
            fake_cgroup: false,
        })
    }
    pub fn active_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| !e.record.state.is_terminal())
            .count()
    }
    pub fn max_cells(&self) -> usize {
        self.max_cells
    }
    pub fn list(&self) -> Vec<CellRecord> {
        let mut rows: Vec<CellRecord> = self.entries.values().map(|e| e.record.clone()).collect();
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        rows.truncate(self.max_cells + BURN_RETAINED);
        rows
    }
    pub fn health(&self) -> Health {
        match &self.last_error {
            Some(err) => Health::degraded(err, self.burned_total, self.started_at),
            None => Health::healthy(self.active_count(), self.burned_total, self.started_at),
        }
    }
    pub fn next_deadline_mono(&self) -> Option<u64> {
        self.entries
            .values()
            .filter(|e| !e.record.state.is_terminal())
            .map(|e| e.deadline_mono_ms)
            .min()
    }
    /// Freeze one cell (idempotent, `cgroup.freeze=1` + read-back verify).
    pub fn freeze(&mut self, uuid: &str, generation: u64, cgroup_id: u64) -> Result<(), ErrorCode> {
        self.set_frozen(uuid, generation, cgroup_id, true)
    }
    /// Unfreeze one cell (idempotent, `cgroup.freeze=0` + read-back verify).
    pub fn unfreeze(
        &mut self,
        uuid: &str,
        generation: u64,
        cgroup_id: u64,
    ) -> Result<(), ErrorCode> {
        self.set_frozen(uuid, generation, cgroup_id, false)
    }
    fn set_frozen(
        &mut self,
        uuid: &str,
        generation: u64,
        cgroup_id: u64,
        freeze: bool,
    ) -> Result<(), ErrorCode> {
        let entry = self.checked_entry_mut(uuid, generation, cgroup_id)?;
        if entry.frozen == freeze {
            return Ok(());
        }
        let path = entry.record.cgroup_path.clone();
        let value = if freeze { "1" } else { "0" };
        cg_write(&path, "cgroup.freeze", value)?;
        if cg_read(&path, "cgroup.freeze")? != value {
            return Err(ErrorCode::Internal);
        }
        entry.frozen = freeze;
        Ok(())
    }
    /// Idempotent burn: cgroup.kill, seal + hash export, ledger, cleanup.
    pub fn burn(
        &mut self,
        uuid: &str,
        generation: u64,
        cgroup_id: u64,
        evidence_id: &str,
        reason: &str,
        now: TimeSample,
    ) -> Result<ExportMeta, ErrorCode> {
        let (cgroup_path, export_path, max_export) = {
            let entry = self.checked_entry_mut(uuid, generation, cgroup_id)?;
            if entry.record.state == CellState::Burned {
                return Ok(ExportMeta {
                    size: entry.record.export_size,
                    sha256: entry.record.export_sha256.clone(),
                    kind: "file".into(),
                });
            }
            if entry.record.state.is_terminal() {
                return Err(ErrorCode::BurnFailed);
            }
            entry.record.state = CellState::Burning;
            entry.record.burn_reason = token_or_dash(reason);
            entry.record.evidence_id = token_or_dash(evidence_id);
            (
                entry.record.cgroup_path.clone(),
                entry.handle.export_path.clone(),
                entry.max_export_bytes,
            )
        };
        if let Some(entry) = self.entries.get_mut(uuid) {
            if entry.handle.pid > 0 {
                let _ = crate::sandbox::kill(&mut entry.handle);
            }
        }
        let (remaining_pid, remaining_start) = self
            .entries
            .get(uuid)
            .map(|e| (e.handle.pid, e.handle.pid_start_ticks))
            .unwrap_or((-1, 0));
        self.cg_kill(&cgroup_path, remaining_pid, remaining_start);
        let target = self
            .entries
            .get_mut(uuid)
            .expect("burn entry")
            .export
            .take();
        if let Some(target) = target.as_ref() {
            if let Err(code) = target.flush_sync(max_export) {
                self.fail_burn(uuid, &cgroup_path, now, "overflow");
                return Err(code);
            }
        }
        drop(target);
        let sealed =
            match export::seal_export_file(&export_path, max_export, self.gedefense_gid.map(|_| 0))
            {
                Ok(s) => s,
                Err(code) => {
                    self.fail_burn(uuid, &cgroup_path, now, "seal-failed");
                    return Err(code);
                }
            };
        let meta = ExportMeta {
            size: sealed.size,
            sha256: sealed.sha256.clone(),
            kind: "file".into(),
        };
        let seq = self.next_sealed_seq;
        self.next_sealed_seq = self.next_sealed_seq.wrapping_add(1).max(1);
        let entry = self.entries.get_mut(uuid).expect("burn entry");
        entry.record.export_size = sealed.size;
        entry.record.export_sha256 = sealed.sha256.clone();
        entry.record.state = CellState::Burned;
        entry.sealed = Some(sealed);
        entry.sealed_seq = seq;
        self.burned_total += 1;
        self.record_burn(uuid, now, "burn");
        if let Some(input_path) = self.entries.get(uuid).map(|e| e.input_path.clone()) {
            let _ = fs::remove_file(input_path);
        }
        let _ = fs::remove_file(&export_path);
        self.cg_remove(&cgroup_path);
        let cell_dir = self.cell_root.join(uuid);
        if let Ok(metadata) = fs::symlink_metadata(&cell_dir) {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let _ = fs::remove_dir(&cell_dir);
            }
        }
        self.enforce_retention();
        Ok(meta)
    }
    /// `CELL_EXPORT_READ`: sealed FD + metadata (bounded retention).
    pub fn export_read(
        &self,
        uuid: &str,
        generation: u64,
    ) -> Result<(RawFd, ExportMeta), ErrorCode> {
        let entry = self.entries.get(uuid).ok_or(ErrorCode::UnknownCell)?;
        if entry.record.generation != generation {
            return Err(ErrorCode::StaleGeneration);
        }
        if entry.record.state != CellState::Burned {
            return Err(ErrorCode::ExportMissing);
        }
        let sealed = entry.sealed.as_ref().ok_or(ErrorCode::ExportMissing)?;
        Ok((
            sealed.fd(),
            ExportMeta {
                size: sealed.size,
                sha256: sealed.sha256.clone(),
                kind: "file".into(),
            },
        ))
    }
    /// TTL: mark due cells `expiring`, then burn them with `ttl-expired`.
    pub fn expire_due(&mut self, now: TimeSample) -> usize {
        let due: Vec<(String, u64, u64)> = self
            .entries
            .values()
            .filter(|e| !e.record.state.is_terminal() && e.deadline_mono_ms <= now.mono_ms)
            .map(|e| {
                (
                    e.record.uuid.clone(),
                    e.record.generation,
                    e.record.cgroup_id,
                )
            })
            .collect();
        let mut burned = 0;
        for (uuid, generation, cgroup_id) in due {
            if let Some(e) = self.entries.get_mut(&uuid) {
                e.record.state = CellState::Expiring;
            }
            if self
                .burn(&uuid, generation, cgroup_id, "none", "ttl-expired", now)
                .is_ok()
            {
                burned += 1;
            }
        }
        burned
    }
    /// Startup orphan sweep: `parser-*` cgroups without live registry state.
    pub fn sweep_orphans(&mut self, now: TimeSample) -> Result<usize, ErrorCode> {
        let mut dirs: Vec<PathBuf> = fs::read_dir(&self.cgroup_root)
            .map_err(|_| ErrorCode::Internal)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(CGROUP_PREFIX))
                    .unwrap_or(false)
            })
            .collect();
        dirs.sort();
        let mut swept = 0;
        for dir in dirs {
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let uuid = name.trim_start_matches(CGROUP_PREFIX).to_string();
            if self
                .entries
                .get(&uuid)
                .map(|e| !e.record.state.is_terminal())
                .unwrap_or(false)
            {
                continue;
            }
            let cgroup_id = cg_id(&dir).unwrap_or(0);
            self.cg_kill(&dir, 0, 0);
            self.cg_remove(&dir);
            let profile = self
                .entries
                .get(&uuid)
                .map(|e| e.record.profile.clone())
                .unwrap_or_default();
            let entry = BurnLedgerEntry {
                ts: now.wall_s,
                uuid: uuid.clone(),
                generation: 0,
                cgroup_id,
                profile,
                reason: "orphan-sweep".into(),
                export_size: 0,
                export_sha256: String::new(),
                evidence_id: String::new(),
                kind: "orphan".into(),
            };
            if self.ledger.append(&entry).is_err() {
                self.last_error = Some("ledger-write-failed".into());
            }
            self.entries.remove(&uuid);
            swept += 1;
        }
        Ok(swept)
    }
    // ---- internals -------------------------------------------------------
    fn checked_entry_mut(
        &mut self,
        uuid: &str,
        generation: u64,
        cgroup_id: u64,
    ) -> Result<&mut CellEntry, ErrorCode> {
        let entry = self.entries.get_mut(uuid).ok_or(ErrorCode::UnknownCell)?;
        if entry.record.generation != generation || entry.record.cgroup_id != cgroup_id {
            return Err(ErrorCode::StaleGeneration);
        }
        Ok(entry)
    }
    fn next_generation(&mut self) -> u64 {
        let g = self.generation;
        self.generation = self.generation.wrapping_add(1).max(1);
        g
    }
    fn new_uuid(&mut self) -> Result<String, ErrorCode> {
        for _ in 0..8 {
            let mut buf = [0u8; 16];
            // SAFETY: getrandom(2) writes at most buf.len() bytes into buf.
            if unsafe { libc::syscall(libc::SYS_getrandom, buf.as_mut_ptr(), buf.len(), 0u32) }
                == 16
            {
                return Ok(hex::encode(buf));
            }
        }
        use std::io::Read;
        let mut buf = [0u8; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut buf))
            .map_err(|_| ErrorCode::Internal)?;
        Ok(hex::encode(buf))
    }
    fn cg_create(&self, path: &Path, limits: &Limits) -> Result<(), ErrorCode> {
        if path.parent() != Some(self.cgroup_root.as_path()) {
            return Err(ErrorCode::Internal);
        }
        if path.exists() {
            return Err(ErrorCode::CellLimit);
        }
        fs::create_dir(path).map_err(|_| ErrorCode::SandboxUnavailable)?;
        cg_write(path, "memory.max", &limits.max_rss_bytes.to_string())?;
        cg_write(path, "pids.max", &limits.max_pids.to_string())?;
        cg_write(path, "cpu.max", "max 100000")?;
        cg_write(path, "memory.swap.max", "0")
    }
    fn cg_attach(&self, path: &Path, pid: i32) -> Result<u64, ErrorCode> {
        if pid <= 0 {
            return Err(ErrorCode::Internal);
        }
        cg_write(path, "cgroup.procs", &pid.to_string())?;
        cg_id(path)
    }
    fn cg_kill(&mut self, path: &Path, mut pid: i32, expected_start: u64) {
        let _ = cg_write(path, "cgroup.kill", "1");
        // SAFETY: only signal via pidfd verified against the spawn start-time;
        // never issue an unverified numeric libc::kill after reap (FIND-018d).
        if pid > 0 && expected_start > 0 {
            let _ = crate::sandbox::signal_verified_pidfd(pid, expected_start, libc::SIGKILL);
        }
        for _ in 0..50 {
            if pid > 0 {
                let mut status: libc::c_int = 0;
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == pid
                    || (r < 0
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
                {
                    pid = -1;
                }
            }
            if fs::read_to_string(path.join("cgroup.procs"))
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if pid > 0 {
            let mut status: libc::c_int = 0;
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        }
    }
    fn cg_remove(&mut self, path: &Path) {
        if self.fake_cgroup {
            let _ = fs::remove_dir_all(path);
            return;
        }
        for _ in 0..20 {
            match fs::remove_dir(path) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        self.last_error = Some("cgroup-rmdir-failed".into());
    }
    fn fail_burn(&mut self, uuid: &str, cgroup_path: &Path, now: TimeSample, kind: &str) {
        if let Some(entry) = self.entries.get_mut(uuid) {
            entry.record.state = CellState::Failed;
        }
        self.record_burn(uuid, now, kind);
        self.cg_remove(cgroup_path);
    }
    fn record_burn(&mut self, uuid: &str, now: TimeSample, kind: &str) {
        let Some(entry) = self.entries.get(uuid) else {
            return;
        };
        let ledger_entry = BurnLedgerEntry {
            ts: now.wall_s,
            uuid: uuid.to_string(),
            generation: entry.record.generation,
            cgroup_id: entry.record.cgroup_id,
            profile: entry.record.profile.clone(),
            reason: entry.record.burn_reason.clone(),
            export_size: entry.record.export_size,
            export_sha256: entry.record.export_sha256.clone(),
            evidence_id: entry.record.evidence_id.clone(),
            kind: kind.to_string(),
        };
        if self.ledger.append(&ledger_entry).is_err() {
            self.last_error = Some("ledger-write-failed".into());
        }
    }
    fn enforce_retention(&mut self) {
        let mut sealed: Vec<(u64, String)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.sealed.is_some())
            .map(|(k, e)| (e.sealed_seq, k.clone()))
            .collect();
        if sealed.len() > MAX_RETAINED_EXPORTS {
            sealed.sort();
            let excess = sealed.len() - MAX_RETAINED_EXPORTS;
            for (_, uuid) in sealed.into_iter().take(excess) {
                if let Some(e) = self.entries.get_mut(&uuid) {
                    e.sealed = None;
                }
            }
        }
        let mut terminal: Vec<(u64, String)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.record.state.is_terminal())
            .map(|(k, e)| (e.record.created_at, k.clone()))
            .collect();
        if terminal.len() > BURN_RETAINED {
            terminal.sort();
            let excess = terminal.len() - BURN_RETAINED;
            for (_, uuid) in terminal.into_iter().take(excess) {
                self.entries.remove(&uuid);
            }
        }
    }
}
/// True when one `/proc/<pid>/cgroup` line names the expected cgroup2 member
/// path (only the cgroup2 `0::` hierarchy is considered; v1 lines are ignored).
fn proc_cgroup_member_matches(line: &str, expected: &str) -> bool {
    line.trim_end()
        .split_once("::")
        .is_some_and(|(hierarchy, member)| hierarchy == "0" && member == expected)
}

/// Translates one absolute cell-cgroup path into the relative cgroup2 membership
/// path shown in `/proc/<pid>/cgroup` (`0::/<relative>`). The longest cgroup2
/// mount point from `/proc/self/mountinfo` wins; `None` means the path is not
/// below a visible cgroup2 mount (then the caller must fail closed).
fn cgroup_relative_member_path(path: &Path) -> Option<String> {
    let text = fs::read_to_string("/proc/self/mountinfo").ok()?;
    cgroup_relative_member_path_from(path, &text)
}

/// Pure mountinfo translation used by the verified-attach check and its tests.
fn cgroup_relative_member_path_from(path: &Path, mountinfo: &str) -> Option<String> {
    let mut best: Option<PathBuf> = None;
    for line in mountinfo.lines().take(8192) {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        if !right
            .split_whitespace()
            .next()
            .is_some_and(|fs| fs == "cgroup2")
        {
            continue;
        }
        let Some(mount) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mount = PathBuf::from(mount.replace("\040", " "));
        if path.starts_with(&mount)
            && best.as_ref().map_or(true, |current| {
                mount.as_os_str().len() > current.as_os_str().len()
            })
        {
            best = Some(mount);
        }
    }
    let mount = best?;
    let relative = path.strip_prefix(&mount).ok()?;
    let mut rendered = String::from("/");
    rendered.push_str(relative.to_string_lossy().trim_start_matches('/'));
    Some(rendered)
}

#[cfg(test)]
mod tests;
