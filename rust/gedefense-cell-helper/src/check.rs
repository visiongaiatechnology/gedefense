//! `--check` mode and privileged startup preconditions: capability,
//! namespace and cgroup probes (fail-closed; side-effect free on success),
//! BPF-LSM advertisement and the `gedefense` control-user lookup.

use super::cli::{Cli, CONTROL_USER};
use crate::config;
use crate::lifecycle;
use crate::types::{self, ErrorCode, ABI};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

// ---- --check / capability + cgroup probes --------------------------------
static CGROUP_PROBE_OK: AtomicBool = AtomicBool::new(false);
/// Files the kernel exposes in every non-root cgroup. `cgroup.kill` is
/// `CFTYPE_NOT_ON_ROOT` (never on `/sys/fs/cgroup` itself), so the probe runs
/// against a throwaway child of the dedicated `--cgroup-root`.
pub(crate) const CGROUP_PROBE_FILES: [&str; 3] = ["cgroup.kill", "cgroup.freeze", "cgroup.procs"];
/// Operator-facing `--check` failure (diagnostic codes; the VGT5 wire code
/// list stays closed — these strings are never sent to Go-Control).
pub(crate) struct CheckFailure {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}
impl CheckFailure {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        CheckFailure {
            code,
            detail: detail.into(),
        }
    }
    fn wire(code: ErrorCode) -> Self {
        CheckFailure::new(code.as_str(), String::new())
    }
}
pub(crate) fn missing_cgroup_files(dir: &Path) -> Vec<&'static str> {
    CGROUP_PROBE_FILES
        .iter()
        .copied()
        .filter(|f| !dir.join(f).is_file())
        .collect()
}
/// Probe the dedicated (non-root) cgroup root: create a throwaway child, verify
/// cgroup.kill/freeze/procs and always rmdir it (side-effect free on success).
pub(crate) fn probe_cgroup_root(cgroup_root: &Path) -> Result<(), CheckFailure> {
    let md = std::fs::symlink_metadata(cgroup_root)
        .map_err(|_| CheckFailure::new("cgroup-root-missing", cgroup_root.display().to_string()))?;
    if !md.is_dir() || md.file_type().is_symlink() {
        return Err(CheckFailure::new(
            "cgroup-root-invalid",
            cgroup_root.display().to_string(),
        ));
    }
    let probe = cgroup_root.join(format!(
        "parser-probe-{}-{}",
        std::process::id(),
        lifecycle::mono_ms().unwrap_or(0)
    ));
    if let Err(e) = std::fs::create_dir(&probe) {
        return Err(CheckFailure::new(
            "cgroup-unavailable",
            format!("probe-mkdir: {}", e.kind()),
        ));
    }
    let missing = missing_cgroup_files(&probe);
    if std::fs::remove_dir(&probe).is_err() {
        return Err(CheckFailure::new(
            "cgroup-unavailable",
            "probe-rmdir-failed",
        ));
    }
    if !missing.is_empty() {
        return Err(CheckFailure::new(
            "cgroup-unavailable",
            format!("missing={}", missing.join(",")),
        ));
    }
    CGROUP_PROBE_OK.store(true, Ordering::SeqCst);
    Ok(())
}
pub(crate) fn run_check(cli: &Cli) -> i32 {
    match check_all(cli) {
        Ok(report) => {
            println!("check-ok {}", report);
            0
        }
        Err(f) => {
            eprintln!("check-failed code={} detail={}", f.code, f.detail);
            1
        }
    }
}
pub(crate) fn check_all(cli: &Cli) -> Result<String, CheckFailure> {
    if !config::is_root() || !cfg!(target_arch = "x86_64") {
        return Err(CheckFailure::wire(ErrorCode::SandboxUnavailable));
    }
    let caps = types::cap_effective().map_err(CheckFailure::wire)?;
    let missing = types::missing_capabilities(caps);
    if !missing.is_empty() {
        return Err(CheckFailure::new(
            "sandbox-unavailable",
            format!("missing_caps={}", missing.join(",")),
        ));
    }
    let gedefense_uid = match cli.peer_uid {
        Some(uid) => uid,
        None => {
            lookup_user(CONTROL_USER)
                .ok_or_else(|| CheckFailure::new("control-user-missing", CONTROL_USER))?
                .0
        }
    };
    config::load_key(&cli.key_file)
        .map_err(|_| CheckFailure::new("key-invalid", cli.key_file.display().to_string()))?;
    let profiles = config::load_profiles(&cli.profiles)
        .map_err(|_| CheckFailure::new("profiles-invalid", cli.profiles.display().to_string()))?;
    config::validate_staging_dirs(&cli.staging_inputs, &cli.staging_exports, gedefense_uid)
        .map_err(|_| CheckFailure::new("staging-invalid", "parser-inputs/-exports owner/mode"))?;
    if !["mnt", "pid", "net", "ipc", "uts"]
        .iter()
        .all(|ns| Path::new(&format!("/proc/self/ns/{}", ns)).exists())
    {
        return Err(CheckFailure::new(
            "namespace-unavailable",
            "missing /proc/self/ns",
        ));
    }
    let controllers =
        std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
    if !["memory", "pids", "cpu"]
        .iter()
        .all(|n| controllers.split_whitespace().any(|c| c == *n))
    {
        return Err(CheckFailure::new(
            "cgroup2-unavailable",
            "memory/pids/cpu controllers missing",
        ));
    }
    probe_cgroup_root(&cli.cgroup_root)?;
    Ok(format!(
        "abi={} profiles={} caps={}/{} cgroup_root={} cgroup2=ok namespaces=ok bpf_lsm={}",
        ABI,
        profiles.len(),
        types::required_capabilities().len(),
        types::required_capabilities().len(),
        cli.cgroup_root.display(),
        read_bpf_lsm()
    ))
}
pub(crate) fn read_bpf_lsm() -> String {
    match std::fs::read_to_string("/sys/kernel/security/lsm") {
        Ok(s) if s.split(',').any(|m| m.trim() == "bpf") => "active".into(),
        _ => "inactive".into(),
    }
}
/// Conservative advertisement: root + x86_64 + successful startup cgroup probe.
pub(crate) fn sandbox_available() -> bool {
    config::is_root() && cfg!(target_arch = "x86_64") && CGROUP_PROBE_OK.load(Ordering::SeqCst)
}

pub(crate) fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0i8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid C string and buffers; result points into `pw` on success.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some((pw.pw_uid, pw.pw_gid))
}
