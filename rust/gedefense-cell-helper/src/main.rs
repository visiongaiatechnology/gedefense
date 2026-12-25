//! `gedefense-cell-helper` — privileged ephemeral parser-cell helper (P2-T1).
//!
//! VGT5 listener (docs/POINT2-PARSER-CELLS.md §3): owns cell lifecycle,
//! cgroups, TTL burn, sealed-export brokering and the burn ledger.  Go-Control
//! stays unprivileged; only `sandbox/`/`seccomp.rs` (P2-T2) spawn cells.
//! Safety: no secret is logged, requests are authenticated (HMAC + SO_PEERCRED
//! + ±30 s + replay cache), responses are bounded, `--check` has no side effects.

mod check;
mod cli;
mod config;
mod dispatch;
mod export;
mod ipc;
mod ipc_io;
mod lifecycle;
mod protocol;
mod sandbox;
mod seccomp;
mod types;
use crate::lifecycle::{CellRegistry, MonotonicTimer, TimeSample};
use crate::protocol::ReplayCache;
#[cfg(test)]
use crate::protocol::{Command, Request};
use crate::types::*;
use check::*;
use cli::*;
#[cfg(test)]
use dispatch::*;
use ipc::*;
#[cfg(test)]
use ipc_io::read_line_bounded;
use std::os::fd::AsRawFd;
#[cfg(test)]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cli, check) = match parse_args(&args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{}", msg);
            std::process::exit(2);
        }
    };
    std::process::exit(if check {
        run_check(&cli)
    } else {
        run_service(cli)
    });
}

fn run_service(cli: Cli) -> i32 {
    match service_main(cli) {
        Ok(()) => 0,
        Err(code) => {
            eprintln!("service-failed code={}", code.as_str());
            1
        }
    }
}
fn service_main(cli: Cli) -> Result<(), ErrorCode> {
    if !config::is_root() {
        return Err(ErrorCode::SandboxUnavailable);
    }
    // Fail-closed privileged preconditions before any state is built.
    let caps = types::cap_effective().map_err(|_| ErrorCode::SandboxUnavailable)?;
    let missing = types::missing_capabilities(caps);
    if !missing.is_empty() {
        eprintln!("capability-check-failed missing={}", missing.join(","));
        return Err(ErrorCode::SandboxUnavailable);
    }
    if let Err(f) = probe_cgroup_root(&cli.cgroup_root) {
        eprintln!("cgroup-check-failed code={} detail={}", f.code, f.detail);
        return Err(ErrorCode::SandboxUnavailable);
    }
    let (gedefense_uid, gedefense_gid) = lookup_user(CONTROL_USER).ok_or(ErrorCode::Internal)?;
    let peer_uid = cli.peer_uid.unwrap_or(gedefense_uid);
    let key = config::load_key(&cli.key_file)?;
    let profiles = config::load_profiles(&cli.profiles)?;
    config::validate_staging_dirs(&cli.staging_inputs, &cli.staging_exports, gedefense_uid)?;
    let mut registry = CellRegistry::new(
        cli.cgroup_root.clone(),
        cli.cell_root.clone(),
        cli.ledger.clone(),
        cli.max_cells,
        Some(gedefense_gid),
    )?;
    let swept = registry.sweep_orphans(TimeSample::now())?;
    if swept > 0 {
        eprintln!("orphan-sweep: removed {} stale parser cgroups", swept);
    }
    let listener = setup_listener(&cli.socket, 0, gedefense_gid)?;
    eprintln!(
        "gedefense-cell-helper {}: abi={} profiles={} sandbox={} bpf_lsm={} socket={} max_cells={}",
        env!("CARGO_PKG_VERSION"),
        ABI,
        profiles.len(),
        sandbox_available(),
        read_bpf_lsm(),
        cli.socket.display(),
        registry.max_cells()
    );
    // SAFETY: plain extern "C" handler only stores an atomic flag.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let timer = MonotonicTimer::new()?;
    let mut replay = ReplayCache::new(protocol::REPLAY_CACHE_CAPACITY);
    let mut armed: Option<u64> = None;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        let next = registry.next_deadline_mono();
        if next != armed {
            match next {
                Some(deadline) => timer.arm(deadline)?,
                None => timer.disarm()?,
            }
            armed = next;
        }
        let timeout = match next {
            Some(deadline) => deadline
                .saturating_sub(lifecycle::mono_ms().unwrap_or(deadline))
                .min(1000) as i32,
            None => 1000,
        };
        let mut fds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: timer.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: poll(2) on two valid descriptors with an initialized array.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                || SHUTDOWN.load(Ordering::SeqCst)
            {
                continue;
            }
            return Err(ErrorCode::Internal);
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let _ = timer.consume();
            armed = None;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(code) = handle_connection(
                        stream,
                        &key,
                        &profiles,
                        &cli,
                        &mut registry,
                        peer_uid,
                        &mut replay,
                    ) {
                        eprintln!("connection-error code={}", code.as_str());
                    }
                }
                Err(e) => eprintln!("accept-error: {}", e),
            }
        }
        let burned = registry.expire_due(TimeSample::now());
        if burned > 0 {
            eprintln!("ttl-burn: {} cell(s)", burned);
        }
    }
    eprintln!("gedefense-cell-helper: shutdown requested");
    Ok(())
}
extern "C" fn on_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_support::TempDir;
    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn cli_defaults_flags_and_rejections() {
        let (cli, check) = parse_args(&args(&[])).unwrap();
        assert!(
            !check
                && cli.socket == PathBuf::from(DEFAULT_SOCKET)
                && cli.max_cells == DEFAULT_MAX_CELLS
        );
        let (cli, check) = parse_args(&args(&[
            "--check",
            "--socket=/tmp/x.sock",
            "--max-cells",
            "8",
            "--peer-uid=1234",
            "--cgroup-root",
            "/sys/fs/cgroup/vgt-cells",
        ]))
        .unwrap();
        assert!(
            check
                && cli.socket == PathBuf::from("/tmp/x.sock")
                && cli.max_cells == 8
                && cli.peer_uid == Some(1234)
        );
        for bad in [
            vec!["--evil"],
            vec!["--max-cells", "0"],
            vec!["--max-cells", "65"],
            vec!["--max-cells", "x"],
            vec!["--socket"],
            vec!["--peer-uid", "-1"],
            vec!["stray"],
        ] {
            assert!(parse_args(&args(&bad)).is_err(), "should reject {:?}", bad);
        }
    }
    #[test]
    fn check_and_cgroup_probe_are_fail_closed_and_side_effect_free() {
        let td = TempDir::new("main-check").unwrap();
        let cli = Cli {
            key_file: td.child("missing.key"),
            profiles: td.child("missing.conf"),
            staging_inputs: td.child("in"),
            staging_exports: td.child("out"),
            ..Cli::default()
        };
        let err = check_all(&cli).err().expect("check must fail");
        if !config::is_root() {
            assert_eq!(err.code, "sandbox-unavailable");
        }
        assert!(!td.child("in").exists() && !td.child("out").exists());
        assert!(matches!(read_bpf_lsm().as_str(), "active" | "inactive"));
        // cgroup probe: missing root -> clear cgroup-root-missing (no silent OK)
        assert_eq!(
            probe_cgroup_root(&td.child("nope")).err().unwrap().code,
            "cgroup-root-missing"
        );
        // fake root: child cgroup gets no kernel files -> cgroup-unavailable
        assert_eq!(
            probe_cgroup_root(&td.path).err().unwrap().code,
            "cgroup-unavailable"
        );
        assert!(!std::fs::read_dir(&td.path).unwrap().any(|e| {
            e.map(|e| e.file_name().to_string_lossy().starts_with("parser-probe-"))
                .unwrap_or(false)
        }));
        // pure probe logic: required files present -> Ok; cgroup.kill missing -> list
        let fake = td.child("fake-cgroup");
        std::fs::create_dir(&fake).unwrap();
        for f in CGROUP_PROBE_FILES {
            std::fs::write(fake.join(f), "1").unwrap();
        }
        assert!(missing_cgroup_files(&fake).is_empty());
        std::fs::remove_file(fake.join("cgroup.kill")).unwrap();
        assert_eq!(missing_cgroup_files(&fake), vec!["cgroup.kill"]);
        // the kernel root cgroup never exposes cgroup.kill (CFTYPE_NOT_ON_ROOT)
        if Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
            assert!(missing_cgroup_files(Path::new("/sys/fs/cgroup")).contains(&"cgroup.kill"));
        }
    }
    #[test]
    fn read_line_bounded_limits_and_terminates() {
        let mut input = b"one\ntwo\n".to_vec();
        input.extend(vec![b'x'; protocol::MAX_REQUEST_BYTES + 5]);
        let mut cursor = std::io::Cursor::new(input);
        assert_eq!(
            read_line_bounded(&mut cursor).unwrap(),
            Some(b"one\n".to_vec())
        );
        assert_eq!(
            read_line_bounded(&mut cursor).unwrap(),
            Some(b"two\n".to_vec())
        );
        assert_eq!(read_line_bounded(&mut cursor), Err(ErrorCode::BadRequest));
        assert_eq!(
            read_line_bounded(&mut std::io::Cursor::new(Vec::new())).unwrap(),
            None
        );
    }
    #[test]
    fn listener_socket_is_0660_and_stale_socket_replaced() {
        use std::os::unix::fs::MetadataExt;
        let td = TempDir::new("main-sock").unwrap();
        let path = td.child("helper.sock");
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let listener = setup_listener(&path, euid, egid).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o660);
        drop(listener);
        setup_listener(&path, euid, egid).unwrap(); // stale socket replaced
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(
            setup_listener(&path, euid, egid).err(),
            Some(ErrorCode::Internal)
        );
    }
    fn test_registry(td: &TempDir) -> CellRegistry {
        std::fs::create_dir(td.child("cgroup")).unwrap();
        CellRegistry::new(
            td.child("cgroup"),
            td.child("cells"),
            td.child("ledger"),
            4,
            None,
        )
        .unwrap()
    }
    fn request(command: Command, fields: &[(&str, String)]) -> Request {
        Request {
            id: "00112233445566aa".into(),
            ts: lifecycle::wall_s(),
            command,
            fields: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }
    #[test]
    fn dispatch_capabilities_health_and_closed_errors() {
        let td = TempDir::new("main-dispatch").unwrap();
        let mut reg = test_registry(&td);
        let cli = Cli {
            staging_inputs: td.child("in"),
            staging_exports: td.child("out"),
            ..Cli::default()
        };
        let caps = dispatch(
            &request(Command::CellCapabilities, &[]),
            &[],
            &cli,
            &mut reg,
        )
        .unwrap();
        assert_eq!(
            caps.fields.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            vec![
                "abi",
                "sandbox",
                "profiles",
                "max_concurrent",
                "input_bytes",
                "export_bytes",
                "ttl_max",
                "bpf_lsm"
            ]
        );
        assert_eq!(caps.fields[0].1, ABI);
        assert_eq!(
            dispatch(&request(Command::CellHealth, &[]), &[], &cli, &mut reg)
                .unwrap()
                .fields[0],
            ("state", "ok".to_string())
        );
        assert_eq!(
            dispatch(
                &request(
                    Command::CellExportRead,
                    &[("uuid", "ab".repeat(16)), ("generation", "1".into())]
                ),
                &[],
                &cli,
                &mut reg
            )
            .err(),
            Some(ErrorCode::UnknownCell)
        );
        assert_eq!(
            dispatch(
                &request(
                    Command::CellFreeze,
                    &[
                        ("uuid", "ab".repeat(16)),
                        ("generation", "1".into()),
                        ("cgroup_id", "1".into())
                    ]
                ),
                &[],
                &cli,
                &mut reg
            )
            .err(),
            Some(ErrorCode::UnknownCell)
        );
        let key = [9u8; 32];
        let line =
            protocol::encode_ok("00112233445566aa", &[("state", "ok".to_string())], &key).unwrap();
        assert_eq!(
            protocol::parse_response(std::str::from_utf8(&line).unwrap(), &key)
                .unwrap()
                .fields["state"],
            "ok"
        );
        let err = protocol::encode_err("00112233445566aa", ErrorCode::BadRequest, &key).unwrap();
        assert_eq!(
            protocol::parse_response(std::str::from_utf8(&err).unwrap(), &key)
                .unwrap()
                .fields["code"],
            "bad-request"
        );
        let _ = lookup_user(CONTROL_USER);
        assert_eq!(lookup_user("definitely-not-a-real-user-gd"), None);
    }
}
