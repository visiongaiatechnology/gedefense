use super::*;
use crate::types::test_support::TempDir;
fn spec(td: &TempDir, binary: &str, argv: Vec<String>) -> CellSpec {
    let input_path = td.write("in.bin", b"hello").expect("input");
    let input_file = std::fs::File::open(&input_path).expect("open input");
    CellSpec {
        uuid: "ab".repeat(16),
        generation: 1,
        profile_id: "test".into(),
        binary: PathBuf::from(binary),
        binary_sha256: "cd".repeat(32),
        argv,
        env_allow: vec![],
        wayland: false,
        pipewire: false,
        input_path,
        input_fd: Some(std::sync::Arc::new(OwnedFd::from(input_file))),
        input_size: 5,
        input_sha256: "ef".repeat(32),
        input_token: "01".repeat(16),
        export_fd: -1,
        export_path: td.child("export.bin"),
        limits: Limits::new(30, 256 << 20, 16, 1 << 20),
        uid: 0,
        gid: 65534,
        root_dir: td.child("cell"),
    }
}
fn with_export(td: &TempDir, mut s: CellSpec) -> (CellSpec, std::fs::File) {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(td.child("export.bin"))
        .expect("export");
    s.export_fd = f.as_raw_fd();
    (s, f)
}

#[test]
fn validation_and_credentials_reject_hostile_specs() {
    assert_eq!(cell_ids(0, 0), (DEFAULT_CELL_UID, DEFAULT_CELL_GID));
    assert_eq!(cell_ids(1000, 1001), (1000, 1001));
    assert!(
        !clean_abs(Path::new("/a/../b"))
            && !clean_abs(Path::new("rel/x"))
            && clean_abs(Path::new("/"))
    );
    let td = TempDir::new("sandbox-val").expect("tempdir");
    let good = spec(&td, "/bin/true", vec!["/bin/true".into(), "{input}".into()]);
    assert_eq!(validate_spec(&good), Ok(()));
    assert_eq!(check_export_fd(-1), Err(ErrorCode::Internal));
    let mut cases: Vec<(CellSpec, ErrorCode)> = Vec::new();
    let mut x = good.clone();
    x.binary = PathBuf::from("/etc/shadow");
    cases.push((x, ErrorCode::ProfileInvalid));
    let mut x = good.clone();
    x.binary = PathBuf::from("bin/true");
    cases.push((x, ErrorCode::ProfileInvalid));
    let mut x = good.clone();
    x.input_path = PathBuf::from("/tmp/../etc/passwd");
    cases.push((x, ErrorCode::ProfileInvalid));
    let mut x = good.clone();
    x.argv = vec!["{input}".into(), "{input}".into()];
    cases.push((x, ErrorCode::ProfileInvalid));
    let mut x = good.clone();
    x.argv = (0..=MAX_ARGV).map(|i| i.to_string()).collect();
    cases.push((x, ErrorCode::ProfileInvalid));
    let mut x = good.clone();
    x.limits.ttl_seconds = 0;
    cases.push((x, ErrorCode::BadRequest));
    let mut x = good.clone();
    x.uuid = "../".into();
    cases.push((x, ErrorCode::BadRequest));
    for (s, want) in cases {
        assert_eq!(validate_spec(&s), Err(want));
    }
}

#[test]
fn display_plan_refuses_x11_and_requires_verified_socket() {
    let e = Err(ErrorCode::display_unavailable());
    assert_eq!(
        display_from(false, false, &["DISPLAY".into()], 0, None, None),
        e
    );
    assert_eq!(
        display_from(false, false, &["XAUTHORITY".into()], 0, None, None),
        e
    );
    assert_eq!(display_from(true, false, &[], 0, None, None), e);
    assert_eq!(
        display_from(true, false, &[], 0, Some(OsString::from("rel/dir")), None),
        e
    );
    let td = TempDir::new("sandbox-display").expect("tempdir");
    assert_eq!(
        display_from(false, true, &[], 0, Some(td.path.clone().into()), None),
        e
    );
    let sock = td.child("wayland-0");
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, b) in sock.as_os_str().as_bytes().iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let bound = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as u32,
        ) == 0
    };
    unsafe { libc::close(fd) };
    if bound {
        let uid = unsafe { libc::geteuid() };
        let rt = Some(td.path.clone().into());
        assert_eq!(
            display_from(true, false, &[], uid, rt.clone(), Some("wayland-0".into()))
                .map(|d| d.wayland),
            Ok(Some(sock))
        );
        assert_eq!(
            display_from(
                true,
                false,
                &[],
                uid + 1,
                rt.clone(),
                Some("wayland-0".into())
            ),
            e
        );
        assert_eq!(
            display_from(true, false, &[], uid, rt, Some("../w".into())),
            e
        );
    }
}

#[test]
fn plan_layout_and_argument_substitution() {
    let td = TempDir::new("sandbox-plan").expect("tempdir");
    let (s, _export) = with_export(
        &td,
        spec(&td, "/bin/true", vec!["/bin/true".into(), "{input}".into()]),
    );
    let plan = build_plan(&s).expect("plan");
    assert_eq!(plan.uid, DEFAULT_CELL_UID);
    assert!(
        plan.envs
            .iter()
            .any(|e| e.to_str() == Ok("HOME=/home/parser"))
            && !plan.seccomp.is_empty()
    );
    assert_eq!(plan.args[1].to_str(), Ok(CELL_INPUT));
    assert!(
        plan.ops.iter().any(|o| matches!(o, Op::Proc(_)))
            && plan.ops.iter().any(|o| matches!(o, Op::Dir(..)))
    );
    assert_eq!(
        plan.ops
            .iter()
            .filter(|o| matches!(o, Op::Tmpfs(..)))
            .count(),
        4
    );
    assert!(plan.ops.iter().any(|o| matches!(o, Op::File { dst, exec: true, .. } if dst.to_str().map(|s| s.ends_with("/bin/true")).unwrap_or(false))));
    assert_eq!(plan.ops.iter().filter(|o| matches!(o, Op::File { src, .. } if src.to_str().map(|s| s.starts_with("/dev/")).unwrap_or(false))).count(), 3);
    let s2 = spec(
        &td,
        "/bin/true",
        vec!["/bin/true".into(), "{export}".into()],
    );
    assert_eq!(build_args(&s2).unwrap()[1].to_str(), Ok("/proc/self/fd/3"));
    assert!(plan
        .input_target
        .to_str()
        .unwrap()
        .ends_with("/input/document.bin"));
}
/// Environment gate: verified root + pid/mount namespace capability, else documented SKIP.
fn env_ready() -> bool {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP root_gated_namespace_isolation_and_kill: requires root (EUID != 0)");
        return false;
    }
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::_exit(
                if libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) == 0 {
                    0
                } else {
                    1
                },
            )
        }
    }
    let mut st: libc::c_int = 0;
    let ok = unsafe { libc::waitpid(pid, &mut st, 0) } == pid
        && libc::WIFEXITED(st)
        && libc::WEXITSTATUS(st) == 0;
    if !ok {
        eprintln!(
            "SKIP root_gated_namespace_isolation_and_kill: CLONE_NEWPID/CLONE_NEWNS unavailable"
        );
    }
    ok
}
/// Root-gated integration test (WSL: `sudo -n cargo test ... -- --ignored`).
#[test]
#[ignore = "requires root + mount/pid/net namespace capabilities"]
fn root_gated_namespace_isolation_and_kill() {
    if !env_ready() {
        return;
    }
    let td = TempDir::new("sandbox-root").expect("tempdir");
    let (mut s, _export) = with_export(
        &td,
        spec(&td, "/bin/sleep", vec!["/bin/sleep".into(), "30".into()]),
    );
    s.root_dir = td.child("cell-root");
    let h = match spawn(&s) {
        Ok(h) => h,
        Err(e) => panic!(
            "spawn failed (required root/namespace capability missing): {}",
            e.as_str()
        ),
    };
    let mut h = h;
    // FIND-001 regression: before the trusted parent releases the gate, PID 1
    // must have no parser child (the fork happens only after cgroup attach).
    let children_before =
        std::fs::read_to_string(format!("/proc/{}/task/{}/children", h.pid, h.pid))
            .unwrap_or_default();
    assert!(
        children_before.trim().is_empty(),
        "parser forked before the cgroup start barrier: {children_before}"
    );
    start(&mut h).expect("start barrier release");
    let pid = h.pid;
    assert!(pid > 0);
    for ns in ["mnt", "net", "pid", "ipc", "uts"] {
        assert_ne!(
            std::fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok(),
            std::fs::read_link(format!("/proc/self/ns/{ns}")).ok(),
            "ns {ns} not separated"
        );
    }
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    assert!(
        root.join("home/parser").is_dir()
            && !root
                .join("home")
                .join(std::env::var("SUDO_USER").unwrap_or_else(|_| "operator".into()))
                .exists()
            && !root.join("etc/shadow").exists()
    );
    assert_eq!(
        std::fs::metadata(root.join("input/document.bin"))
            .map(|m| m.len())
            .ok(),
        Some(5)
    );
    let netdev = std::fs::read_to_string(format!("/proc/{pid}/net/dev")).unwrap_or_default();
    assert!(
        netdev.contains("lo:") && !netdev.contains("eth0"),
        "interfaces visible: {netdev}"
    );
    assert_eq!(kill(&mut h), Ok(()));
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "cell survived kill");
    let td2 = TempDir::new("sandbox-cat").expect("tempdir");
    let (mut c, _e2) = with_export(
        &td2,
        spec(&td2, "/bin/cat", vec!["/bin/cat".into(), "{input}".into()]),
    );
    c.root_dir = td2.child("cell-root");
    let mut h2 = spawn(&c).expect("spawn cat");
    start(&mut h2).expect("start cat barrier");
    let mut status: libc::c_int = 0;
    assert_eq!(unsafe { libc::waitpid(h2.pid, &mut status, 0) }, h2.pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "cat could not read {{input}}: status={status}"
    );
    assert_eq!(kill(&mut h2), Ok(()));
}

#[test]
fn proc_stat_start_ticks_and_pid_identity_reject_reuse() {
    let sample =
        "4242 (parser (v2)) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 0 0 0 20 0 1 0 987654 12345 10 0";
    assert_eq!(parse_proc_stat_start_ticks(sample), Some(987654));
    assert_eq!(parse_proc_stat_start_ticks("broken"), None);

    let self_pid = std::process::id() as libc::pid_t;
    let actual_start = proc_start_ticks(self_pid).expect("self start ticks");
    assert!(verify_pid_identity(self_pid, actual_start));
    assert!(!verify_pid_identity(self_pid, actual_start.wrapping_add(1)));
    assert!(!verify_pid_identity(-1, actual_start));
    assert!(!verify_pid_identity(self_pid, 0));

    // A handle without pidfd and with a mismatched start time must not signal anything.
    let mut stale_handle = CellHandle {
        pid: self_pid,
        pid_start_ticks: actual_start.wrapping_add(1),
        pidfd: -1,
        uuid: "ab".repeat(16),
        generation: 1,
        cgroup_id: 1,
        cgroup_path: PathBuf::new(),
        root_dir: PathBuf::from("/nonexistent-cell-root"),
        export_fd: -1,
        export_path: PathBuf::new(),
        started_at: 0,
        expires_at: 0,
        gate_fd: -1,
        sync_fd: -1,
    };
    assert!(!signal_verified_pidfd(
        stale_handle.pid,
        stale_handle.pid_start_ticks,
        libc::SIGKILL
    ));
    // Still alive after mismatched kill attempt; cleanup_root ignores non-existent root.
    assert!(verify_pid_identity(self_pid, actual_start));
    stale_handle.pid = -1;
    assert!(terminate_handle(&mut stale_handle));
}
