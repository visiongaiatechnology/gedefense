use super::*;
fn profile() -> Profile {
    Profile {
        id: "pdf-viewer".into(),
        binary: PathBuf::from("/usr/bin/pdftoppm"),
        sha256: "a".repeat(64),
        argv: vec![
            "/usr/bin/pdftoppm".into(),
            "{input}".into(),
            "/tmp/cell/out/".into(),
        ],
        env_allow: vec!["LANG".into()],
        wayland: false,
        pipewire: false,
        max_input_bytes: HARD_MAX_INPUT_BYTES,
        max_export_bytes: HARD_MAX_EXPORT_BYTES,
        ttl_max_seconds: 300,
    }
}
#[test]
fn error_codes_closed_and_stable() {
    let mut seen = std::collections::HashSet::new();
    for code in ErrorCode::ALL {
        assert!(seen.insert(code.as_str()));
        assert_eq!(ErrorCode::from_str(code.as_str()), Some(code));
    }
    assert_eq!((seen.len(), ErrorCode::from_str("bad-code")), (18, None));
    assert_eq!(
        ErrorCode::display_unavailable(),
        ErrorCode::CapabilityMissing
    );
}
#[test]
fn profile_input_limits_and_state_bounds() {
    assert_eq!(profile().validate(), Ok(()));
    for mutate in [
        (|p: &mut Profile| p.binary = PathBuf::from("rel/bin")),
        (|p: &mut Profile| p.sha256 = "A".repeat(64)),
        (|p: &mut Profile| p.argv = vec!["{input}".into(), "{input}".into()]),
        (|p: &mut Profile| p.max_input_bytes = HARD_MAX_INPUT_BYTES + 1),
    ] {
        let mut p = profile();
        mutate(&mut p);
        assert_eq!(p.validate(), Err(ErrorCode::ProfileInvalid));
    }
    let meta = InputMeta {
        token: "ab".repeat(16),
        sha256: "cd".repeat(32),
        size: 10,
    };
    assert_eq!(meta.validate(HARD_MAX_INPUT_BYTES), Ok(()));
    assert_eq!(
        InputMeta {
            token: "../x".into(),
            ..meta.clone()
        }
        .validate(1024),
        Err(ErrorCode::InputInvalid)
    );
    assert_eq!(
        InputMeta {
            size: HARD_MAX_INPUT_BYTES + 1,
            ..meta
        }
        .validate(HARD_MAX_INPUT_BYTES),
        Err(ErrorCode::InputInvalid)
    );
    let l = Limits::clamp_for(&profile(), 999_999, 1, 1);
    assert!(l.ttl_seconds <= 300 && l.max_pids >= 4 && l.max_export_bytes == HARD_MAX_EXPORT_BYTES);
    assert_eq!(
        Limits::clamp_for(&profile(), 1, u64::MAX >> 2, 10_000).validate(),
        Ok(())
    );
    for st in [
        CellState::Requested,
        CellState::Spawned,
        CellState::Isolated,
        CellState::Expiring,
        CellState::Burning,
        CellState::Burned,
        CellState::Failed,
    ] {
        assert_eq!(CellState::from_str(st.as_str()), Some(st));
    }
    assert!(CellState::Burned.is_terminal() && !CellState::Burning.is_terminal());
}
#[test]
fn ledger_health_caps_and_charset() {
    let e = BurnLedgerEntry {
        ts: 1_700_000_000,
        uuid: "ab".repeat(16),
        generation: 7,
        cgroup_id: 42,
        profile: "pdf-viewer".into(),
        reason: "ttl-expired".into(),
        export_size: 1234,
        export_sha256: "ef".repeat(32),
        evidence_id: String::new(),
        kind: "burn".into(),
    };
    assert_eq!(BurnLedgerEntry::from_line(&e.to_line()), Some(e.clone()));
    let dirty = BurnLedgerEntry {
        reason: "bad reason\nstuff".into(),
        ..e
    };
    assert_eq!(
        BurnLedgerEntry::from_line(&dirty.to_line()).map(|x| x.reason),
        Some("bad-reason-stuff".into())
    );
    assert_eq!(BurnLedgerEntry::from_line("ts=x"), None);
    assert_eq!(Health::healthy(2, 5, 100).payload_fields()[0].0, "state");
    let caps = Capabilities {
        sandbox: true,
        profiles: vec!["pdf-viewer".into()],
        max_concurrent: 16,
        max_input_bytes: HARD_MAX_INPUT_BYTES,
        max_export_bytes: HARD_MAX_EXPORT_BYTES,
        ttl_max_seconds: MAX_TTL_SECONDS,
        bpf_lsm: "inactive".into(),
    };
    assert_eq!(
        (
            caps.payload_fields().len(),
            caps.payload_fields()[2].1.as_str()
        ),
        (8, "pdf-viewer")
    );
    assert!(is_payload_value("sha256:4686/base64+._-abc"));
    for bad in ["", "has space", "nul\0", "semi;colon"] {
        assert!(!is_payload_value(bad));
    }
    assert!(is_hex("0123456789abcdef", 16) && !is_hex("0123456789ABCDEF", 16));
}
#[test]
fn capability_decoder_and_runtime_check() {
    assert_eq!(required_capabilities().len(), 6);
    let all: u64 = REQUIRED_CAPABILITIES
        .iter()
        .fold(0, |m, (_, bit)| m | (1u64 << bit));
    assert!(missing_capabilities(all).is_empty());
    assert_eq!(
        missing_capabilities(1 << 0),
        vec![
            "CAP_SYS_ADMIN",
            "CAP_SETUID",
            "CAP_SETGID",
            "CAP_KILL",
            "CAP_SYS_RESOURCE"
        ]
    );
    // runtime self-check: root (with full caps) passes, non-root fails closed
    let eff = cap_effective().expect("capget");
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(check_required_capabilities(), Ok(()));
        assert_eq!(missing_capabilities(eff).len(), 0);
    } else {
        assert_eq!(
            check_required_capabilities(),
            Err(ErrorCode::SandboxUnavailable)
        );
    }
    let td = test_support::TempDir::new("types").expect("tempdir");
    let p = td.write("x", b"y").expect("write");
    assert!(test_support::exists(&p));
}
