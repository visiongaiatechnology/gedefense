use super::*;
use crate::types::test_support::TempDir;
fn uuid(seed: u8) -> String {
    hex::encode([seed; 16])
}
fn registry(tag: &str) -> (TempDir, CellRegistry) {
    let td = TempDir::new(tag).unwrap();
    std::fs::create_dir(td.child("cgroup")).unwrap();
    let mut reg = CellRegistry::new(
        td.child("cgroup"),
        td.child("cells"),
        td.child("ledger.jsonl"),
        4,
        None,
    )
    .unwrap();
    reg.fake_cgroup = true;
    (td, reg)
}
/// Synthetic cell (fake cgroup dir + export file) without spawning.
fn test_entry(
    td: &TempDir,
    reg: &mut CellRegistry,
    seed: u8,
    data: &[u8],
    now: TimeSample,
) -> String {
    std::fs::create_dir_all(td.child("exports")).unwrap();
    let uuid = hex::encode([seed; 16]);
    let cgroup_path = reg.cgroup_root.join(format!("{}{}", CGROUP_PREFIX, uuid));
    reg.cg_create(&cgroup_path, &Limits::new(60, 1024, 8, 4096))
        .unwrap();
    for (name, value) in [
        ("cgroup.freeze", "0"),
        ("cgroup.kill", "0"),
        ("cgroup.procs", ""),
        ("cgroup.events", "populated 0\n"),
    ] {
        std::fs::write(cgroup_path.join(name), value).unwrap();
    }
    let export = ExportTarget::open(&td.child("exports"), &uuid, None).unwrap();
    let mut f = std::fs::File::from(unsafe {
        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(libc::dup(export.fd()))
    });
    std::io::Write::write_all(&mut f, data).unwrap();
    let cgroup_id = cg_id(&cgroup_path).unwrap();
    let handle = CellHandle {
        pid: -1,
        pid_start_ticks: 0,
        pidfd: -1,
        uuid: uuid.clone(),
        generation: 1,
        cgroup_id,
        cgroup_path: cgroup_path.clone(),
        root_dir: td.child("cells").join(&uuid),
        export_fd: export.fd(),
        export_path: export.path().to_path_buf(),
        started_at: now.wall_s,
        expires_at: now.wall_s + 60,
        gate_fd: -1,
        sync_fd: -1,
    };
    let record = CellRecord {
        uuid: uuid.clone(),
        generation: 1,
        profile: "pdf-viewer".into(),
        state: CellState::Isolated,
        pid: -1,
        cgroup_id,
        cgroup_path,
        created_at: now.wall_s,
        expires_at: now.wall_s + 60,
        export_size: 0,
        export_sha256: String::new(),
        burn_reason: String::new(),
        evidence_id: String::new(),
    };
    reg.entries.insert(
        uuid.clone(),
        CellEntry {
            record,
            handle,
            input_path: td
                .write(&format!("{}.bin", "aa".repeat(16)), b"input")
                .unwrap(),
            export: Some(export),
            sealed: None,
            deadline_mono_ms: now.mono_ms + 60_000,
            frozen: false,
            max_export_bytes: HARD_MAX_EXPORT_BYTES,
            sealed_seq: 0,
        },
    );
    uuid
}
#[test]
fn ledger_rotates_timer_fires() {
    let td = TempDir::new("lc-ledger").unwrap();
    let mut ledger = BurnLedger::open(td.child("burn_ledger.jsonl")).unwrap();
    let entry = BurnLedgerEntry {
        ts: 5,
        uuid: uuid(1),
        generation: 1,
        cgroup_id: 7,
        profile: "p".into(),
        reason: "ttl-expired".into(),
        export_size: 3,
        export_sha256: "ab".repeat(32),
        evidence_id: "ev".into(),
        kind: "burn".into(),
    };
    ledger.append(&entry).unwrap();
    assert_eq!(
        BurnLedgerEntry::from_line(
            &std::fs::read_to_string(td.child("burn_ledger.jsonl")).unwrap()
        ),
        Some(entry)
    );
    std::fs::write(
        td.child("burn_ledger.jsonl"),
        "x".repeat(LEDGER_MAX_BYTES as usize - 50),
    )
    .unwrap();
    ledger
        .append(&BurnLedgerEntry {
            ts: 1,
            reason: "rotate".into(),
            ..BurnLedgerEntry {
                ts: 0,
                uuid: uuid(2),
                generation: 1,
                cgroup_id: 7,
                profile: "p".into(),
                reason: String::new(),
                export_size: 0,
                export_sha256: String::new(),
                evidence_id: String::new(),
                kind: "burn".into(),
            }
        })
        .unwrap();
    assert!(td.child("burn_ledger.jsonl.1").exists());
    let t = MonotonicTimer::new().unwrap();
    t.arm(mono_ms().unwrap() + 20).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert!(t.consume() >= 1);
    t.disarm().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(t.consume(), 0);
}
#[test]
fn burn_idempotent_overflow_and_fake_cgroup() {
    let (td, mut reg) = registry("lc-burn");
    let now = TimeSample::at(1000, 1_700_000_000);
    let u = test_entry(&td, &mut reg, 3, b"evidence-bytes", now);
    let (gen, cgid) = (
        reg.entries[&u].record.generation,
        reg.entries[&u].record.cgroup_id,
    );
    let path = reg.entries[&u].record.cgroup_path.clone();
    assert_eq!(
        std::fs::read_to_string(path.join("memory.max")).unwrap(),
        "1024"
    );
    assert_eq!(reg.cg_attach(&path, -1).err(), Some(ErrorCode::Internal));
    assert_eq!(
        reg.freeze(&u, 99, 0).err(),
        Some(ErrorCode::StaleGeneration)
    );
    reg.freeze(&u, 1, cgid).unwrap();
    reg.unfreeze(&u, 1, cgid).unwrap();
    let meta = reg
        .burn(&u, gen, cgid, "ev-1", "operator-burn", now)
        .unwrap();
    assert_eq!(
        (meta.size, meta.sha256.as_str()),
        (14, export::sha256_of(b"evidence-bytes").as_str())
    );
    assert_eq!(reg.export_read(&u, gen).unwrap().1, meta);
    assert_eq!(reg.entries[&u].record.state, CellState::Burned);
    assert_eq!(
        reg.export_read(&u, gen + 100).err(),
        Some(ErrorCode::StaleGeneration)
    );
    assert_eq!(
        reg.burn(&u, gen + 100, cgid, "x", "x", now).err(),
        Some(ErrorCode::StaleGeneration)
    );
    assert_eq!(
        reg.export_read(&"ff".repeat(16), gen).err(),
        Some(ErrorCode::UnknownCell)
    );
    assert_eq!(
        reg.burn(&u, gen, cgid, "ev-1", "operator-burn", now)
            .unwrap(),
        meta
    );
    assert!(std::fs::read_to_string(td.child("ledger.jsonl"))
        .unwrap()
        .contains("kind=burn"));
    let v = test_entry(&td, &mut reg, 4, b"x", now);
    reg.entries.get_mut(&v).unwrap().max_export_bytes = 0;
    let (g2, c2) = (
        reg.entries[&v].record.generation,
        reg.entries[&v].record.cgroup_id,
    );
    assert_eq!(
        reg.burn(&v, g2, c2, "e", "r", now).err(),
        Some(ErrorCode::ExportOverflow)
    );
    assert_eq!(reg.entries[&v].record.state, CellState::Failed);
    assert!(std::fs::read_to_string(td.child("ledger.jsonl"))
        .unwrap()
        .contains("kind=overflow"));
}
#[test]
fn ttl_expiry_sweep_health_and_bad_root() {
    let (td, mut reg) = registry("lc-ttl");
    let now = TimeSample::at(5000, 1_700_000_000);
    let v = test_entry(&td, &mut reg, 5, b"ttl", now);
    assert_eq!(reg.next_deadline_mono(), Some(65_000));
    assert_eq!(reg.expire_due(TimeSample::at(1_000, 1_700_000_001)), 0);
    assert_eq!(reg.expire_due(TimeSample::at(70_000, 1_700_000_002)), 1);
    assert_eq!(reg.entries[&v].record.state, CellState::Burned);
    assert_eq!(
        (reg.next_deadline_mono(), reg.health().burned_total),
        (None, 1)
    );
    let orphan = td
        .child("cgroup")
        .join(format!("{}{}", CGROUP_PREFIX, uuid(6)));
    std::fs::create_dir(&orphan).unwrap();
    std::fs::write(orphan.join("cgroup.kill"), "0").unwrap();
    std::fs::write(orphan.join("cgroup.procs"), "").unwrap();
    assert_eq!(
        reg.sweep_orphans(TimeSample::at(1000, 1_700_000_000))
            .unwrap(),
        1
    );
    assert!(
        !orphan.exists()
            && std::fs::read_to_string(td.child("ledger.jsonl"))
                .unwrap()
                .contains("kind=orphan")
    );
    reg.last_error = Some("x".into());
    assert_eq!(reg.health().state, "degraded");
    assert_eq!(
        CellRegistry::new(td.child("missing"), td.child("c"), td.child("l"), 4, None).err(),
        Some(ErrorCode::SandboxUnavailable)
    );
    assert_eq!(
        CellRegistry::new(
            td.write("file", b"x").unwrap(),
            td.child("c"),
            td.child("l"),
            4,
            None
        )
        .err(),
        Some(ErrorCode::SandboxUnavailable)
    );
}

#[test]
fn pending_cell_cannot_claim_isolated_and_requires_spawned_state() {
    let (td, mut reg) = registry("lc-pending");
    let now = TimeSample::at(1000, 1_700_000_000);
    let u = test_entry(&td, &mut reg, 7, b"pending", now);
    let (gen, cgid) = (
        reg.entries[&u].record.generation,
        reg.entries[&u].record.cgroup_id,
    );
    reg.entries.get_mut(&u).unwrap().record.state = CellState::Spawned;
    // No start FDs exist for the synthetic handle: the start must fail closed
    // and must never promote the record to isolated.
    assert_eq!(
        reg.start(&u, gen, cgid).err(),
        Some(ErrorCode::SandboxUnavailable)
    );
    assert_eq!(reg.entries[&u].record.state, CellState::Spawned);
    reg.entries.get_mut(&u).unwrap().record.state = CellState::Isolated;
    assert_eq!(
        reg.start(&u, gen, cgid).err(),
        Some(ErrorCode::StaleGeneration)
    );
    assert_eq!(reg.entries[&u].record.state, CellState::Isolated);
}

#[test]
fn burn_removes_only_its_own_empty_cell_directory() {
    let (td, mut reg) = registry("lc-cell-dir");
    let now = TimeSample::at(1000, 1_700_000_000);
    let u = test_entry(&td, &mut reg, 8, b"dir", now);
    let cell_dir = td.child("cells").join(&u);
    fs::create_dir_all(&cell_dir).unwrap();
    let decoy = td.child("cells").join("not-a-cell");
    fs::create_dir_all(&decoy).unwrap();
    let (gen, cgid) = (
        reg.entries[&u].record.generation,
        reg.entries[&u].record.cgroup_id,
    );
    reg.burn(&u, gen, cgid, "e", "r", now).unwrap();
    assert!(
        !cell_dir.exists(),
        "empty UUID cell directory survived burn"
    );
    assert!(decoy.is_dir(), "burn touched a foreign cell directory");
}

#[test]
fn cgroup_membership_helpers_match_kernel_text() {
    let mountinfo = "36 25 0:30 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,nsdelegate\n";
    let path = Path::new("/sys/fs/cgroup/vgt-cells/parser-abc");
    assert_eq!(
        cgroup_relative_member_path_from(path, mountinfo).as_deref(),
        Some("/vgt-cells/parser-abc")
    );
    assert_eq!(
        cgroup_relative_member_path_from(Path::new("/not/cgroup"), mountinfo),
        None
    );
    assert!(proc_cgroup_member_matches(
        "0::/vgt-cells/parser-abc\n",
        "/vgt-cells/parser-abc"
    ));
    assert!(!proc_cgroup_member_matches(
        "1:name=systemd:/vgt-cells/parser-abc",
        "/vgt-cells/parser-abc"
    ));
    assert!(!proc_cgroup_member_matches(
        "0::/other",
        "/vgt-cells/parser-abc"
    ));
}

#[test]
fn burn_ledger_refuses_symlinks_on_open_append_and_rotation() {
    let td = TempDir::new("lc-ledger-symlink").unwrap();
    let target = td.write("victim.txt", b"untouched\n").unwrap();
    let link = td.child("burn-link.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        BurnLedger::open(link.clone()).err(),
        Some(ErrorCode::Internal)
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

    // Replace an already-opened ledger path with a symlink before append().
    let swap_path = td.child("swap.jsonl");
    let mut ledger = BurnLedger::open(swap_path.clone()).unwrap();
    std::os::unix::fs::symlink(&target, &swap_path).unwrap();
    let entry = BurnLedgerEntry {
        ts: 5,
        uuid: uuid(9),
        generation: 1,
        cgroup_id: 7,
        profile: "p".into(),
        reason: "ttl-expired".into(),
        export_size: 0,
        export_sha256: String::new(),
        evidence_id: "ev".into(),
        kind: "burn".into(),
    };
    assert_eq!(ledger.append(&entry).err(), Some(ErrorCode::Internal));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

    // Refuse rotation when `.1` target is a symlink.
    let rot_path = td.child("rot.jsonl");
    let mut rot_ledger = BurnLedger::open(rot_path.clone()).unwrap();
    std::fs::write(&rot_path, "x".repeat(LEDGER_MAX_BYTES as usize - 10)).unwrap();
    std::os::unix::fs::symlink(&target, td.child("rot.jsonl.1")).unwrap();
    assert_eq!(rot_ledger.append(&entry).err(), Some(ErrorCode::Internal));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
}
