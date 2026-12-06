//! AP 6.4 link-pin handoff unit tests (pure logic, no BPF privileges).

use super::*;

#[test]
fn scope_validation_rejects_path_escapes_and_oversized_names() {
    for valid in [
        "eth0", "enp0s3", "br-1a2b", "wg0", "eth0.100", "a_b", "if@1",
    ] {
        assert!(valid_scope(valid), "{valid} must be a valid scope");
    }
    for invalid in [
        "",
        ".",
        "..",
        "../x",
        "a/b",
        "/abs",
        "..hidden",
        "-lead",
        "with space",
        "with:colon",
        &"a".repeat(MAX_SCOPE_BYTES + 1),
    ] {
        assert!(!valid_scope(invalid), "{invalid:?} must be rejected");
    }
}

#[test]
fn pin_paths_are_scope_and_kind_specific_and_stay_inside_links_dir() {
    let dir = Path::new("/sys/fs/bpf/gedefense/links");
    let (xdp, xdp_temp) = pin_paths(dir, LinkKind::Xdp, "eth0").expect("valid path");
    let (lsm, _) = pin_paths(dir, LinkKind::Lsm, "eth0").expect("valid path");
    assert_eq!(xdp, dir.join("xdp-eth0"));
    assert_eq!(lsm, dir.join("lsm-eth0"));
    assert_ne!(xdp, lsm);
    assert!(is_install_temp_of(&xdp_temp, &xdp));
    assert!(!is_install_temp_of(&xdp_temp, &lsm));
    assert!(pin_paths(dir, LinkKind::Xdp, "../escape").is_none());
    assert!(pin_paths(Path::new("relative/links"), LinkKind::Xdp, "eth0").is_none());
}

#[test]
fn handoff_sequences_never_release_the_old_pin_before_the_new_attach() {
    assert_eq!(
        handoff_sequence(OldPinSource::Canonical, true),
        &[HandoffStep::UpdateExisting]
    );
    assert_eq!(handoff_sequence(OldPinSource::None, true), SEQ_FRESH);
    assert_eq!(
        handoff_sequence(OldPinSource::Canonical, false),
        SEQ_REPLACE
    );
    let sequence = handoff_sequence(OldPinSource::Temp, false);
    let attach = sequence
        .iter()
        .position(|step| *step == HandoffStep::AttachNew)
        .expect("attach step");
    let release = sequence
        .iter()
        .position(|step| *step == HandoffStep::RemoveOldPin)
        .expect("release step");
    assert!(attach < release, "old pin must be released after attach");
    let pin_canonical = sequence
        .iter()
        .position(|step| *step == HandoffStep::PinCanonical)
        .expect("canonical pin step");
    assert!(
        release < pin_canonical,
        "canonical pin needs the old canonical pin gone"
    );
}

#[test]
fn states_aggregate_to_the_worst_outcome() {
    use HandoffState::*;
    assert_eq!(Updated.worst(Pinned), Pinned);
    assert_eq!(Pinned.worst(Adopted), Adopted);
    assert_eq!(Adopted.worst(Legacy), Legacy);
    assert_eq!(Legacy.worst(Unavailable), Unavailable);
    assert_eq!(Updated.worst(Updated), Updated);
}

#[test]
fn counters_saturate_instead_of_wrapping() {
    let mut counters = HandoffCounters {
        replace_ok: u64::MAX,
        replace_fail: u64::MAX,
        pin_ok: u64::MAX,
        pin_fail: u64::MAX,
    };
    counters.replace_ok();
    counters.replace_fail();
    counters.pin_ok();
    counters.pin_fail();
    assert_eq!(counters.replace_ok, u64::MAX);
    assert_eq!(counters.pin_fail, u64::MAX);
}

#[test]
fn ping_suffix_is_bounded_and_carries_every_honest_state() {
    let mut status = LinkHandoffStatus::new();
    status.xdp = HandoffState::Updated;
    status.lsm = HandoffState::Adopted;
    status.cgroup = HandoffState::Legacy;
    status.counters.replace_ok();
    status.counters.pin_ok();
    let suffix = status.ping_suffix();
    assert!(suffix.starts_with("+link-handoff:"), "{suffix}");
    assert!(suffix.len() <= MAX_PING_SUFFIX_BYTES, "{suffix}");
    assert!(suffix.contains("xdp_link=updated"));
    assert!(suffix.contains("lsm_link=adopted"));
    assert!(suffix.contains("cgroup_link=legacy"));
    assert!(suffix.contains("link_replace_ok=1"));
    assert!(suffix.contains("link_pin_ok=1"));
}

#[test]
fn old_pin_discovery_prefers_the_canonical_pin() {
    let root = std::env::temp_dir().join(format!(
        "vgt-link-handoff-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&root).expect("temp dir");
    let canonical = root.join("xdp-eth0");
    let temp = install_temp_path(&canonical);
    fs::write(&temp, b"temp").expect("temp pin");
    assert_eq!(
        discover_old_pin(&canonical),
        (OldPinSource::Temp, Some(temp.clone()))
    );
    fs::write(&canonical, b"canonical").expect("canonical pin");
    assert_eq!(
        discover_old_pin(&canonical),
        (OldPinSource::Canonical, Some(canonical.clone()))
    );
    fs::remove_file(&canonical).expect("cleanup");
    fs::remove_file(&temp).expect("cleanup");
    fs::remove_dir_all(&root).expect("cleanup dir");
}

#[test]
fn irregular_canonical_nodes_are_reported_not_deleted() {
    let root = std::env::temp_dir().join(format!(
        "vgt-link-handoff-irregular-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(root.join("real")).expect("temp dir");
    let canonical = root.join("xdp-eth0");
    std::os::unix::fs::symlink(root.join("real"), &canonical).expect("symlink");
    assert!(canonical_pin_is_irregular(&canonical));
    assert!(fs::symlink_metadata(&canonical).is_ok(), "node must stay");
    fs::remove_file(&canonical).expect("cleanup");
    fs::remove_dir_all(&root).expect("cleanup dir");
}
