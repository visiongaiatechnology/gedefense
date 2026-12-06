//! AP 6.4 link pin-name tests: dot-free scope-encoded names for all link
//! families (XDP, LSM, cgroup), exact temp matching and legacy cleanup.

use super::attach::cleanup_install_temps;
use super::scope::encoded_scope_is_safe;
use super::*;
use std::fs;

fn links_dir(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("vgt-ap30-links-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("links dir");
    root
}

fn assert_safe_name(name: &std::ffi::OsStr) {
    let name = name.to_string_lossy();
    assert!(!name.is_empty());
    assert!(!name.contains('.'), "pin name contains a dot: {name}");
    assert!(!name.contains('/'), "pin name contains a slash: {name}");
    assert!(!name.contains('\0'));
}

#[test]
fn all_link_pin_paths_are_dot_free_for_dotted_scopes() {
    let root = links_dir("paths");
    for (kind, scopes) in [
        (LinkKind::Xdp, &["ens6", "eth0.10", "eth0.10.20"][..]),
        (
            LinkKind::Lsm,
            &["socket_create", "bprm_check_security", "mmap_file"][..],
        ),
        (
            LinkKind::Cgroup,
            &["cgroup-root", "user.slice/gedefense"][..],
        ),
    ] {
        for scope in scopes {
            let Some((canonical, temp)) = pin_paths(&root, kind, scope) else {
                continue;
            };
            assert_safe_name(canonical.file_name().expect("canonical name"));
            assert_safe_name(temp.file_name().expect("temp name"));
            assert_eq!(canonical.parent(), Some(root.as_path()));
            assert_eq!(temp.parent(), Some(root.as_path()));
            let temp_name = temp.file_name().expect("temp name").to_string_lossy();
            assert!(
                temp_name.contains(INSTALL_TEMP_INFIX),
                "temp name: {temp_name}"
            );
            assert!(
                !temp_name.contains(".tmp."),
                "new temp name uses the legacy dotted form"
            );
        }
    }
    // Invalid scopes are refused, never sanitized.
    assert!(pin_paths(&root, LinkKind::Xdp, "").is_none());
    assert!(pin_paths(&root, LinkKind::Xdp, "../../etc").is_none());
    assert!(pin_paths(&root, LinkKind::Xdp, "eth0.10/../x").is_none());
    assert!(pin_paths(&root, LinkKind::Xdp, &"x".repeat(MAX_SCOPE_BYTES + 1)).is_none());
    // The encoders themselves never emit a dot, for any allowed scope.
    for scope in ["eth0.10", "eth0.10.20", "Hook@Name", "hook_name"] {
        let encoded = encode_scope(scope).expect("encoded scope");
        assert!(encoded_scope_is_safe(&encoded));
        assert!(!encoded.contains('.'));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cgroup_family_uses_the_same_encoded_helper() {
    let root = links_dir("cgroup");
    let (canonical, temp) = cgroup_pin_paths(&root, "user.slice.10").expect("cgroup pin paths");
    assert_safe_name(canonical.file_name().expect("canonical name"));
    assert_safe_name(temp.file_name().expect("temp name"));
    let canonical_name = canonical.file_name().expect("name").to_string_lossy();
    assert!(
        canonical_name.starts_with("cgroup-"),
        "name: {canonical_name}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn install_temp_matching_is_exact_and_legacy_is_recognised() {
    let root = links_dir("temps");
    let canonical = root.join("xdp-eth0");
    let current = install_temp_path(&canonical);
    assert_eq!(
        current.file_name().expect("name").to_string_lossy(),
        format!("xdp-eth0__tmp_{}", std::process::id())
    );
    assert!(is_install_temp_of(&current, &canonical));
    assert!(!is_install_temp_of(
        &root.join("xdp-eth0__tmp_"),
        &canonical
    ));
    assert!(!is_install_temp_of(
        &root.join("xdp-eth0__tmp_12a"),
        &canonical
    ));
    assert!(!is_install_temp_of(
        &root.join("xdp-eth0x__tmp_12"),
        &canonical
    ));
    assert!(!is_install_temp_of(
        &root.join("xdp-eth0.tmp.12"),
        &canonical
    ));
    assert!(!is_install_temp_of(
        &root.join("xdp-eth01__tmp_12"),
        &canonical
    ));
    let other_dir = links_dir("temps-other");
    assert!(!is_install_temp_of(
        &other_dir.join("xdp-eth0__tmp_12"),
        &canonical
    ));
    assert!(is_legacy_install_temp_of(
        &root.join("xdp-eth0.tmp.12"),
        &canonical
    ));
    assert!(!is_legacy_install_temp_of(
        &root.join("xdp-eth0.tmp."),
        &canonical
    ));
    assert!(!is_legacy_install_temp_of(&current, &canonical));
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&other_dir);
}

#[test]
fn cleanup_install_temps_removes_regular_new_and_legacy_only() {
    let root = links_dir("cleanup");
    let canonical = root.join("xdp-eth0");
    let current = install_temp_path(&canonical);
    let legacy = root.join(format!(
        "xdp-eth0{}{}",
        LEGACY_INSTALL_TEMP_SUFFIX,
        std::process::id()
    ));
    fs::write(&current, b"current").expect("current temp");
    fs::write(&legacy, b"legacy").expect("legacy temp");
    fs::write(root.join("xdp-eth0__tmp_notour"), b"unrelated").expect("unrelated");
    let symlink_path = root.join("xdp-eth0__tmp_777777");
    std::os::unix::fs::symlink(root.join("xdp-eth0__tmp_notour"), &symlink_path).expect("symlink");
    let directory = root.join("xdp-eth0__tmp_888888");
    fs::create_dir_all(&directory).expect("temp dir");
    cleanup_install_temps(&canonical);
    assert!(!current.exists(), "regular current temp must be removed");
    assert!(!legacy.exists(), "regular legacy temp must be removed");
    assert!(
        root.join("xdp-eth0__tmp_notour").exists(),
        "unrelated node must stay"
    );
    assert!(
        fs::symlink_metadata(&symlink_path)
            .expect("symlink")
            .file_type()
            .is_symlink(),
        "temp symlink must never be removed"
    );
    assert!(directory.is_dir(), "temp directory must never be removed");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_old_pin_finds_current_and_legacy_temps_only_when_regular() {
    let root = links_dir("discover");
    let canonical = root.join("xdp-eth0");
    let current = install_temp_path(&canonical);
    fs::write(&current, b"current temp pin").expect("current temp");
    let (source, found) = discover_old_pin(&canonical);
    assert_eq!(source, OldPinSource::Temp);
    assert_eq!(found.as_deref(), Some(current.as_path()));
    fs::remove_file(&current).expect("remove current temp");
    let legacy = root.join(format!(
        "xdp-eth0{}{}",
        LEGACY_INSTALL_TEMP_SUFFIX,
        std::process::id()
    ));
    fs::write(&legacy, b"legacy temp pin").expect("legacy temp");
    let (source, found) = discover_old_pin(&canonical);
    assert_eq!(source, OldPinSource::Temp);
    assert_eq!(found.as_deref(), Some(legacy.as_path()));
    // A directory is not a pin and must not be discovered.
    fs::remove_file(&legacy).expect("remove legacy temp");
    fs::create_dir_all(install_temp_path(&canonical)).expect("temp directory");
    let (source, _) = discover_old_pin(&canonical);
    assert_eq!(source, OldPinSource::None);
    let _ = fs::remove_dir_all(&root);
}
