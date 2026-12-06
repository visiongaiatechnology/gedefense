//! AP 6.4 pin-name tests: dot-free map temp/pin components, legacy temp cleanup
//! and the full CRITICAL_MAPS/Chameleon name contract. No bpffs is required.

use super::*;
use std::os::unix::fs::symlink;

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("vgt-ap30-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("temp dir");
    root
}

#[test]
fn critical_map_names_and_temp_components_are_bpffs_safe() {
    let root = Path::new("/sys/fs/bpf/gedefense-test");
    let mut planned = 0usize;
    let mut seen = std::collections::HashSet::new();
    for name in CRITICAL_MAPS {
        let resolved = crate::chameleon::map_name(name);
        assert!(
            valid_pin_component(&resolved),
            "CRITICAL_MAP/Chameleon name is not a safe bpffs component: {name} -> {resolved}"
        );
        assert!(
            !resolved.contains('.'),
            "resolved map name contains a dot: {resolved}"
        );
        let canonical = root.join(&resolved);
        let temp = pin_temp_path(&canonical).expect("temp path");
        let temp_name = temp.file_name().expect("temp name").to_string_lossy();
        assert!(
            !temp_name.contains('.') && !temp_name.contains('/') && !temp_name.contains('\0'),
            "map temp name is not bpffs-safe: {temp_name}"
        );
        assert!(
            temp_name.ends_with("__tmp"),
            "map temp name must use the dot-free __tmp suffix: {temp_name}"
        );
        assert!(
            seen.insert(resolved.clone()),
            "duplicate resolved map name: {resolved}"
        );
        planned += 1;
    }
    assert_eq!(
        planned,
        CRITICAL_MAPS.len(),
        "all critical maps must be planned"
    );
    assert_eq!(planned, 23);
}

#[test]
fn pin_component_validator_rejects_unsafe_names() {
    for invalid in ["", ".", "..", ".hidden", "a/b", "a\0b", "line\nbreak"] {
        assert!(
            !valid_pin_component(invalid),
            "unsafe component accepted: {invalid:?}"
        );
    }
    assert!(!valid_pin_component(&"x".repeat(201)));
    for valid in [
        "EXEC_EVENTS",
        "gedefense-map_1",
        "a-b",
        "x".repeat(200).as_str(),
    ] {
        assert!(
            valid_pin_component(valid),
            "safe component rejected: {valid:?}"
        );
    }
}

#[test]
fn stale_temp_cleanup_touches_only_regular_non_symlink_nodes() {
    let root = temp_root("stale-temp");
    let canonical = root.join("EXEC_EVENTS");
    let current = pin_temp_path(&canonical).expect("current temp");
    let legacy = legacy_pin_temp_path(&canonical).expect("legacy temp");
    fs::write(&current, b"stale-current").expect("current temp file");
    fs::write(&legacy, b"stale-legacy").expect("legacy temp file");
    let directory = root.join("EXEC_EVENTS__tmp_dir");
    fs::create_dir_all(&directory).expect("temp dir node");
    let link_target = root.join("target");
    fs::write(&link_target, b"target").expect("target");
    let link = root.join("EXEC_EVENTS__tmp_link");
    symlink(&link_target, &link).expect("temp symlink");

    remove_stale_pin_temp(&current, &canonical);

    assert!(
        !current.exists(),
        "dot-free stale temp file was not removed"
    );
    assert!(!legacy.exists(), "legacy dotted temp file was not removed");
    assert!(
        directory.is_dir(),
        "directory at a temp name must never be removed"
    );
    assert!(
        fs::symlink_metadata(&link)
            .expect("symlink")
            .file_type()
            .is_symlink(),
        "symlink at a temp name must never be removed"
    );
    let _ = fs::remove_dir_all(&root);
}
