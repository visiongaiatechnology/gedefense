//! P0 (2026-12-08): synthetic-cgroup tests for the systemd infrastructure
//! protection that replaces the unavailable `/proc/<pid>/exe` read.
//!
//! The live incident: systemd-networkd/journald/udevd run with a dumpable
//! restriction, so a helper without CAP_SYS_PTRACE gets no exe link. The fix
//! verifies the kernel-owned cgroup path plus the unit-specific euid contract;
//! `comm` is never an input.

use crate::process_tree::{
    protected_systemd_service_from, systemd_service_unit_from_cgroup,
    CORE_SYSTEMD_INFRASTRUCTURE_UNITS,
};

#[test]
fn systemd_service_units_are_exact_and_bounded() {
    assert!(CORE_SYSTEMD_INFRASTRUCTURE_UNITS.len() >= 5);
    for unit in CORE_SYSTEMD_INFRASTRUCTURE_UNITS {
        assert!(unit.ends_with(".service"), "non-service unit: {unit}");
        assert!(!unit.contains('/'), "unit must not carry a path: {unit}");
        assert!(
            unit.len() <= 128,
            "unit exceeds the bounded path size: {unit}"
        );
    }
    assert!(systemd_service_unit_from_cgroup("/system.slice/systemd-networkd.service").is_some());
    assert!(
        systemd_service_unit_from_cgroup("/system.slice/systemd-udevd.service/init.scope")
            .is_some()
    );
    assert!(systemd_service_unit_from_cgroup("/system.slice/systemd-journald.service").is_some());
}

#[test]
fn comm_spoof_and_user_slices_never_gain_protection() {
    // `comm` is not an input at all; these are cgroup/euid shapes.
    assert!(!protected_systemd_service_from(
        "/user.slice/user-1000.slice/session-1.scope",
        0
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/user@1000.service",
        1000
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/systemd-networkd.service",
        1000
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/systemd-journald.service",
        1000
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/evil.service/systemd-networkd.service",
        0
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/../systemd-networkd.service",
        0
    ));
    assert!(!protected_systemd_service_from(
        "/foo/system.slice/systemd-networkd.service",
        0
    ));
    assert!(!protected_systemd_service_from("", 0));
}

#[test]
fn root_and_system_accounts_are_protected_only_for_their_units() {
    // udevd/journald run as root on Debian/Ubuntu.
    assert!(protected_systemd_service_from(
        "/system.slice/systemd-udevd.service",
        0
    ));
    assert!(protected_systemd_service_from(
        "/system.slice/systemd-journald.service",
        0
    ));
    assert!(protected_systemd_service_from(
        "/system.slice/systemd-networkd.service",
        998
    ));
    assert!(protected_systemd_service_from(
        "/system.slice/systemd-resolved.service",
        997
    ));
    // Root is acceptable for the system-account units (some distros run them
    // as root), but a non-root process is not acceptable for the root units.
    assert!(protected_systemd_service_from(
        "/system.slice/systemd-networkd.service",
        0
    ));
    assert!(!protected_systemd_service_from(
        "/system.slice/systemd-udevd.service",
        998
    ));
}
