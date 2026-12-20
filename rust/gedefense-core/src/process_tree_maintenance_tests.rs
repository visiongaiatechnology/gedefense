//! v6.3.2 AP 1: synthetic-`/proc` tests for the verified system-maintenance
//! ancestry decision. The live `/proc` reader is a thin shell around the pure
//! predicates below, so the security contract is tested without touching a real
//! process table and without signaling anything.

use crate::process_tree::panel_maintenance::{
    panel_path_allowed, PANEL_MAINTENANCE_SYSTEMD_UNITS, PANEL_TRUSTED_ROOTS,
};
use crate::process_tree::{
    cgroup_unit_from_proc_cgroup, is_maintenance_unit, maintenance_chain_verified,
    maintenance_chain_verified_in, maintenance_kill_exemption_reason, maintenance_proc_verified,
    maintenance_script_path_allowed, panel_maintenance_proc_verified,
    panel_maintenance_signal_exempt, system_slice_service_unit, MaintenanceProc,
    MAINTENANCE_INTERPRETER_COMMS, MAINTENANCE_SCRIPT_ROOTS, MAINTENANCE_SYSTEMD_UNITS,
    MAINTENANCE_TRUSTED_ROOTS, MAX_MAINTENANCE_ANCESTRY,
};
use crate::ransom::{MAINTENANCE_RENAME_COMMS, TRUSTED_COMMS};
use gedefense_common::{RANSOM_SIGNAL_ENTROPY_BURST, RANSOM_SIGNAL_RENAME_STORM};

fn entry(pid: i32, ppid: i32, comm: &str, euid: u32, exe: &str) -> MaintenanceProc {
    MaintenanceProc {
        pid,
        ppid,
        comm: comm.to_owned(),
        euid,
        exe: exe.to_owned(),
        script_verified: false,
        cgroup_unit: String::new(),
        panel_verified: false,
    }
}

fn with_script(mut entry: MaintenanceProc) -> MaintenanceProc {
    entry.script_verified = true;
    if entry.cgroup_unit.is_empty() {
        // FIND-012: a script-verified interpreter is only exempt inside a
        // packaged maintenance unit; tests default to one to exercise the
        // remaining predicate.
        entry.cgroup_unit = MAINTENANCE_SYSTEMD_UNITS
            .first()
            .expect("maintenance unit list is non-empty")
            .to_string();
    }
    entry
}

fn with_cgroup(mut entry: MaintenanceProc, unit: &str) -> MaintenanceProc {
    entry.cgroup_unit = unit.to_owned();
    entry
}

#[test]
fn maintenance_comm_vocabulary_fits_the_kernel_task_name_abi() {
    assert!(!MAINTENANCE_RENAME_COMMS.is_empty());
    for name in MAINTENANCE_RENAME_COMMS {
        assert!(!name.is_empty(), "empty maintenance comm");
        assert!(
            name.len() < 16,
            "tuple exceeds the 16-byte comm ABI: {name}"
        );
        assert!(
            name.bytes().all(|byte| byte.is_ascii_graphic()),
            "non-printable maintenance comm: {name:?}"
        );
    }
    // No overlap with the full-trust list: a full trust entry would silence the
    // entropy burst as well, which AP 1 explicitly forbids for maintenance.
    for name in MAINTENANCE_RENAME_COMMS {
        assert!(
            !TRUSTED_COMMS.contains(name),
            "{name} is exempted from both signals"
        );
    }
    // The process-tree module consumes the same closed vocabulary that is
    // published into `RANSOM_TRUSTED_COMM`; a maintenance program must never be
    // silently promoted to full trust by the kernel tier population.
    assert_eq!(MAINTENANCE_RENAME_COMMS.len(), 23);
    assert!(!MAINTENANCE_SYSTEMD_UNITS.is_empty());
    assert!(MAINTENANCE_SYSTEMD_UNITS
        .iter()
        .all(|unit| is_maintenance_unit(unit) && unit.ends_with(".service")));
    assert!(MAINTENANCE_TRUSTED_ROOTS.contains(&"/usr/"));
    assert!(MAINTENANCE_INTERPRETER_COMMS.contains(&"python3"));
}

#[test]
fn root_maintenance_ancestor_exempts_a_maintainer_script_child() {
    let table = [
        entry(300, 200, "rm", 0, "/usr/bin/rm"),
        entry(200, 100, "sh", 0, "/usr/bin/dash"),
        entry(100, 50, "dpkg", 0, "/usr/bin/dpkg"),
        entry(50, 1, "apt", 0, "/usr/bin/apt"),
        entry(1, 0, "systemd", 0, "/usr/lib/systemd/systemd"),
    ];
    assert!(maintenance_chain_verified_in(300, &table));
    // The package-manager task itself is verified as well.
    assert!(maintenance_chain_verified_in(50, &table));
}

#[test]
fn non_root_event_process_is_never_exempt() {
    let table = [
        entry(300, 100, "php-fpm", 1000, "/usr/sbin/php-fpm"),
        entry(100, 1, "apt", 0, "/usr/bin/apt"),
        entry(1, 0, "systemd", 0, "/usr/lib/systemd/systemd"),
    ];
    assert!(!maintenance_chain_verified_in(300, &table));
}

#[test]
fn spoofed_task_name_without_trusted_executable_is_rejected() {
    let root_only = [entry(400, 1, "apt", 0, "/tmp/evil/apt")];
    assert!(!maintenance_proc_verified(&root_only[0]));
    assert!(!maintenance_chain_verified_in(400, &root_only));

    // A trusted path with a task name that does not match its binary is not a
    // verified maintenance process either (the comm contract is closed).
    let mismatch = [entry(401, 1, "apt", 0, "/usr/bin/rm")];
    assert!(!maintenance_proc_verified(&mismatch[0]));

    let not_root_exe = [entry(402, 1, "dpkg", 0, "/home/user/apt/dpkg")];
    assert!(!maintenance_proc_verified(&not_root_exe[0]));
}

#[test]
fn deleted_package_manager_binary_is_tolerated_for_root_maintenance_comms() {
    let replaced = entry(500, 1, "apt", 0, "/usr/bin/apt (deleted)");
    assert!(maintenance_proc_verified(&replaced));

    let suspicious = entry(501, 1, "encryptor", 0, "/usr/bin/encryptor (deleted)");
    assert!(!maintenance_proc_verified(&suspicious));

    let non_root = entry(502, 3000, "apt", 1000, "/usr/bin/apt (deleted)");
    assert!(!maintenance_proc_verified(&non_root));
}

#[test]
fn verified_systemd_maintenance_unit_inherits_the_exemption() {
    let child = with_cgroup(
        entry(600, 1, "rm", 0, "/usr/bin/rm"),
        "apt-daily-upgrade.service",
    );
    assert!(maintenance_proc_verified(&child));
    assert!(maintenance_chain_verified_in(600, &[child]));

    let user_unit = with_cgroup(entry(601, 1, "rm", 0, "/usr/bin/rm"), "user@1000.service");
    assert!(!maintenance_proc_verified(&user_unit));
    assert!(!is_maintenance_unit("user@1000.service"));
    assert!(!is_maintenance_unit(""));
}

#[test]
fn shebang_interpreter_maintenance_requires_a_verified_script() {
    let python = with_script(entry(700, 1, "python3", 0, "/usr/bin/python3.12"));
    assert!(maintenance_proc_verified(&python));

    let dash = with_script(entry(701, 1, "sh", 0, "/usr/bin/dash"));
    assert!(maintenance_proc_verified(&dash));

    // script_verified only means something for a known interpreter.
    let unknown = with_script(entry(702, 1, "perl", 0, "/usr/bin/perl"));
    assert!(!maintenance_proc_verified(&unknown));

    let unverified = entry(703, 1, "python3", 0, "/usr/bin/python3.12");
    assert!(!maintenance_proc_verified(&unverified));

    // FIND-012: a script-verified interpreter outside a packaged maintenance
    // unit must not gain the exemption, even with a trusted interpreter exe.
    let mut escaped_unit = with_script(entry(704, 1, "python3", 0, "/usr/bin/python3.12"));
    escaped_unit.cgroup_unit.clear();
    assert!(!maintenance_proc_verified(&escaped_unit));
    let mut user_unit = with_script(entry(705, 1, "python3", 0, "/usr/bin/python3.12"));
    user_unit.cgroup_unit = "user@1000.service".to_owned();
    assert!(!maintenance_proc_verified(&user_unit));
}

#[test]
fn maintenance_script_roots_are_narrow_and_clean() {
    assert!(!MAINTENANCE_SCRIPT_ROOTS.is_empty());
    for root in MAINTENANCE_SCRIPT_ROOTS {
        assert!(root.starts_with('/'), "script root is not absolute: {root}");
        assert!(
            maintenance_script_path_allowed(&format!("{root}unattended-upgrade")),
            "packaged script root was rejected: {root}"
        );
    }
    for rejected in [
        "/usr/bin/python3",
        "/usr/bin/true",
        "/tmp/apt.systemd.daily",
        "/usr/lib/apt/../bin/true",
        "/usr/lib/apt/./unattended-upgrade",
        "",
        "relative/apt",
    ] {
        assert!(
            !maintenance_script_path_allowed(rejected),
            "untrusted script path was accepted: {rejected:?}"
        );
    }
}

#[test]
fn shebang_interpreter_requires_a_trusted_interpreter_exe() {
    // A verified script with a packaged interpreter binary is a maintenance chain.
    let trusted = with_script(entry(710, 1, "python3", 0, "/usr/bin/python3.12"));
    assert!(maintenance_proc_verified(&trusted));

    // FIND-NEW-05: a spoofable task name with a foreign, empty, relative or
    // deleted interpreter executable must never gain the exemption.
    for (index, exe) in [
        "/tmp/python3",
        "",
        "/usr/bin/python3.12 (deleted)",
        "bin/python3",
    ]
    .iter()
    .enumerate()
    {
        let shape = with_script(entry(711 + index as i32, 1, "python3", 0, exe));
        assert!(
            !maintenance_proc_verified(&shape),
            "untrusted interpreter exe was accepted: {exe:?}"
        );
    }

    // The interpreter exe gate does not replace the root requirement.
    let non_root = with_script(entry(715, 1, "python3", 1000, "/usr/bin/python3.12"));
    assert!(!maintenance_proc_verified(&non_root));
}

#[test]
fn ancestor_walk_is_bounded_and_cycle_safe() {
    // A cycle between two PIDs must terminate via the depth budget.
    let cycle = [
        entry(800, 801, "rm", 0, "/usr/bin/rm"),
        entry(801, 800, "sh", 0, "/usr/bin/dash"),
    ];
    assert!(!maintenance_chain_verified_in(800, &cycle));

    // A verified ancestor beyond the depth budget must not be reached.
    let mut table = Vec::new();
    let mut pid = 1000;
    for _index in 0..(u32::from(MAX_MAINTENANCE_ANCESTRY) + 5) {
        table.push(entry(pid, pid - 1, "worker", 0, "/usr/bin/worker"));
        pid -= 1;
    }
    table.push(entry(pid, 1, "apt", 0, "/usr/bin/apt"));
    assert!(!maintenance_chain_verified_in(1000, &table));

    // A verified ancestor inside the budget is found.
    let mut table = Vec::new();
    let mut pid = 2000;
    for _ in 0..4 {
        table.push(entry(pid, pid - 1, "worker", 0, "/usr/bin/worker"));
        pid -= 1;
    }
    table.push(entry(pid, 1, "dpkg", 0, "/usr/bin/dpkg"));
    assert!(maintenance_chain_verified_in(2000, &table));
}

#[test]
fn vanished_or_protected_roots_are_not_exempt() {
    assert!(!maintenance_chain_verified_in(0, &[]));
    assert!(!maintenance_chain_verified_in(
        1,
        &[entry(1, 0, "systemd", 0, "/usr/lib/systemd/systemd")]
    ));
    // A PID missing from the snapshot cannot be verified.
    assert!(!maintenance_chain_verified_in(
        9999,
        &[entry(1, 0, "systemd", 0, "/usr/lib/systemd/systemd")]
    ));
    // A missing ancestor breaks the chain instead of being skipped.
    let orphan = [entry(100, 42, "rm", 0, "/usr/bin/rm")];
    assert!(!maintenance_chain_verified_in(100, &orphan));
}

#[test]
fn live_chain_probe_is_bounded_and_never_panics() {
    // The test runner is not a verified root maintenance process; the live
    // reader must return a decision (or a vanished-process Ok(false)), never a
    // panic or an unbounded walk.
    match maintenance_chain_verified(std::process::id() as i32) {
        Ok(verified) => assert!(
            !verified,
            "the test runner must not classify itself as system maintenance"
        ),
        Err(error) => panic!("live maintenance probe failed: {error}"),
    }
}

// ---------------------------------------------------------------- panel AP2

fn with_panel(mut entry: MaintenanceProc, unit: &str, verified: bool) -> MaintenanceProc {
    entry.cgroup_unit = unit.to_owned();
    entry.panel_verified = verified;
    entry
}

#[test]
fn panel_units_and_roots_are_closed_and_webroots_are_never_allowed() {
    assert_eq!(PANEL_MAINTENANCE_SYSTEMD_UNITS.len(), 10);
    for unit in PANEL_MAINTENANCE_SYSTEMD_UNITS {
        assert!(unit.ends_with(".service"));
        assert!(!unit.contains('/'));
    }
    for root in PANEL_TRUSTED_ROOTS {
        assert!(root.starts_with('/') && root.ends_with('/'));
    }
    for path in [
        "/www/server/panel/BT-Task",
        "/www/server/panel/pyenv/bin/python3.12",
        "/usr/local/psa/bin/sw-engine",
        "/opt/psa/admin/sbin/sw-cp-serverd",
        "/usr/local/cpanel/3rdparty/bin/perl",
        "/usr/local/directadmin/directadmin",
        "/usr/local/hestia/bin/v-add-user",
        "/usr/local/CyberCP/bin/python3",
        "/usr/local/ispconfig/server/server.php",
        "/opt/keyhelp/php/8.3/sbin/php-fpm",
    ] {
        assert!(
            panel_path_allowed(path),
            "closed panel path rejected: {path}"
        );
    }
    for path in [
        "/www/wwwroot/site/index.php",
        "/var/www/vhosts/example.com/httpdocs/x",
        "/home/user/public_html/x",
        "/home/user/web/x",
        "/home/user/htdocs/x",
        "/home/clp/htdocs/app/bin/console",
        "/www/server/panel/../wwwroot/evil",
        "relative/www/server/panel/BT-Task",
        "",
    ] {
        assert!(
            !panel_path_allowed(path),
            "webroot/non-panel path accepted: {path}"
        );
    }
}

#[test]
fn panel_maintenance_requires_root_closed_unit_and_verified_process() {
    let entry = with_panel(
        self::entry(
            700,
            1,
            "python3.12",
            0,
            "/www/server/panel/pyenv/bin/python3.12",
        ),
        "btpanel.service",
        true,
    );
    assert!(panel_maintenance_proc_verified(&entry));
    // comm is only part of the proof: a spoofed known interpreter without the
    // verified cgroup/path facts is not exempt.
    let mut spoof = entry.clone();
    spoof.panel_verified = false;
    assert!(!panel_maintenance_proc_verified(&spoof));
    let mut non_root = entry.clone();
    non_root.euid = 1000;
    assert!(!panel_maintenance_proc_verified(&non_root));
    let mut user_unit = entry.clone();
    user_unit.cgroup_unit = "user@1000.service".to_owned();
    assert!(!panel_maintenance_proc_verified(&user_unit));
    let mut unknown_unit = entry;
    unknown_unit.cgroup_unit = "bt-panel.service".to_owned();
    assert!(!panel_maintenance_proc_verified(&unknown_unit));
}

#[test]
fn panel_maintenance_is_rename_storm_only() {
    assert!(panel_maintenance_signal_exempt(
        RANSOM_SIGNAL_RENAME_STORM,
        true
    ));
    assert!(!panel_maintenance_signal_exempt(
        RANSOM_SIGNAL_ENTROPY_BURST,
        true
    ));
    assert!(!panel_maintenance_signal_exempt(
        RANSOM_SIGNAL_RENAME_STORM,
        false
    ));
}

#[test]
fn maintenance_kill_exemption_is_rename_storm_only() {
    // FIND-014: verified maintenance/systemd/panel chains may block tree kill
    // only on XDR.RANSOM_RENAME_STORM; entropy-burst and memfd-exec stay armed.
    assert!(
        maintenance_kill_exemption_reason("XDR.RANSOM_RENAME_STORM", true, false, false).is_some()
    );
    assert!(
        maintenance_kill_exemption_reason("XDR.RANSOM_RENAME_STORM", false, true, false).is_some()
    );
    assert!(
        maintenance_kill_exemption_reason("XDR.RANSOM_RENAME_STORM", false, false, true).is_some()
    );
    for armed_rule in [
        "XDR.RANSOM_ENTROPY_BURST",
        "XDR.MEMFD_EXEC",
        "XDR.TEMP_EXEC",
    ] {
        assert_eq!(
            maintenance_kill_exemption_reason(armed_rule, true, true, true),
            None,
            "FIND-014: {armed_rule} must never be exempted by maintenance chains"
        );
    }
}

#[test]
fn cgroup_unit_accepts_only_valid_system_slice_service_paths() {
    // FIND-018(e): only `/system.slice/<unit>.service` (optionally followed by
    // `.scope` children) on unified cgroup v2 (`0::...`) is accepted.
    assert_eq!(
        system_slice_service_unit("/system.slice/apt-daily.service"),
        Some("apt-daily.service")
    );
    assert_eq!(
        system_slice_service_unit("/system.slice/apt-daily-upgrade.service/init.scope"),
        Some("apt-daily-upgrade.service")
    );
    assert_eq!(
        cgroup_unit_from_proc_cgroup("0::/system.slice/btpanel.service"),
        "btpanel.service"
    );
    for rejected in [
        "/user.slice/user-1000.slice/user@1000.service/app.slice/apt-daily.service",
        "/user.slice/user-1000.slice/apt-daily.service",
        "/system.slice/evil.service/apt-daily.service",
        "/system.slice/docker-123.scope/apt-daily.service",
        "/system.slice/../apt-daily.service",
        "/foo/system.slice/apt-daily.service",
        "/system.slice/.service",
        "/system.slice/apt-daily.service/",
        "/system.slice/apt-daily.service/extra",
        "",
    ] {
        assert_eq!(
            system_slice_service_unit(rejected),
            None,
            "FIND-018(e): rejected path accepted: {rejected:?}"
        );
    }
    assert_eq!(
        cgroup_unit_from_proc_cgroup("1:name=systemd:/system.slice/apt-daily.service"),
        ""
    );
}
