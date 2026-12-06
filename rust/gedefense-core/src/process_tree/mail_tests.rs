// STATUS: DIAMANT VGT SUPREME
// v6.3.2 AP 1 (FIND-NEW-02): Dovecot/mail userspace pool-isolation tests.

use super::*;

fn mail_entry(pid: i32, ppid: i32, pgrp: i32, comm: &str) -> ProcEntry {
    ProcEntry {
        pid,
        ppid,
        pgrp,
        start_ticks: 100,
        comm: comm.to_string(),
    }
}

fn dovecot_table() -> Vec<ProcEntry> {
    vec![
        mail_entry(100, 1, 100, "dovecot"),
        mail_entry(101, 100, 100, "imap"),
        mail_entry(102, 100, 100, "lmtp"),
        mail_entry(103, 100, 100, "pop3"),
        mail_entry(104, 101, 100, "imap"),
        mail_entry(200, 1, 200, "rm"),
    ]
}

#[test]
fn mail_worker_paths_are_closed_and_specific() {
    for path in [
        "/usr/sbin/dovecot",
        "/usr/lib/dovecot/imap",
        "/usr/lib/dovecot/lmtp",
        "/usr/lib/dovecot/pop3",
        "/usr/lib/dovecot/anvil",
        "/usr/lib/dovecot/config",
        "/usr/libexec/dovecot/dovecot-lda",
    ] {
        assert!(
            is_mail_worker_exe_path(Path::new(path)),
            "missing mail path {path}"
        );
    }
    for path in [
        "/usr/bin/rm",
        "/usr/bin/dovecot-imap",
        "/www/server/panel/pyenv/bin/python",
        "/var/lib/dovecot/imap",
        "/usr/lib/dovecot-evil/imap",
        "/usr/sbin/dovecotd",
    ] {
        assert!(
            !is_mail_worker_exe_path(Path::new(path)),
            "unexpected mail path {path}"
        );
    }
}

#[test]
fn mail_workers_are_isolated_but_master_is_not() {
    let table = dovecot_table();
    let master = table.iter().find(|entry| entry.pid == 100).unwrap();
    assert!(
        !entry_is_service_pool_worker(master, &table),
        "master must never be classified as a worker"
    );
    for pid in [101, 102, 103, 104] {
        let worker = table.iter().find(|entry| entry.pid == pid).unwrap();
        assert!(
            entry_is_service_pool_worker(worker, &table),
            "worker {pid} not isolated"
        );
    }
    // A triggered worker isolates only its own descendants; master/siblings stay.
    let isolated: Vec<i32> = collect_tree(104, &table)
        .unwrap()
        .iter()
        .map(|entry| entry.pid)
        .collect();
    assert_eq!(isolated, vec![104]);
    let imap_tree: Vec<i32> = collect_tree(101, &table)
        .unwrap()
        .iter()
        .map(|entry| entry.pid)
        .collect();
    assert!(imap_tree.contains(&101) && imap_tree.contains(&104));
    assert!(
        !imap_tree.contains(&100),
        "master must stay outside the worker kill tree"
    );
    assert!(
        !imap_tree.contains(&102) && !imap_tree.contains(&103),
        "siblings must stay alive"
    );
    // A non-mail, non-pool process keeps normal process-group scope.
    let rm_entry = table.iter().find(|entry| entry.pid == 200).unwrap();
    assert!(!entry_is_service_pool_worker(rm_entry, &table));
}

#[test]
fn spoofed_or_foreign_comm_is_not_a_mail_worker() {
    let table = vec![
        mail_entry(100, 1, 100, "dovecot"),
        // foreign process in its own group: neither its comm nor its leader is a
        // mail/pool task name, so it keeps the normal process-group scope.
        mail_entry(110, 1, 110, "evil"),
        mail_entry(111, 1, 111, "rm"),
    ];
    for pid in [110, 111] {
        let entry = table.iter().find(|candidate| candidate.pid == pid).unwrap();
        assert!(
            !entry_is_service_pool_worker(entry, &table),
            "pid {pid} wrongly isolated"
        );
    }
}

#[test]
fn mail_comm_tiers_are_disjoint_and_bounded() {
    use crate::ransom::{MAINTENANCE_RENAME_COMMS, POOL_SERVICE_COMMS, TRUSTED_COMMS};
    for name in MAIL_SERVICE_COMMS {
        assert!(
            !POOL_SERVICE_COMMS.contains(name),
            "mail comm {name} must not be in POOL"
        );
        assert!(
            !MAINTENANCE_RENAME_COMMS.contains(name),
            "mail comm {name} must not be in MAINTENANCE"
        );
    }
    // The dedicated Dovecot FULL-tier fallback names are present in TRUSTED_COMMS.
    for name in ["dovecot", "imap", "lmtp", "pop3", "anvil"] {
        assert!(
            TRUSTED_COMMS.contains(&name),
            "missing FULL fallback {name}"
        );
    }
    // The userspace-only mail list does not consume the kernel comm-map budget.
    let bounded = TRUSTED_COMMS.len() + MAINTENANCE_RENAME_COMMS.len() + POOL_SERVICE_COMMS.len();
    assert!(
        bounded <= gedefense_common::RANSOM_TRUSTED_COMM_ENTRIES as usize,
        "trusted comm tiers exceed the kernel map capacity: {bounded}"
    );
}
