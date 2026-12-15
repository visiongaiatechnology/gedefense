//! M2.2 low-latency ringbuf watcher: decodes `RansomEvent`s, resolves/filters
//! the target process group and freezes it before queueing the wire record.

use crate::process_tree;
use aya::maps::{MapData, RingBuf};
use gedefense_common::{decode_ransom_event, RANSOM_SIGNAL_RENAME_STORM};
use std::{
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use super::{
    policy::{RANSOM_POLL_TIMEOUT_MS, TRUSTED_COMMS},
    queue::{lock_queue, RansomQueue},
    signals::{encode_event_text, reason_token},
    BoxError,
};

pub(crate) fn spawn_watcher(
    mut events: RingBuf<MapData>,
    queue: Arc<Mutex<RansomQueue>>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, BoxError> {
    let handle = thread::Builder::new()
        .name("gedefense-ransom-watch".to_owned())
        .spawn(move || {
            let ring_fd = events.as_raw_fd();
            while !stop.load(Ordering::Acquire) {
                while let Some(item) = events.next() {
                    process_ring_item(&item, &queue);
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: ring_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a single initialized `pollfd` on the stack with `nfds = 1`.
                let ready = unsafe { libc::poll(&mut pfd, 1, RANSOM_POLL_TIMEOUT_MS) };
                if ready < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    thread::sleep(Duration::from_millis(RANSOM_POLL_TIMEOUT_MS as u64));
                }
            }
        })?;
    Ok(handle)
}

fn process_ring_item(raw: &[u8], queue: &Mutex<RansomQueue>) {
    let Some(event) = decode_ransom_event(raw) else {
        let mut guard = lock_queue(queue);
        guard.rejected = guard.rejected.saturating_add(1);
        return;
    };
    let rule = reason_token(event.signal);
    // Resolve the real PGID: the kernel event names the TGID only.
    let pgid = process_tree::process_group_of(event.tgid as i32).unwrap_or(0);
    if pgid <= 0 {
        let mut guard = lock_queue(queue);
        guard.stops_failed = guard.stops_failed.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        eprintln!(
            "GeDefense ransomware freeze skipped tgid={} (process vanished before PGID lookup)",
            event.tgid
        );
        return;
    }
    if pgid == 1 {
        let mut guard = lock_queue(queue);
        guard.stops_failed = guard.stops_failed.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        guard.push_record(encode_event_text(&event, pgid));
        eprintln!(
            "GeDefense ransomware freeze skipped tgid={} pgid=1 (init group protected)",
            event.tgid
        );
        return;
    }
    let pooled_worker = process_tree::is_service_pool_worker(event.tgid as i32).unwrap_or(false);
    if pooled_worker && event.signal == RANSOM_SIGNAL_RENAME_STORM {
        let mut guard = lock_queue(queue);
        guard.stops_skipped = guard.stops_skipped.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        return;
    }
    // P0 (2026-12-08): systemd infrastructure daemons can legitimately rename in
    // `/run` and `/var/log/journal` while systemd re-execs during an upgrade.
    // Their `/proc/<pid>/exe` is unreadable for this helper without
    // CAP_SYS_PTRACE, so verify the kernel-owned cgroup path instead of trusting
    // comm. This exemption is rename-storm-only; entropy/memfd stay vigilant.
    if event.signal == RANSOM_SIGNAL_RENAME_STORM
        && process_tree::protected_systemd_service(event.tgid as i32)
    {
        let mut guard = lock_queue(queue);
        guard.stops_skipped = guard.stops_skipped.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        eprintln!(
            "GeDefense ransomware freeze skipped verified systemd infrastructure tgid={} pgid={pgid}",
            event.tgid
        );
        return;
    }
    // P0 (2026-12-09): hosting-panel maintenance chains are rename-storm-only.
    // BT-Task, cpsrvd, directadmin, etc. run as root in a closed panel unit and
    // execute an immutable root-owned panel script/binary; a comm name alone
    // never qualifies. Entropy/memfd rules bypass this branch entirely.
    if process_tree::panel_maintenance_signal_exempt(
        event.signal,
        process_tree::panel_maintenance_verified(event.tgid as i32).unwrap_or(false),
    ) {
        let mut guard = lock_queue(queue);
        guard.stops_skipped = guard.stops_skipped.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        eprintln!(
            "GeDefense ransomware freeze skipped verified panel maintenance tgid={} pgid={pgid}",
            event.tgid
        );
        return;
    }
    // v6.3.2 AP 1: a maintainer-script child (`sh`, `rm`, `mv`) started by a
    // verified root package-manager/systemd maintenance chain is never frozen
    // for a rename storm. The kernel already skips the package-manager task
    // itself through the maintenance rename tier; this ancestry check covers
    // the children whose own binary is an ordinary system tool.
    if event.signal == RANSOM_SIGNAL_RENAME_STORM
        && process_tree::maintenance_chain_verified(event.tgid as i32).unwrap_or(false)
    {
        let mut guard = lock_queue(queue);
        guard.stops_skipped = guard.stops_skipped.saturating_add(1);
        guard.last_event_ts = event.ts_ns;
        eprintln!(
            "GeDefense ransomware freeze skipped verified maintenance chain tgid={} pgid={pgid}",
            event.tgid
        );
        return;
    }
    // FIND-003: never let a single trusted or protected sibling in a mixed PGID
    // exempt an untrusted triggering TGID. Only exempt when the triggering TGID
    // itself is protected or the entire PGID is verified trusted/protected;
    // mixed PGIDs and pooled workers freeze only the triggering TGID + subtree.
    match process_tree::resolve_ransom_freeze_scope(
        event.tgid as i32,
        pgid,
        TRUSTED_COMMS,
        pooled_worker,
    ) {
        Ok(process_tree::RansomFreezeScope::Exempt) => {
            let mut guard = lock_queue(queue);
            guard.stops_skipped = guard.stops_skipped.saturating_add(1);
            guard.last_event_ts = event.ts_ns;
            eprintln!(
                "GeDefense ransomware freeze skipped exempt/protected target tgid={} pgid={pgid}",
                event.tgid
            );
            return;
        }
        Ok(scope) => {
            let stop_result = match scope {
                process_tree::RansomFreezeScope::DescendantsOnly => {
                    process_tree::stop_process_descendants(event.tgid as i32, rule)
                }
                process_tree::RansomFreezeScope::Group => {
                    process_tree::stop_process_group(pgid, rule)
                }
                process_tree::RansomFreezeScope::Exempt => unreachable!(),
            };
            let mut guard = lock_queue(queue);
            match stop_result {
                Ok(()) => guard.stops_ok = guard.stops_ok.saturating_add(1),
                Err(error) => {
                    guard.stops_failed = guard.stops_failed.saturating_add(1);
                    eprintln!(
                        "GeDefense ransomware freeze failed tgid={} pgid={pgid} error={error}",
                        event.tgid
                    );
                }
            }
            guard.last_event_ts = event.ts_ns;
            guard.push_record(encode_event_text(&event, pgid));
        }
        Err(error) => {
            let mut guard = lock_queue(queue);
            guard.stops_failed = guard.stops_failed.saturating_add(1);
            guard.last_event_ts = event.ts_ns;
            guard.push_record(encode_event_text(&event, pgid));
            eprintln!(
                "GeDefense ransomware freeze skipped tgid={} pgid={pgid}: exemption check failed: {error}",
                event.tgid
            );
        }
    }
}
