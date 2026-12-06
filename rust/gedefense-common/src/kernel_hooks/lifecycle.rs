//! Process-lifecycle coupling of the `io_uring` untrusted TGID mark
//! (`FIND-004`). Pure, host-testable decision helpers shared by the eBPF
//! tracepoint bodies and the host-side tests: the kernel half must never guess
//! a lifecycle rule, and every rule here is asserted independently of a live
//! kernel.

/// Target of a `sched_process_fork` mark propagation, or `None` when the child
/// must not be marked.
///
/// The fork tracepoint runs in the parent's context, so the program already
/// knows the parent TGID (helper `bpf_get_current_pid_tgid`, cross-checked
/// against the record's `parent_pid`). The record carries the child task id:
///
/// - a real process fork's child id is also the child TGID, which must inherit
///   the mark so the child cannot use an inherited io_uring fd to bypass the
///   containment hooks,
/// - a thread clone shares the parent's TGID (already marked), so the parent
///   mark covers it; the TID entry this helper still returns for a thread clone
///   is inert (the LSM hooks only match TGIDs) and is removed again by the
///   thread's own `sched_process_exit` cleanup.
///
/// `None` for an unmarked parent, a zero identity or the impossible
/// self-referential case.
#[inline(always)]
pub const fn fork_mark_target(
    parent_marked: bool,
    parent_tgid: u32,
    child_pid: u32,
) -> Option<u32> {
    if !parent_marked || parent_tgid == 0 || child_pid == 0 || child_pid == parent_tgid {
        None
    } else {
        Some(child_pid)
    }
}

/// Cleanup actions for one `sched_process_exit` invocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelHookExitCleanup {
    /// Task id whose per-thread mark entry must be removed. A thread-clone child
    /// entry is keyed by the child TID, so only a non-leader task (`pid !=
    /// tgid`) can own such an entry; the leader's key *is* the process mark and
    /// must survive while the thread group is alive.
    pub remove_tid: u32,
    /// Process-wide mark and helper-tracking key. `Some` only when the exiting
    /// task is the last task of its thread group: from that point the TGID may
    /// be recycled by an unrelated process.
    pub remove_tgid: Option<u32>,
}

/// Derives the exit cleanup plan from the exiting task identity and the
/// tracepoint's `group_dead` field.
///
/// `group_dead == Some(true)` is the kernel's "final task of the thread group"
/// signal and is exactly the moment the TGID becomes reusable. When the running
/// kernel does not publish the field (`None`) the plan degrades conservatively:
/// the TGID mark is dropped when the exiting task is the thread-group leader
/// (`pid == tgid`). That keeps a single-threaded process (the common case) free
/// of stale marks on every kernel while a multi-threaded mark survives until
/// its leader exits; dropping marks too early would be a containment fail-open,
/// dropping them never would resurrect the PID-reuse denial this fix removes.
#[inline(always)]
pub const fn exit_cleanup(group_dead: Option<bool>, pid: u32, tgid: u32) -> KernelHookExitCleanup {
    if pid == 0 || tgid == 0 {
        return KernelHookExitCleanup {
            remove_tid: 0,
            remove_tgid: None,
        };
    }
    let final_thread = match group_dead {
        Some(value) => value,
        None => pid == tgid,
    };
    let remove_tid = if pid != tgid { pid } else { 0 };
    let remove_tgid = if final_thread { Some(tgid) } else { None };
    KernelHookExitCleanup {
        remove_tid,
        remove_tgid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_marking_propagates_only_for_a_marked_parent() {
        assert_eq!(fork_mark_target(true, 100, 200), Some(200));
        assert_eq!(fork_mark_target(false, 100, 200), None);
        assert_eq!(fork_mark_target(true, 0, 200), None);
        assert_eq!(fork_mark_target(true, 100, 0), None);
        assert_eq!(fork_mark_target(true, 100, 100), None);
    }

    #[test]
    fn final_thread_exit_removes_the_process_wide_mark() {
        // Last thread of a single-threaded process.
        let plan = exit_cleanup(Some(true), 100, 100);
        assert_eq!(plan.remove_tid, 0);
        assert_eq!(plan.remove_tgid, Some(100));
        // Last thread of a thread group that is not the leader: the inert TID
        // entry and the process-wide mark both go away.
        let plan = exit_cleanup(Some(true), 101, 100);
        assert_eq!(plan.remove_tid, 101);
        assert_eq!(plan.remove_tgid, Some(100));
    }

    #[test]
    fn thread_exit_keeps_a_live_thread_group_mark() {
        let plan = exit_cleanup(Some(false), 101, 100);
        assert_eq!(plan.remove_tid, 101);
        assert_eq!(plan.remove_tgid, None);
        // The leader exiting first must not lift the mark of a live group: its
        // key is the process mark, not a TID entry.
        let plan = exit_cleanup(Some(false), 100, 100);
        assert_eq!(plan.remove_tid, 0);
        assert_eq!(plan.remove_tgid, None);
    }

    #[test]
    fn unknown_layout_degrades_to_leader_only_tgid_cleanup() {
        // Kernel without the `group_dead` field: single-threaded processes stay
        // free of stale marks (leader == last task), live thread groups keep
        // their mark until the leader exits.
        let plan = exit_cleanup(None, 100, 100);
        assert_eq!(plan.remove_tid, 0);
        assert_eq!(plan.remove_tgid, Some(100));
        let plan = exit_cleanup(None, 101, 100);
        assert_eq!(plan.remove_tid, 101);
        assert_eq!(plan.remove_tgid, None);
    }

    #[test]
    fn unusable_identities_clean_up_nothing() {
        assert_eq!(
            exit_cleanup(Some(true), 0, 0),
            KernelHookExitCleanup::default()
        );
        assert_eq!(
            exit_cleanup(Some(true), 0, 100),
            KernelHookExitCleanup::default()
        );
        assert_eq!(exit_cleanup(None, 100, 0), KernelHookExitCleanup::default());
        assert_eq!(KernelHookExitCleanup::default().remove_tgid, None);
    }
}
