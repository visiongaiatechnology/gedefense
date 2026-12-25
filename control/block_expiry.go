package main

import (
	"errors"
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// networkBlockCore is the narrow kernel-policy surface required by the expiry
// transaction. Keeping it small makes the transaction independently testable
// without weakening the privileged CoreClient boundary.
type networkBlockCore interface {
	Add(target string) error
	Delete(target string) error
}

// reconcileExpiredNetworkBlocks is the composition-root adapter for the
// temporary network-block expiry transaction. The transaction itself - kernel
// removal, durable signed-policy persistence, rollback, release fail-safe,
// audit events, kinetic evidence and telemetry - is owned by
// statecore.ReconcileExpiredNetworkBlocks (Wave 2C, Layer 2c, see
// internal/state/block_expiry.go).
//
// The signature and the observable behaviour stay exactly as before:
//
//   - state == nil is rejected before any callback runs;
//   - a nil kernel core maps to absent containment callbacks, so enforced
//     entries are restored and deferred instead of being deleted;
//   - a nil release controller maps to an absent FailSafe callback, so only the
//     audit event is recorded;
//   - persistPolicy (the verification-refusing signed-policy funnel),
//     coreDeleteContainment/coreAddContainment, randomID and the State methods
//     are injected as ExpiryDeps callbacks. The concrete root types (State,
//     networkBlockCore, policyPersistence, Config, ReleaseController) remain
//     owned here.
//
// A removal is committed only after the kernel rule has been removed (when the
// entry is enforced) and the updated policy generation has been durably
// persisted. If either step fails, the prior state is restored; a failed
// rollback triggers the release fail-safe because userspace, signed policy and
// kernel state can no longer be proven equivalent.
func reconcileExpiredNetworkBlocks(
	now time.Time,
	state *State,
	core networkBlockCore,
	policy policyPersistence,
	cfg Config,
	release *ReleaseController,
) ([]BlockEntry, error) {
	if state == nil {
		return nil, errors.New("network block expiry requires state")
	}

	deps := statecore.ExpiryDeps{
		Expired:      state.Expired,
		RestoreBlock: state.RestoreBlock,
		AddEvent:     state.AddEvent,
		// State.RecordEvidence takes the root alias EvidenceRecord (= evidence.Record).
		RecordEvidence: state.RecordEvidence,
		AddKineticExpired: func(n uint64) {
			state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
				t.BansExpiredTotal += n
			})
		},
		PersistPolicy: func() error {
			return persistPolicy(policy, cfg, state)
		},
		NewID: randomID,
	}
	if release != nil {
		deps.FailSafe = release.FailSafe
	}
	if core != nil {
		// coreAddContainment/coreDeleteContainment keep the additive containment
		// command preference and the legacy ADD/DEL fallback for fakes and old cores.
		deps.DeleteContainment = func(target string) error { return coreDeleteContainment(core, target) }
		deps.AddContainment = func(target string) error { return coreAddContainment(core, target) }
	}

	return statecore.ReconcileExpiredNetworkBlocks(now, deps)
}
