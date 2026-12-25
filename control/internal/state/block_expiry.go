// STATUS: GOLD
//
// Wave 2C: temporary network-block expiry transaction (Layer 2c).
//
// ReconcileExpiredNetworkBlocks owns the complete expiry transaction that used
// to live in package main: optimistic removal from userspace state, kernel rule
// removal, durable signed-policy persistence, rollback, release fail-safe,
// audit events, kinetic evidence and telemetry. The concrete State, kernel
// core, policy persistence, release controller and identifier source are
// supplied by the composition root through ExpiryDeps; this file therefore
// imports only stdlib, contracts and evidence, never package main or a Layer-3
// engine.
package state

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

// ExpiryDeps is the narrow callback surface for one block-expiry transaction.
// Every field maps to one concrete collaborator in the root composition; the
// transaction itself owns only the ordering and the error semantics.
type ExpiryDeps struct {
	// Expired atomically removes and returns the entries whose TTL has elapsed.
	Expired func(now time.Time) []contracts.PolicyBlock
	// RestoreBlock re-inserts an entry that must not be committed as removed.
	RestoreBlock func(block contracts.PolicyBlock)
	// AddEvent appends one audit event (the root State also mirrors it into
	// evidence and fans it out to subscribers).
	AddEvent func(Event)
	// RecordEvidence appends one evidence record to the hash-chained ledger.
	// A nil ledger is not an error in the state layer; the callback decides.
	RecordEvidence func(record evidence.Record) error
	// AddKineticExpired adds n to KineticTelemetry.BansExpiredTotal.
	AddKineticExpired func(n uint64)
	// DeleteContainment removes one enforced target from the kernel. A nil
	// callback means "kernel core unavailable": the entry is restored and the
	// expiry is deferred, exactly like a nil core in the original transaction.
	DeleteContainment func(target string) error
	// AddContainment re-applies one enforced target during rollback. A nil
	// callback means "kernel core unavailable" and makes the rollback fail,
	// which triggers the release fail-safe.
	AddContainment func(target string) error
	// PersistPolicy durably persists the signed policy for the current state
	// after the optimistic removal. The root callback owns nil-policy,
	// verification refusal (policy.persist_refused) and policy-status publication.
	PersistPolicy func() error
	// FailSafe lowers the release phase when rollback or expiry evidence fails.
	// Nil means no release controller is attached: the original code then skips
	// the FailSafe call but still records the audit event.
	FailSafe func(reason string) error
	// NewID mints the identifier of the kinetic_rollback evidence record. It
	// must be set; there is no clock or other weak fallback.
	NewID func() string
}

// validate fails closed when the composition root did not wire a required
// callback. A partially wired adapter must not silently skip persistence,
// rollback, evidence or telemetry. Only callbacks with defined "absent"
// semantics may stay nil: DeleteContainment/AddContainment (kernel core
// unavailable) and FailSafe (no release controller attached).
func (d ExpiryDeps) validate() error {
	var missing []string
	if d.Expired == nil {
		missing = append(missing, "Expired")
	}
	if d.RestoreBlock == nil {
		missing = append(missing, "RestoreBlock")
	}
	if d.AddEvent == nil {
		missing = append(missing, "AddEvent")
	}
	if d.RecordEvidence == nil {
		missing = append(missing, "RecordEvidence")
	}
	if d.AddKineticExpired == nil {
		missing = append(missing, "AddKineticExpired")
	}
	if d.PersistPolicy == nil {
		missing = append(missing, "PersistPolicy")
	}
	if d.NewID == nil {
		missing = append(missing, "NewID")
	}
	if len(missing) > 0 {
		return fmt.Errorf("network block expiry requires callbacks: %s", strings.Join(missing, ", "))
	}
	return nil
}

// ReconcileExpiredNetworkBlocks is the single owner of temporary network-block
// expiry. Expired() removes candidates optimistically; this function then
// reconciles kernel state and durable signed policy as one transaction.
//
// A removal is considered committed only after:
//  1. the kernel rule has been removed (when the entry is enforced), and
//  2. the updated policy generation has been durably persisted.
//
// If either step fails, the prior state is restored. A failed rollback triggers
// the release fail-safe because userspace, signed policy and kernel state can no
// longer be proven equivalent.
//
// Behaviour and ordering are identical to the former root implementation:
//   - kernel-delete failures (or a missing kernel core) defer the entry and are
//     reported via block.expiry_deferred while other candidates may still commit;
//   - persistPolicy failure restores every removed entry, re-adds enforced ones
//     to the kernel, records policy.persist_failed and, when the rollback itself
//     fails, policy.rollback_failed plus release.FailSafe;
//   - committed removals emit block.expired; kinetic entries additionally write
//     one kinetic_rollback evidence record and increment BansExpiredTotal;
//   - evidence failures emit kinetic.expiry_evidence_failed, trigger the
//     fail-safe and return the committed removals together with the errors.
func ReconcileExpiredNetworkBlocks(now time.Time, deps ExpiryDeps) ([]contracts.PolicyBlock, error) {
	if err := deps.validate(); err != nil {
		return nil, err
	}

	candidates := deps.Expired(now)
	if len(candidates) == 0 {
		return nil, nil
	}

	removed := make([]contracts.PolicyBlock, 0, len(candidates))
	var deferredErrs []error

	for _, block := range candidates {
		if block.Enforced {
			if deps.DeleteContainment == nil {
				deps.RestoreBlock(block)
				err := fmt.Errorf("cannot remove enforced block %s: kernel core unavailable", block.Target)
				deferredErrs = append(deferredErrs, err)
				deps.AddEvent(Event{
					Severity: "warning", Kind: "block.expiry_deferred", Source: "policy",
					Message: "Kernel core unavailable for expired rule removal; signed policy retained the rule",
					Target:  block.Target,
				})
				continue
			}
			if err := deps.DeleteContainment(block.Target); err != nil {
				deps.RestoreBlock(block)
				deferredErrs = append(deferredErrs, fmt.Errorf("delete expired block %s: %w", block.Target, err))
				deps.AddEvent(Event{
					Severity: "warning", Kind: "block.expiry_deferred", Source: "policy",
					Message: "Kernel core rejected expired rule removal; signed policy retained the rule",
					Target:  block.Target,
				})
				continue
			}
		}
		removed = append(removed, block)
	}

	if len(removed) == 0 {
		return nil, errors.Join(deferredErrs...)
	}

	if err := deps.PersistPolicy(); err != nil {
		var rollbackErrs []error
		for _, block := range removed {
			deps.RestoreBlock(block)
			if block.Enforced {
				if deps.AddContainment == nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("restore enforced block %s: kernel core unavailable", block.Target))
					continue
				}
				if rollbackErr := deps.AddContainment(block.Target); rollbackErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("restore enforced block %s: %w", block.Target, rollbackErr))
				}
			}
		}

		rollbackErr := errors.Join(rollbackErrs...)
		if rollbackErr != nil {
			var failSafeErr error
			if deps.FailSafe != nil {
				failSafeErr = deps.FailSafe("expired block policy rollback failed")
			}
			deps.AddEvent(Event{
				Severity: "critical", Kind: "policy.rollback_failed", Source: "policy",
				Message: errors.Join(rollbackErr, failSafeErr).Error(),
			})
		}
		deps.AddEvent(Event{
			Severity: "critical", Kind: "policy.persist_failed", Source: "policy",
			Message: "Failed to persist signed policy after expiry; removed rules were restored",
		})
		return nil, errors.Join(fmt.Errorf("persist policy after block expiry: %w", err), rollbackErr)
	}

	kineticExpired := uint64(0)
	var evidenceErrs []error
	for _, block := range removed {
		deps.AddEvent(Event{
			Time: now.UTC(), Severity: "info", Kind: "block.expired", Source: "policy",
			Message: "Temporary block expired", Target: block.Target,
		})
		if block.Source != "kinetic" {
			continue
		}
		kineticExpired++
		if err := deps.RecordEvidence(evidence.Record{
			ID:       deps.NewID(),
			Time:     now.UTC(),
			Severity: "info",
			Kind:     "kinetic_rollback",
			Source:   "kinetic_response_engine",
			Message:  "Kinetic containment expired and was removed from kernel/policy state",
			Target:   block.Target,
		}); err != nil {
			evidenceErrs = append(evidenceErrs, fmt.Errorf("record expiry evidence for %s: %w", block.Target, err))
		}
	}
	if kineticExpired > 0 {
		deps.AddKineticExpired(kineticExpired)
	}

	if evidenceErr := errors.Join(evidenceErrs...); evidenceErr != nil {
		deps.AddEvent(Event{
			Severity: "critical", Kind: "kinetic.expiry_evidence_failed", Source: "kinetic_response_engine",
			Message: evidenceErr.Error(),
		})
		if deps.FailSafe != nil {
			_ = deps.FailSafe("kinetic expiry evidence recording failed")
		}
		return removed, errors.Join(evidenceErr, errors.Join(deferredErrs...))
	}

	return removed, errors.Join(deferredErrs...)
}
