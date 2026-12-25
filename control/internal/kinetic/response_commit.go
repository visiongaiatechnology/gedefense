// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K2: commit, rollback, telemetry and evidence accounting moved 1:1
// from control/kinetic_response.go. CommitAppliedState is exported because the
// root runtime loop (deferred to Welle 5) persists the signed policy generation
// between ExecuteDecision and this commit step.

import (
	"errors"
	"fmt"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// CommitApplied records a containment only after the signed policy generation
// has been durably persisted. ExecuteDecision intentionally stops before this
// point so failed persistence cannot leave success evidence behind.
func (r *KineticResponseEngine) CommitApplied(decision NetworkDecision, entry contracts.PolicyBlock) error {
	record, ok := r.CommitAppliedState(decision, entry)
	if !ok {
		return nil
	}
	return r.state.RecordEvidence(record)
}

// CommitAppliedState performs the in-memory commit and telemetry for one applied
// block and returns the per-target evidence record without writing it. Batch
// producers commit one aggregate ledger record through RecordEvidenceBatch instead
// of paying one signature/fsync per target; direct callers keep CommitApplied.
func (r *KineticResponseEngine) CommitAppliedState(decision NetworkDecision, entry contracts.PolicyBlock) (evidence.Record, bool) {
	if r == nil || r.state == nil {
		return evidence.Record{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if change, ok := r.pending[entry.ID]; ok {
		rep := change.proposedStrike
		if len(r.reputation) >= 8192 {
			cutoff := change.proposedStrike.LastStrikeAt.Add(-48 * time.Hour)
			for target, existing := range r.reputation {
				if existing == nil || existing.LastStrikeAt.Before(cutoff) {
					delete(r.reputation, target)
				}
			}
			for target := range r.reputation {
				if len(r.reputation) < 8192 {
					break
				}
				delete(r.reputation, target)
			}
		}
		r.reputation[entry.Target] = &rep
		delete(r.pending, entry.ID)
	}

	now := decision.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := entry.ExpiresAt.Sub(entry.CreatedAt)
	if ttl < 0 {
		ttl = 0
	}
	record := evidence.Record{
		ID:       entry.ID,
		Time:     now,
		Severity: "high",
		Kind:     "kinetic_containment",
		Source:   "kinetic_response_engine",
		Message:  fmt.Sprintf("Contained target %s for %s (%s, Score: %d)", entry.Target, ttl, decision.Reason, decision.Score),
		Target:   entry.Target,
	}
	r.bansEnforcedTotal++
	r.state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
		t.BansEnforcedTotal++
		t.ResponseAppliedTotal++
		strike := now.UTC()
		t.LastStrikeAt = &strike
	})
	return record, true
}

// RollbackApplied restores the exact pre-decision userspace state and undoes
// only the kernel rule introduced by this transaction. This is critical when a
// Kinetic decision extends an already-existing manual/feed rule: a later policy
// persistence failure must not delete or weaken that older rule.
func (r *KineticResponseEngine) RollbackApplied(entry contracts.PolicyBlock) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	change, ok := r.pending[entry.ID]
	if !ok {
		return errors.New("kinetic rollback transaction is unavailable")
	}
	delete(r.pending, entry.ID)

	var kernelErr error
	if change.kernelAdded {
		if r.core == nil {
			kernelErr = errors.New("kernel rollback core is unavailable")
		} else if err := DeleteContainment(r.core, entry.Target); err != nil {
			kernelErr = err
		}
	}
	if change.previous != nil {
		r.state.RestoreBlock(*change.previous)
	} else {
		r.state.RemoveBlockByID(entry.ID)
	}
	if kernelErr != nil {
		return fmt.Errorf("%w: rollback delete %s: %v", ErrKernelStateDivergent, entry.Target, kernelErr)
	}
	return nil
}

// RecordApplyRollback makes a failed durable-commit rollback forensically
// explicit without incrementing the successful-ban counter.
func (r *KineticResponseEngine) RecordApplyRollback(decision NetworkDecision, entry contracts.PolicyBlock, cause error, rollbackErr error) {
	now := decision.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	message := fmt.Sprintf("Containment for %s rolled back because policy persistence failed: %v", entry.Target, cause)
	severity := "high"
	if rollbackErr != nil {
		severity = "critical"
		message = fmt.Sprintf("Containment rollback for %s failed after policy persistence error: persist=%v rollback=%v", entry.Target, cause, rollbackErr)
	}
	if r.state != nil {
		r.state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
			t.ResponseRollbackTotal++
			if rollbackErr != nil {
				t.ResponseFailedTotal++
			}
		})
	}
	_ = r.state.RecordEvidence(evidence.Record{
		ID:       state.RandomID(),
		Time:     now,
		Severity: severity,
		Kind:     "kinetic_apply_rollback",
		Source:   "kinetic_response_engine",
		Message:  message,
		Target:   entry.Target,
	})
}

func (r *KineticResponseEngine) RecordSuppressed() {
	if r == nil || r.state == nil {
		return
	}
	r.state.UpdateKineticTelemetry(func(t *KineticTelemetry) { t.ResponseSuppressedTotal++ })
}

func (r *KineticResponseEngine) RecordFailure() {
	if r == nil || r.state == nil {
		return
	}
	r.state.UpdateKineticTelemetry(func(t *KineticTelemetry) { t.ResponseFailedTotal++ })
}
