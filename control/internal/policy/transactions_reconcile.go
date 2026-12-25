// STATUS: DIAMANT VGT SUPREME
//
// AP 4: applied-transaction reconciliation and runtime drift verification.
//
// The engine-side comparison (verification gate, deferred-transport contract,
// ReconcileApplied/VerifyApplied) lives in Layer 2b. The root composition keeps
// the State/Event/CoreClient glue (reconcileStartupTransactions,
// coreTransactionVerificationGate, runTransactionVerification in
// control/transactions_reconcile.go).
package policy

import (
	"errors"
	"strings"
)

// VerificationDeferredError marks an applied-transaction check that could not
// run because the privileged core IPC channel is unavailable. It is a transport
// fact, never evidence of drift: no record is reclassified and no recovery is
// demanded.
type VerificationDeferredError struct {
	Reason string
}

func (e *VerificationDeferredError) Error() string {
	return "transaction verification deferred: " + e.Reason
}

// AsVerificationDeferred reports whether err is a deferred verification
// (dependency unavailable) rather than a genuine inconsistency.
func AsVerificationDeferred(err error) (*VerificationDeferredError, bool) {
	if err == nil {
		return nil, false
	}
	var deferred *VerificationDeferredError
	if errors.As(err, &deferred) {
		return deferred, true
	}
	return nil, false
}

// transactionDeferredReasonMaxBytes bounds the transport text kept in the status.
const transactionDeferredReasonMaxBytes = 200

func boundedTransactionDeferredReason(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(strings.Join(strings.Fields(err.Error()), " "))
	if len(text) > transactionDeferredReasonMaxBytes {
		text = text[:transactionDeferredReasonMaxBytes]
	}
	return text
}

// SetVerificationGate installs (or clears, with nil) the liveness probe of the
// dependency the appliers verify against. It is wired by the control-plane
// composition, so a transport outage is reported as a deferred verification
// instead of being mistaken for state drift.
func (e *TransactionEngine) SetVerificationGate(gate func() error) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.verificationGate = gate
	e.mu.Unlock()
}

// verificationDeferredLocked probes the verification dependency. The caller
// holds e.mu.
func (e *TransactionEngine) verificationDeferredLocked() *VerificationDeferredError {
	if e.verificationGate == nil {
		return nil
	}
	if err := e.verificationGate(); err != nil {
		return &VerificationDeferredError{Reason: boundedTransactionDeferredReason(err)}
	}
	return nil
}

// ReconcileDeferred reports whether the applied-transaction reconciliation is
// still waiting for its verification dependency.
func (e *TransactionEngine) ReconcileDeferred() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reconcileDeferred != ""
}

// deferReconcileLocked records why the applied records could not be verified yet.
// The idle status keeps its last verified values and is not degraded: a deferred
// comparison is not a finding. The caller holds e.mu.
func (e *TransactionEngine) deferReconcileLocked(deferred *VerificationDeferredError) error {
	if deferred == nil {
		return nil
	}
	e.reconcileDeferred = deferred.Error()
	return deferred
}

// ReconcileApplied is the startup comparison of every applied transaction. A
// transport outage is returned as VerificationDeferredError (retried by the
// caller); every other error is a terminal local inconsistency, so the deferred
// marker is cleared: the retry loop must not spin on a defect that cannot resolve
// by waiting for the core.
func (e *TransactionEngine) ReconcileApplied() (err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		if err != nil {
			if _, deferred := AsVerificationDeferred(err); !deferred {
				e.reconcileDeferred = ""
			}
		}
	}()
	if err := e.readyLocked(); err != nil {
		// The store itself needs operator recovery; no comparison can run and a
		// deferred retry would only repeat the same event. The recovery-required
		// status carries the fail-closed contract from here on.
		e.reconcileDeferred = ""
		return err
	}
	probed := false
	for index := range e.records {
		record := e.records[index]
		if record.Status != "applied" {
			continue
		}
		// The comparison needs the live dependency. Probing it before the first
		// record keeps a transport outage from being interpreted as drift; the
		// records stay untouched and the retry loop re-runs the whole pass once the
		// dependency answers.
		if !probed {
			if deferred := e.verificationDeferredLocked(); deferred != nil {
				return e.deferReconcileLocked(deferred)
			}
			e.reconcileDeferred = ""
			probed = true
		}
		applier, exists := e.appliers[record.Type]
		if !exists {
			return errors.New("active transaction applier is unavailable")
		}
		if err := applier.Verify(record.Plan, record.After); err == nil {
			continue
		}
		// The channel can drop between the probe and the comparison. That is an
		// unknown state, not a drift: never reclassify a record on a transport error.
		if deferred := e.verificationDeferredLocked(); deferred != nil {
			return e.deferReconcileLocked(deferred)
		}
		if err := e.commitEvidenceLocked(
			record, transactionReconcileIntentEvent, "high",
		); err != nil {
			return err
		}
		record.Status = "applying"
		record.FailureStage = "startup_reconcile"
		e.records[index] = record
		if err := e.persistLocked(); err != nil {
			e.integrity = err
			return err
		}
		after, err := applier.Apply(record.Plan, record.Before)
		if err == nil {
			err = applier.Verify(record.Plan, after)
		}
		if err != nil {
			record.Status = "recovery_required"
			record.FailureStage = "startup_reconcile"
			record.After = append([]byte(nil), after...)
			e.records[index] = record
			if persistErr := e.persistLocked(); persistErr != nil {
				e.integrity = persistErr
				err = errors.Join(err, persistErr)
			}
			return err
		}
		record.Status = "applied"
		record.FailureStage = ""
		record.After = append([]byte(nil), after...)
		e.records[index] = record
		if err := e.persistLocked(); err != nil {
			e.integrity = err
			return err
		}
	}
	// Every applied record was compared (or there was none): the startup
	// verification is complete for this process.
	e.reconcileDeferred = ""
	return nil
}

// VerifyApplied compares every applied transaction against the live dependency
// at runtime and reclassifies a genuine drift as recovery_required.
func (e *TransactionEngine) VerifyApplied() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.readyLocked(); err != nil {
		// Recovery is required; a deferred startup comparison cannot add anything
		// and must not keep the retry loop alive.
		e.reconcileDeferred = ""
		return err
	}
	probed := false
	for index := range e.records {
		record := e.records[index]
		if record.Status != "applied" {
			continue
		}
		// Same dependency contract as the startup reconciliation: a core that does
		// not answer is a deferred comparison, never runtime drift.
		if !probed {
			if deferred := e.verificationDeferredLocked(); deferred != nil {
				return deferred
			}
			probed = true
		}
		applier, exists := e.appliers[record.Type]
		if !exists {
			return errors.New("active transaction applier is unavailable")
		}
		if err := applier.Verify(record.Plan, record.After); err != nil {
			if deferred := e.verificationDeferredLocked(); deferred != nil {
				return deferred
			}
			record.Status = "recovery_required"
			record.FailureStage = "runtime_drift"
			e.records[index] = record
			evidenceErr := e.commitEvidenceLocked(
				record, transactionDriftEvent, "critical",
			)
			persistErr := e.persistLocked()
			if persistErr != nil {
				e.integrity = persistErr
			}
			return errors.Join(err, evidenceErr, persistErr)
		}
	}
	return nil
}
