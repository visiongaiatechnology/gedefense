// STATUS: DIAMANT VGT SUPREME
package main

// AP 4: applied-transaction reconciliation and runtime drift verification.
//
// Comparing an applied transaction with the live host needs the same privileged-core
// IPC channel the applier used to apply it. A clean stack restart starts the control
// plane and the core independently, so the comparison must (a) run only after the core
// answered its probe and the persistent-profile view is aligned, and (b) never
// interpret a transport outage as state drift. This file owns that contract, the
// deferred retry loop and the bounded operator events; the encrypted store and the
// preview/apply/reverse lifecycle stay in transactions.go.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// transactionVerificationDeferredError marks an applied-transaction check that
// could not run because the privileged core IPC channel is unavailable. It is a
// transport fact, never evidence of drift: no record is reclassified and no
// recovery is demanded.
type transactionVerificationDeferredError struct {
	Reason string
}

func (e *transactionVerificationDeferredError) Error() string {
	return "transaction verification deferred: " + e.Reason
}

// transactionVerificationDeferred reports whether err is a deferred verification
// (dependency unavailable) rather than a genuine inconsistency.
func transactionVerificationDeferred(err error) (*transactionVerificationDeferredError, bool) {
	if err == nil {
		return nil, false
	}
	var deferred *transactionVerificationDeferredError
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
func (e *TransactionEngine) verificationDeferredLocked() *transactionVerificationDeferredError {
	if e.verificationGate == nil {
		return nil
	}
	if err := e.verificationGate(); err != nil {
		return &transactionVerificationDeferredError{Reason: boundedTransactionDeferredReason(err)}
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
func (e *TransactionEngine) deferReconcileLocked(deferred *transactionVerificationDeferredError) error {
	if deferred == nil {
		return nil
	}
	e.reconcileDeferred = deferred.Error()
	return deferred
}

// reconcileStartupTransactions runs the applied-transaction reconciliation for
// the startup phase and records the one bounded operator event the outcome
// requires. It must be called after the privileged core IPC channel answered its
// probe and after the appliers' persistent-profile views are aligned; the
// composition in main_wire.go owns that ordering contract.
func reconcileStartupTransactions(state *State, engine *TransactionEngine) {
	if state == nil || engine == nil {
		return
	}
	reconcileErr := engine.ReconcileApplied()
	if deferred, ok := transactionVerificationDeferred(reconcileErr); ok {
		log.Printf("startup transaction reconcile deferred: %s", deferred.Reason)
		state.AddEvent(Event{
			Severity: "warning", Kind: "transaction.reconcile_deferred", Source: "transaction-engine",
			Message: "Applied security transactions cannot be verified yet: the privileged core IPC channel is not answering. No transaction was reclassified and no recovery is required; the reconciliation is retried automatically as soon as the core answers",
		})
		return
	}
	if reconcileErr == nil && engine.Status(1).Healthy {
		return
	}
	if reconcileErr != nil {
		log.Printf("startup transaction reconcile failed: %v", reconcileErr)
	}
	state.AddEvent(Event{
		Severity: "critical", Kind: "transaction.recovery_required", Source: "transaction-engine",
		Message: "Security transactions are fail-closed pending integrity recovery",
	})
}

// coreTransactionVerificationGate is the production probe: the privileged core
// answers PING only when its IPC channel is actually serving.
func coreTransactionVerificationGate(core *CoreClient) func() error {
	return func() error {
		if core == nil {
			return errors.New("privileged core client is unavailable")
		}
		if _, err := core.Ping(); err != nil {
			return fmt.Errorf("privileged core IPC is unavailable: %w", err)
		}
		return nil
	}
}

// ReconcileApplied is the startup comparison of every applied transaction. A
// transport outage is returned as transactionVerificationDeferredError (retried by
// the caller); every other error is a terminal local inconsistency, so the deferred
// marker is cleared: the retry loop must not spin on a defect that cannot resolve
// by waiting for the core.
func (e *TransactionEngine) ReconcileApplied() (err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		if err != nil {
			if _, deferred := transactionVerificationDeferred(err); !deferred {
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

func runTransactionVerification(
	ctx context.Context,
	state *State,
	engine *TransactionEngine,
	interval time.Duration,
) {
	if interval < 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// While a startup reconciliation is deferred, retry it on a short cadence: the
	// privileged core may come up seconds after the control plane. The ticker is
	// inert once the first comparison has run.
	reconcileTicker := time.NewTicker(5 * time.Second)
	defer reconcileTicker.Stop()
	reported := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-reconcileTicker.C:
			if !engine.ReconcileDeferred() {
				continue
			}
			if err := engine.ReconcileApplied(); err != nil {
				if _, deferred := transactionVerificationDeferred(err); deferred {
					continue
				}
				state.AddEvent(Event{
					Severity: "critical", Kind: "transaction.recovery_required", Source: "transaction-engine",
					Message: "Security transactions are fail-closed pending integrity recovery",
				})
				continue
			}
			state.AddEvent(Event{
				Severity: "info", Kind: "transaction.reconcile_completed", Source: "transaction-engine",
				Message: "Applied security transactions were verified against the privileged core after the startup deferral",
			})
		case <-ticker.C:
			// A deferred startup comparison is retried by the reconcile ticker; the
			// periodic drift check waits for that comparison to complete first.
			if engine.ReconcileDeferred() {
				continue
			}
			err := engine.VerifyApplied()
			if err != nil {
				if _, deferred := transactionVerificationDeferred(err); deferred {
					// The core transport is down: state is unknown, not drifted. No
					// drift event, and the next tick re-checks.
					continue
				}
				if !reported {
					reported = true
					state.AddEvent(Event{
						Severity: "critical", Kind: "transaction.runtime_drift",
						Source:  "transaction-engine",
						Message: "Applied security transaction drifted; new mutations are blocked",
					})
				}
			} else {
				reported = false
			}
		}
	}
}
