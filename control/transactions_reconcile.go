// STATUS: DIAMANT VGT SUPREME
package main

// AP 4: applied-transaction reconciliation and runtime drift verification.
//
// Wave 2B moved the engine-side comparison (verification gate, deferred
// transport contract, ReconcileApplied/VerifyApplied) to Layer-2b
// control/internal/policy/transactions_reconcile.go. What remains here is the
// composition glue that needs State/Event and the privileged CoreClient:
// startup reconciliation, the production PING verification gate and the
// periodic verification loop.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// transactionVerificationDeferredError remains the historical package-main name
// for the extracted deferred-verification error (transport fact, never drift).
type transactionVerificationDeferredError = policy.VerificationDeferredError

// transactionVerificationDeferred reports whether err is a deferred verification
// (dependency unavailable) rather than a genuine inconsistency.
func transactionVerificationDeferred(err error) (*transactionVerificationDeferredError, bool) {
	return policy.AsVerificationDeferred(err)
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

// runTransactionVerification runs the startup reconciliation retry loop and the
// periodic runtime drift verification until ctx is cancelled.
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
