// STATUS: DIAMANT VGT SUPREME
package main

// Wave 2B: the durable security transaction engine (encrypted store,
// preview/apply/reverse lifecycle, recovery semantics) moved to Layer-2b
// control/internal/policy (transactions.go, transactions_reconcile.go).
//
// This package-main facade keeps the historical type and constructor names and
// owns only the root seams:
//
//   - the deliberate-action confirmation guards (an intent guard derived from
//     the transaction identifier, compared in constant time) passed into the
//     extracted engine at the exact historical check point;
//   - the concrete quarantine applier accessor and the recordsByType bridge used
//     by root-side projections (quarantine.go QuarantineStatus);
//   - the State/Event/CoreClient reconciliation glue in
//     transactions_reconcile.go.

import (
	"crypto/subtle"
	"errors"
	"sort"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// Transaction types stay available under their historical package-main names.
type (
	TransactionApplier     = policy.TransactionApplier
	TransactionExclusivity = policy.TransactionExclusivity
	SecurityTransaction    = policy.SecurityTransaction
	TransactionView        = policy.TransactionView
	TransactionStatus      = policy.TransactionStatus
	RecoveryRequiredError  = policy.RecoveryRequiredError
	TransactionGuard       = policy.TransactionGuard
)

// TransactionEngine is the root handle around the extracted transaction engine.
// All engine methods (Preview, Status, ReconcileApplied, VerifyApplied,
// ReconcileDeferred, SetVerificationGate) are promoted from *policy.TransactionEngine.
type TransactionEngine struct {
	*policy.TransactionEngine
}

// NewTransactionEngine constructs the encrypted transaction engine with the
// injected storage cipher, mandatory evidence sink and appliers.
func NewTransactionEngine(
	path string,
	storage *StorageCipher,
	evidence func(EvidenceRecord) error,
	appliers ...TransactionApplier,
) (*TransactionEngine, error) {
	engine, err := policy.NewTransactionEngine(path, storage, evidence, appliers...)
	if err != nil {
		return nil, err
	}
	return &TransactionEngine{TransactionEngine: engine}, nil
}

// Apply executes one previewed transaction. The confirmation is a deliberate-
// action guard: the operator retypes a phrase derived from the transaction
// identifier so an accidental apply is impossible. It is deliberately NOT a
// capability - it is derivable from the identifier, so it proves intent, not
// authority. Authority comes from the bearer token that the handler already
// verified. The comparison is constant time so that nobody later mistakes this
// check for a secret comparison and weakens it, and so that turning the phrase
// into a real token would not silently introduce a timing oracle.
func (e *TransactionEngine) Apply(id, confirmation string) (TransactionView, error) {
	if e == nil || e.TransactionEngine == nil {
		return TransactionView{}, errors.New("transaction engine unavailable")
	}
	return e.TransactionEngine.ApplyWithGuard(id, func(record SecurityTransaction) error {
		// The deliberate-action guard runs after the state/expiry checks and
		// before any evidence commitment or mutation.
		expectedConfirmation := "APPLY " + record.ID
		if subtle.ConstantTimeCompare([]byte(confirmation), []byte(expectedConfirmation)) != 1 {
			return errors.New("transaction confirmation rejected")
		}
		return nil
	})
}

// Reverse reverses one applied or recovery-required transaction. Same
// deliberate-action guard as Apply: intent, not authority.
func (e *TransactionEngine) Reverse(id, confirmation string) (TransactionView, error) {
	if e == nil || e.TransactionEngine == nil {
		return TransactionView{}, errors.New("transaction engine unavailable")
	}
	return e.TransactionEngine.ReverseWithGuard(id, func(record SecurityTransaction) error {
		expectedConfirmation := "REVERSE " + record.ID
		if subtle.ConstantTimeCompare([]byte(confirmation), []byte(expectedConfirmation)) != 1 {
			return errors.New("transaction confirmation rejected")
		}
		return nil
	})
}

// recordsByType bridges the root quarantine projection (QuarantineStatus) to
// the engine's exported read-only record snapshot.
func (e *TransactionEngine) recordsByType(kind string) []SecurityTransaction {
	if e == nil || e.TransactionEngine == nil {
		return nil
	}
	return e.TransactionEngine.RecordsByType(kind)
}

// QuarantineApplier returns the registered quarantine applier so the Fabric
// module can publish its path policy. The applier stored in the registry is the
// same instance that enforces the rule, so there is no second policy target.
func (e *TransactionEngine) QuarantineApplier() *QuarantineTransactionApplier {
	if e == nil || e.TransactionEngine == nil {
		return nil
	}
	applier, ok := e.TransactionEngine.Applier(quarantineTransactionType).(*QuarantineTransactionApplier)
	if !ok {
		return nil
	}
	return applier
}

// validTransactionID keeps the historical package-main helper used by the
// transaction HTTP handlers; the canonical predicate lives in internal/policy.
func validTransactionID(id string) bool {
	return policy.ValidTransactionID(id)
}

// sortedJSONMapKeys is the deterministic key ordering helper used by the
// sysctl hardening applier (it historically lived in transactions.go).
func sortedJSONMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
