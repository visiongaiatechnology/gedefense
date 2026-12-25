// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2b): runtime ML-DSA-87 key facade for the evidence ledger.
//
// The dual-verify record logic (V1 Ed25519 read-only window, V2 ML-DSA-87
// write/verify, downgrade rules) lives in control/internal/evidence/pqc.go. This
// root adapter keeps the production key handling where the shared runtime PQC
// signer lives (pqc_signer.go, also used by policy, forensics and permits) and
// injects it into the evidence ledger through the narrow evidence.PQCSigner
// interface. There is no Ed25519 write fallback: a missing or corrupt PQC key
// fails ledger construction.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// evidencePQCSignerAdapter exposes the shared runtime signer as the narrow
// evidence.PQCSigner capability. The unexported sign method returns the creation
// time as well, which the evidence ledger does not persist.
type evidencePQCSignerAdapter struct {
	inner *runtimePQCSigner
}

func (a evidencePQCSignerAdapter) PublicKeyBytes() []byte { return a.inner.PublicKeyBytes() }

func (a evidencePQCSignerAdapter) Sign(digest []byte) ([]byte, error) {
	signature, _, err := a.inner.sign(digest)
	return signature, err
}

// newEvidencePQCSigner loads/creates the ML-DSA-87 key pair next to the legacy
// Ed25519 evidence key (same directory, same StorageCipher protection).
func newEvidencePQCSigner(keyPath string, storage *StorageCipher) (*runtimePQCSigner, error) {
	return newRuntimePQCSigner(
		storage,
		keyPath+".mldsa87",
		keyPath+".pub.mldsa87",
		"evidence-pqc-signing-key",
		pqc.DomainEvidenceLedger,
	)
}

// newEvidenceLedgerPQCSigner is the evidence.Options.NewPQCSigner factory used
// by NewEvidenceLedger/newEvidenceLedgerWithTailLimit.
func newEvidenceLedgerPQCSigner(keyPath string, storage *secguard.StorageCipher) (evidence.PQCSigner, error) {
	signer, err := newEvidencePQCSigner(keyPath, storage)
	if err != nil {
		return nil, err
	}
	return evidencePQCSignerAdapter{inner: signer}, nil
}
