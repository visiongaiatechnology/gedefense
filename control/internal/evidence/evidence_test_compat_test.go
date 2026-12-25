// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package evidence

// Test-only compatibility layer for the pure evidence regression tests moved
// from the Wave-0 root package.
//
// The historical test names (EvidenceLedger, EvidenceRecord, ...) are aliases of
// the extracted types, so the moved assertions stay byte-for-byte the same. The
// ledger constructor used by those tests injects an in-process ML-DSA-87 signer
// bound to the key path: this is test scaffolding only and never part of the
// production build. Production construction goes through
// NewEvidenceLedger/newEvidenceLedgerWithTailLimit in the composition root,
// which injects the real runtime PQC key facade.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

type (
	EvidenceLedger         = Ledger
	EvidenceRecord         = Record
	EvidenceStatus         = Status
	EvidenceCheckpointView = CheckpointView
	EvidenceRotationResult = RotationResult
	EvidenceFabricSettings = FabricSettings
	incidentRecoveryFile   = RecoveryFile
	archiveRetentionPolicy = ArchiveRetentionPolicy
)

// evidenceTestPQCSigner is a real ML-DSA-87 signer over an in-memory key pair.
// It is deliberately test-only: no production path can construct or use it.
type evidenceTestPQCSigner struct {
	private *pqc.PrivateKey
	public  []byte
}

func (s *evidenceTestPQCSigner) PublicKeyBytes() []byte {
	return append([]byte(nil), s.public...)
}

func (s *evidenceTestPQCSigner) Sign(digest []byte) ([]byte, error) {
	return pqc.Sign(s.private, pqc.DomainEvidenceLedger, digest)
}

var (
	evidenceTestSignerMu sync.Mutex
	evidenceTestSigners  = map[string]*evidenceTestPQCSigner{}
)

// evidenceTestSignerFactory returns the same key pair for the same keyPath, so
// reloading a ledger within one test verifies the chain written before.
func evidenceTestSignerFactory(keyPath string, _ *secguard.StorageCipher) (PQCSigner, error) {
	evidenceTestSignerMu.Lock()
	defer evidenceTestSignerMu.Unlock()
	if signer := evidenceTestSigners[keyPath]; signer != nil {
		return signer, nil
	}
	privateKey, publicKey, err := pqc.GenerateKey()
	if err != nil {
		return nil, err
	}
	signer := &evidenceTestPQCSigner{private: privateKey, public: publicKey.Encode()}
	evidenceTestSigners[keyPath] = signer
	return signer, nil
}

// NewEvidenceLedger is the historical constructor name used by the moved tests.
func NewEvidenceLedger(path, keyPath, storageKeyPath, nodeName string, maxBytes int64) (*Ledger, error) {
	return newEvidenceLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName, maxBytes, evidenceRecentLimit)
}

// newEvidenceLedgerWithTailLimit is the historical bounded-startup constructor.
func newEvidenceLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName string, maxBytes int64, tailLimit int) (*Ledger, error) {
	return NewLedger(path, keyPath, storageKeyPath, nodeName, maxBytes, Options{
		TailLimit:    tailLimit,
		NewPQCSigner: evidenceTestSignerFactory,
	})
}

func witnessMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readGzipTestFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// sealEvidenceHeadForTest writes an authenticated checkpoint of an arbitrary
// (legacy) shape directly, the way the trusted writer would.
func sealEvidenceHeadForTest(t *testing.T, ledger *Ledger, checkpoint evidenceCheckpoint) {
	t.Helper()
	raw, err := json.Marshal(checkpoint)
	witnessMust(t, err)
	sealed, err := ledger.crypto.Encrypt(ledger.headPath, "evidence-head", checkpoint.Sequence, raw)
	witnessMust(t, err)
	if err := os.WriteFile(ledger.headPath, append(sealed, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
