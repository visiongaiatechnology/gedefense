// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package main

// Test fixtures shared by the remaining root integration tests (witness tests
// use the real evidence ledger through the production root adapter). The pure
// ledger regression tests moved to internal/evidence together with their
// fixtures; these three helpers keep the root-facing fixtures identical.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func evidenceFixture(t *testing.T) (*EvidenceLedger, string) {
	t.Helper()
	dir := t.TempDir()
	storageKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(storageKey, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "evidence.jsonl")
	ledger, err := NewEvidenceLedger(path, filepath.Join(dir, "evidence.ed25519"), storageKey, "test-node", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	return ledger, path
}

func appendEvidenceRecords(t *testing.T, ledger *EvidenceLedger, count int) {
	t.Helper()
	const batchSize = 512
	for offset := 0; offset < count; offset += batchSize {
		end := offset + batchSize
		if end > count {
			end = count
		}
		batch := make([]EvidenceRecord, 0, end-offset)
		for i := offset; i < end; i++ {
			batch = append(batch, EvidenceRecord{
				Time:     time.Date(2026, 10, 9, 12, 0, 0, i, time.UTC),
				Severity: "high", Kind: "test.verification", Source: "test",
				Message: "verification fixture record",
			})
		}
		if _, err := ledger.AppendBatch(batch); err != nil {
			t.Fatalf("append batch %d..%d of %d: %v", offset+1, end, count, err)
		}
	}
}

func reloadEvidence(t *testing.T, path string, maxBytes int64) (*EvidenceLedger, error) {
	t.Helper()
	dir := filepath.Dir(path)
	return NewEvidenceLedger(path, filepath.Join(dir, "evidence.ed25519"), filepath.Join(dir, "storage.key"), "test-node", maxBytes)
}

// newTestLedger builds a ledger in dir with its own signing key. It remains a
// root fixture for the compliance, kinetic-cache and sbc-fusion integration
// tests; the pure budget tests moved to internal/evidence with their own copy.
func newTestLedger(t *testing.T, dir string, maxBytes int64) *EvidenceLedger {
	t.Helper()
	// The ledger generates and persists the signing key when the file is absent. A key
	// file that exists but is empty is rejected, so it must not be pre-created here.
	keyPath := filepath.Join(dir, "evidence.ed25519")
	ledger, err := NewEvidenceLedger(filepath.Join(dir, "evidence.jsonl"), keyPath, "", "test-node", maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}
