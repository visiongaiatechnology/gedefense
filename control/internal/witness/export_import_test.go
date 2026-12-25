// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: Mode B export/import (docs/POINT4-WITNESS.md §5).
//
// Welle 3D-2 (S4c): the three export/import unit tests moved here from
// control/witness_api_test.go (the five HTTP handler tests stay root). The
// export must be deterministic, bounded and offline verifiable; the import must
// accept only signed receipts bound to a local export and must refuse anything
// that regresses the acknowledged epoch/sequence.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func witnessKeyFile(t *testing.T, publicKey ed25519.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "witness.pub")
	if err := os.WriteFile(path, publicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signWitnessTestReceipt(t *testing.T, privateKey ed25519.PrivateKey, receipt WitnessReceipt) WitnessReceipt {
	t.Helper()
	payload, err := witnessReceiptCanonicalPayload(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, witnessReceiptDigest(payload)))
	return receipt
}

func witnessReceiptFor(t *testing.T, privateKey ed25519.PrivateKey, checkpointID string, sequence uint64) WitnessReceipt {
	t.Helper()
	return signWitnessTestReceipt(t, privateKey, WitnessReceipt{
		WitnessID: "witness-1", WitnessSeq: sequence, CheckpointID: checkpointID,
		AcceptedAt: "2026-11-15T12:00:00Z",
	})
}

func TestWitnessExportIsDeterministicBoundedAndOfflineVerifiable(t *testing.T) {
	ledger := newFakeCheckpointSource(t)
	ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.one", Source: "test", Message: "first"})
	ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.two", Source: "test", Message: "second"})
	checkpoint := witnessFixtureCheckpoint(t, ledger, nil)
	document, err := BuildWitnessExport(checkpoint)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.HasPrefix(document.Compact, witnessExportCompactPrefix) || len(document.Compact) > witnessExportMaxCompactBytes {
		t.Fatalf("compact export is not bounded: %d bytes", len(document.Compact))
	}
	encoded, err := EncodeWitnessExportJSON(document)
	if err != nil {
		t.Fatal(err)
	}
	second, err := BuildWitnessExport(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, _ := EncodeWitnessExportJSON(second)
	if string(encoded) != string(secondJSON) || document.Compact != second.Compact {
		t.Fatal("the export is not deterministic")
	}
	// Offline verification: decode the compact form and verify against the known
	// ledger public key. A different key must be refused.
	decoded, err := DecodeWitnessExportCompact(document.Compact)
	if err != nil {
		t.Fatalf("compact decode: %v", err)
	}
	verified, err := VerifyWitnessExport(decoded, ledger.PublicKey())
	if err != nil {
		t.Fatalf("offline verify: %v", err)
	}
	if verified.CheckpointID != checkpoint.CheckpointID || verified.LedgerEpoch != checkpoint.LedgerEpoch || verified.Sequence != checkpoint.Sequence {
		t.Fatalf("the offline export does not name the checkpoint: %+v", verified)
	}
	foreignPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyWitnessExport(decoded, foreignPublic); err == nil {
		t.Fatal("an export verified against a foreign public key")
	}
	// (epoch, sequence) monotonicity is part of the offline contract: the same
	// document is current at (0,2), stale at (0,3) and regressive at epoch 1.
	if _, err := VerifyWitnessExportMonotonic(decoded, ledger.PublicKey(), 0, 2); err != nil {
		t.Fatalf("a current export was refused as stale: %v", err)
	}
	if _, err := VerifyWitnessExportMonotonic(decoded, ledger.PublicKey(), 0, 3); err == nil {
		t.Fatal("an older sequence inside the same epoch was accepted as current")
	}
	if _, err := VerifyWitnessExportMonotonic(decoded, ledger.PublicKey(), 1, 0); err == nil {
		t.Fatal("an export from a lower ledger epoch was accepted")
	}
	tampered := decoded
	tampered.Checkpoint.Sequence++
	if _, err := VerifyWitnessExport(tampered, ledger.PublicKey()); err == nil {
		t.Fatal("a tampered export verified")
	}
	// The witnesses' receipt key is independent of the ledger key; this fixture
	// only needs a syntactically valid signed receipt for the import contract.
}

type witnessImportFixture struct {
	engine     *WitnessEngine
	ledger     *fakeCheckpointSource
	state      *fakeWitnessState
	privateKey ed25519.PrivateKey
}

func newWitnessImportFixture(t *testing.T) *witnessImportFixture {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := witnessKeyFile(t, publicKey)
	fixture := newWitnessEngineFixture(t, func(witness *WitnessFabricSettings) {
		witness.Enabled = true
		witness.Mode = witnessModeExport
		witness.PinnedServerKeyFile = pinPath
	}, nil, nil)
	return &witnessImportFixture{engine: fixture.engine, ledger: fixture.ledger, state: fixture.state, privateKey: privateKey}
}

func (f *witnessImportFixture) export(t *testing.T) witnessExportDocument {
	t.Helper()
	document, err := f.engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	return document
}

func importReceiptJSON(t *testing.T, receipt WitnessReceipt) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"receipt": receipt})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestWitnessImportAcceptsSignedReceiptsAndRejectsReplay(t *testing.T) {
	fixture := newWitnessImportFixture(t)
	fixture.ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.one", Source: "test", Message: "first"})
	document := fixture.export(t)
	receipt := witnessReceiptFor(t, fixture.privateKey, document.Checkpoint.CheckpointID, 5)
	accepted, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, receipt))
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if accepted.WitnessSeq != 5 || accepted.CheckpointID != document.Checkpoint.CheckpointID {
		t.Fatalf("imported receipt = %+v", accepted)
	}
	status := fixture.engine.StatusView()
	if status.LastAck == nil || status.LastAck.WitnessSeq != 5 {
		t.Fatalf("the import did not update the acknowledgement baseline: %+v", status)
	}
	// Replay: the same witness sequence is refused and recorded.
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, receipt)); err == nil {
		t.Fatal("a replayed receipt was accepted")
	}
	if !witnessStateHasEvent(fixture.state, "witness.import_rejected") {
		t.Fatal("the rejected replay was not recorded")
	}
	// The next sequence is accepted.
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, witnessReceiptFor(t, fixture.privateKey, document.Checkpoint.CheckpointID, 6))); err != nil {
		t.Fatalf("higher sequence: %v", err)
	}
}

func TestWitnessImportRejectsWrongKeyForeignCheckpointAndRollback(t *testing.T) {
	fixture := newWitnessImportFixture(t)
	fixture.ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.one", Source: "test", Message: "first"})
	oldDocument := fixture.export(t)

	// Wrong signature key: a validly shaped receipt is not a trusted receipt.
	_, foreignKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, witnessReceiptFor(t, foreignKey, oldDocument.Checkpoint.CheckpointID, 5))); err == nil {
		t.Fatal("a receipt from a foreign key was accepted")
	}
	// Checkpoint id not bound to the local export.
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, witnessReceiptFor(t, fixture.privateKey, strings.Repeat("cd", 16), 5))); err == nil {
		t.Fatal("a receipt for a foreign checkpoint was accepted")
	}
	// A rotation to epoch 1 is legitimate: export and acknowledge it.
	if _, err := fixture.ledger.Rotate(context.Background(), "test rotation"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	currentDocument := fixture.export(t)
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, witnessReceiptFor(t, fixture.privateKey, currentDocument.Checkpoint.CheckpointID, 5))); err != nil {
		t.Fatalf("rotation receipt: %v", err)
	}
	// Importing a receipt bound to the older epoch now regresses the baseline and
	// must raise the rollback alarm instead of being accepted.
	fixture.engine.mu.Lock()
	old := oldDocument.Checkpoint
	fixture.engine.lastExport = &old
	fixture.engine.mu.Unlock()
	rollbackReceipt := witnessReceiptFor(t, fixture.privateKey, oldDocument.Checkpoint.CheckpointID, 6)
	if _, err := fixture.engine.ImportReceipt(context.Background(), importReceiptJSON(t, rollbackReceipt)); err == nil {
		t.Fatal("a receipt for an older ledger epoch was accepted")
	}
	status := fixture.engine.StatusView()
	if !status.Equivocation || status.EquivocationKind != "rollback" {
		t.Fatalf("the old-epoch import did not raise the rollback alarm: %+v", status)
	}
}
