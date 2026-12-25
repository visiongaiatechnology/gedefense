// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-2 (S4c) test-only compatibility facade for control/internal/witness.
//
// The unchanged root tests (security_fuzz_test.go, witness_priority_test.go,
// witness_settings_test.go) call historical package-main spellings and the
// priority pusher tests use the old witnessTransport type. This file restores
// those names as test-only aliases/wrappers; it is excluded from the dependency
// matrix, so no production SCC type is added. The compile-time port assertions
// (root *State / *EvidenceLedger / *LockdownEngine satisfy the Layer-3 ports)
// live here for the same reason.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/witness"
)

// Test-only type and constant aliases for the unchanged root tests.
type (
	WitnessEngine         = witness.WitnessEngine
	WitnessCheckpoint     = witness.WitnessCheckpoint
	WitnessReceipt        = witness.WitnessReceipt
	witnessExportDocument = witness.ExportDocument
	witnessTransport      = witness.Transport
)

const (
	WitnessCheckpointSchema     = witness.WitnessCheckpointSchema
	witnessCheckpointMaxBytes   = witness.CheckpointMaxBytes
	witnessReceiptMaxBytes      = witness.ReceiptMaxBytes
	witnessCheckpointMaxCounter = witness.CheckpointMaxCounter
	witnessCheckpointIDBytes    = witness.CheckpointIDBytes
)

// Test-only wrappers for the historical package-main checkpoint functions used
// by security_fuzz_test.go and witness_priority_test.go.
func DecodeWitnessCheckpoint(data []byte) (WitnessCheckpoint, error) {
	return witness.DecodeWitnessCheckpoint(data)
}

func ValidateWitnessCheckpoint(checkpoint WitnessCheckpoint) error {
	return witness.ValidateWitnessCheckpoint(checkpoint)
}

func EncodeWitnessCheckpoint(checkpoint WitnessCheckpoint) ([]byte, error) {
	return witness.EncodeWitnessCheckpoint(checkpoint)
}

func VerifyWitnessCheckpoint(checkpoint WitnessCheckpoint, publicKey ed25519.PublicKey) error {
	return witness.VerifyWitnessCheckpoint(checkpoint, publicKey)
}

func DecodeWitnessReceipt(data []byte) (WitnessReceipt, error) {
	return witness.DecodeWitnessReceipt(data)
}

func ValidateWitnessReceipt(receipt WitnessReceipt) error {
	return witness.ValidateWitnessReceipt(receipt)
}

// BootPostureDigest is the historical root spelling of the digest: it maps the
// broad root BootTrustReport through the production adapter and delegates to
// Layer 3. The parity test below proves the mapping loses only prose.
func BootPostureDigest(report BootTrustReport) string {
	return witness.BootPostureDigest(witnessBootTrustReport(report))
}

// Compile-time port satisfaction for the root implementations. Deliberately
// test-only: a production assertion file would enter the largest root SCC.
var (
	_ state.EventSink                = (*State)(nil)
	_ state.IncidentSink             = (*State)(nil)
	_ state.EvidenceRecorder         = (*State)(nil)
	_ state.SensorStateSource        = (*State)(nil)
	_ state.CheckpointSource         = (*EvidenceLedger)(nil)
	_ witness.StatePort              = (*State)(nil)
	_ witness.WitnessLockdownTrigger = (*LockdownEngine)(nil)
	_ witness.Transport              = (*witness.HTTPClient)(nil)
	_ witness.Transport              = (*fakeWitnessTransport)(nil)
)

// fakeWitnessTransport is the no-network push side used by the root HTTP tests.
// It produces syntactically valid receipts; the engine's fake path does not
// verify a signature it cannot hold, which is exactly the seam the test wants.
type fakeWitnessTransport struct {
	mu           sync.Mutex
	challenges   int
	pushes       int
	sequence     uint64
	challengeErr error
	pushErr      error
	checkpoints  []WitnessCheckpoint
}

func (f *fakeWitnessTransport) Challenge(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.challenges++
	if f.challengeErr != nil {
		return "", f.challengeErr
	}
	return fmt.Sprintf("%032x", f.challenges), nil
}

func (f *fakeWitnessTransport) Push(_ context.Context, checkpoint WitnessCheckpoint) (WitnessReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes++
	f.checkpoints = append(f.checkpoints, checkpoint)
	if f.pushErr != nil {
		return WitnessReceipt{}, f.pushErr
	}
	f.sequence++
	return WitnessReceipt{
		WitnessID: "witness-1", WitnessSeq: f.sequence, CheckpointID: checkpoint.CheckpointID,
		AcceptedAt: "2026-11-15T12:00:00Z", Signature: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, nil
}

func (f *fakeWitnessTransport) LastWitnessSeq() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sequence
}

func (f *fakeWitnessTransport) ChallengePending() bool { return false }

func (f *fakeWitnessTransport) snapshot() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.challenges, f.pushes
}

func witnessStateHasEvent(state *State, kind string) bool {
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

func repeatHex(value string, count int) string {
	out := ""
	for i := 0; i < count; i++ {
		out += value
	}
	return out
}

func witnessTestStorageCipher(t *testing.T) *StorageCipher {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cipher, err := secguard.NewStorageCipher(keyPath, "test-node")
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func witnessKeyFile(t *testing.T, publicKey ed25519.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "witness.pub")
	if err := os.WriteFile(path, publicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func witnessReceiptFor(t *testing.T, privateKey ed25519.PrivateKey, checkpointID string, sequence uint64) WitnessReceipt {
	t.Helper()
	receipt := WitnessReceipt{
		WitnessID: "witness-1", WitnessSeq: sequence, CheckpointID: checkpointID,
		AcceptedAt: "2026-11-15T12:00:00Z",
	}
	payload, err := witness.ReceiptCanonicalPayload(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, witness.ReceiptDigest(payload)))
	return receipt
}

// TestWitnessBootPostureParity: the broad root report and the narrow witness
// view produce the identical canonical digest; Summary/Source/Evidence prose is
// ignored, item order is canonical and an item state/digest change is not.
func TestWitnessBootPostureParity(t *testing.T) {
	t.Parallel()
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	broad := BootTrustReport{
		Status: "OBSERVE",
		Items: []BootTrustEvidence{
			{
				ID: "secure-boot", State: "verified", Digest: digestA,
				Summary: "kernel cmdline root=/dev/mapper/vgt-root", Source: "/sys/firmware/efi/efivars/SecureBoot-8be4df61", Evidence: "token=SUPERSECRET",
			},
			{
				ID: "tpm", State: "observe", Digest: digestB,
				Summary: "different prose", Source: "/elsewhere", Evidence: "other secret",
			},
		},
	}
	narrow := witnessBootTrustReport(broad)
	if narrow.Status != broad.Status || len(narrow.Items) != len(broad.Items) {
		t.Fatalf("mapping dropped status or items: %+v", narrow)
	}
	for i, item := range narrow.Items {
		wide := broad.Items[i]
		if item.ID != wide.ID || item.State != wide.State || item.Digest != wide.Digest {
			t.Fatalf("mapping changed item %d: %+v != %+v", i, item, wide)
		}
	}
	// Independent canonical vector: sorted [{id,state,digest}] JSON, SHA-256 hex.
	canonical := `[{"id":"secure-boot","state":"verified","digest":"` + digestA + `"},{"id":"tpm","state":"observe","digest":"` + digestB + `"}]`
	sum := sha256.Sum256([]byte(canonical))
	want := hex.EncodeToString(sum[:])
	if got := BootPostureDigest(broad); got != want {
		t.Fatalf("root BootPostureDigest vector = %q, want %q", got, want)
	}
	if got := witness.BootPostureDigest(narrow); got != want {
		t.Fatalf("witness.BootPostureDigest(narrow) = %q, want %q", got, want)
	}
	// Prose-only changes must not change either digest.
	prose := broad
	prose.Items = append([]BootTrustEvidence(nil), broad.Items...)
	prose.Items[0].Summary = "different prose"
	prose.Items[0].Source = "/elsewhere"
	prose.Items[0].Evidence = "other secret"
	if got := BootPostureDigest(prose); got != want {
		t.Fatalf("boot posture digest depends on Summary/Source/Evidence prose: %q", got)
	}
	if got := witness.BootPostureDigest(witnessBootTrustReport(prose)); got != want {
		t.Fatalf("narrow parity digest depends on prose: %q", got)
	}
	// Item order is canonicalised by the digest.
	reversed := BootTrustReport{Status: broad.Status, Items: []BootTrustEvidence{broad.Items[1], broad.Items[0]}}
	if got := BootPostureDigest(reversed); got != want {
		t.Fatalf("boot posture digest depends on item order: %q", got)
	}
	// A changed item state (or digest) must change both sides identically.
	changed := broad
	changed.Items = append([]BootTrustEvidence(nil), broad.Items...)
	changed.Items[0].State = "failed"
	gotRoot := BootPostureDigest(changed)
	gotWitness := witness.BootPostureDigest(witnessBootTrustReport(changed))
	if gotRoot == want || gotWitness != gotRoot {
		t.Fatalf("state change parity failed: root=%q witness=%q want!=%q", gotRoot, gotWitness, want)
	}
	changed.Items[0].State = broad.Items[0].State
	changed.Items[0].Digest = strings.Repeat("c", 64)
	if got := witness.BootPostureDigest(witnessBootTrustReport(changed)); got == want || got != BootPostureDigest(changed) {
		t.Fatalf("digest change parity failed: %q", got)
	}
	// Empty report: the adapter produces the empty narrow view and the pinned
	// sha256("[]") vector.
	if got, narrowEmpty := BootPostureDigest(BootTrustReport{}), witnessBootTrustReport(BootTrustReport{}); got != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" || len(narrowEmpty.Items) != 0 {
		t.Fatalf("empty report parity failed: %q %+v", got, narrowEmpty)
	}
}

// TestWitnessSBCFamilyEvidenceConstant: the root SBC family value stays in
// gief_types.go (priority remains root); Layer 3 mirrors it for contract parity.
func TestWitnessSBCFamilyEvidenceConstant(t *testing.T) {
	t.Parallel()
	if SBCFamilyEvidence != "SBC-EVID-08" || witness.SBCFamilyEvidence != SBCFamilyEvidence {
		t.Fatalf("SBCFamilyEvidence drifted: root=%q witness=%q", SBCFamilyEvidence, witness.SBCFamilyEvidence)
	}
}
