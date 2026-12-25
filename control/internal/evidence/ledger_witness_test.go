// STATUS: DIAMANT VGT SUPREME
package evidence

// Ledger/epoch/fingerprint tests that previously lived inside
// witness_checkpoint_test.go in the Wave-0 root package. They exercise
// unexported ledger fields and the interrupted-rotation core, so they moved with
// the ledger into internal/evidence (same test names and assertions).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestEvidenceLedgerEpochPersistsAcrossReloadAndRotation(t *testing.T) {
	t.Parallel()
	ledger, path := evidenceFixture(t)
	appendEvidenceRecords(t, ledger, 3)
	view, err := ledger.Checkpoint()
	witnessMust(t, err)
	if view.LedgerEpoch != 0 || view.Sequence != 3 || view.Records != 3 || view.HeadHash == "" {
		t.Fatalf("unexpected checkpoint view: %+v", view)
	}
	if status := ledger.Status(); status.LedgerEpoch != 0 || status.PublicKeyFingerprint != view.PublicKeyFingerprint {
		t.Fatalf("status does not carry the witness identity: %+v", status)
	}
	if _, err := ledger.Rotate(context.Background(), "witness epoch fixture"); err != nil {
		t.Fatalf("rotation failed: %v", err)
	}
	if status := ledger.Status(); status.LedgerEpoch != 1 || status.Records != 0 || status.HeadHash != "" {
		t.Fatalf("rotation did not advance the epoch: %+v", status)
	}
	reloaded, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if view, err = reloaded.Checkpoint(); err != nil || view.LedgerEpoch != 1 || view.Sequence != 0 {
		t.Fatalf("epoch after reload: %+v, %v", view, err)
	}
	appendEvidenceRecords(t, reloaded, 2)
	// A rotation interrupted by a crash must complete into the next epoch, not restart at 1.
	reloaded.mu.Lock()
	archiveID, manifestSHA, err := reloaded.sealLocked(context.Background(), "interrupted witness epoch")
	if err == nil {
		err = reloaded.writeRotationMarkerLocked(archiveID, manifestSHA)
	}
	reloaded.mu.Unlock()
	witnessMust(t, err)
	completed, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if err := completed.Healthy(); err != nil {
		t.Fatalf("interrupted rotation was not completed: %v", err)
	}
	if view, err = completed.Checkpoint(); err != nil || view.LedgerEpoch != 2 {
		t.Fatalf("completed rotation epoch: %+v, %v", view, err)
	}
	appendEvidenceRecords(t, completed, 1)
	if err := completed.Verify(); err != nil {
		t.Fatalf("the chain after the completed rotation does not verify: %v", err)
	}
	if view, err = completed.Checkpoint(); err != nil || view.LedgerEpoch != 2 || view.Sequence != 1 {
		t.Fatalf("checkpoint after the completed rotation: %+v, %v", view, err)
	}
}

func TestALegacyHeadWithoutLedgerEpochReadsAsEpochZero(t *testing.T) {
	t.Parallel()
	ledger, path := evidenceFixture(t)
	appendEvidenceRecords(t, ledger, 2)
	current, err := readEvidenceCheckpoint(path+".head", ledger.crypto)
	witnessMust(t, err)
	// Exactly the pre-POINT4 format: no ledger_epoch field at all.
	sealEvidenceHeadForTest(t, ledger, evidenceCheckpoint{Version: current.Version, Sequence: current.Sequence, HeadHash: current.HeadHash})
	reloaded, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if err := reloaded.Healthy(); err != nil {
		t.Fatalf("a legacy checkpoint was quarantined: %v", err)
	}
	if view, err := reloaded.Checkpoint(); err != nil || view.LedgerEpoch != 0 || view.Sequence != 2 {
		t.Fatalf("legacy epoch: %+v, %v", view, err)
	}
	if _, err := reloaded.Append(EvidenceRecord{Severity: "info", Kind: "test.legacy", Source: "test", Message: "record"}); err != nil {
		t.Fatal(err)
	}
	again, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if view, err := again.Checkpoint(); err != nil || view.LedgerEpoch != 0 || view.Sequence != 3 {
		t.Fatalf("legacy epoch did not stay 0: %+v, %v", view, err)
	}
	// The first rotation after the upgrade starts the counter at 1 and persists it.
	if _, err := again.Rotate(context.Background(), "legacy rotation"); err != nil {
		t.Fatal(err)
	}
	rotated, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if view, err := rotated.Checkpoint(); err != nil || view.LedgerEpoch != 1 {
		t.Fatalf("legacy rotation epoch: %+v, %v", view, err)
	}
}

func TestCheckpointNeverAdvancesPastTheDurableHead(t *testing.T) {
	t.Parallel()
	ledger, path := evidenceFixture(t)
	appendEvidenceRecords(t, ledger, 1)
	first, err := readEvidenceCheckpoint(path+".head", ledger.crypto)
	witnessMust(t, err)
	appendEvidenceRecords(t, ledger, 1)
	view, err := ledger.Checkpoint()
	witnessMust(t, err)
	durable, err := readEvidenceCheckpoint(path+".head", ledger.crypto)
	witnessMust(t, err)
	if view.Sequence != 2 || durable.Sequence != view.Sequence || durable.HeadHash != view.HeadHash || durable.LedgerEpoch != view.LedgerEpoch {
		t.Fatalf("checkpoint view is not the durable head: view=%+v durable=%+v", view, durable)
	}
	// Rewind the authenticated checkpoint behind the in-memory head: returning either head would
	// let a witness record a state the trusted writer never sealed.
	sealEvidenceHeadForTest(t, ledger, first)
	if _, err := ledger.Checkpoint(); err == nil {
		t.Fatal("a stale authenticated checkpoint was accepted as the head")
	}
	if err := ledger.Healthy(); err == nil {
		t.Fatal("a stale checkpoint did not quarantine the ledger")
	}
	quarantined, _ := evidenceFixture(t)
	appendEvidenceRecords(t, quarantined, 1)
	quarantined.mu.Lock()
	quarantined.integrityErr = errors.New("damaged")
	quarantined.mu.Unlock()
	if _, err := quarantined.Checkpoint(); err == nil {
		t.Fatal("a quarantined ledger produced a checkpoint view")
	}
}

func TestCheckpointIsAtomicUnderConcurrentAppends(t *testing.T) {
	t.Parallel()
	ledger, _ := evidenceFixture(t)
	appendEvidenceRecords(t, ledger, 1)
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.atomic", Source: "test", Message: "concurrent"}); err != nil {
				return
			}
		}
	}()
	previous := uint64(0)
	for i := 0; i < 64; i++ {
		view, err := ledger.Checkpoint()
		if err != nil {
			close(stop)
			writer.Wait()
			t.Fatalf("checkpoint during concurrent appends: %v", err)
		}
		if view.Sequence < previous || view.Records != view.Sequence || (view.Sequence > 0 && len(view.HeadHash) != 64) {
			close(stop)
			writer.Wait()
			t.Fatalf("incoherent checkpoint view: %+v", view)
		}
		previous = view.Sequence
	}
	close(stop)
	writer.Wait()
	final, err := ledger.Checkpoint()
	witnessMust(t, err)
	if final.Sequence != ledger.Status().Records {
		t.Fatalf("checkpoint and status disagree: view=%d status=%d", final.Sequence, ledger.Status().Records)
	}
}

func TestPublicKeyFingerprintMatchesThePublicKeyFile(t *testing.T) {
	t.Parallel()
	ledger, path := evidenceFixture(t)
	public, err := os.ReadFile(ledger.publicPath)
	witnessMust(t, err)
	sum := sha256.Sum256(public)
	want := hex.EncodeToString(sum[:])
	fingerprint, err := ledger.PublicKeyFingerprint()
	witnessMust(t, err)
	if fingerprint != want || len(fingerprint) != 64 || strings.ToLower(fingerprint) != fingerprint {
		t.Fatalf("fingerprint %q is not sha256(pubkey) %q", fingerprint, want)
	}
	reloaded, err := reloadEvidence(t, path, 4<<20)
	witnessMust(t, err)
	if again, err := reloaded.PublicKeyFingerprint(); err != nil || again != fingerprint {
		t.Fatalf("fingerprint changed across reload: %q, %v", again, err)
	}
	if status := reloaded.Status(); status.PublicKeyFingerprint != fingerprint || status.PublicKey != hex.EncodeToString(public) {
		t.Fatalf("status key identity is wrong: %+v", status)
	}
	var nilLedger *EvidenceLedger
	if _, err := nilLedger.PublicKeyFingerprint(); err == nil {
		t.Fatal("a nil ledger produced a fingerprint")
	}
	if _, err := nilLedger.Checkpoint(); err == nil {
		t.Fatal("a nil ledger produced a checkpoint")
	}
}
