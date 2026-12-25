// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): FIND-007 export cooldown regression. Until this test the
// read-only export path (export_readonly.go) had no direct coverage. Exporting
// is an observation: within the 60 s cooldown and for an unchanged authenticated
// ledger head it must return the cached document and create no second
// checkpoint. A new sealed record or a rotation invalidates the cache
// immediately and produces a fresh checkpoint.

import (
	"context"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

func countWitnessEvents(state *fakeWitnessState, kind string) int {
	count := 0
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			count++
		}
	}
	return count
}

func TestWitnessExportDocumentCooldown(t *testing.T) {
	t.Parallel()
	store, _, _ := witnessStoreFixture(t)
	witnessSettings := defaultWitnessFabricSettings()
	witnessSettings.Enabled = true
	witnessSettings.Mode = witnessModeExport
	current := store.Get()
	current.Witness = &witnessSettings
	if _, err := store.Update(current); err != nil {
		t.Fatalf("enable witness settings: %v", err)
	}
	ledger := newFakeCheckpointSource(t)
	ledger.Append(evidence.Record{Severity: "info", Kind: "test.one", Source: "test", Message: "first"})
	ledger.Append(evidence.Record{Severity: "info", Kind: "test.two", Source: "test", Message: "second"})
	state := &fakeWitnessState{}
	// In production State.AddEvent records the event through the authenticated
	// ledger first, so every created checkpoint's event advances the ledger head.
	// The hook models that coupling: without the FIND-007 cooldown the next GET
	// would see a stale checkpoint and create another one forever.
	state.onEvent = func() {
		ledger.Append(evidence.Record{Severity: "info", Kind: "witness.event", Source: "witness", Message: "ledger-backed event"})
	}
	// ExportDocument's cooldown state uses time.Now() directly (not e.now()); the
	// test calls the method back-to-back, well inside the 60 s window.
	engine, err := NewWitnessEngine(WitnessEngineConfig{
		NodeID: "test-node", Ledger: ledger, Settings: store, State: state,
		Storage: witnessTestStorageCipher(t),
		Now:     func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("witness engine: %v", err)
	}
	const createdKind = "witness.checkpoint.created"

	first, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("first export: %v", err)
	}
	if first.Checkpoint.Sequence != 2 || first.Checkpoint.Records != 2 {
		t.Fatalf("first export did not seal the initial head: %+v", first.Checkpoint)
	}
	if got := countWitnessEvents(state, createdKind); got != 1 {
		t.Fatalf("first export created %d checkpoints, want 1", got)
	}

	// The creation record advanced the ledger head (2 -> 3); the cached document
	// still answers within the 60 s cooldown, so no second checkpoint/event exists.
	second, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("second export inside cooldown: %v", err)
	}
	if second.Compact != first.Compact || second.Checkpoint.CheckpointID != first.Checkpoint.CheckpointID {
		t.Fatal("the cached export inside the cooldown is not the first document")
	}
	third, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("third export inside cooldown: %v", err)
	}
	if third.Compact != first.Compact {
		t.Fatal("the third export inside the cooldown is not the cached document")
	}
	if got := countWitnessEvents(state, createdKind); got != 1 {
		t.Fatalf("cooldown exports created %d checkpoints, want 1 (FIND-007 regression)", got)
	}

	// A new sealed record changes the authenticated head: the cache is invalid and
	// the very next export creates a fresh checkpoint immediately.
	ledger.Append(evidence.Record{Severity: "info", Kind: "test.three", Source: "test", Message: "new head"})
	fresh, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("export after head change: %v", err)
	}
	if fresh.Compact == first.Compact {
		t.Fatal("a changed ledger head was answered with the stale export")
	}
	if fresh.Checkpoint.Sequence != 4 || fresh.Checkpoint.CheckpointID == first.Checkpoint.CheckpointID {
		t.Fatalf("fresh export did not seal the new head (epoch 0, sequence 4): %+v", fresh.Checkpoint)
	}
	if got := countWitnessEvents(state, createdKind); got != 2 {
		t.Fatalf("head change created %d checkpoints, want 2", got)
	}
	cached, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("export after fresh checkpoint: %v", err)
	}
	if cached.Compact != fresh.Compact || countWitnessEvents(state, createdKind) != 2 {
		t.Fatal("the fresh head was not cached inside its own cooldown window")
	}

	// A rotation is a legitimate new epoch and must invalidate the cache at once.
	if _, err := ledger.Rotate(context.Background(), "cooldown rotation"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	rotated, err := engine.ExportDocument(context.Background())
	if err != nil {
		t.Fatalf("export after rotation: %v", err)
	}
	if rotated.Checkpoint.LedgerEpoch != 1 || rotated.Compact == fresh.Compact {
		t.Fatalf("rotation did not produce a fresh epoch-1 export: %+v", rotated.Checkpoint)
	}
	if got := countWitnessEvents(state, createdKind); got != 3 {
		t.Fatalf("rotation created %d checkpoints in total, want 3", got)
	}

	// The export remains the lastExport binding used by ImportReceipt.
	engine.mu.Lock()
	lastExport := engine.lastExport
	engine.mu.Unlock()
	if lastExport == nil || lastExport.CheckpointID != rotated.Checkpoint.CheckpointID {
		t.Fatalf("lastExport does not name the newest export: %+v", lastExport)
	}
}
