// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / FIND-007 read-path helper: export observations must not turn into
// unbounded ledger growth. This file holds the bounded cooldown state used by
// ExportDocument.
//
// Welle 3D-2 (S4c): moved from control/witness_export_readonly.go.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// witnessExportReadCooldown bounds how often one observer GET may create a fresh
// checkpoint. Exporting is a read-only observation; without this bound the
// witness.export_created evidence event changed the head on every GET, the next
// GET saw a stale checkpoint and created another one (self-reinforcing 503 loop,
// FIND-007).
const witnessExportReadCooldown = 60 * time.Second

type witnessExportReadState struct {
	mu          sync.Mutex
	lastAttempt time.Time
	lastHead    string
	document    witnessExportDocument
	hasDocument bool
}

var witnessExportReadStates sync.Map // *WitnessEngine -> *witnessExportReadState

func (e *WitnessEngine) exportReadState() *witnessExportReadState {
	state, _ := witnessExportReadStates.LoadOrStore(e, &witnessExportReadState{})
	return state.(*witnessExportReadState)
}

// witnessLedgerHeadKey identifies the current authenticated ledger head. A
// cached export may only be served while this key is unchanged; a rotation or a
// new sealed record must produce a fresh checkpoint immediately.
func (e *WitnessEngine) witnessLedgerHeadKey() string {
	if e == nil || e.cfg.Ledger == nil {
		return ""
	}
	view, err := e.cfg.Ledger.Checkpoint()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d/%d/%s", view.LedgerEpoch, view.Sequence, view.HeadHash)
}

// ExportDocument returns the deterministic export for the current ledger head.
// It reuses the last checkpoint when it still seals the current head and creates
// one otherwise, so a GET never invents a stale export.
func (e *WitnessEngine) ExportDocument(ctx context.Context) (witnessExportDocument, error) {
	e.mu.Lock()
	settings := e.settings
	failClosed := e.failClosed
	last := e.lastCheckpoint
	e.mu.Unlock()
	if !witnessModeActive(settings) {
		return witnessExportDocument{}, errWitnessDisabled
	}
	if failClosed != "" {
		return witnessExportDocument{}, errors.New(failClosed)
	}
	checkpoint := last
	if checkpoint == nil || !e.checkpointSealsHead(*checkpoint) {
		state := e.exportReadState()
		headKey := e.witnessLedgerHeadKey()
		state.mu.Lock()
		now := time.Now()
		// A cached export is only valid while the authenticated ledger head is
		// unchanged; a rotation or new sealed record must create a fresh checkpoint
		// immediately (otherwise an old-epoch export/receipt could be replayed).
		if state.hasDocument && now.Sub(state.lastAttempt) < witnessExportReadCooldown && state.lastHead == headKey {
			document := state.document
			state.mu.Unlock()
			return document, nil
		}
		state.lastAttempt = now
		state.mu.Unlock()
		created, err := e.CheckpointNow(ctx)
		if err != nil {
			return witnessExportDocument{}, err
		}
		checkpoint = &created
	}
	document, err := BuildWitnessExport(*checkpoint)
	if err != nil {
		return witnessExportDocument{}, err
	}
	e.mu.Lock()
	copy := *checkpoint
	e.lastExport = &copy
	e.mu.Unlock()
	state := e.exportReadState()
	state.mu.Lock()
	state.document = document
	state.hasDocument = true
	state.lastAttempt = time.Now()
	state.lastHead = e.witnessLedgerHeadKey()
	state.mu.Unlock()
	return document, nil
}
