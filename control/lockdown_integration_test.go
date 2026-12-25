// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// POINT 5 / P5-T3 root integration tests (S4f): these two tests need the real
// root *State and its dynamically attachable EvidenceLedger / ParserCells
// manager. Their fixtures stay in lockdown_test.go; the nine pure engine tests
// live in internal/lockdown.

import (
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/parsercells"
)

func TestLockdownEvidenceIntentFailureBlocksPhases(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	// Detach the ledger: §9 says phases without intent evidence must not run.
	fixture.state.mu.Lock()
	fixture.state.evidence = nil
	fixture.state.mu.Unlock()
	view, err := fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper})
	if err != nil {
		t.Fatalf("the latch itself must be fail-closed even without evidence: %v", err)
	}
	if !view.Latched {
		t.Fatal("the engine did not latch")
	}
	if fixture.core.count("LOCKDOWN_TRIGGER") != 0 {
		t.Fatal("isolation phases ran without an intent evidence record")
	}
	if lockdownPhaseStatus(view.Phases, "evidence") != lockdownPhaseFailed {
		t.Fatalf("the blocked evidence intent was not reported: %+v", view.Phases)
	}
	if view.Evidence != "unavailable" && view.Evidence != "degraded" {
		t.Fatalf("the degraded evidence path was not reported: %+v", view)
	}
}

// TestLockdownParserCellPhaseRespectsMaxTargets is the S4e-adapted root
// integration test: a real ParserCellManager with four live cells and a helper
// refusing every burn. The engine is built after AttachParserCells with the
// manager as Ports.ParserCells and exercised through the public Trigger.
func TestLockdownParserCellPhaseRespectsMaxTargets(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, func(settings *LockdownFabricSettings) { settings.MaxTargets = 2 })
	// A real manager owns four live cells; its helper refuses every burn. The
	// phase must report the configured bound instead of walking the whole
	// inventory, and refused burns must not be reported as applied. No unexported
	// manager fields are poked: the cells are opened through StageInput/Create.
	current := fixture.store.Get()
	cells := defaultParserCellsFabricSettings()
	cells.Enabled = true
	cells.BurnOnIncident = true
	cells.IncidentScore = 80
	cells.CooldownSeconds = 0
	cells.MaxConcurrent = 4
	current.ParserCells = &cells
	if _, err := fixture.store.Update(current); err != nil {
		t.Fatal(err)
	}
	helper := newParserCellFakeHelper(t)
	manager := parsercells.NewParserCellManager(helper.cfg, parsercells.Ports{
		State: fixture.state, Settings: fixture.store, Client: helper.client(t),
	})
	for index := 0; index < 4; index++ {
		input, err := manager.StageInput([]byte("parser document"))
		if err != nil {
			t.Fatalf("stage parser cell input: %v", err)
		}
		if _, err := manager.Create("pdf-viewer", input.Token, input.SHA256, input.Size, 120); err != nil {
			t.Fatalf("open parser cell: %v", err)
		}
	}
	helper.set(func(h *parserCellFakeHelper) { h.burnErr = "burn-failed" })
	if err := fixture.state.AttachParserCells(manager); err != nil {
		t.Fatal(err)
	}
	// Late attach is why this test stays in the root: the port is wired at
	// construction, so rebuild the engine after AttachParserCells.
	engine, err := NewLockdownEngine(LockdownEngineConfig{
		Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
		Ports: LockdownPorts{State: fixture.state, ParserCells: manager},
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.engine = engine
	view, err := fixture.trigger(lockdownTriggerCandidate{
		Source: lockdownSourceManual, Reason: lockdownReasonManual, Operator: true,
	})
	if err != nil {
		t.Fatalf("trigger failed: %v", err)
	}
	var phase *LockdownPhaseView
	for index := range view.Phases {
		if view.Phases[index].Phase == lockdownPhaseNameParserCells {
			phase = &view.Phases[index]
			break
		}
	}
	if phase == nil {
		t.Fatalf("parser_cells phase is missing: %+v", view.Phases)
	}
	if phase.Targets != 2 {
		t.Fatalf("max_targets was not enforced: %+v", phase)
	}
	if phase.Status != lockdownPhaseFailed {
		t.Fatalf("refused burns must not be reported as applied: %+v", phase)
	}
}
