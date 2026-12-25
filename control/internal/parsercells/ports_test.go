// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e) port tests: StatePort/ExportScanner/HostFacts/Ports nil
// semantics, evidence-before-burn ordering under an evidence failure, the gate
// applying to Create only, the ExportScanner result mapping and Status() being a
// local snapshot that never calls the State port.

import (
	"errors"
	"strings"
	"testing"
)

var (
	_ StatePort         = (*parserCellEventLog)(nil)
	_ ExportScanner     = (*recordingExportScanner)(nil)
	_ *ParserCellKernel = (*parserCellKernel)(nil)
)

type recordingExportScanner struct {
	result   ExportScanResult
	err      error
	calls    int
	filename string
}

func (s *recordingExportScanner) ScanExport(filename string, data []byte) (ExportScanResult, error) {
	s.calls++
	s.filename = filename
	if s.err != nil {
		return ExportScanResult{}, s.err
	}
	return s.result, nil
}

func TestParserCellsGateAppliesOnlyToCreate(t *testing.T) {
	t.Parallel()
	fixture := newParserCellFixture(t, true)
	runtime := fixture.openCell(t, 120)
	if checks := fixture.log.gateChecks; checks != 1 {
		t.Fatalf("Create consulted the evidence gate %d times, want 1", checks)
	}
	// A closed gate refuses admission but must not block destruction of an
	// already isolated cell (burn keeps running; the gate is a Create gate).
	fixture.log.setGateErr(errors.New("ledger down"))
	if _, err := fixture.openCellExpectError(t); parserCellErrorCode(err) != "evidence-gate" {
		t.Fatalf("closed evidence gate did not refuse Create: %v", err)
	}
	before := fixture.log.gateChecks
	if burned, err := fixture.manager.Burn(runtime.UUID, "gate must not block burn"); err != nil || burned.State != parserCellStateBurned {
		t.Fatalf("burn was blocked by the closed evidence gate: %+v err=%v", burned, err)
	}
	if fixture.log.gateChecks != before {
		t.Fatalf("burn consulted the evidence gate: checks %d -> %d", before, fixture.log.gateChecks)
	}
	fixture.log.setGateErr(nil)
}

func TestParserCellsEvidenceFailureDoesNotBlockBurn(t *testing.T) {
	t.Parallel()
	fixture := newParserCellFixture(t, true)
	runtime := fixture.openCell(t, 120)
	fixture.log.setEvidenceErr(errors.New("ledger down"))
	burned, err := fixture.manager.Burn(runtime.UUID, "evidence commit must not stop the burn")
	if err != nil || burned.State != parserCellStateBurned {
		t.Fatalf("evidence failure blocked the security-relevant burn: %+v err=%v", burned, err)
	}
	if fixture.log.orderIndex("event:cells.parser.evidence_unavailable") < 0 {
		t.Fatal("the failed burn-intent evidence commit was not reported")
	}
	intentIndex := fixture.log.orderIndex("evidence:cells.parser.burn.intent")
	burnIndex := fixture.log.orderIndex("helper:CELL_BURN")
	if intentIndex < 0 || burnIndex < 0 || intentIndex > burnIndex {
		t.Fatalf("evidence attempt was not ordered before CELL_BURN: intent=%d burn=%d", intentIndex, burnIndex)
	}
	if fixture.log.orderIndex("event:cells.parser.burned") < 0 {
		t.Fatal("the burn was not reported after the evidence failure")
	}
	fixture.log.setEvidenceErr(nil)
}

func TestParserCellsAirlockPortMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		result ExportScanResult
		err    error
		want   string
	}{
		{name: "clean", result: ExportScanResult{IsClean: true}, want: "clean"},
		{name: "sanitized", result: ExportScanResult{IsClean: true, Sanitized: true}, want: "sanitized"},
		{name: "untrusted", result: ExportScanResult{IsClean: false, ThreatType: "pdf-exploit"}, want: "untrusted:pdf-exploit"},
		{name: "error", err: errors.New("scanner unavailable"), want: "airlock-error"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newParserCellFixture(t, true)
			scanner := &recordingExportScanner{result: tc.result, err: tc.err}
			fixture.manager.airlock = scanner
			fixture.helper.set(func(h *managerFakeHelper) { h.export = []byte("untrusted parser export") })
			runtime := fixture.openCell(t, 120)
			if _, err := fixture.manager.Burn(runtime.UUID, "scan export"); err != nil {
				t.Fatalf("burn: %v", err)
			}
			cell, _ := fixture.manager.Cell(runtime.UUID)
			if cell.Export == nil || cell.Export.Scan != tc.want {
				t.Fatalf("ExportScanner result mapped to %+v, want scan %q", cell.Export, tc.want)
			}
			if scanner.calls != 1 || scanner.filename != runtime.UUID+".bin" {
				t.Fatalf("scanner called %d times for %q, want once for %q", scanner.calls, scanner.filename, runtime.UUID+".bin")
			}
		})
	}
}

func TestParserCellsPortsNilSemanticsAndHostFacts(t *testing.T) {
	t.Parallel()
	// Zero Ports: nil State/Airlock/Kernel keep the historical no-state, no-scan,
	// no-host-layer semantics; a nil client config is capability-missing, not a panic.
	manager := NewParserCellManager(ParserCellsConfig{}, Ports{})
	if manager.state != nil || manager.airlock != nil || manager.kernel != nil {
		t.Fatalf("zero Ports did not stay nil: state=%v airlock=%v kernel=%v", manager.state, manager.airlock, manager.kernel)
	}
	status := manager.Status()
	if status.Enabled || status.Available || status.Helper != "disabled" {
		t.Fatalf("unconfigured manager is not inert: %+v", status)
	}
	if _, err := manager.StageInput([]byte("x")); parserCellErrorCode(err) != "disabled" {
		t.Fatalf("zero-Ports staging was not refused as disabled: %v", err)
	}
	if handled, err := manager.BurnForIncident(1, 100, "INC", "zero ports"); handled || err != nil {
		t.Fatalf("zero-Ports incident dispatch was not inert: handled=%v err=%v", handled, err)
	}
	// Enabled settings but no State and no helper: the nil StatePort means no
	// gate/evidence, and the missing client stays capability-missing (no panic).
	store := parserCellTestSettingsStore(t, defaultConfig(), true)
	missing := t.TempDir()
	noState := NewParserCellManager(ParserCellsConfig{Socket: missing + "/absent", AuthKeyFile: missing + "/absent",
		RequestTimeoutMillis: 500, PeerUID: -1}, Ports{Settings: store})
	if noState.state != nil {
		t.Fatalf("nil StatePort was not kept nil: %v", noState.state)
	}
	if _, err := noState.StageInput([]byte("x")); !errors.Is(err, ErrParserCellsRuntimeUnavailable) {
		t.Fatalf("enabled staging without a helper was not capability-missing: %v", err)
	}
	if _, err := noState.Create("pdf-viewer", strings.Repeat("a", 32), strings.Repeat("b", 64), 1, 30); parserCellErrorCode(err) != "capability-missing" {
		t.Fatalf("enabled Create without a helper was not capability-missing: %v", err)
	}

	// HostFacts: a nil facts source is fail-closed (HasBPFLSM=false); a nil core
	// still yields the core-unavailable availability, never a fake claim.
	failClosed := NewParserCellKernel(nil, nil, nil)
	if got := failClosed.hostFacts(); got.HasBPFLSM {
		t.Fatalf("nil HostFacts source was not fail-closed: %+v", got)
	}
	if got := failClosed.Availability(RuntimeSettings{}); got.CellLSM != parserCellLayerUnavailable+":core-unavailable" {
		t.Fatalf("nil core availability is dishonest: %+v", got)
	}
	withFacts := NewParserCellKernel(nil, nil, func() HostFacts { return HostFacts{HasBPFLSM: true} })
	if got := withFacts.hostFacts(); !got.HasBPFLSM {
		t.Fatalf("HostFacts closure was not consulted: %+v", got)
	}
}

func TestParserCellsStatusIsLocalWhileStatePortIsLocked(t *testing.T) {
	t.Parallel()
	fixture := newParserCellFixture(t, true)
	runtime := fixture.openCell(t, 120)
	// Status() holds the manager mutex and must never call the StatePort (whose
	// state lock may be held elsewhere, as in Snapshot). Holding the fake StatePort
	// lock during Status proves the projection stays local and I/O-free.
	fixture.log.mu.Lock()
	status := fixture.manager.Status()
	fixture.log.mu.Unlock()
	if status.Active != 1 || len(status.Cells) != 1 || status.Cells[0].UUID != runtime.UUID {
		t.Fatalf("Status() did not return the local snapshot: %+v", status)
	}
	if checks := fixture.log.gateChecks; checks != 1 {
		t.Fatalf("Status() consulted the evidence gate: %d checks", checks)
	}
	// The status projection is a copy: mutating it must not change the manager.
	status.Cells[0].State = "tampered"
	if again, _ := fixture.manager.Cell(runtime.UUID); again.State != parserCellStateIsolated {
		t.Fatalf("Status() exposed the manager's backing cell: %+v", again)
	}
}
