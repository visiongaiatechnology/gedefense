// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package gaiacells

// Welle 3D-3 (S4d) port-contract and ordering tests for the extracted guard.
// They pin the injected GuardPorts (no *State), the parser-burn-before-confine
// invariant, the deliberate-action confirmation ("APPLY "+id), the manual
// incident score 250, nil-port semantics and the refusal cooldown.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func TestGuardParserBurnPrecedesConfine(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	cfg.AutoConfine = true
	cfg.AutoConfineAction = config.CellActionRevokeNetwork
	cfg.AutoConfineScore = 80
	cfg.AutoConfineCooldownSeconds = 300
	now := time.Unix(1_800_000_000, 0).UTC()
	incidents := &fakeIncidents{incidents: []state.XDRIncident{{ID: "inc-1", Score: 240, CellCgroupID: 11}}}
	transactions := &fakeTransactions{}
	burner := &fakeBurner{handled: true}
	events := &fakeEvents{}
	guard := NewGuard(cfg, GuardPorts{
		Incidents: incidents, Transactions: transactions, ParserCells: burner, Events: events,
	})
	guard.now = func() time.Time { return now }

	guard.scan()

	if transactions.previewCalls != 0 || transactions.applyCalls != 0 {
		t.Fatalf("legacy confine ran after a handled parser burn: preview=%d apply=%d",
			transactions.previewCalls, transactions.applyCalls)
	}
	if burner.calls != 1 || burner.cgroupID != 11 || burner.score != 240 || burner.incidentID != "inc-1" {
		t.Fatalf("parser burn dispatch = calls=%d cgroup=%d score=%d incident=%q",
			burner.calls, burner.cgroupID, burner.score, burner.incidentID)
	}
	if burner.reason != "automatic: incident inc-1 scored 240" {
		t.Fatalf("parser burn reason = %q", burner.reason)
	}
	status := guard.Status()
	if status.Isolated != 1 || status.Refused != 0 || len(status.Recent) != 1 {
		t.Fatalf("burn bookkeeping = %+v", status)
	}
	recent := status.Recent[0]
	if recent.CgroupID != 11 || recent.Action != "burn" || recent.State != "burned" ||
		recent.Note != "parser-ephemeral cell burned instead of frozen" || !recent.At.Equal(now) {
		t.Fatalf("burn recent entry = %+v", recent)
	}
	if !guard.coolingDown(11) {
		t.Fatal("parser burn did not enter the cooldown")
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Severity != "high" ||
		recorded[0].Kind != "cells.parser.incident_burned" || recorded[0].Source != "cells" ||
		recorded[0].Message != "Incident inc-1 burned the parser-ephemeral cell for cgroup 11 instead of freezing it" {
		t.Fatalf("burn event = %+v", recorded)
	}
	if incidents.calls != 1 {
		t.Fatalf("scan read the incident window %d times, want once", incidents.calls)
	}
}

func TestGuardParserBurnErrorRefusesWithoutLegacyFallback(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	cfg.AutoConfine = true
	cfg.AutoConfineScore = 80
	cfg.AutoConfineCooldownSeconds = 300
	now := time.Unix(1_800_000_000, 0).UTC()
	incidents := &fakeIncidents{incidents: []state.XDRIncident{{ID: "inc-2", Score: 200, CellCgroupID: 12}}}
	transactions := &fakeTransactions{}
	burner := &fakeBurner{handled: true, err: errors.New("burn failed")}
	events := &fakeEvents{}
	guard := NewGuard(cfg, GuardPorts{
		Incidents: incidents, Transactions: transactions, ParserCells: burner, Events: events,
	})
	guard.now = func() time.Time { return now }

	guard.scan()

	if transactions.previewCalls != 0 || transactions.applyCalls != 0 {
		t.Fatal("a failed parser burn fell through to the legacy confine path")
	}
	status := guard.Status()
	if status.Isolated != 0 || status.Refused != 1 || status.LastError != "burn failed" {
		t.Fatalf("burn refusal bookkeeping = %+v", status)
	}
	if !guard.coolingDown(12) {
		t.Fatal("a refused parser burn did not enter the cooldown")
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Severity != "warning" ||
		recorded[0].Kind != "cells.isolation_refused" || recorded[0].Source != "cells" ||
		recorded[0].Message != "cgroup 12 was not isolated: burn failed" {
		t.Fatalf("burn refusal event = %+v", recorded)
	}
}

func TestGuardConfineUsesTransactionPortAndRecordsIsolation(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	cfg.AutoConfineCooldownSeconds = 300
	now := time.Unix(1_800_000_000, 0).UTC()
	cell := testCell(42)
	cells := &fakeCells{
		status: GaiaCellsStatus{Enabled: true, Healthy: true, Availability: "online"},
		list:   []GaiaCell{cell},
	}
	transactions := &fakeTransactions{}
	events := &fakeEvents{}
	guard := NewGuard(cfg, GuardPorts{Cells: cells, Transactions: transactions, Events: events})
	guard.now = func() time.Time { return now }

	result, err := guard.Confine(42, config.CellActionRevokeNetwork, "operator containment")
	if err != nil {
		t.Fatalf("confine failed: %v", err)
	}
	if !result.At.Equal(now) || result.CgroupID != 42 || result.CellUUID != cell.UUID ||
		result.Action != config.CellActionRevokeNetwork || result.Transaction != "tx-cell-1" ||
		result.State != "applied" || result.Note != "" {
		t.Fatalf("confine result = %+v", result)
	}
	if transactions.previewCalls != 1 || transactions.applyCalls != 1 {
		t.Fatalf("transaction port calls = preview %d, apply %d", transactions.previewCalls, transactions.applyCalls)
	}
	if transactions.previewKind != TransactionType {
		t.Fatalf("preview kind = %q, want %q", transactions.previewKind, TransactionType)
	}
	if transactions.previewSummary != "Isolate cell "+cell.UUID+" (revoke-network)" {
		t.Fatalf("preview summary = %q", transactions.previewSummary)
	}
	if transactions.previewReason != "operator containment" {
		t.Fatalf("preview reason = %q", transactions.previewReason)
	}
	var request IsolationRequest
	if err := json.Unmarshal(transactions.previewPayload, &request); err != nil {
		t.Fatalf("preview payload is not an isolation request: %v", err)
	}
	wantRequest := IsolationRequest{UUID: cell.UUID, Generation: cell.Generation, CgroupID: 42, Action: "revoke-network"}
	if request != wantRequest {
		t.Fatalf("preview payload = %+v, want %+v", request, wantRequest)
	}
	if transactions.applyID != "tx-cell-1" || transactions.applyConfirmation != "APPLY tx-cell-1" {
		t.Fatalf("apply guard = id %q confirmation %q", transactions.applyID, transactions.applyConfirmation)
	}
	if cells.listCalls != 1 {
		t.Fatalf("cell list calls = %d, want 1", cells.listCalls)
	}
	status := guard.Status()
	if status.Isolated != 1 || status.Refused != 0 || status.LastError != "" || !status.CellsAvailable {
		t.Fatalf("status after isolation = %+v", status)
	}
	if len(status.Recent) != 1 || status.Recent[0] != result {
		t.Fatalf("recent after isolation = %+v, want %+v", status.Recent, result)
	}
	if !guard.coolingDown(42) {
		t.Fatal("an isolation did not enter the cooldown")
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Severity != "high" ||
		recorded[0].Kind != "cells.isolated" || recorded[0].Source != "cells" ||
		recorded[0].Message != "Workload isolated into Gaia Cell "+cell.UUID+" (revoke-network) via tx-cell-1. Reason: operator containment" {
		t.Fatalf("isolation event = %+v", recorded)
	}
}

func TestGuardConfineIncidentBurnsParserCellWithScore250(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	now := time.Unix(1_800_000_000, 0).UTC()
	incidents := &fakeIncidents{incidents: []state.XDRIncident{{ID: "inc-parser-9", Score: 5, CellCgroupID: 77}}}
	transactions := &fakeTransactions{}
	burner := &fakeBurner{handled: true}
	events := &fakeEvents{}
	guard := NewGuard(cfg, GuardPorts{
		Incidents: incidents, Transactions: transactions, ParserCells: burner, Events: events,
	})
	guard.now = func() time.Time { return now }

	result, err := guard.ConfineIncident("inc-parser-9", config.CellActionFreeze, "operator requested freeze")
	if err != nil {
		t.Fatalf("manual parser burn failed: %v", err)
	}
	if !result.At.Equal(now) || result.CgroupID != 77 || result.Action != "burn" || result.State != "burned" ||
		result.Transaction != "" || result.CellUUID != "" {
		t.Fatalf("manual parser burn result = %+v", result)
	}
	if burner.calls != 1 || burner.score != 250 || burner.cgroupID != 77 ||
		burner.incidentID != "inc-parser-9" || burner.reason != "automatic: incident inc-parser-9 scored 250" {
		t.Fatalf("manual parser burn = calls=%d score=%d cgroup=%d incident=%q reason=%q",
			burner.calls, burner.score, burner.cgroupID, burner.incidentID, burner.reason)
	}
	if transactions.previewCalls != 0 || transactions.applyCalls != 0 {
		t.Fatal("the manual parser path fell through to the legacy confine")
	}
	status := guard.Status()
	if status.Isolated != 1 || status.Refused != 0 || len(status.Recent) != 1 ||
		status.Recent[0].Action != "burn" || status.Recent[0].State != "burned" ||
		status.Recent[0].Note != "parser-ephemeral cell burned instead of frozen" ||
		status.Recent[0].CgroupID != 77 || !status.Recent[0].At.Equal(now) {
		t.Fatalf("manual parser burn bookkeeping = %+v", status)
	}
	if !guard.coolingDown(77) {
		t.Fatal("the manual parser burn did not enter the cooldown")
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Kind != "cells.parser.incident_burned" ||
		recorded[0].Severity != "high" || recorded[0].Source != "cells" {
		t.Fatalf("manual parser burn event = %+v", recorded)
	}
}

func TestGuardNilPortsAreUnavailable(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	guard := NewGuard(cfg, GuardPorts{})
	if status := guard.Status(); status.CellsAvailable || status.Isolated != 0 || status.Refused != 0 || len(status.Recent) != 0 {
		t.Fatalf("zero-port status = %+v", status)
	}
	guard.scan() // AutoConfine is false by default.
	guard.emit("info", "cells.test", "must not panic")
	guard.Close()

	cfg.AutoConfine = true
	automatic := NewGuard(cfg, GuardPorts{})
	automatic.scan() // nil incident window is a silent no-op.
	if handled, err := automatic.dispatchParserCellBurn(9, 100, "inc-1"); handled || err != nil {
		t.Fatalf("nil parser port = handled %v err %v", handled, err)
	}
	if _, err := automatic.Confine(9, "", "operator reason"); err == nil ||
		!strings.Contains(err.Error(), "the Gaia Cells adapter is unavailable") {
		t.Fatalf("nil cells port error = %v", err)
	}
	if _, err := automatic.ConfineIncident("inc-1", "", "operator reason"); err == nil ||
		err.Error() != "incident inc-1 is not in the current window" {
		t.Fatalf("nil incident window error = %v", err)
	}

	disabled := &fakeCells{status: GaiaCellsStatus{Enabled: false}}
	if _, err := NewGuard(cfg, GuardPorts{Cells: disabled}).Confine(9, "", "operator reason"); err == nil ||
		!strings.Contains(err.Error(), "the Gaia Cells runtime is not enabled on this host") {
		t.Fatalf("disabled runtime error = %v", err)
	}
	enabled := &fakeCells{status: GaiaCellsStatus{Enabled: true}}
	if _, err := NewGuard(cfg, GuardPorts{Cells: enabled}).Confine(9, "", "operator reason"); err == nil ||
		err.Error() != "no Gaia Cell covers cgroup 9; a workload outside a cell cannot be isolated" {
		t.Fatalf("missing cell error = %v", err)
	}
	ready := &fakeCells{status: GaiaCellsStatus{Enabled: true}, list: []GaiaCell{testCell(9)}}
	if _, err := NewGuard(cfg, GuardPorts{Cells: ready}).Confine(9, "", "operator reason"); err == nil ||
		err.Error() != "the transaction engine is unavailable" {
		t.Fatalf("nil transaction port error = %v", err)
	}
	frozen := testCell(9)
	frozen.State = "frozen"
	ready.list = []GaiaCell{frozen}
	if _, err := NewGuard(cfg, GuardPorts{Cells: ready, Transactions: &fakeTransactions{}}).Confine(
		9, config.CellActionFreeze, "operator reason"); err == nil ||
		!strings.Contains(err.Error(), `is "frozen" and cannot be frozen`) {
		t.Fatalf("frozen-cell error = %v", err)
	}
}

func TestGuardRefusalCooldownPreventsRepeatedConfine(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig().Cells
	cfg.AutoConfine = true
	cfg.AutoConfineAction = config.CellActionRevokeNetwork
	cfg.AutoConfineScore = 80
	cfg.AutoConfineCooldownSeconds = 300
	now := time.Unix(1_800_000_000, 0).UTC()
	incidents := &fakeIncidents{incidents: []state.XDRIncident{{ID: "inc-55", Score: 200, CellCgroupID: 55}}}
	cells := &fakeCells{status: GaiaCellsStatus{Enabled: true}} // no cell covers the cgroup
	events := &fakeEvents{}
	guard := NewGuard(cfg, GuardPorts{Cells: cells, Incidents: incidents, Events: events})
	guard.now = func() time.Time { return now }

	guard.scan()
	status := guard.Status()
	if status.Isolated != 0 || status.Refused != 1 ||
		status.LastError != "no Gaia Cell covers cgroup 55; a workload outside a cell cannot be isolated" {
		t.Fatalf("first refusal = %+v", status)
	}
	if cells.listCalls != 1 || incidents.calls != 1 {
		t.Fatalf("first scan calls = list %d, incidents %d", cells.listCalls, incidents.calls)
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Severity != "warning" ||
		recorded[0].Kind != "cells.isolation_refused" || recorded[0].Source != "cells" ||
		recorded[0].Message != "cgroup 55 was not isolated: no Gaia Cell covers cgroup 55; a workload outside a cell cannot be isolated" {
		t.Fatalf("refusal event = %+v", recorded)
	}

	guard.scan() // still cooling down: the runtime must not be asked again.
	if status := guard.Status(); status.Refused != 1 {
		t.Fatalf("cooldown did not suppress a repeated refusal: %+v", status)
	}
	if cells.listCalls != 1 || incidents.calls != 2 {
		t.Fatalf("cooldown scan calls = list %d, incidents %d", cells.listCalls, incidents.calls)
	}

	now = now.Add(301 * time.Second)
	guard.scan()
	if status := guard.Status(); status.Refused != 2 {
		t.Fatalf("an expired refusal cooldown did not retry: %+v", status)
	}
	if cells.listCalls != 2 || incidents.calls != 3 {
		t.Fatalf("retry scan calls = list %d, incidents %d", cells.listCalls, incidents.calls)
	}
}
