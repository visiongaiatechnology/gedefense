// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-3 (S4d) root-side contract pins for the Gaia Cells extraction. The
// port assertions are compile-time; the alias, JSON and ordering tests pin the
// historical names, the confinement DTO wire format and the new State.Incidents
// helper. No production compatibility wrapper for *State lives here.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/gaiacells"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

var (
	_ statecore.CellsStatusSource    = (*GaiaCellsAdapter)(nil)
	_ statecore.CellsSource          = (*GaiaCellsAdapter)(nil)
	_ statecore.IncidentWindowSource = (*State)(nil)
	_ statecore.EventSink            = (*State)(nil)
	_ gaiacells.TransactionPort      = (*TransactionEngine)(nil)
	_ gaiacells.ParserCellsBurner    = (*ParserCellManager)(nil)
	_ CellConfiner                   = cellGuardConfiner{}
)

func TestCellsCompatAliasesAndConstants(t *testing.T) {
	t.Parallel()
	aliases := []struct {
		name string
		got  any
		want any
	}{
		{"GaiaCell", reflect.TypeOf(GaiaCell{}), reflect.TypeOf(statecore.GaiaCell{})},
		{"GaiaCellsStatus", reflect.TypeOf(GaiaCellsStatus{}), reflect.TypeOf(statecore.GaiaCellsStatus{})},
		{"GaiaCellsAdapter", reflect.TypeOf((*GaiaCellsAdapter)(nil)), reflect.TypeOf((*gaiacells.Adapter)(nil))},
		{"CellGuard", reflect.TypeOf((*CellGuard)(nil)), reflect.TypeOf((*gaiacells.Guard)(nil))},
		{"CellConfinementStatus", reflect.TypeOf(CellConfinementStatus{}), reflect.TypeOf(gaiacells.ConfinementStatus{})},
		{"CellConfineResult", reflect.TypeOf(CellConfineResult{}), reflect.TypeOf(gaiacells.ConfineResult{})},
		{"CellTransactionApplier", reflect.TypeOf(CellTransactionApplier{}), reflect.TypeOf(gaiacells.TransactionApplier{})},
		{"cellIsolationRequest", reflect.TypeOf(cellIsolationRequest{}), reflect.TypeOf(gaiacells.IsolationRequest{})},
	}
	for _, alias := range aliases {
		if alias.got != alias.want {
			t.Errorf("%s alias identity drifted: got %v, want %v", alias.name, alias.got, alias.want)
		}
	}
	if cellTransactionType != gaiacells.TransactionType {
		t.Fatalf("transaction type = %q", cellTransactionType)
	}
	if cellTransactionType != "isolation.gaia-cell" {
		t.Fatalf("transaction type drift = %q", cellTransactionType)
	}
	if cellTransactionSchema != gaiacells.TransactionSchema {
		t.Fatalf("transaction schema = %q", cellTransactionSchema)
	}
	if cellTransactionSchema != "vgt-gedefense-cell-transaction-v1" {
		t.Fatalf("transaction schema drift = %q", cellTransactionSchema)
	}
}

func TestCellsCompatConfinementJSONParity(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 11, 12, 0, time.UTC)
	fullResult := CellConfineResult{
		At: at, CgroupID: 42, CellUUID: "01234567-89ab-cdef-0123-456789abcdef",
		Action: "freeze", Transaction: "tx-1", State: "applied", Note: "manual freeze",
	}
	fullConfinement := CellConfinementStatus{
		Enabled: true, Action: "freeze", Threshold: 80, IntervalSecs: 15, CooldownSecs: 300,
		Isolated: 2, Refused: 1, LastError: "cell runtime busy", CellsAvailable: true,
		Recent: []CellConfineResult{fullResult},
	}
	cases := []struct {
		name   string
		root   any
		engine any
		want   string
	}{
		{
			name: "confinement zero", root: CellConfinementStatus{}, engine: gaiacells.ConfinementStatus{},
			want: `{"enabled":false,"action":"","threshold":0,"interval_seconds":0,"cooldown_seconds":0,"isolated":0,"refused":0,"cells_available":false}`,
		},
		{
			name: "confinement full", root: fullConfinement, engine: gaiacells.ConfinementStatus(fullConfinement),
			want: `{"enabled":true,"action":"freeze","threshold":80,"interval_seconds":15,"cooldown_seconds":300,"isolated":2,"refused":1,"last_error":"cell runtime busy","cells_available":true,"recent":[{"at":"2026-12-24T10:11:12Z","cgroup_id":42,"cell_uuid":"01234567-89ab-cdef-0123-456789abcdef","action":"freeze","transaction":"tx-1","state":"applied","note":"manual freeze"}]}`,
		},
		{
			name: "confinement optional cleared",
			root: CellConfinementStatus{Enabled: true, Action: "revoke-network", CellsAvailable: true, Recent: []CellConfineResult{}},
			engine: gaiacells.ConfinementStatus{Enabled: true, Action: "revoke-network", CellsAvailable: true,
				Recent: []gaiacells.ConfineResult{}},
			want: `{"enabled":true,"action":"revoke-network","threshold":0,"interval_seconds":0,"cooldown_seconds":0,"isolated":0,"refused":0,"cells_available":true}`,
		},
		{
			name: "result zero", root: CellConfineResult{}, engine: gaiacells.ConfineResult{},
			want: `{"at":"0001-01-01T00:00:00Z","cgroup_id":0,"cell_uuid":"","action":"","state":""}`,
		},
		{
			name: "result full", root: fullResult, engine: gaiacells.ConfineResult(fullResult),
			want: `{"at":"2026-12-24T10:11:12Z","cgroup_id":42,"cell_uuid":"01234567-89ab-cdef-0123-456789abcdef","action":"freeze","transaction":"tx-1","state":"applied","note":"manual freeze"}`,
		},
		{
			name: "result optional cleared",
			root: CellConfineResult{At: at, CgroupID: 7, CellUUID: "01234567-89ab-cdef-0123-456789abcdef",
				Action: "revoke-network", State: "refused"},
			engine: gaiacells.ConfineResult{At: at, CgroupID: 7, CellUUID: "01234567-89ab-cdef-0123-456789abcdef",
				Action: "revoke-network", State: "refused"},
			want: `{"at":"2026-12-24T10:11:12Z","cgroup_id":7,"cell_uuid":"01234567-89ab-cdef-0123-456789abcdef","action":"revoke-network","state":"refused"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootJSON, err := json.Marshal(tc.root)
			if err != nil {
				t.Fatalf("marshal root alias: %v", err)
			}
			engineJSON, err := json.Marshal(tc.engine)
			if err != nil {
				t.Fatalf("marshal engine type: %v", err)
			}
			if string(rootJSON) != tc.want {
				t.Fatalf("root JSON drifted:\n got %s\nwant %s", rootJSON, tc.want)
			}
			if string(engineJSON) != tc.want {
				t.Fatalf("engine JSON drifted:\n got %s\nwant %s", engineJSON, tc.want)
			}
			if string(rootJSON) != string(engineJSON) {
				t.Fatalf("root/engine JSON parity failed:\n root %s\nengine %s", rootJSON, engineJSON)
			}
		})
	}
}

func TestStateIncidentsMatchesSnapshotOrdering(t *testing.T) {
	t.Parallel()
	state := NewState("test", Config{})
	state.RestoreIncidents([]XDRIncident{
		{ID: "inc-1", Score: 10, CellCgroupID: 1},
		{ID: "inc-2", Score: 20, CellCgroupID: 2},
		{ID: "inc-3", Score: 30, CellCgroupID: 3},
	})
	got := state.Incidents()
	if len(got) != 3 || got[0].ID != "inc-3" || got[1].ID != "inc-2" || got[2].ID != "inc-1" {
		t.Fatalf("Incidents() is not newest-first: %+v", got)
	}
	snapshotIncidents := state.Snapshot().Incidents
	if !reflect.DeepEqual(got, snapshotIncidents) {
		t.Fatalf("Incidents() differs from Snapshot().Incidents:\n got %+v\nwant %+v", got, snapshotIncidents)
	}
	// The returned slice is a copy: mutating it must never change the State or
	// the next view.
	got[0].ID = "mutated"
	got[0].Score = -1
	got = append(got, XDRIncident{ID: "appended"})
	again := state.Incidents()
	if len(again) != 3 || again[0].ID != "inc-3" || again[0].Score != 30 {
		t.Fatalf("Incidents() exposed the State's backing slice: %+v", again)
	}
	if !reflect.DeepEqual(again, snapshotIncidents) {
		t.Fatalf("Incidents() copy changed after caller mutation: %+v", again)
	}
	if snapshot := state.Snapshot().Incidents; !reflect.DeepEqual(snapshot, snapshotIncidents) {
		t.Fatalf("Snapshot().Incidents changed after caller mutation: %+v", snapshot)
	}
	if empty := NewState("test", Config{}).Incidents(); empty != nil {
		t.Fatalf("empty incident window must stay a nil slice, got %#v", empty)
	}
}

func TestCellsCompatDisabledAdapterAndValidator(t *testing.T) {
	t.Parallel()
	adapter := NewGaiaCellsAdapter(defaultConfig().Cells)
	if status := adapter.Status(true); status.Availability != "disabled" || status.Healthy {
		t.Fatalf("disabled adapter status drifted: %+v", status)
	}
	if _, err := adapter.List(); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled adapter List() error = %v", err)
	}
	forged := GaiaCell{
		Version: 1, UUID: "01234567-89ab-cdef-0123-456789abcdef",
		Profile: "browser", Class: "application", CgroupPath: "/tmp/forged", CgroupID: 1,
		PolicyDigest: strings.Repeat("ab", 32), Generation: 1,
		State: "running", NetworkState: "guarded", ObservedAt: time.Now().UTC(),
	}
	if err := validateGaiaCell(forged); err == nil {
		t.Fatal("the root validateGaiaCell wrapper accepted a cell outside the cgroup v2 jail")
	}
}
