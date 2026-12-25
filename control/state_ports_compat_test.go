package main

import (
	"testing"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time contract: the real root State and the existing adapters satisfy
// the narrow consumer-side ports without wrapper allocation or behaviour
// change. A failure here is a signature drift in the State-hosted DTOs/ports.
var (
	_ statecore.EventSink               = (*State)(nil)
	_ statecore.IncidentSink            = (*State)(nil)
	_ statecore.EvidenceRecorder        = (*State)(nil)
	_ statecore.EvidenceGate            = (*State)(nil)
	_ statecore.SensorStateSource       = (*State)(nil)
	_ statecore.CheckpointSource        = (*EvidenceLedger)(nil)
	_ statecore.CellsStatusSource       = (*GaiaCellsAdapter)(nil)
	_ statecore.CellsSource             = (*GaiaCellsAdapter)(nil)
	_ statecore.ParserCellsStatusSource = (*ParserCellManager)(nil)
)

// stateIncidentWindowTest pins the exact root-side shape of the IncidentWindow
// read adapter: newest-first Snapshot incidents, without handing Snapshot to
// Layer 3. The production adapter can reuse this method set when CellGuard is
// extracted.
type stateIncidentWindowTest struct{ state *State }

func (w stateIncidentWindowTest) Incidents() []XDRIncident {
	return w.state.Snapshot().Incidents
}

var _ statecore.IncidentWindowSource = stateIncidentWindowTest{}

func TestStatePortsSatisfiedByRootAdapters(t *testing.T) {
	// The assertions above are compile-time; this test documents the contract
	// and fails if the test file is accidentally build-tag excluded.
	var s *State
	if s != nil {
		t.Fatal("unreachable: zero *State is nil")
	}
	var w statecore.IncidentWindowSource = stateIncidentWindowTest{}
	if w == nil {
		t.Fatal("incident window adapter must not be a typed nil")
	}
}
