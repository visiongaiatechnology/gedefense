package state

import (
	"reflect"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// fakePorts implements every port in ports.go without touching State or any
// engine. The compile-time assertions below are the contract test: the root
// package separately pins that the real *State / adapters satisfy them.
type fakePorts struct {
	events     []Event
	incidents  []XDRIncident
	records    []evidence.Record
	gateReason string
	gateErr    error
	sensor     string
	cells      []GaiaCell
	parsers    settings.ParserCellsStatus
	incidentsW []XDRIncident
}

var (
	_ EventSink            = (*fakePorts)(nil)
	_ IncidentSink         = (*fakePorts)(nil)
	_ EvidenceRecorder     = (*fakePorts)(nil)
	_ EvidenceGate         = (*fakePorts)(nil)
	_ SensorStateSource    = (*fakePorts)(nil)
	_ CellsStatusSource    = (*fakePorts)(nil)
	_ CellsSource          = (*fakePorts)(nil)
	_ IncidentWindowSource = (*fakePorts)(nil)
)

func (f *fakePorts) AddEvent(e Event)          { f.events = append(f.events, e) }
func (f *fakePorts) AddIncident(i XDRIncident) { f.incidents = append(f.incidents, i) }
func (f *fakePorts) RecordEvidence(r evidence.Record) error {
	f.records = append(f.records, r)
	return nil
}
func (f *fakePorts) EvidenceGateCondition() (string, error) { return f.gateReason, f.gateErr }
func (f *fakePorts) XDRSensorState() string                 { return f.sensor }
func (f *fakePorts) Status(bool) GaiaCellsStatus            { return GaiaCellsStatus{Cells: f.cells} }
func (f *fakePorts) List() ([]GaiaCell, error)              { return f.cells, nil }
func (f *fakePorts) Incidents() []XDRIncident               { return f.incidentsW }

// ParserCellsStatusSource needs Status() settings.ParserCellsStatus; the
// CellsStatusSource above needs Status(bool) GaiaCellsStatus, so a single
// concrete type cannot satisfy both. parserFake keeps the parser port separate
// and pins the exact signature.
type parserFake struct{ s settings.ParserCellsStatus }

func (p parserFake) Status() settings.ParserCellsStatus { return p.s }

var _ ParserCellsStatusSource = parserFake{}

func TestPortsAreNarrow(t *testing.T) {
	f := &fakePorts{}
	f.AddEvent(Event{})
	f.AddIncident(XDRIncident{})
	if err := f.RecordEvidence(evidence.Record{}); err != nil {
		t.Fatalf("RecordEvidence: %v", err)
	}
	if reason, err := f.EvidenceGateCondition(); reason != "" || err != nil {
		// Only checks the zero-value contract; the real gate is pinned in root.
		t.Fatalf("unexpected zero gate")
	}
	_ = f.XDRSensorState()
	_ = f.Status(true)
	if cells, err := f.List(); err != nil || len(cells) != 0 {
		t.Fatalf("List: %v %v", cells, err)
	}
	if p := (parserFake{}).Status(); !reflect.DeepEqual(p, settings.ParserCellsStatus{}) {
		t.Fatalf("unexpected parser status: %+v", p)
	}
	if f.Incidents() != nil {
		t.Fatal("unexpected incidents")
	}
	if len(f.events) != 1 || len(f.incidents) != 1 || len(f.records) != 1 {
		t.Fatalf("ports did not retain writes: %d %d %d", len(f.events), len(f.incidents), len(f.records))
	}
}
