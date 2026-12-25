// STATUS: DIAMANT VGT SUPREME
//
// Wave 3 / State-Hub S4a: narrow consumer-side ports over State-owned DTOs and
// operations. The root *State (and the existing root adapters) satisfy these
// interfaces without behaviour changes; engines in Layer 3 depend only on the
// slices they actually use. This file intentionally adds no new module import:
// internal/evidence and internal/settings are already imported by this package.
package state

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// EventSink is the narrow write surface for operator-visible events.
// *State implements it: AddEvent records evidence, appends to the bounded
// event store and notifies subscribers.
type EventSink interface {
	AddEvent(Event)
}

// IncidentSink is the State incident store surface (not appendIncident).
// *State implements it: AddIncident normalizes severity, appends, increments
// XDR counters and then ingests into cases.
type IncidentSink interface {
	AddIncident(XDRIncident)
}

// EvidenceRecorder commits one record to the mandatory evidence ledger.
// *State implements it; a missing ledger still returns nil.
type EvidenceRecorder interface {
	RecordEvidence(evidence.Record) error
}

// EvidenceGate reports why the evidence gate is closed; open = ("", nil).
// *State implements it.
type EvidenceGate interface {
	EvidenceGateCondition() (string, error)
}

// SensorStateSource exposes the XDR sensor label for checkpoint mapping.
// *State implements it.
type SensorStateSource interface {
	XDRSensorState() string
}

// CheckpointSource is the exact evidence-ledger slice the witness needs:
// a coherent durable head and the ledger-owned signing callback.
// *EvidenceLedger implements both via promoted *evidence.Ledger methods.
// Nil interface means "no ledger attached"; root must not pass a typed nil.
type CheckpointSource interface {
	Checkpoint() (evidence.CheckpointView, error)
	WitnessCheckpointSigner() func(digest []byte) ([]byte, error)
}

// CellsStatusSource is what State/Snapshot and the cells status API need.
// *gaiacells.Adapter implements it: Status(force bool) GaiaCellsStatus.
type CellsStatusSource interface {
	Status(refresh bool) GaiaCellsStatus
}

// CellsSource is the State-held read port while CellGuard/Lockdown still use
// State.Cells().List(); *gaiacells.Adapter implements both methods. It keeps
// the engine slices compilable without changing their call sites; a later
// slice can narrow this to CellsStatusSource when those callers are ported.
type CellsSource interface {
	CellsStatusSource
	List() ([]GaiaCell, error)
}

// ParserCellsStatusSource is what State.Snapshot needs; Status() is local
// and never contacts the helper.
type ParserCellsStatusSource interface {
	Status() settings.ParserCellsStatus
}

// IncidentWindowSource is the read side CellGuard needs. Implementations
// must return the same newest-first snapshot order as State.Snapshot; the root
// adapter uses Snapshot().Incidents and must not hand Snapshot to Layer 3.
type IncidentWindowSource interface {
	Incidents() []XDRIncident
}
