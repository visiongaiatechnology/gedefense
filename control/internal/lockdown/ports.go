// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package lockdown

// Welle 3D-5 (S4f): consumer-side ports of the Emergency Lockdown engine. The
// composition root wires these from the State hub, the Gaia Cells adapter, the
// TransactionEngine and the ParserCells manager. No root type is imported here;
// "absent" must be passed as an untyped nil, never as a typed nil pointer.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// EvidencePresence is the dynamic presence of the mandatory ledger. It is
// deliberately separate from state.EvidenceRecorder, which returns nil when no
// ledger is attached, and from state.EvidenceGate, which is open without a ledger.
type EvidencePresence interface {
	EvidenceLedgerPresent() bool
}

// StatePort is the all-or-nothing event, evidence and presence surface the
// engine previously reached through *State. *State implements it.
type StatePort interface {
	state.EventSink
	state.EvidenceRecorder
	EvidencePresence
}

// TransactionReverser is the single TransactionEngine method used by Clear.
// *TransactionEngine implements it, including the "REVERSE "+id guard.
type TransactionReverser interface {
	Reverse(id, confirmation string) (policy.TransactionView, error)
}

// ParserCellsSource is the local Status plus incident-burn surface. The root
// ParserCells manager implements it structurally.
type ParserCellsSource interface {
	state.ParserCellsStatusSource
	BurnForIncident(cgroupID uint64, score int, incidentID, reason string) (bool, error)
}

// CellConfiner is the narrow CellGuard surface the cell phase uses; the root
// cellGuardConfiner adapter implements it.
type CellConfiner interface {
	Confine(cgroupID uint64, action, reason string) (transactionID string, err error)
}

// Ports is the immutable construction-time State surface. Nil fields preserve
// the historical unavailable/no-op branches of the engine.
type Ports struct {
	State        StatePort
	Cells        state.CellsSource
	Transactions TransactionReverser
	ParserCells  ParserCellsSource
}
