// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

// Package gaiacells is the Layer-3 Gaia Cells engine: the versioned runtime
// adapter, the local cgroup-v2 registry fallback, the cell isolation
// transaction applier and the automatic CellGuard.
//
// Welle 3D-3 (S4d) moved the engine out of the root package. The engine owns no
// root pointer and no State pointer: the guard receives its complete State
// surface as narrow consumer-side ports (GuardPorts), while the adapter, the
// local registry and the transaction applier stay self-contained. The root
// composition wires *State, the *TransactionEngine wrapper and the
// *ParserCellManager; the production compatibility facade in
// control/cells_compat.go holds the historical names.
package gaiacells

import (
	"encoding/json"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// TransactionPort is the transaction-engine slice the guard uses. The root
// *TransactionEngine wrapper satisfies it; Apply must keep the deliberate-action
// confirmation guard ("APPLY <id>"). A nil port keeps the historical
// "the transaction engine is unavailable" branch.
type TransactionPort interface {
	Preview(kind, summary, reason string, payload json.RawMessage) (policy.TransactionView, error)
	Apply(id, confirmation string) (policy.TransactionView, error)
}

// ParserCellsBurner is the one ParserCellManager method the guard dispatches
// to. *ParserCellManager satisfies it; a nil port means "no managed parser
// cells", so the legacy freeze/revoke path is unchanged. The parser-ephemeral
// cell is always burned before the legacy confinement is considered.
type ParserCellsBurner interface {
	BurnForIncident(cgroupID uint64, score int, incidentID, reason string) (bool, error)
}

// GuardPorts is the complete State surface of the guard. Nil fields keep the
// historical "unavailable/no-op" branches. Never pass a typed nil pointer:
// leave the field unset (untyped nil) when a dependency is absent.
type GuardPorts struct {
	Cells        state.CellsSource
	Incidents    state.IncidentWindowSource
	Transactions TransactionPort
	ParserCells  ParserCellsBurner
	Events       state.EventSink
}
