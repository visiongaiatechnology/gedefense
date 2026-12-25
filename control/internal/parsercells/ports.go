// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): injected dependency ports of the ParserCells manager/kernel.
//
// The manager no longer holds a *State (root) or an *AirlockInspector (root):
// StatePort composes the three narrow Layer-2c write ports it actually used, and
// ExportScanner is the only Airlock call the untrusted-export import needs. The
// root composition wires the concrete *State and an adapter over *AirlockInspector
// (main_wire.go); nil keeps the historical "no State / no Airlock" semantics and
// must always be an untyped nil, never a typed nil.

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// StatePort is the former *State surface of the manager: one all-or-nothing
// port composed of the three narrow state ports (events, evidence, gate).
// *State implements it directly; nil keeps the historical state==nil semantics
// (no events, no evidence, no gate check). It must never be a typed nil.
type StatePort interface {
	state.EventSink
	state.EvidenceRecorder
	state.EvidenceGate
}

// ExportScanResult is the narrow Airlock view the import path consumes.
type ExportScanResult struct {
	IsClean    bool
	Sanitized  bool
	ThreatType string
}

// ExportScanner decouples the Layer-3 import path from the root *AirlockInspector.
type ExportScanner interface {
	ScanExport(filename string, data []byte) (ExportScanResult, error)
}

// HostFacts is the host-fact subset that drives the BPF-LSM/Apply decision.
type HostFacts struct {
	HasBPFLSM bool
}

// Ports are the injected manager dependencies. Every field is optional; a nil
// field keeps the historical fail-closed/default semantics.
type Ports struct {
	State    StatePort               // optional; nil = no events/evidence/gate
	Settings *settings.SettingsStore // optional; nil = defaults
	Kernel   *ParserCellKernel       // optional; nil = no host layers
	Airlock  ExportScanner           // optional; nil = "airlock-unavailable"
	Client   Transport               // optional; nil = new VGT5 client from cfg
	Now      func() time.Time        // optional; nil = time.Now().UTC()
}
