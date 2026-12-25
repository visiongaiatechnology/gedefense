// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-4 (S4e) compatibility facade for control/internal/parsercells.
//
// The ParserCells manager, host-layer kernel and supervision were extracted from
// the root composition package into the Layer-3 package internal/parsercells.
// What stays here are pure aliases only: the manager type the root State, XDR
// engine, lockdown phases and parser-cell HTTP API keep naming, plus the three
// state/layer constants the unchanged handler and root tests already use.
//
// SCC note: this file deliberately references no root SCC type (no *State, no
// *AirlockInspector, no settings/config facade, no port assertions) and its
// only import is internal/parsercells. It therefore stays outside the largest
// root SCC. Constructors are called directly as parsercells.NewParserCellManager
// / parsercells.NewParserCellKernel from main_wire.go; the Airlock adapter lives
// in main_wire.go as well. Port/alias assertions live in parser_cells_compat_test.go.

import "github.com/visiongaiatechnology/gedefense/control/internal/parsercells"

// ParserCellManager is the historical package-main name for the extracted
// manager. It is a true alias: field layout, method set and error identity are
// those of internal/parsercells.
type ParserCellManager = parsercells.ParserCellManager

// Historical state/layer constants: the single source of truth is internal/parsercells.
const (
	parserCellLayerUnavailable = parsercells.LayerUnavailable
	parserCellStateIsolated    = parsercells.StateIsolated
	parserCellStateBurned      = parsercells.StateBurned
)
