// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-3 (S4d) compatibility facade for control/internal/gaiacells.
//
// The Gaia Cells adapter, the local cgroup-v2 registry, the isolation
// transaction applier and the CellGuard moved into the Layer-3 package
// internal/gaiacells. This file keeps every historical package-main name
// available for the unchanged root handlers, XDR correlator, lockdown wiring
// and root tests. It contains no protocol, validation, registry, transaction
// or guard logic: only aliases, thin delegation wrappers and the narrow
// CellConfiner adapter the lockdown engine consumes.
//
// SCC note: this file deliberately references no root SCC type (no *State, no
// Snapshot, no XDRIncident, no state_compat.go) and no port assertions. Its only
// imports are internal/gaiacells, internal/state and internal/config, all
// lower-layer packages; therefore it stays outside the largest root SCC.
// State-based assertions live in cells_compat_test.go only.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/gaiacells"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// S3a aliases: the Gaia Cells status DTOs remain State-owned. They are true
// aliases, so field layout and JSON wire format stay byte-identical.
type GaiaCell = statecore.GaiaCell
type GaiaCellsStatus = statecore.GaiaCellsStatus

// CellsSource is the State-held read port (Status + List) owned by Layer 2c.
// state.go names it through this alias so the State never imports Layer 3.
type CellsSource = statecore.CellsSource

// Historical engine names: true aliases, so field layout, method sets, JSON
// tags and error identity are those of internal/gaiacells.
type (
	GaiaCellsAdapter       = gaiacells.Adapter
	CellGuard              = gaiacells.Guard
	CellConfinementStatus  = gaiacells.ConfinementStatus
	CellConfineResult      = gaiacells.ConfineResult
	CellTransactionApplier = gaiacells.TransactionApplier
	cellIsolationRequest   = gaiacells.IsolationRequest
)

// Historical transaction constants: the single source of truth is
// internal/gaiacells.
const (
	cellTransactionType   = gaiacells.TransactionType
	cellTransactionSchema = gaiacells.TransactionSchema
)

func NewGaiaCellsAdapter(cfg config.CellsConfig) *GaiaCellsAdapter {
	return gaiacells.NewAdapter(cfg)
}

func NewCellTransactionApplier(cells *GaiaCellsAdapter) *CellTransactionApplier {
	return gaiacells.NewTransactionApplier(cells)
}

func validateGaiaCell(cell GaiaCell) error {
	return gaiacells.ValidateCell(cell)
}

// cellGuardConfiner is the narrow CellGuard surface the lockdown cell phase
// uses (lockdown_phases.go): only the transaction id and the error. It keeps
// the concrete guard and the CellConfineResult out of lockdown.go.
type cellGuardConfiner struct{ guard *CellGuard }

func (c cellGuardConfiner) Confine(cgroupID uint64, action, reason string) (string, error) {
	result, err := c.guard.Confine(cgroupID, action, reason)
	if err != nil {
		return "", err
	}
	return result.Transaction, nil
}
