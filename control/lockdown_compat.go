// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-5 (S4f) compatibility facade for control/internal/lockdown.
//
// The Emergency Lockdown engine moved into the Layer-3 package internal/lockdown.
// This file keeps the historical package-main names for the unchanged API, XDR,
// server and test call sites. It contains aliases and two thin delegation
// wrappers only: no *State reference, no settings/state facade and no port
// assertions. Port wiring lives in main_runtime.go; compile-time pins live in
// lockdown_compat_test.go. Its only import is internal/lockdown, so it stays
// outside the largest root SCC.

import "github.com/visiongaiatechnology/gedefense/control/internal/lockdown"

// Historical type names. True aliases preserve method sets, field layout and
// error identity for server.go, xdr.go, lockdown_api.go and the root tests.
type (
	LockdownEngine           = lockdown.LockdownEngine
	LockdownEngineConfig     = lockdown.LockdownEngineConfig
	LockdownPorts            = lockdown.Ports
	CellConfiner             = lockdown.CellConfiner
	lockdownTriggerCandidate = lockdown.TriggerCandidate
)

// Historical engine error names. The exported internal names are the single
// source of truth; errors.Is identity is preserved across the facade.
var (
	errLockdownDisabled        = lockdown.ErrLockdownDisabled
	errLockdownLatched         = lockdown.ErrLockdownLatched
	errLockdownNotLatched      = lockdown.ErrLockdownNotLatched
	errLockdownBusy            = lockdown.ErrLockdownBusy
	errLockdownEpochMismatch   = lockdown.ErrLockdownEpochMismatch
	errLockdownCoreUnavailable = lockdown.ErrLockdownCoreUnavailable
	errLockdownCapabilityMiss  = lockdown.ErrLockdownCapabilityMiss
	errLockdownCooldown        = lockdown.ErrLockdownCooldown
	errLockdownSourcesPending  = lockdown.ErrLockdownSourcesPending
)

// NewLockdownEngine delegates to the extracted constructor.
func NewLockdownEngine(cfg LockdownEngineConfig) (*LockdownEngine, error) {
	return lockdown.NewLockdownEngine(cfg)
}

// lockdownFingerprint delegates to the extracted bounded fingerprint helper.
func lockdownFingerprint(parts ...string) string {
	return lockdown.Fingerprint(parts...)
}
