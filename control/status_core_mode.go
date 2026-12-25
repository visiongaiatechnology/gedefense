// STATUS: DIAMANT VGT SUPREME
package main

// AP 4: dynamic core_mode projection - root adapter.
//
// The pure token/suffix projection lives in Layer 2c
// (control/internal/state/core_mode.go). This file keeps every historical
// package-main name and signature: the wrappers map the root *TitanExecStatus
// DTO onto the neutral state.TitanExecMode input (a nil pointer means "no
// exec-gate wiring" and is handled here before delegation). The Snapshot stays
// root, so applyDynamicCoreMode keeps decorating the dashboard snapshot in
// place and rewrites only the core domain.
//
// The base token and every other capability suffix stay byte-identical, and the
// JSON ABI does not change. When the syncer cannot confirm a mode
// (pending/failed) the token becomes `unknown`; when the kernel hook cannot
// enforce it, the token becomes `inactive`. A missing capability (pre-TitanExec
// core) leaves the field from the core untouched.

import (
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	// coreModeOfflineValue is the core-mode string the control plane publishes when
	// the privileged core did not answer. It carries no capability suffix and is
	// deliberately left alone here: "offline" is already the honest answer.
	coreModeOfflineValue = statecore.CoreModeOfflineValue
	// coreModeTitanExecPrefix is the documented V6 capability suffix prefix.
	coreModeTitanExecPrefix = statecore.CoreModeTitanExecPrefix
	// coreModeTitanExecInactive is the core's own token for an unavailable hook.
	coreModeTitanExecInactive = statecore.CoreModeTitanExecInactive
	// coreModeTitanExecUnknown is used while the syncer can neither confirm nor
	// deny a mode (pending/failed). It is deliberately not a mode name.
	coreModeTitanExecUnknown = statecore.CoreModeTitanExecUnknown
)

// titanExecModeInput projects the root exec-gate wire DTO onto the neutral
// Layer-2c input. The caller handles the nil "no wiring" case.
func titanExecModeInput(titan *TitanExecStatus) statecore.TitanExecMode {
	return statecore.TitanExecMode{State: titan.State, Enabled: titan.Enabled, Mode: titan.Mode}
}

// titanExecCoreModeToken keeps the historical package-main signature and
// delegates to the pure projection. A nil projection keeps the core's token.
func titanExecCoreModeToken(titan *TitanExecStatus) (string, bool) {
	if titan == nil {
		return "", false
	}
	return statecore.TitanExecCoreModeToken(titanExecModeInput(titan))
}

// coreModeWithTitanExec keeps the historical package-main signature and
// delegates to the pure projection. A nil projection keeps the core mode
// string untouched.
func coreModeWithTitanExec(coreMode string, titan *TitanExecStatus) string {
	if titan == nil {
		return coreMode
	}
	return statecore.CoreModeWithTitanExec(coreMode, titanExecModeInput(titan))
}

// applyDynamicCoreMode decorates one dashboard snapshot in place. The projection
// is a read-only view: the stored state keeps the raw PING string, so a syncer
// that is temporarily unavailable cannot corrupt the boot fact.
func applyDynamicCoreMode(snapshot *Snapshot) {
	if snapshot == nil {
		return
	}
	projected := coreModeWithTitanExec(snapshot.CoreMode, snapshot.TitanExec)
	if projected == snapshot.CoreMode {
		return
	}
	snapshot.CoreMode = projected
	// The protection-domain row renders the same core mode; leaving it stale while
	// the top-level field is corrected would ship two values for one fact in a
	// single response.
	for index := range snapshot.Protection.Domains {
		if snapshot.Protection.Domains[index].Name == "core" {
			snapshot.Protection.Domains[index].Mode = projected
		}
	}
}
