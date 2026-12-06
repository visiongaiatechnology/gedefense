// STATUS: DIAMANT VGT SUPREME
package main

// AP 4: dynamic core_mode projection.
//
// The privileged core composes the PING mode text once at load time
// (`rust/gedefense-core/src/ebpf_loader.rs` appends `+titan-exec:<token>` from the
// boot-time exec-gate state) and keeps serving that frozen string. The Titan
// exec-gate mode, however, is changed at runtime through the TITAN_EXEC_* policy
// sync - so after an operator enabled the gate the dashboard still printed the
// startup value `titan-exec:off`, which is exactly the stale claim this projection
// removes.
//
// The control plane already polls the authoritative kernel-side facts through the
// exec-gate syncer (TITAN_EXEC_STATUS every 10 s). This file only *projects* those
// facts into the existing `core_mode` field: the base token and every other
// capability suffix stay byte-identical, and the JSON ABI does not change. When the
// syncer cannot confirm a mode (pending/failed) the token becomes `unknown`; when
// the kernel hook cannot enforce it, the token becomes `inactive`. A missing
// capability (pre-TitanExec core) leaves the field from the core untouched.

import "strings"

const (
	// coreModeOfflineValue is the core-mode string the control plane publishes when
	// the privileged core did not answer. It carries no capability suffix and is
	// deliberately left alone here: "offline" is already the honest answer.
	coreModeOfflineValue = "offline"
	// coreModeTitanExecPrefix is the documented V6 capability suffix prefix.
	coreModeTitanExecPrefix = "titan-exec:"
	// coreModeTitanExecInactive is the core's own token for an unavailable hook.
	coreModeTitanExecInactive = "inactive"
	// coreModeTitanExecUnknown is used while the syncer can neither confirm nor
	// deny a mode (pending/failed). It is deliberately not a mode name.
	coreModeTitanExecUnknown = "unknown"
)

// titanExecCoreModeToken maps the syncer status onto the PING token vocabulary
// (`off|observe|contain|untrusted|strict|inactive`). The second return value is
// false when the syncer carries no trustworthy fact for this installation (no
// exec-gate wiring or a core without the TITAN_EXEC_* capability), in which case
// the core's own token is kept.
func titanExecCoreModeToken(titan *TitanExecStatus) (string, bool) {
	if titan == nil {
		return "", false
	}
	switch titan.State {
	case TitanExecSyncStateApplied:
		if !titan.Enabled {
			return TitanExecModeOff, true
		}
		switch titan.Mode {
		case TitanExecModeOff, TitanExecModeObserve, TitanExecModeContain, TitanExecModeStrict, TitanExecModeUntrusted:
			return titan.Mode, true
		default:
			// Applied without a usable mode name: report the gap instead of
			// echoing the stale boot token.
			return coreModeTitanExecUnknown, true
		}
	case TitanExecSyncStateInactive, TitanExecSyncStateUnavailable:
		// The syncer names the kernel-side reason for a requested mode that cannot
		// be enforced; "inactive" is the core's own honest token for that fact.
		return coreModeTitanExecInactive, true
	case TitanExecSyncStateFailed, TitanExecSyncStatePending:
		// The policy revision exists but its push is not confirmed. The boot token
		// is not evidence of the current mode, so no mode name is claimed.
		return coreModeTitanExecUnknown, true
	case TitanExecSyncStateCapabilityMissing:
		// A pre-TitanExec core also builds a PING string without the suffix; there
		// is no dynamic token to correct and no capability is invented.
		return "", false
	default:
		return "", false
	}
}

// coreModeWithTitanExec rewrites the Titan exec-gate token inside a core-mode
// string with the mode the policy syncer actually applied/polled. Every other
// suffix (`+styx-rx`, `+bpf-lsm-cell`, `+lockdown:...`) is preserved verbatim.
func coreModeWithTitanExec(coreMode string, titan *TitanExecStatus) string {
	token, known := titanExecCoreModeToken(titan)
	if !known {
		return coreMode
	}
	if strings.TrimSpace(coreMode) == "" || strings.EqualFold(strings.TrimSpace(coreMode), coreModeOfflineValue) {
		// No connected core: there is no capability suffix to correct.
		return coreMode
	}
	parts := strings.Split(coreMode, "+")
	replaced := false
	for index, part := range parts {
		if !strings.HasPrefix(part, coreModeTitanExecPrefix) {
			continue
		}
		parts[index] = coreModeTitanExecPrefix + token
		replaced = true
	}
	if !replaced {
		// A mode string without the documented suffix is not rewritten: the control
		// plane never invents an ABI token the core did not publish.
		return coreMode
	}
	return strings.Join(parts, "+")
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
