// STATUS: DIAMANT VGT SUPREME
//
// Wave 2C: pure Titan exec-gate core-mode projection (Layer 2c).
//
// AP 4 dynamic core_mode projection. The privileged core composes the PING mode
// text once at load time (`rust/gedefense-core/src/ebpf_loader.rs` appends
// `+titan-exec:<token>` from the boot-time exec-gate state) and keeps serving
// that frozen string. The Titan exec-gate mode, however, is changed at runtime
// through the TITAN_EXEC_* policy sync - so after an operator enabled the gate
// the dashboard still printed the startup value `titan-exec:off`, which is
// exactly the stale claim this projection removes.
//
// The control plane already polls the authoritative kernel-side facts through
// the exec-gate syncer (TITAN_EXEC_STATUS every 10 s). This file only *projects*
// those facts into the existing `core_mode` field: the base token and every
// other capability suffix stay byte-identical, and the JSON ABI does not
// change. When the syncer cannot confirm a mode (pending/failed) the token
// becomes `unknown`; when the kernel hook cannot enforce it, the token becomes
// `inactive`. A missing capability (pre-TitanExec core) leaves the field from
// the core untouched.
//
// The historical package-main functions took *TitanExecStatus; the root facade
// control/status_core_mode.go maps that root DTO to the neutral TitanExecMode
// input (nil stays "no wiring", handled by the facade before delegation).
package state

import (
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	// CoreModeOfflineValue is the core-mode string the control plane publishes
	// when the privileged core did not answer. It carries no capability suffix
	// and is deliberately left alone here: "offline" is already the honest answer.
	CoreModeOfflineValue = "offline"
	// CoreModeTitanExecPrefix is the documented V6 capability suffix prefix.
	CoreModeTitanExecPrefix = "titan-exec:"
	// CoreModeTitanExecInactive is the core's own token for an unavailable hook.
	CoreModeTitanExecInactive = "inactive"
	// CoreModeTitanExecUnknown is used while the syncer can neither confirm nor
	// deny a mode (pending/failed). It is deliberately not a mode name.
	CoreModeTitanExecUnknown = "unknown"
)

// TitanExecMode is the neutral exec-gate fact the projection consumes: the
// syncer state, whether the gate is enabled and the requested mode name. It is
// a plain value, independent of the root *TitanExecStatus wire DTO.
type TitanExecMode struct {
	State   string
	Enabled bool
	Mode    string
}

// The exec-gate sync-state vocabulary is owned by the root syncer
// (control/titan_exec_syncer_status.go, TitanExecSyncState*). The neutral
// projection receives the state as a plain string; these unexported mirrors pin
// the wire values this pure projector understands.
const (
	titanExecSyncStateApplied           = "applied"
	titanExecSyncStatePending           = "pending"
	titanExecSyncStateFailed            = "failed"
	titanExecSyncStateInactive          = "inactive"
	titanExecSyncStateUnavailable       = "unavailable"
	titanExecSyncStateCapabilityMissing = "capability-missing"
)

// TitanExecCoreModeToken maps the syncer status onto the PING token vocabulary
// (`off|observe|contain|untrusted|strict|inactive`). The second return value is
// false when the syncer carries no trustworthy fact for this installation (no
// exec-gate wiring or a core without the TITAN_EXEC_* capability), in which case
// the core's own token is kept.
func TitanExecCoreModeToken(titan TitanExecMode) (string, bool) {
	switch titan.State {
	case titanExecSyncStateApplied:
		if !titan.Enabled {
			return settings.TitanExecModeOff, true
		}
		switch titan.Mode {
		case settings.TitanExecModeOff, settings.TitanExecModeObserve, settings.TitanExecModeContain, settings.TitanExecModeStrict, settings.TitanExecModeUntrusted:
			return titan.Mode, true
		default:
			// Applied without a usable mode name: report the gap instead of
			// echoing the stale boot token.
			return CoreModeTitanExecUnknown, true
		}
	case titanExecSyncStateInactive, titanExecSyncStateUnavailable:
		// The syncer names the kernel-side reason for a requested mode that cannot
		// be enforced; "inactive" is the core's own honest token for that fact.
		return CoreModeTitanExecInactive, true
	case titanExecSyncStateFailed, titanExecSyncStatePending:
		// The policy revision exists but its push is not confirmed. The boot token
		// is not evidence of the current mode, so no mode name is claimed.
		return CoreModeTitanExecUnknown, true
	case titanExecSyncStateCapabilityMissing:
		// A pre-TitanExec core also builds a PING string without the suffix; there
		// is no dynamic token to correct and no capability is invented.
		return "", false
	default:
		return "", false
	}
}

// CoreModeWithTitanExec rewrites the Titan exec-gate token inside a core-mode
// string with the mode the policy syncer actually applied/polled. Every other
// suffix (`+styx-rx`, `+bpf-lsm-cell`, `+lockdown:...`) is preserved verbatim.
func CoreModeWithTitanExec(coreMode string, titan TitanExecMode) string {
	token, known := TitanExecCoreModeToken(titan)
	if !known {
		return coreMode
	}
	if strings.TrimSpace(coreMode) == "" || strings.EqualFold(strings.TrimSpace(coreMode), CoreModeOfflineValue) {
		// No connected core: there is no capability suffix to correct.
		return coreMode
	}
	parts := strings.Split(coreMode, "+")
	replaced := false
	for index, part := range parts {
		if !strings.HasPrefix(part, CoreModeTitanExecPrefix) {
			continue
		}
		parts[index] = CoreModeTitanExecPrefix + token
		replaced = true
	}
	if !replaced {
		// A mode string without the documented suffix is not rewritten: the control
		// plane never invents an ABI token the core did not publish.
		return coreMode
	}
	return strings.Join(parts, "+")
}
