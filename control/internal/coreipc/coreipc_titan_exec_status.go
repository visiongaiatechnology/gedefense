// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"errors"
	"strings"
)

// --------------------------------------------------------------- titan exec gate
//
// POINT 1 (docs/POINT1-TITAN-EXEC-GATE.md, ABI-3 §5): the privileged core owns the
// Titan exec-gate maps; the unprivileged control plane may only reach them through
// the authenticated VGT4 channel. Everything below is additive. A core that
// predates the TITAN_EXEC_* command family answers "ERR unknown command"; that maps
// onto ErrTitanExecUnavailable so the caller reports the capability as missing
// instead of treating an old core as an XDR outage. The event text wire (§3.3) is
// deliberately NOT parsed here: P1-T5 owns the bounded all-or-nothing parser and
// consumes the raw payload this client returns.

// ErrTitanExecUnavailable marks the backwards-compatible answer of a core that
// does not implement the TITAN_EXEC_* command family yet. It is a capability fact,
// not an XDR degradation.
var ErrTitanExecUnavailable = errors.New("titan-exec capability unavailable")

// TitanExecStatus reports the kernel-side state, mode and capability facts.
func (c *Client) TitanExecStatus() (TitanExecCoreStatus, error) {
	response, err := c.titanExecCommand("TITAN_EXEC_STATUS")
	if err != nil {
		return TitanExecCoreStatus{}, err
	}
	return parseTitanExecCoreStatus(response)
}

// TitanExecEvents returns the raw §3.3 text wire ("empty" or
// "<dropped>|<record>[,<record>...]"). Parsing is owned by P1-T5
// (control/titan_exec_events.go) so the client stays a transport.
func (c *Client) TitanExecEvents() (string, error) {
	return c.titanExecCommand("TITAN_EXEC_EVENTS")
}

// parseTitanExecCoreStatus decodes the fixed §5 status key list. Key order and the
// closed value vocabularies are part of the ABI; anything else is rejected instead
// of being interpreted.
func parseTitanExecCoreStatus(payload string) (TitanExecCoreStatus, error) {
	if len(payload) == 0 || len(payload) > titanExecMaxStatusPayloadBytes {
		return TitanExecCoreStatus{}, errors.New("core returned an oversized titan exec status")
	}
	order := []string{"status", "mode", "flags", "path", "lsm", "offsets", "entries", "scopes", "epoch"}
	fields := strings.Split(payload, ";")
	if len(fields) != len(order) {
		return TitanExecCoreStatus{}, errors.New("core returned a malformed titan exec status")
	}
	values := make(map[string]string, len(order))
	for index, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok || key != order[index] {
			return TitanExecCoreStatus{}, errors.New("core returned a malformed titan exec status")
		}
		values[key] = value
	}
	switch values["status"] {
	case "applied", "pending", "failed", "inactive", "unavailable":
	default:
		return TitanExecCoreStatus{}, errors.New("core returned an unknown titan exec status state")
	}
	mode, err := titanExecParseUint(values["mode"], 8)
	if err != nil || mode > 4 {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status mode")
	}
	flags, err := titanExecParseUint(values["flags"], 8)
	if err != nil {
		return TitanExecCoreStatus{}, errors.New("core returned invalid titan exec status flags")
	}
	if values["path"] != "bpf-lsm" && values["path"] != "none" {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status path")
	}
	if values["lsm"] != "active" && values["lsm"] != "inactive" {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status lsm")
	}
	if values["offsets"] != "valid" && values["offsets"] != "invalid" {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status offsets")
	}
	entries, err := titanExecParseUint(values["entries"], 32)
	if err != nil || entries > titanExecMaxPolicyEntries {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status entry count")
	}
	scopes, err := titanExecParseUint(values["scopes"], 32)
	if err != nil || scopes > titanExecMaxPolicyScopes {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status scope count")
	}
	if !titanExecValidEpoch(values["epoch"]) {
		return TitanExecCoreStatus{}, errors.New("core returned an invalid titan exec status epoch")
	}
	return TitanExecCoreStatus{
		State: values["status"], Mode: uint8(mode), Flags: uint8(flags),
		Path: values["path"], LSM: values["lsm"], Offsets: values["offsets"],
		Entries: int(entries), Scopes: int(scopes), Epoch: strings.ToLower(values["epoch"]),
	}, nil
}

// Wire/ABI constants mirrored from the root TitanExec settings vocabulary
// (titan_exec_settings.go). While the settings file has not migrated, the
// root compatibility contract test locks these values to the root constants.
const (
	titanExecSupportedVersion             = "titan-exec-v1"
	titanExecScopeFlagJitAllow      uint8 = 1 << 0
	titanExecGlobalFlagRequireCtime uint8 = 1 << 0
	titanExecMaxPolicyEntries             = 65536
	titanExecMaxPolicyScopes              = 4096
)
