// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"bytes"
	"encoding/json"
	"sort"
)

// equalThreatIntelSettings compares a published revision with the persisted one
// so the module can report an honest apply state.
func equalThreatIntelSettings(a, b ThreatIntelFabricSettings) bool {
	left, errLeft := json.Marshal(a)
	right, errRight := json.Marshal(b)
	if errLeft != nil || errRight != nil {
		return false
	}
	return bytes.Equal(left, right)
}

// sysctlControlCatalog publishes the closed control vocabulary so the dashboard
// renders the real allowlist instead of a hand-maintained copy.
func sysctlControlCatalog() []map[string]any {
	out := make([]map[string]any, 0, len(SysctlControlDefinitions))
	for id, definition := range SysctlControlDefinitions {
		keys := make([]string, 0, len(definition.Values))
		for key := range definition.Values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out = append(out, map[string]any{"id": id, "keys": keys, "mask": definition.Mask})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	return out
}
