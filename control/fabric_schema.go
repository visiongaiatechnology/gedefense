// STATUS: DIAMANT VGT SUPREME
package main

import (
	"net/http"
	"sort"
)

// The Fabric Settings schema registry is the single authoritative description
// of every administrable setting. It carries the server-side validation
// bounds, the apply class, the risk class and the operator-facing description.
// The dashboard renders its Settings surface from this registry, so the UI can
// never drift from the backend contract and can never invent a setting.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 6 and
// section 45 (UI contract tests).

// fabricSettingsSchema is the global settings schema endpoint. It exposes the
// authoritative metadata so the dashboard can render validation, tooltips and
// risk classification from the same source the backend enforces.
func (s *APIServer) fabricSettingsSchema(w http.ResponseWriter, _ *http.Request) {
	modules := make([]string, 0, len(fabricModuleGroups))
	for module := range fabricModuleGroups {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	settings := make([]FabricSettingMetadata, 0, len(fabricSettingIndex))
	for _, module := range modules {
		settings = append(settings, fabricModuleSettings(module)...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apply_classes": []string{FabricApplyHot, FabricApplyReload, FabricApplyDrain, FabricApplyRestart, FabricApplyReboot},
		"risk_levels":   []string{FabricRiskLow, FabricRiskMedium, FabricRiskHigh, FabricRiskCritical},
		"modules":       modules,
		"settings":      settings,
	})
}
