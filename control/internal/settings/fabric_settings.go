// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"encoding/json"
	"strings"
	"time"
)

type NetworkModuleSettings struct {
	Network             NetworkRuntimeSettings `json:"network"`
	ManagementAllowlist []string               `json:"management_allowlist"`
}

type ProtectionModuleSettings struct {
	AutoDegrade bool                      `json:"auto_degrade"`
	Gates       ProtectionRuntimeSettings `json:"gates"`
}

type XDRModuleSettings struct {
	Enabled                bool              `json:"enabled"`
	NetworkSensorEnabled   bool              `json:"network_sensor_enabled"`
	BehaviorEnabled        bool              `json:"behavior_enabled"`
	ScanIntervalMillis     int               `json:"scan_interval_millis"`
	NetworkIntervalSeconds int               `json:"network_interval_seconds"`
	AlertScore             int               `json:"alert_score"`
	ContainScore           int               `json:"contain_score"`
	KillScore              int               `json:"kill_score"`
	EnabledRuleModules     []string          `json:"enabled_rule_modules"`
	CustomRules            []CustomRule      `json:"custom_rules"`
	Advanced               XDRFabricSettings `json:"advanced"`
}

type FabricModuleView struct {
	Module     string         `json:"module"`
	Revision   uint64         `json:"revision"`
	UpdatedAt  time.Time      `json:"updated_at"`
	ApplyState string         `json:"apply_state"`
	Source     string         `json:"source"`
	Settings   interface{}    `json:"settings"`
	Details    map[string]any `json:"details,omitempty"`
	// Migrations names every operator-visible value this document had changed on the
	// operator's behalf during a schema upgrade. An upgrade that edits somebody else's
	// configuration has to say so where that configuration is read.
	Migrations []string `json:"migrations,omitempty"`
}

type FabricSettingDiff struct {
	Key        string      `json:"key"`
	OldValue   interface{} `json:"old_value"`
	NewValue   interface{} `json:"new_value"`
	Risk       string      `json:"risk"`
	ApplyClass string      `json:"apply_class"`
}

type FabricSettingsPreview struct {
	Module           string              `json:"module"`
	ExpectedRevision uint64              `json:"expected_revision"`
	CurrentRevision  uint64              `json:"current_revision"`
	Valid            bool                `json:"valid"`
	RequiresRestart  bool                `json:"requires_restart"`
	HighestRisk      string              `json:"highest_risk"`
	Diff             []FabricSettingDiff `json:"diff"`
}

type FabricModuleMutation struct {
	ExpectedRevision uint64          `json:"expected_revision"`
	Settings         json.RawMessage `json:"settings"`
}

type FabricRollbackRequest struct {
	Revision uint64 `json:"revision"`
}

func fabricModuleName(raw string) (string, bool) {
	module := strings.ToLower(strings.TrimSpace(raw))
	switch module {
	case "kinetic", "network", "protection", "xdr", "l7", "threat_intel", "hardening", "integrity", "boot_trust", "policy_trust", "forensics", "system", "detection", "styx", "titan_exec", "parser_cells", "lockdown", "witness",
		"web_exposure", "worker_guard", "tls_sensor", "lpe_guard", "edge_proxy":
		return module, true
	default:
		return "", false
	}
}
