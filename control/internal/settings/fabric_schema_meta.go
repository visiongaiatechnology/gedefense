// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"sort"
	"strings"
)

// Fabric apply classes (plan section 7).
const (
	FabricApplyHot     = "HOT"
	FabricApplyReload  = "RELOAD"
	FabricApplyDrain   = "DRAIN"
	FabricApplyRestart = "RESTART"
	FabricApplyReboot  = "REBOOT"
)

// Fabric risk levels (plan section 11).
const (
	FabricRiskLow      = "low"
	FabricRiskMedium   = "medium"
	FabricRiskHigh     = "high"
	FabricRiskCritical = "critical"
)

// Fabric value types drive server-side decoding and client-side rendering.
const (
	FabricTypeInteger = "integer"
	FabricTypeBoolean = "boolean"
	FabricTypeEnum    = "enum"
	FabricTypeText    = "text"
	FabricTypePath    = "path"
	FabricTypePorts   = "ports"
	FabricTypeList    = "list"
	FabricTypeJSON    = "json"
)

type FabricSettingMetadata struct {
	Key          string   `json:"key"`
	Module       string   `json:"module"`
	Group        string   `json:"group"`
	Label        string   `json:"label"`
	Type         string   `json:"type"`
	Unit         string   `json:"unit,omitempty"`
	Minimum      *int     `json:"minimum,omitempty"`
	Maximum      *int     `json:"maximum,omitempty"`
	Enum         []string `json:"enum,omitempty"`
	Default      any      `json:"default,omitempty"`
	ApplyClass   string   `json:"apply_class"`
	Risk         string   `json:"risk"`
	Description  string   `json:"description"`
	RequiresWait bool     `json:"requires_management_survival_check,omitempty"`
}

type FabricSettingDefinition struct {
	module string
	group  string
	key    string
	label  string
	kind   string
	unit   string
	def    any
	class  string
	risk   string
	desc   string
	min    *int
	max    *int
	enum   []string
}

func intPtr(value int) *int { return &value }

var (
	FabricSettingIndex = map[string]FabricSettingMetadata{}
	FabricSchemaGroups = map[string][]FabricSettingMetadata{}
)

func fabricSettingKey(module, key string) string { return module + "." + key }

func init() {
	for _, definition := range FabricSettingDefinitions {
		meta := FabricSettingMetadata{
			Key: definition.key, Module: definition.module, Group: definition.group,
			Label: definition.label, Type: definition.kind, Unit: definition.unit,
			Minimum: definition.min, Maximum: definition.max, Enum: definition.enum,
			Default: definition.def, ApplyClass: definition.class, Risk: definition.risk,
			Description: definition.desc,
		}
		indexKey := fabricSettingKey(definition.module, definition.key)
		FabricSettingIndex[indexKey] = meta
		FabricSchemaGroups[definition.module] = append(FabricSchemaGroups[definition.module], meta)
	}
	for module := range FabricSchemaGroups {
		group := FabricSchemaGroups[module]
		sort.SliceStable(group, func(i, j int) bool { return group[i].Key < group[j].Key })
		FabricSchemaGroups[module] = group
	}
}

// fabricSettingFor resolves the authoritative metadata for a flattened diff
// key such as "advanced.worker_count" inside a module namespace.
func fabricSettingFor(module, key string) (FabricSettingMetadata, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	meta, ok := FabricSettingIndex[fabricSettingKey(module, key)]
	return meta, ok
}

// fabricModuleSettings returns the full schema of one module in a stable
// order that preserves the operator-facing group sequence.
func fabricModuleSettings(module string) []FabricSettingMetadata {
	if _, ok := FabricModuleGroups[module]; !ok {
		return nil
	}
	order := FabricModuleGroups[module]
	out := make([]FabricSettingMetadata, 0, len(FabricSchemaGroups[module]))
	for _, group := range order {
		for _, meta := range FabricSchemaGroups[module] {
			if meta.Group == group {
				out = append(out, meta)
			}
		}
	}
	return out
}

// FabricModuleGroups lists the operator-facing group order per module. Groups
// missing from this table are appended alphabetically.
var FabricModuleGroups = map[string][]string{
	"kinetic":      {"Engine & Response", "Rate, Flood & Portscan", "Botnet / Subnet Correlation", "Service Classification"},
	"network":      {"CIDR Policy Limits", "Management Survival"},
	"detection":    {"Post-Exploitation Rules", "Protected Surface"},
	"protection":   {"Fabric Safety"},
	"xdr":          {"Engine & Sensors", "Scanning & Pipeline", "Decision Scores & Response", "Behavior Learning", "Process Scope", "Rule Modules"},
	"l7":           {"Engine", "Request Limits", "Scores", "Client Rate Limiting", "Sensitive Path Limiting", "Peer Authentication", "Inline Edge", "TLS Defense", "L7 Rule Registry"},
	"threat_intel": {"Global", "Resource Bounds", "Transport Safety", "Validation", "Retry", "Kernel Apply", "Feed Sources"},
	"hardening":    {"Posture", "Sysctl Profiles", "Morpheus RASP", "Deception", "Airlock"},
	"integrity":    {"File Integrity", "Chronos", "Package Integrity", "Evidence Ledger"},
	"boot_trust":   {"Evidence Cache", "TPM Attestation", "Platform Anchors", "Kernel Command Line", "Resource Bounds"},
	"policy_trust": {"Signature Enforcement", "Verification", "Resource Bounds"},
	"forensics":    {"Cases", "Export", "Quarantine"},
	"system":       {"Dashboard", "Resource Bounds", "Core IPC"},
	"styx":         {"Kernel Egress Enforcement", "Per-Cell Policy", "DNS Pinning"},
	"titan_exec":   {"Kernel Exec Gate", "Allowlist Sources", "Per-Cgroup Scopes", "Resource Bounds"},
	"parser_cells": {"Parser Cells", "Resource Limits", "Incident Response"},
	"lockdown":     {"Emergency Lockdown", "Trigger Sources", "Isolation Phases", "Resource Bounds"},
	"witness":      {"Transport", "Checkpoint Policy", "Outbox & Retry", "Escalation"},
	"web_exposure": {"Detection", "Probe & Advisories", "Bounds"},
	"worker_guard": {"Registry", "Crash Storm", "Enforcement"},
	"tls_sensor":   {"Capture", "Budget & Storm", "Response"},
	"lpe_guard":    {"Socket Policy", "StyX Profile", "Kernel Baseline"},
	"edge_proxy":   {"Listener", "Hard Limits", "Upstream & WAF"},
}

// fabricModuleRestartClass reports every restart-class key of one module so the
// runtime can distinguish "persisted but not yet active" from "active".
func fabricModuleRestartClass(module string) []string {
	keys := fabricModuleSettings(module)
	out := make([]string, 0, len(keys))
	for _, meta := range keys {
		if meta.ApplyClass == FabricApplyRestart || meta.ApplyClass == FabricApplyReboot || meta.ApplyClass == FabricApplyDrain {
			out = append(out, meta.Key)
		}
	}
	sort.Strings(out)
	return out
}
