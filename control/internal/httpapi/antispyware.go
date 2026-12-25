// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"net/http"
	"strings"
	"time"
)

// AntispywarePlaneSnapshot carries the bounded state strings and payloads for GET /api/v1/antispyware/status.
type AntispywarePlaneSnapshot struct {
	Version       string
	UIBuild       string
	ReleasePhase  string
	XDREnabled    bool
	XDRMode       string
	CoreConnected bool
	Sensor        string
	PlaneStates   []string
	TitanApplied  bool
	StyxActive    bool
	LPEMode       string
	LPECapability string
	LPEReason     string
	ChameleonMode string
	ChameleonOn   bool
	ChameleonRoot string
	SelfGuard     any
	ExecInode     any
	BPFGuard      any
	CrossView     any
	KernelHooks   any
	Persistence   any
	DNS           any
	StyxPhase2    any
	Styx          any
	SBCFusion     any
	SecCrit       any
	Credential    any
	Ransom        any
	TitanExec     any
}

// AntispywareHost is the narrow Layer-4 port for GET /api/v1/antispyware/status.
type AntispywareHost interface {
	Snapshot() AntispywarePlaneSnapshot
}

// HandleAntispywareStatus serves GET /api/v1/antispyware/status.
func HandleAntispywareStatus(host AntispywareHost, w http.ResponseWriter, _ *http.Request) {
	p := host.Snapshot()
	fanotifyActive := p.CoreConnected && strings.Contains(strings.ToLower(p.Sensor), "fanotify-exec")
	activePlanes := 0
	for _, st := range p.PlaneStates {
		if st == "active" || st == "enforcing" || st == "enforced" {
			activePlanes++
		}
	}
	if fanotifyActive {
		activePlanes++
	}
	if p.TitanApplied || p.StyxActive {
		activePlanes++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC(),
		"summary": map[string]any{
			"version":         p.Version,
			"ui_build":        p.UIBuild,
			"release_phase":   p.ReleasePhase,
			"xdr_enabled":     p.XDREnabled,
			"xdr_mode":        p.XDRMode,
			"core_connected":  p.CoreConnected,
			"fanotify_active": fanotifyActive,
			"sensor":          p.Sensor,
			"active_planes":   activePlanes,
			"total_planes":    len(p.PlaneStates) + 2,
		},
		"self_guard":       p.SelfGuard,
		"exec_inode":       p.ExecInode,
		"bpf_guard":        p.BPFGuard,
		"cross_view":       p.CrossView,
		"kernel_hooks":     p.KernelHooks,
		"persistence":      p.Persistence,
		"dns":              p.DNS,
		"styx_phase2":      p.StyxPhase2,
		"styx":             p.Styx,
		"sbc_fusion":       p.SBCFusion,
		"sec_crit":         p.SecCrit,
		"credential_guard": p.Credential,
		"ransom":           p.Ransom,
		"titan_exec":       p.TitanExec,
		"chameleon": map[string]any{
			"active":       p.ChameleonOn,
			"mode":         p.ChameleonMode,
			"bpf_pin_root": p.ChameleonRoot,
		},
		"lpe_guard": map[string]any{
			"mode":       p.LPEMode,
			"capability": p.LPECapability,
			"reason":     p.LPEReason,
		},
	})
}
