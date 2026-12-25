// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

// SelfGuardReport is the bounded read-only projection of AP-0 kernel sensor
// self-protection for GET /api/v1/antispyware/status.
type SelfGuardReport struct {
	State      string     `json:"state"`
	Capability string     `json:"capability"`
	Reason     string     `json:"reason,omitempty"`
	Enabled    bool       `json:"enabled"`
	Armed      bool       `json:"armed"`
	BPFFSOK    bool       `json:"bpffs_ok"`
	PinsOK     bool       `json:"pins_ok"`
	CanaryOK   bool       `json:"canary_ok"`
	Events     uint64     `json:"events"`
	Drops      uint64     `json:"drops"`
	SampledAt  *time.Time `json:"sampled_at,omitempty"`
	// Additive AP 6.4 map-pin restart projection from the core PING suffix. The
	// fields are diagnostic only; the authoritative pin health stays derived from
	// the strict SELF_GUARD_STATUS counters.
	MapPins         string `json:"map_pins,omitempty"`
	MapPinFresh     uint64 `json:"map_pin_fresh,omitempty"`
	MapPinAdoptOK   uint64 `json:"map_pin_adopt_ok,omitempty"`
	MapPinAdoptFail uint64 `json:"map_pin_adopt_fail,omitempty"`
}

// SelfGuardReport returns the honest read-only AP-0 self-guard state without the
// additive PING-suffix projection. Callers that have the dashboard core-mode
// snapshot should use SelfGuardReportWithCoreMode.
func (e *XDREngine) SelfGuardReport() SelfGuardReport {
	return e.selfGuardReport("")
}

// SelfGuardReportWithCoreMode additionally projects the additive core PING
// map-pins suffix. The suffix is treated strictly as an extra failure signal:
// malformed suffixes and an explicit map_pins=unavailable/degraded can only
// downgrade the reported state, never invent "active" from insufficient status.
// Recovery to active therefore still requires the strict SELF_GUARD_STATUS
// evidence (pins available, no current missing/replaced evidence, canary healthy)
// and never deletes the historical self-tamper incidents.
func (e *XDREngine) SelfGuardReportWithCoreMode(coreMode string) SelfGuardReport {
	return e.selfGuardReport(coreMode)
}

// selfGuardReport is the shared projection used by both public entry points.
func (e *XDREngine) selfGuardReport(coreMode string) SelfGuardReport {
	report := SelfGuardReport{State: "unavailable", Capability: "unknown"}
	if e == nil {
		return report
	}
	e.selfGuardMu.Lock()
	status := e.selfGuardStatus
	statusErr := e.selfGuardStatusErr
	known := e.selfGuardCapabilityKnown
	sampled := e.selfGuardStatusAt
	e.selfGuardMu.Unlock()

	report.Enabled = status.Enabled
	report.Armed = status.Armed
	report.BPFFSOK = status.PinsAvailable
	report.PinsOK = status.PinsAvailable && status.PinsMissing == 0 && status.PinsReplaced == 0
	report.CanaryOK = status.CanaryFailures == 0 && (status.CanaryState == "" || status.CanaryState == "healthy" || status.CanaryState == "ok" || status.CanaryState == "active" || status.CanaryRuns > 0)
	report.Events = status.Events
	report.Drops = status.QueueDropped
	if known && statusErr == "" && !sampled.IsZero() {
		at := sampled
		report.SampledAt = &at
	}
	switch {
	case !known:
		report.Capability = "missing"
		if statusErr != "" {
			report.State = "degraded"
			report.Reason = statusErr
		} else {
			report.Reason = "privileged core does not advertise SELF_GUARD_*"
		}
	case statusErr != "":
		report.Capability = "available"
		report.State = "degraded"
		report.Reason = statusErr
	case !status.Enabled:
		report.Capability = "available"
		report.State = "disarmed"
		report.Reason = "self-guard is disarmed"
	case !report.BPFFSOK || !report.PinsOK || status.CanaryFailures > 0:
		report.Capability = "available"
		report.State = "degraded"
		report.Reason = "self-guard detected pin, bpffs or canary degradation"
	default:
		report.Capability = "available"
		report.State = "active"
	}
	projection := parseCoreModeMapPins(coreMode)
	if projection.Present {
		report.MapPins = projection.State
		report.MapPinFresh = projection.Fresh
		report.MapPinAdoptOK = projection.AdoptOK
		report.MapPinAdoptFail = projection.AdoptFail
		// Defensive projection: a malformed or explicitly degraded/unavailable
		// suffix may only downgrade the state. It can never claim active.
		switch {
		case projection.Malformed:
			report.MapPins = "invalid"
			report.PinsOK = false
			report.State = "degraded"
			report.Reason = "core PING map-pins suffix is malformed"
		case projection.StateKnown && projection.State == "unavailable":
			report.BPFFSOK = false
			report.PinsOK = false
			report.State = "degraded"
			report.Reason = "core PING suffix reports map pins unavailable"
		case projection.StateKnown && projection.State == "degraded":
			report.PinsOK = false
			report.State = "degraded"
			report.Reason = "core PING suffix reports degraded map-pin restart"
		}
	}
	return report
}

type apiAntispywareHost struct{ s *APIServer }

func (h apiAntispywareHost) Snapshot() httpapi.AntispywarePlaneSnapshot {
	snap := h.s.state.Snapshot()
	selfGuard := h.s.xdr.SelfGuardReportWithCoreMode(snap.CoreMode)
	execInode := h.s.xdr.ExecInodeGateReport()
	bpfGuard := h.s.xdr.BpfGuardReport()
	crossView := h.s.xdr.CrossViewReport()
	kernelHooks := h.s.xdr.KernelHooksReport()
	persistence := h.s.xdr.PersistenceGuardReport()
	dns := h.s.xdr.DNSReport()
	styxPhase2 := h.s.xdr.StyxPhase2Report()
	sbcFusion := h.s.xdr.SBCFusionReport()
	secCrit := h.s.xdr.SecCritReport()
	credGuard := h.s.xdr.CredentialGuardReport()
	ransom := h.s.xdr.RansomSensorReport()
	titanExec := h.s.xdr.TitanExecStatusReport()
	styxView := h.s.styxStatusView()

	lpeMode, lpeCap, lpeReason := "disabled", "inactive", ""
	if h.s.v61 != nil && h.s.v61.lpeGuard != nil && h.s.settings != nil {
		settings := effectiveLPEGuardSettings(h.s.settings.Get())
		lpeCap = h.s.v61.lpeGuard.capabilityString()
		lpeReason = h.s.v61.lpeGuard.reasonString()
		if !settings.Enabled {
			lpeMode = "disabled"
		} else if lpeCap == "active" {
			lpeMode = "enforce"
		} else {
			lpeMode = "observe"
		}
	}
	chameleonMode, chameleonActive := "standard", false
	if profile := activeChameleonProfile(); profile.Active() {
		chameleonActive, chameleonMode = true, "chameleon"
	}
	return httpapi.AntispywarePlaneSnapshot{
		Version: snap.Version, UIBuild: embeddedUIBuild(), ReleasePhase: snap.Release.Phase,
		XDREnabled: snap.XDR.Enabled, XDRMode: snap.XDR.Mode, CoreConnected: snap.CoreConnected, Sensor: snap.XDR.Sensor,
		PlaneStates: []string{
			selfGuard.State, execInode.State, bpfGuard.State, crossView.State, kernelHooks.State,
			persistence.State, dns.State, credGuard.State, ransom.State, secCrit.State,
		},
		TitanApplied: titanExec.State == TitanExecSyncStateApplied, StyxActive: styxView.SensorState == "active",
		LPEMode: lpeMode, LPECapability: lpeCap, LPEReason: lpeReason,
		ChameleonMode: chameleonMode, ChameleonOn: chameleonActive, ChameleonRoot: chameleonBpfPinRoot(),
		SelfGuard: selfGuard, ExecInode: execInode, BPFGuard: bpfGuard, CrossView: crossView,
		KernelHooks: kernelHooks, Persistence: persistence, DNS: dns, StyxPhase2: styxPhase2,
		Styx: styxView, SBCFusion: sbcFusion, SecCrit: secCrit, Credential: credGuard,
		Ransom: ransom, TitanExec: titanExec,
	}
}

// antispywareStatus serves GET /api/v1/antispyware/status: read-only, bounded
// aggregation across all V6.3.0 antispyware & anti-rootkit planes (AP-0..AP-9).
func (s *APIServer) antispywareStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAntispywareStatus(apiAntispywareHost{s: s}, w, r)
}
