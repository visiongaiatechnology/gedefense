// STATUS: DIAMANT VGT SUPREME
package main

// POINT 3 / P3-T5: bounded read-only StyX API view types and projection
// helpers. Welle 4 / S0 split this out of styx_policy.go so the bridge file
// stays well below the 500-line ceiling; the JSON contracts, field order and
// semantics are unchanged. StyxFlowMetrics (the flow-health DTO) stays in
// styx_flow_metrics.go.

import "time"

// StyxBeaconView is the bounded operator view of the detector. Top is capped at
// ten by the detector itself; no secret, command line or credential ever enters it.
type StyxBeaconView struct {
	SensorState    string                   `json:"sensor_state"`
	DNSObservation string                   `json:"dns_observation"`
	TrackedFlows   int                      `json:"tracked_flows"`
	Top            []StyxBeaconFlowSnapshot `json:"top"`
	Events         uint64                   `json:"events_total"`
	Incidents      uint64                   `json:"incident_total"`
	Suppressed     uint64                   `json:"suppressed_total"`
	Dropped        uint64                   `json:"rejected_total"`
	Overflows      uint64                   `json:"overflow_total"`
}

func styxBeaconView(snapshot StyxBeaconSnapshot) StyxBeaconView {
	top := snapshot.Top
	if top == nil {
		top = []StyxBeaconFlowSnapshot{}
	}
	if len(top) > 10 {
		top = top[:10]
	}
	return StyxBeaconView{
		SensorState: snapshot.SensorState, DNSObservation: snapshot.DNSObservation,
		TrackedFlows: snapshot.Flows, Top: top,
		Events: snapshot.Events, Incidents: snapshot.Incidents, Suppressed: snapshot.Suppressed,
		Dropped: snapshot.Dropped, Overflows: snapshot.Overflows,
	}
}

// StyxStatus is the small, bounded StyX projection on GET /api/v1/status.
// Enforcement (enabled/mode/sync) and telemetry health are separate fields: a
// drop-driven telemetry degradation must never read as "StyX is not active".
type StyxStatus struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode"`
	SensorState   string `json:"sensor_state"`
	Capability    string `json:"capability"`
	SyncState     string `json:"sync_state"`
	Epoch         string `json:"epoch,omitempty"`
	TrackedFlows  int    `json:"tracked_flows"`
	EventsTotal   uint64 `json:"events_total"`
	IncidentTotal uint64 `json:"incident_total"`
	Suppressed    uint64 `json:"suppressed_total"`
	OverflowTotal uint64 `json:"overflow_total"`
	Degraded      bool   `json:"degraded"`
	// V6.3.0 AP-6: the cgroup_skb/ingress RX capability fact
	// ("available" / "unavailable"). Reporting metadata only; it never changes a
	// score, an enforcement decision or the Phase-1 asymmetry gate.
	RxObservation string `json:"rx_observation"`

	EnforcementActive   bool    `json:"enforcement_active"`
	TelemetryState      string  `json:"telemetry_state"`
	TelemetryDegraded   bool    `json:"telemetry_degraded"`
	FlowDropRatio       float64 `json:"flow_drop_ratio"`
	FlowRingDropsDelta  uint64  `json:"flow_ring_drops_delta"`
	FlowEmittedDelta    uint64  `json:"flow_emitted_delta"`
	FlowDrainLagSeconds float64 `json:"flow_drain_lag_seconds"`
}

// styxEnforcementActive reports only what the kernel sync actually applied: an
// applied (or partially applied/degraded) revision with a non-off global mode.
func styxEnforcementActive(sync StyxSyncStatus) bool {
	if !sync.Enabled || sync.Mode == StyxModeOff || sync.Mode == "" {
		return false
	}
	switch sync.State {
	case StyxSyncStateApplied, StyxSyncStateDegraded:
		return true
	default:
		return false
	}
}

// StyxStatusView is the GET /api/v1/styx/status payload: the sync state, the
// kernel flow health and the detector's bounded sensor state in one read-only view.
type StyxStatusView struct {
	State             string             `json:"state"`
	SensorState       string             `json:"sensor_state"`
	Capability        string             `json:"capability"`
	EnforcementActive bool               `json:"enforcement_active"`
	TelemetryState    string             `json:"telemetry_state"`
	TelemetryDegraded bool               `json:"telemetry_degraded"`
	Sync              StyxSyncStatus     `json:"sync"`
	Flow              StyxFlowMetrics    `json:"flow"`
	KernelHealth      CoreStyxFlowHealth `json:"kernel_health"`
	KernelHealthAt    *time.Time         `json:"kernel_health_at,omitempty"`
	KernelHealthError string             `json:"kernel_health_error,omitempty"`
	Beacon            StyxBeaconView     `json:"beacon"`
	GoRuleCount       int                `json:"go_rule_count"`
	GoRuleDrops       uint64             `json:"go_rule_drops"`
	GoRuleMetadata    uint64             `json:"go_rule_metadata_hits"`
}

// StyxBeaconsView is the GET /api/v1/styx/beacons payload. It carries the same
// bounded detector projection and no per-flow history beyond the detector's Top 10.
type StyxBeaconsView struct {
	State             string             `json:"state"`
	SensorState       string             `json:"sensor_state"`
	Capability        string             `json:"capability"`
	EnforcementActive bool               `json:"enforcement_active"`
	TelemetryState    string             `json:"telemetry_state"`
	TelemetryDegraded bool               `json:"telemetry_degraded"`
	SyncState         string             `json:"sync_state"`
	Epoch             string             `json:"epoch,omitempty"`
	Beacon            StyxBeaconView     `json:"beacon"`
	Flow              StyxFlowMetrics    `json:"flow"`
	KernelHealth      CoreStyxFlowHealth `json:"kernel_health"`
	KernelHealthAt    *time.Time         `json:"kernel_health_at,omitempty"`
	KernelHealthError string             `json:"kernel_health_error,omitempty"`
}
