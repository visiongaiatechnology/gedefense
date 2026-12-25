// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Titan exec-gate, StyX kernel enforcement and boot-trust HTTP surface
// delegating to internal/httpapi.

import (
	"net/http"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type apiTitanStyxHost struct{ s *APIServer }

func (h apiTitanStyxHost) BootTrustReport() any { return h.s.bootTrust.Collect() }
func (h apiTitanStyxHost) HasStyx() bool {
	return h.s != nil && h.s.xdr != nil && h.s.xdr.Styx() != nil
}
func (h apiTitanStyxHost) StyxStats() (uint64, uint64) {
	return h.s.xdr.Styx().Stats()
}
func (h apiTitanStyxHost) StyxRules() []EgressRule           { return h.s.xdr.Styx().Rules() }
func (h apiTitanStyxHost) AddStyxRule(rule EgressRule) error { return h.s.xdr.Styx().AddRule(rule) }
func (h apiTitanStyxHost) StyxKernelStatus() any             { return h.s.styxStatusView() }
func (h apiTitanStyxHost) StyxBeacons() any {
	view := h.s.styxStatusView()
	return StyxBeaconsView{
		State: view.Sync.State, SensorState: view.SensorState, Capability: view.Capability,
		EnforcementActive: view.EnforcementActive, TelemetryState: view.TelemetryState,
		TelemetryDegraded: view.TelemetryDegraded,
		SyncState:         view.Sync.State, Epoch: view.Sync.Epoch,
		Beacon: view.Beacon, Flow: view.Flow, KernelHealth: view.KernelHealth,
		KernelHealthAt: view.KernelHealthAt, KernelHealthError: view.KernelHealthError,
	}
}
func (h apiTitanStyxHost) TitanExecStatusReport() any { return h.s.xdr.TitanExecStatusReport() }
func (h apiTitanStyxHost) TitanExecDefaultLimit() int { return titanExecEventHistoryLimit }
func (h apiTitanStyxHost) TitanExecEventsReport(limit int) any {
	return h.s.xdr.TitanExecEventsReport(limit)
}

func (s *APIServer) bootTrustStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleBootTrustStatus(apiTitanStyxHost{s: s}, w, r)
}
func (s *APIServer) styxRules(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleStyxRules(apiTitanStyxHost{s: s}, w, r)
}
func (s *APIServer) addStyxRule(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAddStyxRule(apiTitanStyxHost{s: s}, w, r)
}

// styxStatusView assembles the read-only StyX kernel status.
func (s *APIServer) styxStatusView() StyxStatusView {
	view := StyxStatusView{
		State: StyxSyncStateUnavailable, SensorState: "unavailable", Capability: styxCapabilityUnknown,
		TelemetryState: styxTelemetryUnavailable,
		Sync:           StyxSyncStatus{State: StyxSyncStateUnavailable, Capability: styxCapabilityUnknown},
		Flow:           StyxFlowMetrics{TelemetryState: styxTelemetryUnavailable},
		Beacon:         StyxBeaconView{Top: []StyxBeaconFlowSnapshot{}},
	}
	if s.xdr == nil {
		return view
	}
	sync := s.xdr.StyxPolicyStatus()
	beacon := s.xdr.StyxBeaconSnapshot()
	health, at, healthErr := s.xdr.StyxFlowHealthStatus()
	flow := s.xdr.StyxFlowMetrics()
	view.State = sync.State
	view.SensorState = beacon.SensorState
	view.Capability = sync.Capability
	view.EnforcementActive = styxEnforcementActive(sync)
	view.TelemetryState = flow.TelemetryState
	view.TelemetryDegraded = flow.TelemetryDegraded
	view.Sync = sync
	view.Flow = flow
	view.KernelHealth = health
	if !at.IsZero() {
		healthAt := at
		view.KernelHealthAt = &healthAt
	}
	view.KernelHealthError = healthErr
	view.Beacon = styxBeaconView(beacon)
	if engine := s.xdr.Styx(); engine != nil {
		drops, metadataHits := engine.Stats()
		view.GoRuleCount = len(engine.Rules())
		view.GoRuleDrops = drops
		view.GoRuleMetadata = metadataHits
	}
	return view
}

func (s *APIServer) styxKernelStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleStyxKernelStatus(apiTitanStyxHost{s: s}, w, r)
}
func (s *APIServer) styxBeacons(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleStyxBeacons(apiTitanStyxHost{s: s}, w, r)
}
func (s *APIServer) titanExecStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTitanExecStatus(apiTitanStyxHost{s: s}, w, r)
}
func (s *APIServer) titanExecEvents(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTitanExecEvents(apiTitanStyxHost{s: s}, w, r)
}
