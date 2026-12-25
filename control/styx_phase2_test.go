// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.3.0 AP-6 root integration tests (Welle 4 / S2): the six phase-2 tests that
// exercise *XDREngine orchestration stay in the composition root — the
// evidence-first emitter, the two RX bridge/poll tests and the three
// STYX_INGRESS_STATUS parser tests. The 14 pure PCR/session/bounds tests moved
// to control/internal/styx (phase2_test.go + phase2_sessions_test.go); their
// assertions are unchanged. The root fixtures only splice in the exported
// phase-2 APIs/hooks.

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// styxPhase2TestEngine builds an XDREngine with the minimum wiring the phase-2
// poll/emitter needs (the pattern used by `xdr_bpfguard_test.go`).
func styxPhase2TestEngine() *XDREngine {
	return &XDREngine{
		state:            NewState("test", defaultConfig()),
		dedupe:           map[string]time.Time{},
		degradeCauses:    map[string]string{},
		forensicFailures: map[string]int{},
		styxPhase2:       NewStyxPhase2Engine(),
	}
}

// styxPhase2TestEvent builds one CoreStyxFlowEvent exactly like the core's text
// wire decoder produces it (canonical 4-byte IPv4 destination for family 4).
func styxPhase2TestEvent(cgroup uint64, pid int, tx, rx uint64, packets uint32, dst string, port, srcPort uint16, family, proto, direction uint8) CoreStyxFlowEvent {
	address := netip.MustParseAddr(dst)
	event := CoreStyxFlowEvent{
		CgroupID:    cgroup,
		TimestampNS: 1_000_000_000,
		TxBytes:     tx,
		RxBytes:     rx,
		PID:         pid,
		UID:         1000,
		DstIP:       net.IP(address.AsSlice()),
		DstPort:     port,
		SrcPort:     srcPort,
		Packets:     packets,
		Family:      family,
		Proto:       proto,
		Direction:   direction,
		Verdict:     0,
		Comm:        "exfil",
	}
	if proto == 6 {
		event.TCPFlags = 0x18
	}
	return event
}

// styxPhase2QualifyingPair is one egress record plus the matching inbound
// record: 1 MiB out, 64 KiB in, PCR = (1024-64)/1088 = 0.882 > 0.60, window
// 1.0625 MiB >= 256 KiB.
func styxPhase2QualifyingPair(cgroup uint64, pid int, remote string, port, localPort uint16) []CoreStyxFlowEvent {
	return []CoreStyxFlowEvent{
		styxPhase2TestEvent(cgroup, pid, 1<<20, 0, 64, remote, port, localPort, 4, 6, 1),
		styxPhase2TestEvent(cgroup, 0, 0, 64<<10, 8, remote, port, localPort, 4, 6, 2),
	}
}

// styxPhase2EnableRx marks the fake engine as "ingress capability attached".
func styxPhase2EnableRx(engine *StyxPhase2Engine) {
	engine.EnableRXForTest(true, true)
}

func TestStyxPhase2IncidentIsEvidenceFirstAndObserveOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)
	engine.ObserveBatch(styxPhase2QualifyingPair(7, 4242, "203.0.113.80", 8443, 51234), now)
	incidents := engine.EvaluatePCR(now)
	if len(incidents) != 1 {
		t.Fatalf("expected one PCR incident, got %d", len(incidents))
	}
	incident := incidents[0]
	if incident.Decision != "alert" {
		t.Fatalf("Decision = %q, want alert", incident.Decision)
	}
	if incident.Action != "none" {
		t.Fatalf("Action = %q, want none (observe-only)", incident.Action)
	}
	if incident.KillSignals != 0 {
		t.Fatalf("KillSignals = %d, want 0 (never kill-eligible)", incident.KillSignals)
	}
	if strings.Contains(strings.ToLower(incident.Action), "kill") || strings.Contains(strings.ToLower(incident.Action), "contain") {
		t.Fatalf("phase-2 incident carries an active action: %q", incident.Action)
	}
	if incident.Severity != "high" || incident.Score != 100 {
		t.Fatalf("severity/score = %s/%d, want high/100", incident.Severity, incident.Score)
	}
	if len(incident.RuleIDs) != 1 || incident.RuleIDs[0] != styxPhase2RulePCRExfil {
		t.Fatalf("rule ids = %v, want [%s]", incident.RuleIDs, styxPhase2RulePCRExfil)
	}
	if len(incident.Categories) != 2 || incident.Categories[0] != "network" || incident.Categories[1] != "c2" {
		t.Fatalf("categories = %v, want [network c2]", incident.Categories)
	}
	if len(incident.AttackStory) != 1 || incident.AttackStory[0].Sensor != styxPhase2SensorName {
		t.Fatalf("attack story node missing: %+v", incident.AttackStory)
	}
	if incident.AttackStory[0].Metadata["observe_only"] != "true" ||
		incident.AttackStory[0].Metadata["correlation_quality"] != "OBSERVED" {
		t.Fatalf("attack story metadata does not state observe-only/OBSERVED: %+v", incident.AttackStory[0].Metadata)
	}
	if incident.EvidenceRoot == "" || incident.Outcome == "" {
		t.Fatalf("incident lacks evidence root/outcome: %+v", incident)
	}
	if incident.CellCgroupID != 7 || incident.PID != 4242 || incident.Remote != "203.0.113.80:8443" {
		t.Fatalf("incident entity fields wrong: %+v", incident)
	}

	// The engine's sink records the incident without ever deriving an action.
	xdr := styxPhase2TestEngine()
	xdr.emitStyxPhase2Incident(incident)
	snapshot := xdr.state.Snapshot()
	if len(snapshot.Incidents) != 1 {
		t.Fatalf("emitter recorded %d incidents, want 1", len(snapshot.Incidents))
	}
	if snapshot.Incidents[0].Action != "none" || snapshot.Incidents[0].KillSignals != 0 {
		t.Fatalf("emitted incident is not observe-only: %+v", snapshot.Incidents[0])
	}
}

// ---------------------------------------------------------------------------
// RX capability polling
// ---------------------------------------------------------------------------

func TestStyxPhase2RxCapabilityMissIsInfoNotDegradation(t *testing.T) {
	t.Parallel()
	engine := styxPhase2TestEngine()
	engine.styxPhase2.SetRxStatusQueryForTest(func() (CoreStyxIngressStatus, error) {
		return CoreStyxIngressStatus{}, ErrStyxIngressUnavailable
	})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	next := engine.pollStyxPhase2(RuntimeSettings{XDREnabled: true}, now, time.Time{})
	if next.Sub(now) != styxPhase2RetryInterval {
		t.Fatalf("capability miss retry = %s, want %s", next.Sub(now), styxPhase2RetryInterval)
	}
	if degraded, reason := engine.degradedState(); degraded {
		t.Fatalf("missing ingress capability degraded the platform: %s", reason)
	}
	snapshot := engine.state.Snapshot()
	infoEvents := 0
	for _, event := range snapshot.Events {
		if event.Kind == "styx.phase2_rx_capability_missing" {
			infoEvents++
			if event.Severity != "info" {
				t.Fatalf("capability fact recorded as %q, want info", event.Severity)
			}
		}
	}
	if infoEvents != 1 {
		t.Fatalf("capability-missing info event recorded %d times, want 1", infoEvents)
	}
	// The second poll must not duplicate the transition event.
	second := now.Add(styxPhase2RetryInterval)
	engine.pollStyxPhase2(RuntimeSettings{XDREnabled: true}, second, next)
	snapshot = engine.state.Snapshot()
	infoEvents = 0
	for _, event := range snapshot.Events {
		if event.Kind == "styx.phase2_rx_capability_missing" {
			infoEvents++
		}
	}
	if infoEvents != 1 {
		t.Fatalf("capability-missing info event repeated: %d", infoEvents)
	}
	report := engine.StyxPhase2Report()
	if report.RxObservation != "unknown" || report.Limitation == "" {
		t.Fatalf("missing capability report = %+v", report)
	}
}

func TestStyxPhase2RxAttachedExposesBeaconCapabilityAdditively(t *testing.T) {
	t.Parallel()
	engine := styxPhase2TestEngine()
	engine.styxBeacon = NewStyxBeaconEngine(StyxBeaconConfig{
		Enabled: true, Mode: StyxModeMonitor, FlowCapabilityKnown: true,
	}, nil, nil)
	engine.styxPhase2.SetRxStatusQueryForTest(func() (CoreStyxIngressStatus, error) {
		return CoreStyxIngressStatus{Attached: true, RxEvents: 7, ReadFailures: 2}, nil
	})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	next := engine.pollStyxPhase2(RuntimeSettings{XDREnabled: true}, now, time.Time{})
	if next.Sub(now) != styxPhase2PollInterval {
		t.Fatalf("attached poll interval = %s, want %s", next.Sub(now), styxPhase2PollInterval)
	}
	beaconCfg := engine.styxBeacon.ConfigForTest()
	capability := beaconCfg.RxObservationCapability
	phaseOneGate := beaconCfg.RxObservationAvailable
	if !capability {
		t.Fatalf("beacon RX capability was not projected")
	}
	if phaseOneGate {
		t.Fatalf("phase-1 RxObservationAvailable gate was weakened by the capability fact")
	}
	beaconSnapshot := engine.styxBeacon.Snapshot()
	if beaconSnapshot.RxObservation != "available" {
		t.Fatalf("beacon snapshot RX observation = %q, want available", beaconSnapshot.RxObservation)
	}
	report := engine.StyxPhase2Report()
	if report.RxObservation != "available" || report.RxEvents != 7 || report.RxReadFailures != 2 {
		t.Fatalf("attached capability report = %+v", report)
	}
}

// ---------------------------------------------------------------------------
// STYX_INGRESS_STATUS parser
// ---------------------------------------------------------------------------

func TestStyxIngressStatusParserAcceptsTheExactWire(t *testing.T) {
	t.Parallel()
	status, err := parseCoreStyxIngressStatus("attached=1:rx_events=18446744073709551615:read_failures=3")
	if err != nil {
		t.Fatalf("valid status rejected: %v", err)
	}
	if !status.Attached || status.RxEvents != ^uint64(0) || status.ReadFailures != 3 {
		t.Fatalf("decoded status = %+v", status)
	}
	detached, err := parseCoreStyxIngressStatus("attached=0:rx_events=0:read_failures=0")
	if err != nil {
		t.Fatalf("valid detached status rejected: %v", err)
	}
	if detached.Attached || detached.RxEvents != 0 || detached.ReadFailures != 0 {
		t.Fatalf("decoded detached status = %+v", detached)
	}
}

func TestStyxIngressStatusParserRejectsHostileInput(t *testing.T) {
	t.Parallel()
	hostile := []string{
		"",
		"attached=0",
		"attached=0:rx_events=0",
		"attached=0:rx_events=0:read_failures=0:extra=1",
		"attached=0:read_failures=0:rx_events=0",                    // wrong order
		"attached=2:rx_events=0:read_failures=0",                    // out-of-range flag
		"attached=0:rx_events=-1:read_failures=3",                   // sign
		"attached=0:rx_events=0:read_failures=18446744073709551616", // u64 overflow
		"attached=0:rx_events=0:read_failures= 0",                   // space
		"attached=0:rx_events=0:read_failures=0 ",
		" attached=0:rx_events=0:read_failures=0",
		"attached=0:rx_events=0x10:read_failures=0", // hex
		"attached=0:rx_events=0:read_failures=0\x00",
		"attached=0:rx_events=0:read_failures=0:" + strings.Repeat("0", 200),
	}
	for index, response := range hostile {
		if _, err := parseCoreStyxIngressStatus(response); err == nil {
			t.Fatalf("hostile status fixture %d was accepted: %q", index, response)
		}
	}
}

func TestStyxIngressStatusNilClientIsCapabilityFact(t *testing.T) {
	t.Parallel()
	var client *CoreClient
	if _, err := client.StyxIngressStatus(); !errors.Is(err, ErrStyxIngressUnavailable) {
		t.Fatalf("nil client error = %v, want ErrStyxIngressUnavailable", err)
	}
}

// TestStyxCompatPhase2APIJSONAndHooks pins the S2 facade: phase-2 DTO JSON tags
// and field order, the RX status/query hooks used by the root bridge tests, and
// typed-nil safety of the moved engine. The temporary S1 wrapper names are gone.
func TestStyxCompatPhase2APIJSONAndHooks(t *testing.T) {
	t.Parallel()

	summaryJSON, err := json.Marshal(StyxSessionSummary{Total: 2, Active: 1, Inactive: 1, Unreadable: 0, IdleHint: "active"})
	if err != nil {
		t.Fatalf("marshal StyxSessionSummary: %v", err)
	}
	wantSummaryJSON := `{"total":2,"active":1,"inactive":1,"unreadable":0,"idlehint":"active"}`
	if string(summaryJSON) != wantSummaryJSON {
		t.Fatalf("StyxSessionSummary JSON = %s, want %s", summaryJSON, wantSummaryJSON)
	}
	reportJSON, err := json.Marshal(StyxPhase2Report{RxObservation: "unknown", IdleHint: "unavailable"})
	if err != nil {
		t.Fatalf("marshal StyxPhase2Report: %v", err)
	}
	wantReportJSON := `{"rx_observation":"unknown","rx_attached":false,"rx_events":0,"rx_read_failures":0,"idlehint":"unavailable","sessions":{"total":0,"active":0,"inactive":0,"unreadable":0,"idlehint":""},"entities":null,"entity_count":0,"tx_events":0,"ingress_events":0,"rx_attributed_events":0,"rx_unattributed_events":0,"pcr_candidates":0,"pcr_incidents":0,"suppressed":0,"correlation_quality":""}`
	if string(reportJSON) != wantReportJSON {
		t.Fatalf("StyxPhase2Report JSON = %s, want %s", reportJSON, wantReportJSON)
	}

	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	if engine == nil {
		t.Fatal("NewStyxPhase2Engine returned nil")
	}
	engine.EnableRXForTest(true, true)
	if report := engine.Report(now); report.RxObservation != "available" {
		t.Fatalf("EnableRXForTest(true,true) RxObservation = %q, want available", report.RxObservation)
	}
	engine.EnableRXForTest(true, false)
	if report := engine.Report(now); report.RxObservation != "unavailable" {
		t.Fatalf("EnableRXForTest(true,false) RxObservation = %q, want unavailable", report.RxObservation)
	}
	engine.EnableRXForTest(false, false)
	if report := engine.Report(now); report.RxObservation != "unknown" {
		t.Fatalf("EnableRXForTest(false,false) RxObservation = %q, want unknown", report.RxObservation)
	}

	queryCalls := 0
	engine.SetRxStatusQueryForTest(func() (CoreStyxIngressStatus, error) {
		queryCalls++
		return CoreStyxIngressStatus{Attached: true, RxEvents: 7, ReadFailures: 2}, nil
	})
	query := engine.RxStatusQueryForTest()
	if query == nil {
		t.Fatal("SetRxStatusQueryForTest did not install the query hook")
	}
	status, err := query()
	if err != nil || queryCalls != 1 || !status.Attached || status.RxEvents != 7 || status.ReadFailures != 2 {
		t.Fatalf("RxStatusQueryForTest result = %+v calls=%d err=%v", status, queryCalls, err)
	}
	transition := engine.ApplyIngressStatus(CoreStyxIngressStatus{Attached: true, RxEvents: 9, ReadFailures: 1}, nil, now)
	if !transition.Known || !transition.Available || !transition.ShouldAnnounce() {
		t.Fatalf("first attached transition = %+v, want known/available/announce", transition)
	}
	transition = engine.ApplyIngressStatus(CoreStyxIngressStatus{Attached: true, RxEvents: 10, ReadFailures: 1}, nil, now.Add(5*time.Second))
	if !transition.Known || !transition.Available || transition.ShouldAnnounce() {
		t.Fatalf("unchanged attached transition = %+v, want known/available/no announce", transition)
	}

	// A nil receiver stays safe through every phase-2 API used by the bridge.
	var nilEngine *StyxPhase2Engine
	nilEngine.SetRxStatusQueryForTest(nil)
	if nilEngine.RxStatusQueryForTest() != nil {
		t.Fatal("nil phase-2 engine returned a query hook")
	}
	nilEngine.EnableRXForTest(true, true)
	nilEngine.ObserveBatch(nil, now)
	nilEngine.SetAllowlist(nil)
	nilEngine.RefreshSessions(now)
	if incidents := nilEngine.EvaluatePCR(now); incidents != nil {
		t.Fatalf("nil phase-2 engine emitted %d incidents", len(incidents))
	}
	if got := nilEngine.Report(now); got.RxObservation != "unknown" || got.IdleHint != "unavailable" {
		t.Fatalf("nil phase-2 engine report = %+v", got)
	}
}
