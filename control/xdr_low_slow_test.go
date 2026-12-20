// STATUS: DIAMANT VGT SUPREME
package main

import (
	"testing"
	"time"
)

func lowSlowTestEngine() *XDREngine {
	return &XDREngine{
		state:            NewState("test", defaultConfig()),
		correlator:       NewIncidentCorrelator(0),
		dedupe:           map[string]time.Time{},
		degradeCauses:    map[string]string{},
		forensicFailures: map[string]int{},
	}
}

func TestLowSlowDetectorRequiresStagedReadsAndFiresOnce(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engine := lowSlowTestEngine()
	base := CoreKernelProbeEvent{PID: 4242, UID: 1000, Kind: KernelProbeKindLowSlowOpen, Action: KernelProbeActionAudit, Comm: "horus", TsNS: 1001}
	first := base
	first.Detail = "aws_credentials"
	second := base
	second.TsNS = 1002
	second.Detail = "clipboard"
	third := base
	third.TsNS = 1003
	third.Detail = "input"
	delay := engine.consumeKernelProbeEvents([]CoreKernelProbeEvent{first, second}, nil, now)
	if delay != 100*time.Millisecond {
		t.Fatalf("unexpected probe poll delay: %s", delay)
	}
	if got := len(engine.state.Snapshot().Incidents); got != 0 {
		t.Fatalf("two staged opens produced an incident before the third read: %d", got)
	}
	engine.consumeKernelProbeEvents([]CoreKernelProbeEvent{third}, nil, now.Add(time.Second))
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || len(incidents[0].RuleIDs) != 1 || incidents[0].RuleIDs[0] != lowSlowRuleID {
		t.Fatalf("expected one %s incident, got %+v", lowSlowRuleID, incidents)
	}
	if incidents[0].Severity != "critical" {
		t.Fatalf("low-slow incident severity = %q, want critical", incidents[0].Severity)
	}
	// A single further open inside the cooldown must not create a second incident.
	fourth := base
	fourth.TsNS = 1004
	fourth.Detail = ".env"
	engine.consumeKernelProbeEvents([]CoreKernelProbeEvent{fourth}, nil, now.Add(2*time.Second))
	if got := len(engine.state.Snapshot().Incidents); got != 1 {
		t.Fatalf("low-slow cooldown produced %d incidents, want 1", got)
	}
	foundEvent := false
	for _, ev := range engine.state.Snapshot().Events {
		if ev.Kind == lowSlowEventKind {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatal("low-slow incident did not emit its status event")
	}
}

func TestLowSlowDetectorIgnoresSingleReadAndSmallNonLoopbackFlow(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engine := lowSlowTestEngine()
	probe := CoreKernelProbeEvent{PID: 5151, UID: 1000, Kind: KernelProbeKindLowSlowOpen, Action: KernelProbeActionAudit, Comm: "aws", Detail: "aws_credentials", TsNS: 2001}
	engine.consumeKernelProbeEvents([]CoreKernelProbeEvent{probe}, nil, now)
	if got := len(engine.state.Snapshot().Incidents); got != 0 {
		t.Fatalf("single credential open produced %d incidents", got)
	}
	// Two opens plus a small non-loopback flow must not fire through the optional
	// flow path; the repeated-open path still needs the third staged read.
	second := probe
	second.TsNS = 2002
	second.Detail = "clipboard"
	engine.consumeKernelProbeEvents([]CoreKernelProbeEvent{second}, nil, now.Add(300*time.Millisecond))
	hit := engine.lowSlow.observeFlows([]CoreStyxFlowEvent{
		{PID: 5151, DstIP: []byte{203, 0, 113, 5}, TxBytes: 512, Packets: 2, Proto: 6},
	}, now.Add(400*time.Millisecond))
	if hit != nil {
		t.Fatalf("non-loopback flow incorrectly completed low-slow correlation: %+v", hit)
	}
	if got := len(engine.state.Snapshot().Incidents); got != 0 {
		t.Fatalf("two opens plus non-loopback flow produced %d incidents", got)
	}
}

func TestLowSlowDetectorCorrelatesSmallLoopbackBeacon(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engine := lowSlowTestEngine()
	events := []CoreKernelProbeEvent{
		{PID: 6161, UID: 1000, Kind: KernelProbeKindLowSlowOpen, Action: KernelProbeActionAudit, Comm: "beacon", Detail: "aws_credentials", TsNS: 3001},
		{PID: 6161, UID: 1000, Kind: KernelProbeKindLowSlowOpen, Action: KernelProbeActionAudit, Comm: "beacon", Detail: "clipboard", TsNS: 3002},
	}
	engine.consumeKernelProbeEvents(events, nil, now)
	if got := len(engine.state.Snapshot().Incidents); got != 0 {
		t.Fatalf("two opens alone produced %d incidents", got)
	}
	hit := engine.lowSlow.observeFlows([]CoreStyxFlowEvent{
		{PID: 6161, DstIP: []byte{127, 0, 0, 1}, TxBytes: 600, Packets: 2, Proto: 6},
	}, now.Add(time.Second))
	if hit == nil || hit.Flows != 1 {
		t.Fatalf("small loopback beacon did not correlate with staged opens: %+v", hit)
	}
	engine.recordLowSlowHit(*hit, now.Add(time.Second))
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || incidents[0].RuleIDs[0] != lowSlowRuleID {
		t.Fatalf("correlated flow did not produce the low-slow incident: %+v", incidents)
	}
}
