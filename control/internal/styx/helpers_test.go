// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// Welle 4 / S1: shared fixtures for the 16 beacon-engine tests and the 8
// exfiltration-asymmetry tests moved verbatim from control/styx_beacon_test.go.
// They run against the pure Layer-3 detector; the root correlator is replaced
// by the deterministic internalStoryIngestor below (same single-node digest /
// evidence-root contract), and the three projection / allowlist / local-host
// tests stay in the root.

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

type beaconTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *beaconTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *beaconTestClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}

func newBeaconTestClock() *beaconTestClock {
	return &beaconTestClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

// activeBeaconConfig models a fully instrumented sensor: flow telemetry plus
// observed rx bytes, so the ratio branch of signal 2 is admissible. Production
// projection (applyStyxBeaconSettings) keeps the Phase-1 capabilities false;
// the honesty tests override RxObservationAvailable instead of weakening this.
func activeBeaconConfig() StyxBeaconConfig {
	return StyxBeaconConfig{Enabled: true, Mode: settings.StyxModeMonitor, FlowCapabilityKnown: true, RxObservationAvailable: true}
}

// internalStoryIngestor is the minimal deterministic StoryIngestor for the
// in-package beacon tests: it applies the same single-node contract as the root
// *IncidentCorrelator (the canonical digest is bound into the node and becomes
// the evidence root). The real correlator/DAG/window state stays in the root.
type internalStoryIngestor struct{}

func (internalStoryIngestor) IngestStory(now time.Time, actor, entityFamily, category string, node state.AttackStoryNode) ([]state.AttackStoryNode, string, bool) {
	node.Digest = node.ComputeNodeDigest()
	return []state.AttackStoryNode{node}, node.Digest, true
}

func newBeaconTestEngine(t *testing.T, cfg StyxBeaconConfig, clock *beaconTestClock, sink func(state.XDRIncident) error) *StyxBeaconEngine {
	t.Helper()
	if clock != nil {
		cfg.Now = clock.Now
	}
	return NewStyxBeaconEngine(cfg, internalStoryIngestor{}, sink)
}

func beaconEvent(cgroup uint64, pid int, tsNS, tx, rx uint64, packets uint32, dst string, port uint16, family, proto uint8) coreipc.CoreStyxFlowEvent {
	ip := net.ParseIP(dst)
	if family == 4 && ip != nil {
		ip = ip.To4()
	}
	return coreipc.CoreStyxFlowEvent{
		CgroupID: cgroup, TimestampNS: tsNS, TxBytes: tx, RxBytes: rx, PID: pid, UID: 1000,
		DstIP: ip, DstPort: port, SrcPort: 40000, Packets: packets,
		Family: family, Proto: proto, Direction: 1, Comm: "curl",
	}
}

func feedBeaconEvents(engine *StyxBeaconEngine, clock *beaconTestClock, events []coreipc.CoreStyxFlowEvent) []state.XDRIncident {
	var incidents []state.XDRIncident
	for _, event := range events {
		incidents = append(incidents, engine.RecordFlows([]coreipc.CoreStyxFlowEvent{event})...)
		if clock != nil {
			clock.Advance(time.Second)
		}
	}
	return incidents
}

func periodicBeaconEvents(interval time.Duration, count int, tx, rx uint64) []coreipc.CoreStyxFlowEvent {
	events := make([]coreipc.CoreStyxFlowEvent, 0, count)
	for i := 0; i < count; i++ {
		events = append(events, beaconEvent(1, 10, 1_000_000_000+uint64(interval)*uint64(i), tx, rx, 1, "203.0.113.77", 443, 4, 6))
	}
	return events
}

func beaconRuleIDsContain(incident state.XDRIncident, want string) bool {
	for _, ruleID := range incident.RuleIDs {
		if ruleID == want {
			return true
		}
	}
	return false
}

func jitteredBeaconEvents() []coreipc.CoreStyxFlowEvent {
	events := make([]coreipc.CoreStyxFlowEvent, 0, 14)
	ts := uint64(1_000_000_000)
	for i := 0; i < 13; i++ {
		events = append(events, beaconEvent(1, 10, ts, 128, 0, 1, "203.0.113.77", 443, 4, 6))
		if i%2 == 0 {
			ts += uint64(10 * time.Second)
		} else {
			ts += uint64(300 * time.Second)
		}
	}
	return events
}

func assertBeaconStoryNode(t *testing.T, incident state.XDRIncident, wantEventType string) {
	t.Helper()
	if len(incident.AttackStory) == 0 {
		t.Fatal("incident carries no attack story node")
	}
	if incident.EvidenceRoot == "" {
		t.Fatal("incident evidence root is empty")
	}
	node := incident.AttackStory[len(incident.AttackStory)-1]
	if node.Sensor != styxBeaconSensorName || node.EventType != wantEventType {
		t.Fatalf("unexpected story node sensor/event: %q/%q", node.Sensor, node.EventType)
	}
	if node.CausalEdge != EdgeEgressAttempted {
		t.Fatalf("story node causal edge = %q, want %q", node.CausalEdge, EdgeEgressAttempted)
	}
	if node.Digest == "" && len(incident.AttackStory) == 1 {
		t.Fatal("story node digest is empty")
	}
}
