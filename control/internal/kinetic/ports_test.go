// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Port and seam pins for the Welle 4 / K1 move: StatePort fake + nil guard,
// ThreatMatcher nil/live semantics, and the explicit test seams. The *State
// compile pin lives in the root compatibility test.

import (
	"net"
	"strings"
	"testing"
	"time"
)

// Compile-time pin: the internal recording fake implements the four-method
// StatePort (the root *State assignment is pinned in control/kinetic_compat_test.go).
var _ StatePort = (*recordingState)(nil)

// staticMatcher is a minimal ThreatMatcher backed by an exact-match set.
type staticMatcher map[string]bool

func (m staticMatcher) ContainsString(raw string) bool { return m[raw] }

func TestNewKineticEngineAcceptsNilStateAndKeepsGuards(t *testing.T) {
	t.Parallel()
	eng := NewKineticEngine(testKineticConfig(), nil, NewKineticRuleRegistry(), nil)
	if eng == nil {
		t.Fatal("NewKineticEngine returned nil")
	}
	if got := eng.SnapshotTelemetry(); got.TrackingCapacity != 65536 {
		t.Fatalf("nil-state telemetry capacity = %d, want 65536", got.TrackingCapacity)
	}
	if eng.FlushKineticStrikeSummary(time.Now().UTC()) {
		t.Fatal("nil state must make the strike summary flush a no-op")
	}
	now := time.Now().UTC()
	events := eng.IngestPacket(IngressPacket{Family: 4, Protocol: 17, SrcIP: net.ParseIP("203.0.113.55"), DstIP: net.ParseIP("198.51.100.1"), DstPort: 443, Bytes: 64, Timestamp: now})
	if len(events) != 0 {
		t.Fatalf("single benign packet emitted %d events", len(events))
	}
	if got := eng.TrackedL7BlockWindows(); got != 0 {
		t.Fatalf("fresh engine tracks %d L7 windows, want 0", got)
	}
	if got := eng.SourceSnapshot(10); len(got) != 1 || got[0].Blocked {
		t.Fatalf("nil-state source snapshot = %+v, want one unblocked source", got)
	}
}

func TestStatePortReceivesEventsAndTelemetry(t *testing.T) {
	t.Parallel()
	state := &recordingState{telemetry: DefaultKineticTelemetry()}
	eng := NewKineticEngine(testKineticConfig(), state, NewKineticRuleRegistry(), nil)
	now := time.Now().UTC()
	src := net.ParseIP("203.0.113.60")

	// Five distinct UDP destination ports cross PortscanThreshold and produce a
	// NET.INGRESS.PORT_SCAN event; the first strike sample also goes through
	// StatePort.AddEvent as a kinetic_strike record.
	var events []KineticEvent
	for port := uint16(22); port < 27; port++ {
		events = append(events, eng.IngestPacket(IngressPacket{
			Family: 4, Protocol: 17, SrcIP: src, DstIP: net.ParseIP("198.51.100.1"),
			DstPort: port, Bytes: 64, Timestamp: now,
		})...)
	}
	portscan := false
	for _, event := range events {
		if event.RuleID == "NET.INGRESS.PORT_SCAN" {
			portscan = true
		}
	}
	if !portscan {
		t.Fatalf("expected a NET.INGRESS.PORT_SCAN event, got %+v", events)
	}
	if strikes := state.eventsOfKind("kinetic_strike"); len(strikes) != 1 {
		t.Fatalf("expected one kinetic_strike sample through StatePort.AddEvent, got %d", len(strikes))
	}
	if state.telemetry.HitsTotal != 5 || state.telemetry.ActiveTrackingIPs != 1 {
		t.Fatalf("telemetry not updated through StatePort: hits=%d active=%d", state.telemetry.HitsTotal, state.telemetry.ActiveTrackingIPs)
	}
	if state.telemetry.TrackingCapacity != 65536 {
		t.Fatalf("telemetry capacity=%d, want 65536", state.telemetry.TrackingCapacity)
	}
	// SnapshotTelemetry starts from the StatePort telemetry baseline and then
	// overlays the engine counters.
	if got := eng.SnapshotTelemetry(); got.HitsTotal != 5 || got.ActiveTrackingIPs != 1 {
		t.Fatalf("snapshot did not reflect StatePort telemetry: %+v", got)
	}
}

func TestThreatMatcherIsNilSafeAndLive(t *testing.T) {
	t.Parallel()
	eng := NewKineticEngine(testKineticConfig(), nil, NewKineticRuleRegistry(), nil)
	now := time.Now().UTC()
	dst := net.ParseIP("198.51.100.1")

	// Nil matchers: no threat-intel correlation and no panic on the guards.
	eng.SetThreatIntel(nil, nil, nil)
	events := eng.IngestPacket(IngressPacket{Family: 4, Protocol: 17, SrcIP: net.ParseIP("203.0.113.70"), DstIP: dst, DstPort: 443, Bytes: 64, Timestamp: now})
	for _, event := range events {
		if event.RuleID == "NET.INGRESS.THREAT_INTEL_MATCH" {
			t.Fatalf("nil ThreatMatcher produced a threat-intel event: %+v", event)
		}
	}

	// A live matcher is consulted on the next packet and its result is recorded
	// in the event metadata.
	matcher := staticMatcher{"203.0.113.70": true}
	eng.SetThreatIntel(matcher, matcher, matcher)
	events = eng.IngestPacket(IngressPacket{Family: 4, Protocol: 17, SrcIP: net.ParseIP("203.0.113.70"), DstIP: dst, DstPort: 443, Bytes: 64, Timestamp: now.Add(time.Second)})
	var matched *KineticEvent
	for i := range events {
		if events[i].RuleID == "NET.INGRESS.THREAT_INTEL_MATCH" {
			matched = &events[i]
		}
	}
	if matched == nil {
		t.Fatalf("live ThreatMatcher produced no NET.INGRESS.THREAT_INTEL_MATCH event: %+v", events)
	}
	if matched.Metadata["feed_block_match"] != true || matched.Metadata["feed_correlate_match"] != true {
		t.Fatalf("threat-intel metadata missing matcher results: %+v", matched.Metadata)
	}

	// The engine keeps the interface value: an in-place update of the live
	// index (as feeds.Replace does) is visible without re-wiring.
	matcher["203.0.113.71"] = true
	events = eng.IngestPacket(IngressPacket{Family: 4, Protocol: 17, SrcIP: net.ParseIP("203.0.113.71"), DstIP: dst, DstPort: 443, Bytes: 64, Timestamp: now.Add(2 * time.Second)})
	found := false
	for _, event := range events {
		if event.RuleID == "NET.INGRESS.THREAT_INTEL_MATCH" {
			found = true
		}
	}
	if !found {
		t.Fatalf("in-place matcher update not observed: %+v", events)
	}
}

func TestEngineTestSeamsExposeBoundedQueueAndL7Windows(t *testing.T) {
	t.Parallel()
	eng := NewKineticEngine(testKineticConfig(), nil, NewKineticRuleRegistry(), nil)
	if got := eng.EventCapacity(); got != 250 {
		t.Fatalf("EventCapacity()=%d, want 250", got)
	}
	if got := GenerateEventID(); !strings.HasPrefix(got, "kin-") || len(got) <= len("kin-") {
		t.Fatalf("GenerateEventID()=%q, want kin-<hex>", got)
	}
	if GenerateEventID() == GenerateEventID() {
		t.Fatal("GenerateEventID returned the same identifier twice")
	}

	now := time.Now().UTC()
	for i := 0; i < 251; i++ {
		eng.PushEventForTest(KineticEvent{ID: GenerateEventID(), Time: now, RuleID: "NET.INGRESS.TEST", Port: 443, Action: "warn"})
	}
	events, drops := eng.RecentEvents()
	if len(events) != 250 || drops != 1 {
		t.Fatalf("bounded queue after 251 pushes: len=%d drops=%d, want 250/1", len(events), drops)
	}
	if events[0].ID == "" || events[len(events)-1].ID == "" {
		t.Fatal("pushed events lost their identifier")
	}

	if got := eng.TrackedL7BlockWindows(); got != 0 {
		t.Fatalf("fresh engine tracks %d L7 windows, want 0", got)
	}
	generated := eng.IngestL7HTTPBlock("203.0.113.80", "GET", "/.env", 95, nil, now)
	if len(generated) != 1 || generated[0].RuleID != "L7.HTTP.WAF_BLOCK" {
		t.Fatalf("L7 HTTP block did not produce the expected event: %+v", generated)
	}
	if got := eng.TrackedL7BlockWindows(); got != 1 {
		t.Fatalf("TrackedL7BlockWindows()=%d after one block, want 1", got)
	}
	if !eng.ResetTargetTracking("203.0.113.80", now) {
		t.Fatal("ResetTargetTracking did not clear the tracked L7 window")
	}
	if got := eng.TrackedL7BlockWindows(); got != 0 {
		t.Fatalf("TrackedL7BlockWindows()=%d after reset, want 0", got)
	}

	// Nil receivers stay safe for the two read-only seams.
	var nilEngine *KineticEngine
	if nilEngine.EventCapacity() != 0 || nilEngine.TrackedL7BlockWindows() != 0 {
		t.Fatal("nil engine seams must return zero")
	}
	nilEngine.PushEventForTest(KineticEvent{ID: "ignored"})
}
