// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// V6.4.1 AP E1 burst test: 5.000 simulated botnet IPs / 10.000 strikes must cost
// O(1) cache memory and one consolidated summary event per flush window. Moved
// from control/kinetic_cache_test.go (Welle 4 / K1); assertions are unchanged,
// only the root State was replaced by the recordingState fake.

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func kineticBurstEvent(index int, rule string, subnet string) KineticEvent {
	ip := net.IPv4(203, 0, byte(index>>8), byte(index)).String()
	return KineticEvent{
		ID: fmt.Sprintf("evt-%d", index), Time: time.Date(2026, 12, 6, 3, 0, index%60, 0, time.UTC),
		RuleID: rule, SourceIP: ip, Subnet: subnet, Action: "block", Decision: "block",
		Score: 70 + index%40, Severity: "high", Sensor: "xdp_ingress",
	}
}

func TestKineticStrikeCacheBurstIsBoundedAndConsolidated(t *testing.T) {
	const sources = 5000
	const strikesPerSource = 2
	cache := NewKineticStrikeCache(256)
	scheduled := 0
	samples := 0
	for index := 0; index < sources; index++ {
		for repeat := 0; repeat < strikesPerSource; repeat++ {
			if cache.Observe(kineticBurstEvent(index, "NET.INGRESS.SYN_FLOOD", "")) {
				samples++
			}
			scheduled++
		}
	}
	if scheduled != sources*strikesPerSource {
		t.Fatalf("scheduled %d strikes", scheduled)
	}
	if cache.Size() > 256 {
		t.Fatalf("cache grew past its bound: %d entries", cache.Size())
	}
	if samples > 1 {
		t.Fatalf("per-strike sample events are not bounded: %d samples", samples)
	}
	if cache.OverflowHits() == 0 {
		t.Fatal("the deterministic overflow bucket was never used")
	}
	summary, ok := cache.Flush(time.Now().UTC())
	if !ok {
		t.Fatal("a non-empty window produced no summary")
	}
	if summary.Requests != uint64(scheduled) || summary.Buckets > 256 || summary.OverflowHits == 0 {
		t.Fatalf("summary is not O(1)-bounded: %+v", summary)
	}
	if summary.UniqueIPs > kineticStrikeSampleCap || len(summary.RuleSample) > kineticStrikeRuleSampleCap {
		t.Fatalf("summary sample is not bounded: %+v", summary)
	}
	if _, ok := cache.Flush(time.Now().UTC()); ok {
		t.Fatal("a drained window flushed twice")
	}

	// The runtime emits exactly one consolidated summary event per flushed window.
	state := &recordingState{telemetry: DefaultKineticTelemetry()}
	engine := NewKineticEngine(testKineticConfig(), state, NewKineticRuleRegistry(), nil)
	engine.strikeCache = cache
	cache.Observe(kineticBurstEvent(1, "NET.INGRESS.SYN_FLOOD", ""))
	if !engine.FlushKineticStrikeSummary(time.Now().UTC()) {
		t.Fatal("engine did not flush a non-empty window")
	}
	if events := state.eventsOfKind("kinetic.strike_summary"); len(events) != 1 {
		t.Fatalf("expected exactly one kinetic.strike_summary event, got %d", len(events))
	}
	if engine.FlushKineticStrikeSummary(time.Now().UTC()) {
		t.Fatal("engine flushed an empty window")
	}
}
