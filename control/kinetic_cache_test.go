// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP E1 burst tests: 5.000 simulated botnet IPs / 10.000 strikes must cost
// O(1) cache memory, one consolidated summary event and one policy persist per batch.

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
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

func drainKineticEvents(state *State, kind string) []Event {
	var found []Event
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			found = append(found, event)
		}
	}
	return found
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
	cfg := defaultConfig()
	state := NewState("kinetic-burst", cfg)
	engine := NewKineticEngine(cfg.Kinetic, state, NewKineticRuleRegistry(), nil)
	engine.strikeCache = cache
	cache.Observe(kineticBurstEvent(1, "NET.INGRESS.SYN_FLOOD", ""))
	if !engine.FlushKineticStrikeSummary(time.Now().UTC()) {
		t.Fatal("engine did not flush a non-empty window")
	}
	if events := drainKineticEvents(state, "kinetic.strike_summary"); len(events) != 1 {
		t.Fatalf("expected exactly one kinetic.strike_summary event, got %d", len(events))
	}
	if engine.FlushKineticStrikeSummary(time.Now().UTC()) {
		t.Fatal("engine flushed an empty window")
	}
}

func TestKineticBlockBatchPersistsPolicyOnce(t *testing.T) {
	resp, state := newTestResponseEngine(t)
	cfg := defaultConfig()
	cfg.Release.EmergencyStopFile = t.TempDir() + "/EMERGENCY_STOP"
	server := &APIServer{cfg: cfg, state: state, kineticResponse: resp}
	now := time.Now().UTC()
	pending := make([]pendingKineticBlock, 0, 2)
	for _, target := range []string{"203.0.113.10/32", "203.0.113.11/32"} {
		decision := NetworkDecision{Target: target, RuleIDs: []string{"NET.INGRESS.SYN_FLOOD"}, Score: 80,
			Confidence: 0.95, SuggestedAction: "block", BaseTTL: time.Hour, Reason: "block", Timestamp: now}
		entry, err := resp.ExecuteDecision(decision)
		if err != nil {
			t.Fatalf("execute %s: %v", target, err)
		}
		pending = append(pending, pendingKineticBlock{event: kineticBurstEvent(1, "NET.INGRESS.SYN_FLOOD", ""), decision: decision, entry: entry})
	}
	persists := 0
	kineticPersistPolicyForTest = func(policy policyPersistence, cfg Config, state *State) error {
		persists++
		return nil
	}
	defer func() { kineticPersistPolicyForTest = nil }()
	server.commitKineticBlockBatch(pending, now)
	if persists != 1 {
		t.Fatalf("persistPolicy ran %d times for one batch, want 1", persists)
	}
	if events := drainKineticEvents(state, "kinetic.block_batch"); len(events) != 1 {
		t.Fatalf("expected one kinetic.block_batch event, got %d", len(events))
	}
	if events := drainKineticEvents(state, "kinetic.policy_persist_failed"); len(events) != 0 {
		t.Fatalf("unexpected persist failure event: %+v", events)
	}

	// Fail-closed: one persistence failure rolls back every entry in the batch.
	resp2, state2 := newTestResponseEngine(t)
	server2 := &APIServer{cfg: cfg, state: state2, kineticResponse: resp2}
	pending2 := make([]pendingKineticBlock, 0, 2)
	for _, target := range []string{"203.0.113.20/32", "203.0.113.21/32"} {
		decision := NetworkDecision{Target: target, RuleIDs: []string{"NET.INGRESS.SYN_FLOOD"}, Score: 80,
			Confidence: 0.95, SuggestedAction: "block", BaseTTL: time.Hour, Reason: "block", Timestamp: now}
		entry, err := resp2.ExecuteDecision(decision)
		if err != nil {
			t.Fatalf("execute %s: %v", target, err)
		}
		pending2 = append(pending2, pendingKineticBlock{event: kineticBurstEvent(2, "NET.INGRESS.SYN_FLOOD", ""), decision: decision, entry: entry})
	}
	persists = 0
	kineticPersistPolicyForTest = func(policy policyPersistence, cfg Config, state *State) error {
		persists++
		return errors.New("injected persist failure")
	}
	server2.commitKineticBlockBatch(pending2, now)
	if persists != 1 {
		t.Fatalf("failed batch persisted %d times, want 1", persists)
	}
	if events := drainKineticEvents(state2, "kinetic.policy_persist_failed"); len(events) != 1 {
		t.Fatalf("expected one policy_persist_failed event, got %d", len(events))
	}
	if blocks := state2.BlocksSnapshot(); len(blocks) != 0 {
		t.Fatalf("failed batch left %d blocks applied", len(blocks))
	}
}

// AP-E-01 regression: one kinetic tick writes exactly one aggregate containment
// evidence record, not one ledger signature/fsync per blocked target. A 128-target
// batch stands in for the live 5.000-IP botnet burst; the count assertion is what
// would have caught the original per-target CommitApplied loop.
func TestKineticBlockBatchWritesOneContainmentEvidenceRecord(t *testing.T) {
	resp, state := newTestResponseEngine(t)
	dir := t.TempDir()
	ledger := newTestLedger(t, dir, 4<<20)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatalf("attach evidence ledger: %v", err)
	}
	cfg := defaultConfig()
	cfg.Release.EmergencyStopFile = filepath.Join(dir, "EMERGENCY_STOP")
	server := &APIServer{cfg: cfg, state: state, kineticResponse: resp}
	// The test builds a full burst in one tick; production uses the configured
	// limit. Raise both the cfg copy (used when the wall clock crosses a second
	// boundary) and the current bucket so the assertion tests batching, not the
	// rate limiter.
	resp.cfg.Kinetic.MaxStrikesPerSec = 1024
	resp.tokensAvailable = 1024
	kineticPersistPolicyForTest = func(policy policyPersistence, cfg Config, state *State) error { return nil }
	defer func() { kineticPersistPolicyForTest = nil }()

	now := time.Now().UTC()
	pending := make([]pendingKineticBlock, 0, 128)
	for index := 0; index < 128; index++ {
		target := fmt.Sprintf("198.51.101.%d/32", index+1)
		decision := NetworkDecision{Target: target, RuleIDs: []string{"NET.INGRESS.SYN_FLOOD"}, Score: 80,
			Confidence: 0.95, SuggestedAction: "block", BaseTTL: time.Hour, Reason: "block", Timestamp: now}
		entry, err := resp.ExecuteDecision(decision)
		if err != nil {
			t.Fatalf("execute %s: %v", target, err)
		}
		pending = append(pending, pendingKineticBlock{event: kineticBurstEvent(index+1, "NET.INGRESS.SYN_FLOOD", ""), decision: decision, entry: entry})
	}
	server.commitKineticBlockBatch(pending, now)

	containment, batch, evidence := 0, 0, 0
	for _, record := range ledger.Recent(1000) {
		switch record.Kind {
		case "kinetic_containment":
			containment++
		case "kinetic_containment_batch":
			batch++
		case "kinetic.evidence_commit_failed":
			evidence++
		}
	}
	if containment != 0 {
		t.Fatalf("batch wrote %d per-target kinetic_containment records, want 0", containment)
	}
	if batch != 1 {
		t.Fatalf("batch wrote %d aggregate containment records, want 1", batch)
	}
	if evidence != 0 {
		t.Fatalf("unexpected evidence commit failure records: %d", evidence)
	}
	if telemetry := state.Snapshot().Kinetic; telemetry.BansEnforcedTotal != 128 {
		t.Fatalf("telemetry bans=%d, want 128", telemetry.BansEnforcedTotal)
	}
	if events := drainKineticEvents(state, "kinetic.block_batch"); len(events) != 1 {
		t.Fatalf("expected one kinetic.block_batch event, got %d", len(events))
	}
}
