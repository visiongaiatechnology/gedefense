// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// Welle 4 / S1: boundedness, dedupe/rate-limit and degradation tests for the
// pure beacon detector (moved verbatim from control/styx_beacon_test.go).
// Shared fixtures live in helpers_test.go.

import (
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

func TestStyxBeaconDedupeWindow(t *testing.T) {
	t.Parallel()
	clock := newBeaconTestClock()
	engine := newBeaconTestEngine(t, activeBeaconConfig(), clock, nil)
	first := beaconEvent(1, 10, 1_000_000_000, 1<<20, 65536, 100, "203.0.113.9", 443, 4, 6)
	if incidents := engine.RecordFlows([]coreipc.CoreStyxFlowEvent{first}); len(incidents) != 1 {
		t.Fatalf("first asymmetry incident missing: %d", len(incidents))
	}
	clock.Advance(time.Second)
	second := first
	second.TimestampNS += uint64(time.Second)
	if incidents := engine.RecordFlows([]coreipc.CoreStyxFlowEvent{second}); len(incidents) != 0 {
		t.Fatalf("dedupe window did not suppress a repeat: %#v", incidents[0])
	}
	if engine.Snapshot().Suppressed == 0 {
		t.Fatal("suppressed repeat was not counted")
	}
	clock.Advance(301 * time.Second)
	third := second
	third.TimestampNS += uint64(301 * time.Second)
	if incidents := engine.RecordFlows([]coreipc.CoreStyxFlowEvent{third}); len(incidents) != 1 {
		t.Fatalf("dedupe window did not expire: %d", len(incidents))
	}
}

func TestStyxBeaconCardinalityBoundsUnderConcurrency(t *testing.T) {
	t.Parallel()
	engine := newBeaconTestEngine(t, activeBeaconConfig(), nil, nil)
	const writers, perWriter = 8, 1250
	var waitGroup sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		waitGroup.Add(1)
		go func(writer int) {
			defer waitGroup.Done()
			for index := 0; index < perWriter; index += 25 {
				events := make([]coreipc.CoreStyxFlowEvent, 0, 25)
				for offset := 0; offset < 25 && index+offset < perWriter; offset++ {
					flowID := writer*perWriter + index + offset
					events = append(events, beaconEvent(uint64(flowID+1), flowID+1, 1_000_000_000,
						1, 1, 1, "198.51.100.7", uint16(1024+flowID%60000), 4, 6))
				}
				engine.RecordFlows(events)
				_ = engine.Snapshot()
			}
		}(writer)
	}
	waitGroup.Wait()
	snapshot := engine.Snapshot()
	if snapshot.Flows > MaxTrackedBeaconFlows {
		t.Fatalf("flow cardinality unbounded: %d > %d", snapshot.Flows, MaxTrackedBeaconFlows)
	}
	if len(snapshot.Top) > 10 {
		t.Fatalf("snapshot top list unbounded: %d", len(snapshot.Top))
	}
}

func TestStyxBeaconPerCgroupCap(t *testing.T) {
	t.Parallel()
	engine := newBeaconTestEngine(t, activeBeaconConfig(), nil, nil)
	for port := 0; port < MaxFlowsPerCgroup+1; port++ {
		engine.RecordFlows([]coreipc.CoreStyxFlowEvent{beaconEvent(9, 10, uint64(1_000_000_000+port), 1, 1, 1, "198.51.100.8", uint16(2000+port), 4, 6)})
	}
	snapshot := engine.Snapshot()
	if snapshot.Flows != MaxFlowsPerCgroup {
		t.Fatalf("per-cgroup cap violated: flows=%d want=%d", snapshot.Flows, MaxFlowsPerCgroup)
	}
	if snapshot.Dropped == 0 {
		t.Fatal("dropped observation was not counted")
	}
}

func TestStyxBeaconIncidentRateLimit(t *testing.T) {
	t.Parallel()
	engine := newBeaconTestEngine(t, activeBeaconConfig(), nil, nil)
	emitted := 0
	for flow := 0; flow < MaxIncidentsPerMinute+1; flow++ {
		event := beaconEvent(uint64(flow+1), flow+1, 1_000_000_000, 1<<20, 65536, 64, "198.51.100.20", uint16(4000+flow), 4, 6)
		emitted += len(engine.RecordFlows([]coreipc.CoreStyxFlowEvent{event}))
	}
	if emitted != MaxIncidentsPerMinute {
		t.Fatalf("incident budget violated: emitted=%d want=%d", emitted, MaxIncidentsPerMinute)
	}
	if engine.Snapshot().Suppressed == 0 {
		t.Fatal("rate-limited incident was not counted as suppressed")
	}
}

func TestStyxBeaconDegradedSensorSuppressesEmission(t *testing.T) {
	t.Parallel()
	engine := newBeaconTestEngine(t, activeBeaconConfig(), nil, nil)
	for poll := 0; poll < 3; poll++ {
		engine.RecordFlowPoll(5)
	}
	if state := engine.SensorState(); state != "degraded" {
		t.Fatalf("sensor state after overflow series = %q, want degraded", state)
	}
	event := beaconEvent(1, 10, 1_000_000_000, 1<<20, 65536, 64, "198.51.100.30", 443, 4, 6)
	if incidents := engine.RecordFlows([]coreipc.CoreStyxFlowEvent{event}); len(incidents) != 0 {
		t.Fatalf("degraded detector emitted an incident: %#v", incidents[0])
	}
	if engine.Snapshot().Overflows != 15 {
		t.Fatal("overflow records were not counted")
	}
	for poll := 0; poll < 3; poll++ {
		engine.RecordFlowPoll(0)
	}
	if state := engine.SensorState(); state != "active" {
		t.Fatalf("sensor did not recover after clean polls: %q", state)
	}
	event.TimestampNS += uint64(time.Second)
	if incidents := engine.RecordFlows([]coreipc.CoreStyxFlowEvent{event}); len(incidents) != 1 {
		t.Fatal("recovered detector did not resume emission")
	}
}
