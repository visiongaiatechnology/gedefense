// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// V6.3.0 AP-6 regression tests: the phase-2 PCR rule (0.60 boundary, volume
// floor, five-minute window expiry, saturating counters), the First-Seen /
// dedupe rules, the honest correlation-quality ladder (RX unavailable and
// tx-only data can never produce OBSERVED), the bounded logind session reader
// (real WSL `/run/systemd/sessions/9`-style fixture, missing SEAT tolerated),
// the bounded entity maps and the report projection. The two session-reader tests
// live in phase2_sessions_test.go; the incident-emitter test stays in the root.
//
// Welle 4 / S2: the 14 pure phase-2 tests moved from control/styx_phase2_test.go
// into internal/styx. The six root tests (evidence-first emitter, RX bridge and
// STYX_INGRESS_STATUS parser) stay in the composition root. Assertions are
// unchanged; only the fixture types and exported engine APIs are adapted.
//
// The tests are pure in-memory/table-driven: no socket, no kernel, no root.

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// styxPhase2TestEvent builds one coreipc.CoreStyxFlowEvent exactly like the core's text
// wire decoder produces it (canonical 4-byte IPv4 destination for family 4).
func styxPhase2TestEvent(cgroup uint64, pid int, tx, rx uint64, packets uint32, dst string, port, srcPort uint16, family, proto, direction uint8) coreipc.CoreStyxFlowEvent {
	address := netip.MustParseAddr(dst)
	event := coreipc.CoreStyxFlowEvent{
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
func styxPhase2QualifyingPair(cgroup uint64, pid int, remote string, port, localPort uint16) []coreipc.CoreStyxFlowEvent {
	return []coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(cgroup, pid, 1<<20, 0, 64, remote, port, localPort, 4, 6, 1),
		styxPhase2TestEvent(cgroup, 0, 0, 64<<10, 8, remote, port, localPort, 4, 6, 2),
	}
}

// styxPhase2EnableRx marks the fake engine as "ingress capability attached".
func styxPhase2EnableRx(engine *StyxPhase2Engine) {
	engine.EnableRXForTest(true, true)
}

// styxPhase2IncidentCount counts the incidents the engine produced at `now`.
func styxPhase2IncidentCount(engine *StyxPhase2Engine, now time.Time) int {
	return len(engine.EvaluatePCR(now))
}

// ---------------------------------------------------------------------------
// PCR math
// ---------------------------------------------------------------------------

func TestPCRThresholdIsTheExactSixtyPercentBoundary(t *testing.T) {
	t.Parallel()
	if styxPhase2PCRThreshold != 0.60 {
		t.Fatalf("documented PCR threshold = %v, want 0.60", styxPhase2PCRThreshold)
	}
	tests := []struct {
		name string
		tx   uint64
		rx   uint64
		want bool
	}{
		{"zero flow", 0, 0, false},
		{"symmetric", 1000, 1000, false},
		{"rx dominates", 10, 1000, false},
		{"just below", 3, 1, false},        // PCR = 0.50
		{"boundary equality", 4, 1, false}, // PCR = 0.60 exactly -> no fire
		{"just above", 401, 100, true},     // PCR > 0.60
		{"tx only", 256 << 10, 0, true},    // threshold form; volume/observed gates apply elsewhere
		{"rx overflow guard", 1, (1 << 63) + 1, false},
		{"large rx saturates the guard", 1<<63 - 1, (1 << 63) + 1, false},
		{"large tx at the boundary", 1 << 62, 1 << 60, false}, // 4*rx == tx
		{"large tx above the boundary", (1 << 62) + 1, 1 << 60, true},
	}
	for _, test := range tests {
		if got := styxPhase2PCROverThreshold(test.tx, test.rx); got != test.want {
			t.Fatalf("%s: tx=%d rx=%d: got %v want %v", test.name, test.tx, test.rx, got, test.want)
		}
	}
}

func TestPCRValueUsesSaturatingArithmetic(t *testing.T) {
	t.Parallel()
	if got := styxPhase2PCRValue(0, 0); got != 0 {
		t.Fatalf("empty window PCR = %v, want 0", got)
	}
	if got := styxPhase2PCRValue(3, 2); got >= 0.21 || got <= 0.19 {
		t.Fatalf("PCR(3,2) = %v, want 0.2", got)
	}
	if got := styxPhase2PCRValue(4, 1); got < 0.599 || got > 0.601 {
		t.Fatalf("PCR(4,1) = %v, want 0.60", got)
	}
	if got := styxPhase2PCRValue(1, 0); got != 1 {
		t.Fatalf("PCR(1,0) = %v, want 1", got)
	}
	// Maximal counters saturate the sum instead of wrapping to a negative ratio.
	if got := styxPhase2PCRValue(^uint64(0), 1); got < 0.99 || got > 1.01 {
		t.Fatalf("saturated PCR = %v, want ~1", got)
	}
	if got := styxPhase2PCRValue(^uint64(0), ^uint64(0)); got != 0 {
		t.Fatalf("symmetric saturated PCR = %v, want 0", got)
	}
}

func TestPCRSat32CounterSaturates(t *testing.T) {
	t.Parallel()
	if got := styxSaturatingAdd32(1, 2); got != 3 {
		t.Fatalf("saturating add = %d, want 3", got)
	}
	if got := styxSaturatingAdd32(^uint32(0), 1); got != ^uint32(0) {
		t.Fatalf("uint32 counter wrapped to %d", got)
	}
}

// ---------------------------------------------------------------------------
// Window / evidence rule
// ---------------------------------------------------------------------------

func TestStyxPhase2WindowNeedsVolumeAndObservedRx(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)

	// Too small: 64 KiB tx + 4 KiB rx is below the 256 KiB window floor.
	engine.ObserveBatch([]coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(1, 10, 64<<10, 0, 4, "203.0.113.9", 443, 41000, 4, 6, 1),
		styxPhase2TestEvent(1, 0, 0, 4<<10, 1, "203.0.113.9", 443, 41000, 4, 6, 2),
	}, now)
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("sub-threshold window produced %d incidents", got)
	}

	// Tx-only: above the volume floor and PCR=1, but no inbound sample was ever
	// observed for the entity, so no PCR statement is allowed.
	engine.ObserveBatch([]coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(2, 11, 2<<20, 0, 128, "203.0.113.10", 443, 41001, 4, 6, 1),
	}, now)
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("tx-only flow produced %d PCR incidents; RX must never be inferred from tx-only data", got)
	}

	// Same flow plus the matching inbound record qualifies.
	engine.ObserveBatch(styxPhase2QualifyingPair(3, 12, "203.0.113.11", 443, 41002), now)
	if got := styxPhase2IncidentCount(engine, now); got != 1 {
		t.Fatalf("qualifying bidirectional window produced %d incidents, want 1", got)
	}
}

func TestStyxPhase2WindowExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.20", 443, 41000), now)
	if got := styxPhase2IncidentCount(engine, now); got != 1 {
		t.Fatalf("fresh window produced %d incidents, want 1", got)
	}
	// Six minutes later the five one-minute buckets belong to the past window and
	// the entity is pruned: no stale evidence may survive the window.
	if got := styxPhase2IncidentCount(engine, now.Add(6*time.Minute)); got != 0 {
		t.Fatalf("expired window produced %d incidents, want 0", got)
	}
}

func TestStyxPhase2BoundaryEqualityDoesNotFire(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// tx = 4*rx exactly: PCR == 0.60, window 320 KiB >= 256 KiB. Must NOT fire.
	boundary := NewStyxPhase2Engine()
	styxPhase2EnableRx(boundary)
	boundary.ObserveBatch([]coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(1, 10, 4*(64<<10), 0, 128, "203.0.113.30", 443, 41000, 4, 6, 1),
		styxPhase2TestEvent(1, 0, 0, 64<<10, 16, "203.0.113.30", 443, 41000, 4, 6, 2),
	}, now)
	if got := styxPhase2IncidentCount(boundary, now); got != 0 {
		t.Fatalf("PCR==0.60 boundary fired %d incidents", got)
	}

	// One byte more outbound crosses the boundary and fires.
	above := NewStyxPhase2Engine()
	styxPhase2EnableRx(above)
	above.ObserveBatch([]coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(1, 10, 4*(64<<10)+1, 0, 128, "203.0.113.31", 443, 41000, 4, 6, 1),
		styxPhase2TestEvent(1, 0, 0, 64<<10, 16, "203.0.113.31", 443, 41000, 4, 6, 2),
	}, now)
	if got := styxPhase2IncidentCount(above, now); got != 1 {
		t.Fatalf("PCR just above the boundary produced %d incidents, want 1", got)
	}
}

func TestStyxPhase2FirstSeenRule(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)
	remote := netip.MustParseAddr("203.0.113.40")
	// The remote is known for two hours: no First-Seen evidence.
	engine.mu.Lock()
	engine.firstSeen[remote] = now.Add(-2 * time.Hour)
	engine.mu.Unlock()
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, remote.String(), 443, 41000), now)
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("known remote produced %d First-Seen incidents, want 0", got)
	}

	// A remote first observed inside the TTL fires.
	fresh := NewStyxPhase2Engine()
	styxPhase2EnableRx(fresh)
	fresh.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.41", 443, 41000), now)
	if got := styxPhase2IncidentCount(fresh, now); got != 1 {
		t.Fatalf("first-seen remote produced %d incidents, want 1", got)
	}
}

func TestStyxPhase2DedupeWindowAndExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.50", 443, 41000), now)
	if got := styxPhase2IncidentCount(engine, now); got != 1 {
		t.Fatalf("first evaluation produced %d incidents, want 1", got)
	}
	// Same entity, same window, a few seconds later: deduplicated.
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.50", 443, 41000), now.Add(5*time.Second))
	if got := styxPhase2IncidentCount(engine, now.Add(5*time.Second)); got != 0 {
		t.Fatalf("deduplicated entity produced %d incidents, want 0", got)
	}

	// 31 minutes later the dedupe entry expired and a new window qualifies again.
	later := now.Add(31 * time.Minute)
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.50", 443, 41000), later)
	if got := styxPhase2IncidentCount(engine, later); got != 1 {
		t.Fatalf("post-dedupe window produced %d incidents, want 1", got)
	}
}

func TestStyxPhase2RxUnavailableNeverYieldsObserved(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// Capability never known: even full bidirectional synthetic data produces no
	// incident and no OBSERVED correlation-quality claim.
	engine := NewStyxPhase2Engine()
	engine.ObserveBatch(styxPhase2QualifyingPair(1, 10, "203.0.113.60", 443, 41000), now)
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("engine without RX capability produced %d PCR incidents", got)
	}
	report := engine.Report(now)
	if report.RxObservation != "unknown" {
		t.Fatalf("unknown capability reported as %q", report.RxObservation)
	}
	if report.CorrelationQuality == "OBSERVED" {
		t.Fatalf("unknown RX capability claimed OBSERVED correlation quality")
	}
	for _, entity := range report.Entities {
		if entity.PCRObserved || entity.CorrelationQuality == "OBSERVED" {
			t.Fatalf("entity without RX observation claimed a PCR/OBSERVED quality: %+v", entity)
		}
	}

	// Capability known but not attached: explicit "unavailable", still no claim.
	engine.EnableRXForTest(true, false)
	report = engine.Report(now)
	if report.RxObservation != "unavailable" || report.Limitation == "" {
		t.Fatalf("detached RX capability not reported honestly: %+v", report)
	}
	if got := len(engine.EvaluatePCR(now)); got != 0 {
		t.Fatalf("detached RX capability produced %d PCR incidents", got)
	}
}

func TestStyxPhase2IdleHintUpgradesOnlyToTemporal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	engine.sessionsRoot = styxPhase2InactiveSessionDir(t)
	engine.RefreshSessions(now)

	// Tx-only entity: no PCR claim, but the session-inactive context upgrades the
	// reporting quality from NONE to TEMPORAL. It may never become OBSERVED.
	engine.ObserveBatch([]coreipc.CoreStyxFlowEvent{
		styxPhase2TestEvent(1, 10, 2<<20, 0, 128, "203.0.113.70", 443, 41000, 4, 6, 1),
	}, now)
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("tx-only entity with idle session produced %d incidents, want 0", got)
	}
	report := engine.Report(now)
	if report.IdleHint != "inactive" {
		t.Fatalf("idlehint = %q, want inactive", report.IdleHint)
	}
	if report.CorrelationQuality != "TEMPORAL" {
		t.Fatalf("overall correlation quality = %q, want TEMPORAL", report.CorrelationQuality)
	}
	if len(report.Entities) != 1 || report.Entities[0].CorrelationQuality != "TEMPORAL" {
		t.Fatalf("entity correlation quality was not upgraded to TEMPORAL: %+v", report.Entities)
	}
	if report.Entities[0].PCRObserved {
		t.Fatalf("tx-only entity claimed PCR observation")
	}
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

func TestStyxPhase2MapsStayBounded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	const entities = styxPhase2MaxEntities + 128
	for start := 0; start < entities; start += 16 {
		end := start + 16
		if end > entities {
			end = entities
		}
		batch := make([]coreipc.CoreStyxFlowEvent, 0, end-start)
		for index := start; index < end; index++ {
			// 198.18.0.0/15 is the RFC 2544 benchmark range: external, unique and
			// clearly not one of the harness's own addresses.
			remote := netip.AddrFrom4([4]byte{198, 18, byte(index >> 8), byte(index)})
			batch = append(batch, styxPhase2TestEvent(
				uint64(index+1), index+1, 512, 0, 1, remote.String(), 443, 40000, 4, 6, 1,
			))
		}
		engine.ObserveBatch(batch, now)
	}
	engine.mu.Lock()
	entityCount := len(engine.entities)
	rxIndexCount := len(engine.rxIndex)
	endpointCount := len(engine.endpoints)
	firstSeenCount := len(engine.firstSeen)
	engine.mu.Unlock()
	if entityCount > styxPhase2MaxEntities {
		t.Fatalf("entity map grew to %d, bound %d", entityCount, styxPhase2MaxEntities)
	}
	if rxIndexCount > styxPhase2MaxEntities {
		t.Fatalf("rx index grew to %d, bound %d", rxIndexCount, styxPhase2MaxEntities)
	}
	if endpointCount > styxPhase2MaxEntities {
		t.Fatalf("endpoint index grew to %d, bound %d", endpointCount, styxPhase2MaxEntities)
	}
	if firstSeenCount > styxPhase2MaxFirstSeen {
		t.Fatalf("first-seen set grew to %d, bound %d", firstSeenCount, styxPhase2MaxFirstSeen)
	}
	// Tiny flows never qualify: bounded eviction is not a detection source.
	if got := styxPhase2IncidentCount(engine, now); got != 0 {
		t.Fatalf("evicted tiny flows produced %d incidents", got)
	}
}

func TestStyxPhase2ReportIsBounded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	engine := NewStyxPhase2Engine()
	styxPhase2EnableRx(engine)
	for index := 0; index < 128; index++ {
		remote := netip.AddrFrom4([4]byte{198, 19, 0, byte(index)})
		engine.ObserveBatch([]coreipc.CoreStyxFlowEvent{
			styxPhase2TestEvent(uint64(index+1), index+1, 1<<20, 0, 32, remote.String(), 443, 40000, 4, 6, 1),
			styxPhase2TestEvent(uint64(index+1), 0, 0, 64<<10, 8, remote.String(), 443, 40000, 4, 6, 2),
		}, now)
	}
	report := engine.Report(now)
	if len(report.Entities) > styxPhase2MaxReportEntities {
		t.Fatalf("report carries %d entities, bound %d", len(report.Entities), styxPhase2MaxReportEntities)
	}
	if report.EntityCount != 128 {
		t.Fatalf("report entity count = %d, want 128", report.EntityCount)
	}
	if report.RxObservation != "available" || report.CorrelationQuality != "OBSERVED" {
		t.Fatalf("report capability projection = %+v", report)
	}
}
