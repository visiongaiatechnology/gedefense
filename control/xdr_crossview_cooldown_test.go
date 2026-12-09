// STATUS: V6.3.2 AP-3
package main

// V6.3.2 AP-3 regression tests for the cross-view incident cooldown: the dedupe
// identity no longer carries the observation timestamp, so a persistent condition
// is reported once per cooldown instead of once per verifier scan. Library
// mismatches keep their two maintenance classes (deleted hint vs foreign library)
// independent of each other.

import (
	"fmt"
	"testing"
	"time"
)

// libraryClassIncident selects the XDR.LIBRARY_CROSSVIEW incident of one
// maintenance class (deleted hint vs foreign contradiction) from the snapshot,
// which is ordered by recency and not by append order.
func libraryClassIncident(incidents []XDRIncident, class string) (XDRIncident, bool) {
	for _, incident := range incidents {
		if len(incident.AttackStory) == 0 {
			continue
		}
		if incident.AttackStory[0].Metadata["library_class"] == class {
			return incident, true
		}
	}
	return XDRIncident{}, false
}

// TestCrossViewDedupeIgnoresObservationTimestamp is the AP-3 root fix for the
// XDR.LIBRARY_CROSSVIEW flood: a condition that persists must not become a new
// incident just because the next verifier scan carries a fresh TsNS.
func TestCrossViewDedupeIgnoresObservationTimestamp(t *testing.T) {
	t.Parallel()
	engine := newCrossViewTestEngine(&fakeCrossViewCore{})
	now := time.Now().UTC()
	first := syntheticCrossViewEvent(CrossViewKindHiddenMap, CrossViewDomainEBPFIDGap,
		CrossViewSeverityCritical, 0, 42, 1700000000000000000, "bpf-map", CrossViewDetailIDGap)
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{first}, 0, now)
	if got := len(crossViewIncidentsWithRule(engine, "XDR.HIDDEN_BPF_MAP")); got != 1 {
		t.Fatalf("first observation produced %d incidents", got)
	}
	rescan := first
	rescan.TsNS += 20_000_000_000 // the next scan, 20 s later
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{rescan}, 0, now.Add(20*time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.HIDDEN_BPF_MAP")); got != 1 {
		t.Fatalf("a persistent condition produced %d incidents, want 1", got)
	}
	// A new ino is a new mapping/identity, not a duplicate.
	nextMapping := first
	nextMapping.Ino = 43
	nextMapping.TsNS += 40_000_000_000
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{nextMapping}, 0, now.Add(40*time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.HIDDEN_BPF_MAP")); got != 2 {
		t.Fatalf("a new ino was suppressed: %d incidents, want 2", got)
	}
	// After the cooldown the unchanged condition is reported again: suppression
	// never becomes silent permanent storage.
	again := first
	again.TsNS += 60_000_000_000
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{again}, 0, now.Add(crossViewRecordCooldownTTL+time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.HIDDEN_BPF_MAP")); got != 3 {
		t.Fatalf("expired cooldown did not re-report the condition: %d incidents, want 3", got)
	}
}

// TestCrossViewSeenCompactsAtItsBound exercises the AP-3 map-bucket compaction on
// the live cross-view dedupe map: once the map reaches its bound, the next claim
// after the TTL rebuilds it instead of retaining the expired peak layout.
func TestCrossViewSeenCompactsAtItsBound(t *testing.T) {
	t.Parallel()
	engine := newCrossViewTestEngine(&fakeCrossViewCore{})
	base := time.Now().UTC()
	for index := 0; index < crossViewSeenLimit; index++ {
		if !engine.claimCrossViewSeen(fmt.Sprintf("key-%d", index), base, time.Minute) {
			t.Fatalf("claim %d was suppressed", index)
		}
	}
	if got := len(engine.crossViewSeen); got != crossViewSeenLimit {
		t.Fatalf("dedupe map holds %d entries, want %d", got, crossViewSeenLimit)
	}
	// After the TTL the next claim rebuilds the map; every expired reservation is
	// dropped and only the new key stays.
	if !engine.claimCrossViewSeen("late", base.Add(2*time.Minute), time.Minute) {
		t.Fatal("late claim was suppressed")
	}
	if got := len(engine.crossViewSeen); got != 1 {
		t.Fatalf("compaction left %d expired entries, want only the live one", got-1)
	}
	if _, ok := engine.crossViewSeen["late"]; !ok {
		t.Fatal("compaction dropped the freshly claimed entry")
	}
}

// TestCrossViewLibraryMaintenanceClassesAreSeparate pins the AP-3 library split:
// a mapping the kernel already marks deleted is a maintenance hint with its own
// long cooldown, while a foreign system library keeps its own shorter cooldown and
// its high severity. Neither class can suppress the other, and a new ino is a new
// finding in both.
func TestCrossViewLibraryMaintenanceClassesAreSeparate(t *testing.T) {
	t.Parallel()
	engine := newCrossViewTestEngine(&fakeCrossViewCore{})
	now := time.Now().UTC()
	deleted := syntheticCrossViewEvent(CrossViewKindLibraryMismatch, CrossViewDomainLibraryView,
		CrossViewSeverityHigh, 700, 111, 1700000000000000000, "libcrypto.so.3", CrossViewDetailLibDeleted)
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{deleted}, 0, now)
	incidents := crossViewIncidentsWithRule(engine, "XDR.LIBRARY_CROSSVIEW")
	if len(incidents) != 1 {
		t.Fatalf("deleted library mapping produced %d incidents", len(incidents))
	}
	if incidents[0].Severity != "warning" || incidents[0].Score != 70 ||
		incidents[0].AttackStory[0].Metadata["library_class"] != "deleted" {
		t.Fatalf("deleted mapping is not projected as a maintenance hint: %+v", incidents[0])
	}
	// The persistent (deleted) mapping is not re-reported on the next scan.
	deletedRescan := deleted
	deletedRescan.TsNS += 20_000_000_000
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{deletedRescan}, 0, now.Add(20*time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.LIBRARY_CROSSVIEW")); got != 1 {
		t.Fatalf("persistent (deleted) mapping produced %d incidents, want 1", got)
	}
	// The foreign class for the very same (process, mapping) is an independent
	// signal and is never suppressed by the maintenance cooldown.
	foreign := syntheticCrossViewEvent(CrossViewKindLibraryMismatch, CrossViewDomainLibraryView,
		CrossViewSeverityHigh, 700, 111, 1700000000200000000, "libcrypto.so.3", CrossViewDetailLibForeign)
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{foreign}, 0, now.Add(21*time.Second))
	incidents = crossViewIncidentsWithRule(engine, "XDR.LIBRARY_CROSSVIEW")
	if len(incidents) != 2 {
		t.Fatalf("foreign library signal was suppressed by the maintenance class: %d incidents", len(incidents))
	}
	foreignIncident, found := libraryClassIncident(incidents, "foreign")
	if !found {
		t.Fatalf("foreign class incident missing: %+v", incidents)
	}
	if foreignIncident.Severity != "high" || foreignIncident.Score != 95 {
		t.Fatalf("foreign library signal lost its severity/score: %+v", foreignIncident)
	}
	if _, found := libraryClassIncident(incidents, "deleted"); !found {
		t.Fatalf("deleted maintenance hint missing: %+v", incidents)
	}
	// A new mapping (new ino) is a new finding in both classes.
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{
		syntheticCrossViewEvent(CrossViewKindLibraryMismatch, CrossViewDomainLibraryView,
			CrossViewSeverityHigh, 700, 112, 1700000000400000000, "libssl.so.3", CrossViewDetailLibDeleted),
		syntheticCrossViewEvent(CrossViewKindLibraryMismatch, CrossViewDomainLibraryView,
			CrossViewSeverityHigh, 700, 113, 1700000000600000000, "libssl.so.3", CrossViewDetailLibForeign),
	}, 0, now.Add(22*time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.LIBRARY_CROSSVIEW")); got != 4 {
		t.Fatalf("new library mappings were suppressed: %d incidents, want 4", got)
	}
	// Once the maintenance cooldown expired the unchanged deleted mapping is
	// reported again (the operator still sees a condition that did not go away).
	deletedAgain := deleted
	deletedAgain.TsNS += 80_000_000_000
	engine.consumeCrossViewEvents([]CoreCrossViewEvent{deletedAgain}, 0, now.Add(crossViewLibraryDeletedCooldownTTL+time.Second))
	if got := len(crossViewIncidentsWithRule(engine, "XDR.LIBRARY_CROSSVIEW")); got != 5 {
		t.Fatalf("expired maintenance cooldown did not re-report the mapping: %d incidents, want 5", got)
	}
}
