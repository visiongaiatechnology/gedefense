// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func TestTitanJournalBoundsPaginationAndReload(t *testing.T) {
	t.Parallel()
	rig := newTestRig(t, func(rig *testRig) {
		rig.cfg.MaxEvents = config.TitanMinJournalEvents
	})
	for index := 0; index < 60; index++ {
		rig.observe(rig.write(filepath.Join("bulk", "file-"+twoDigits(index)+".bin"), "x"), ChangeCreated)
	}
	status := rig.engine.Status()
	if status.EventsTotal != 60 {
		t.Fatalf("events_total = %d, want 60", status.EventsTotal)
	}
	if got := status.Trust.Unexpected + status.Trust.Authorized + status.Trust.Tolerated + status.Trust.Compromised; got != config.TitanMinJournalEvents {
		t.Fatalf("retained trust counts = %d, want %d", got, config.TitanMinJournalEvents)
	}
	if got := status.OpenFindings; got != config.TitanMinJournalEvents {
		t.Fatalf("open findings = %d, want %d", got, config.TitanMinJournalEvents)
	}
	// Pagination walks the retained window exactly once, newest-first.
	seen := make(map[string]struct{}, config.TitanMinJournalEvents)
	cursor := ""
	firstBatch, next, err := rig.engine.Events(10, "")
	if err != nil {
		t.Fatalf("events page failed: %v", err)
	}
	if len(firstBatch) != 10 || next == "" {
		t.Fatalf("first page = %d events next=%q", len(firstBatch), next)
	}
	for _, event := range firstBatch {
		seen[event.ID] = struct{}{}
	}
	cursor = next
	for cursor != "" {
		batch, nextCursor, pageErr := rig.engine.Events(10, cursor)
		if pageErr != nil {
			t.Fatalf("page cursor %q failed: %v", cursor, pageErr)
		}
		for _, event := range batch {
			if _, duplicate := seen[event.ID]; duplicate {
				t.Fatalf("pagination returned duplicate event %s", event.ID)
			}
			seen[event.ID] = struct{}{}
		}
		cursor = nextCursor
	}
	if len(seen) != config.TitanMinJournalEvents {
		t.Fatalf("pagination covered %d events, want %d", len(seen), config.TitanMinJournalEvents)
	}
	// The limit is capped, never expanded by the caller.
	capped, _, err := rig.engine.Events(500, "")
	if err != nil || len(capped) > MaxLimit {
		t.Fatalf("event limit not capped: %d %v", len(capped), err)
	}
	if _, _, err := rig.engine.Events(10, "%%%not-base64%%%"); err == nil {
		t.Fatal("malformed cursor accepted")
	}
	// Journal file stays inside its byte budget.
	info, err := os.Stat(rig.cfg.JournalFile)
	if err != nil {
		t.Fatalf("journal file missing: %v", err)
	}
	if info.Size() > rig.cfg.JournalMaxBytes {
		t.Fatalf("journal size %d exceeds budget %d", info.Size(), rig.cfg.JournalMaxBytes)
	}
	// A restart restores the retained window and continues the sequence.
	restarted := newTestRigForCfg(t, rig.cfg, rig.stateDir)
	restartedStatus := restarted.engine.Status()
	if restartedStatus.EventsTotal != 60 || restartedStatus.OpenFindings != config.TitanMinJournalEvents {
		t.Fatalf("journal restart state wrong: %+v", restartedStatus)
	}
	events, _, err := restarted.engine.Events(MaxLimit, "")
	if err != nil || len(events) != config.TitanMinJournalEvents {
		t.Fatalf("journal restart events = %d err=%v", len(events), err)
	}
	for index := 1; index < len(events); index++ {
		if events[index-1].JournalSequence <= events[index].JournalSequence {
			t.Fatalf("events are not newest-first: %d then %d", events[index-1].JournalSequence, events[index].JournalSequence)
		}
	}
}

func TestTitanJournalByteBudgetTrimming(t *testing.T) {
	t.Parallel()
	rig := newTestRig(t, func(rig *testRig) {
		rig.cfg.MaxEvents = 300
		rig.cfg.JournalMaxBytes = config.TitanMinJournalBytes
	})
	deep := filepath.Join(
		"trim",
		strings.Repeat("a", 200),
		strings.Repeat("b", 200),
		strings.Repeat("c", 200),
		strings.Repeat("d", 200),
		strings.Repeat("e", 200),
		strings.Repeat("f", 200),
	)
	if err := os.MkdirAll(rig.path(deep), 0o700); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 220; index++ {
		name := "f" + threeDigits(index)
		rig.write(filepath.Join(deep, name), "x")
		rig.engine.observe(Observation{Path: rig.path(filepath.Join(deep, name)), ChangeType: ChangeCreated, ObservedUTC: rig.now, Sensor: "test", Live: true})
	}
	info, err := os.Stat(rig.cfg.JournalFile)
	if err != nil {
		t.Fatalf("journal file missing: %v", err)
	}
	if info.Size() > config.TitanMinJournalBytes {
		t.Fatalf("journal size %d exceeds bounded budget %d", info.Size(), config.TitanMinJournalBytes)
	}
	rig.engine.mu.RLock()
	retained := len(rig.engine.events)
	rig.engine.mu.RUnlock()
	if retained < config.TitanMinJournalEvents || retained >= 220 {
		t.Fatalf("retained events = %d after byte trimming", retained)
	}
}

func TestTitanCorruptJournalFallsBack(t *testing.T) {
	t.Parallel()
	rig := newTestRig(t, nil)
	rig.observe(rig.write("one.bin", "x"), ChangeCreated)
	corrupt := []byte("{corrupt journal")
	if err := os.WriteFile(rig.cfg.JournalFile, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := newTestRigForCfg(t, rig.cfg, rig.stateDir)
	if restarted.engine.loadWarning == "" {
		t.Fatal("corrupt journal was not surfaced")
	}
	if got := restarted.engine.Status().EventsTotal; got != 0 {
		t.Fatalf("corrupt journal produced events_total=%d", got)
	}
	preserved, err := os.ReadFile(rig.cfg.JournalFile)
	if err != nil || string(preserved) != string(corrupt) {
		t.Fatalf("corrupt journal was modified: %v", err)
	}
}

func twoDigits(value int) string {
	if value < 10 {
		return "0" + string(rune('0'+value))
	}
	return string(rune('0'+value/10)) + string(rune('0'+value%10))
}

func threeDigits(value int) string {
	return string([]rune{'0' + rune(value/100), '0' + rune((value/10)%10), '0' + rune(value%10)})
}
