// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"testing"
	"time"
)

func TestThreatIntelLockTTLConstant(t *testing.T) {
	t.Parallel()
	if ThreatIntelLockTTL != 15*time.Minute {
		t.Fatalf("ThreatIntelLockTTL = %v, want 15m", ThreatIntelLockTTL)
	}
}

func TestLockStateTryLockLiveOwnerAndUnlock(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	var state LockState

	ok, remaining := state.TryLock("operator", base)
	if !ok || remaining != 0 {
		t.Fatalf("initial TryLock = %v/%v, want true/0", ok, remaining)
	}
	if !state.Active || state.OwnerID != "operator" || !state.AcquiredAt.Equal(base) || !state.PersistedAt.Equal(base) {
		t.Fatalf("acquired state = %+v", state)
	}

	ok, remaining = state.TryLock("vis_threat_intel_cron_sync", base.Add(time.Second))
	if ok || remaining <= 0 || remaining > ThreatIntelLockTTL {
		t.Fatalf("second TryLock = %v/%v, want refused with positive TTL remainder", ok, remaining)
	}
	if want := ThreatIntelLockTTL - time.Second; remaining != want {
		t.Fatalf("live-owner remainder = %v, want %v", remaining, want)
	}

	// Invariant 6: a live owner keeps the lock even after 15m; remaining wraps.
	ok, remaining = state.TryLock("worker-2", base.Add(20*time.Minute))
	if ok {
		t.Fatal("lock stolen from a live owner after 20 minutes")
	}
	if remaining != 10*time.Minute {
		t.Fatalf("aged-live remainder = %v, want 10m (15m - 20m%%15m)", remaining)
	}
	if !state.Active || state.OwnerID != "operator" || !state.AcquiredAt.Equal(base) {
		t.Fatalf("refused try modified state: %+v", state)
	}

	locked, at, owner, ttl := state.Status(base.Add(20 * time.Minute))
	if !locked || !at.Equal(base) || owner != "operator" || ttl != ThreatIntelLockTTL {
		t.Fatalf("active Status = %v/%v/%q/%v", locked, at, owner, ttl)
	}

	state.Unlock()
	if state.Active || state.OwnerID != "" || !state.PersistedAt.IsZero() {
		t.Fatalf("Unlock did not clear active/owner/persistedAt: %+v", state)
	}
	if !state.AcquiredAt.Equal(base) {
		t.Fatalf("Unlock changed AcquiredAt to %v, want historical %v", state.AcquiredAt, base)
	}
	if locked, at, owner, ttl := state.Status(base.Add(20 * time.Minute)); locked || !at.IsZero() || owner != "" || ttl != 0 {
		t.Fatalf("Status after Unlock = %v/%v/%q/%v", locked, at, owner, ttl)
	}

	ok, remaining = state.TryLock("worker-2", base.Add(20*time.Minute))
	if !ok || remaining != 0 {
		t.Fatalf("TryLock after Unlock = %v/%v, want true/0", ok, remaining)
	}
	if state.OwnerID != "worker-2" || !state.AcquiredAt.Equal(base.Add(20*time.Minute)) || !state.PersistedAt.Equal(base.Add(20*time.Minute)) {
		t.Fatalf("reacquired state = %+v", state)
	}
}

func TestLockStateCrashRecoveryTTL(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	state := LockState{PersistedAt: base, OwnerID: "operator"}

	ok, remaining := state.TryLock("worker-3", base.Add(5*time.Minute))
	if ok || remaining != 10*time.Minute {
		t.Fatalf("crash-recent TryLock = %v/%v, want refused with 10m remaining", ok, remaining)
	}
	if state.Active || !state.PersistedAt.Equal(base) || state.OwnerID != "operator" {
		t.Fatalf("refused crash-recovery try modified state: %+v", state)
	}

	locked, at, owner, remaining := state.Status(base.Add(5 * time.Minute))
	if !locked || !at.Equal(base) || owner != "operator" || remaining != 10*time.Minute {
		t.Fatalf("crash-recent Status = %v/%v/%q/%v", locked, at, owner, remaining)
	}
	locked, _, _, remaining = state.Status(base.Add(ThreatIntelLockTTL - time.Nanosecond))
	if !locked || remaining != time.Nanosecond {
		t.Fatalf("one nanosecond before TTL: locked=%v remaining=%v, want true/1ns", locked, remaining)
	}
	if locked, at, owner, ttl := state.Status(base.Add(ThreatIntelLockTTL)); locked || !at.IsZero() || owner != "" || ttl != 0 {
		t.Fatalf("Status at TTL boundary = %v/%v/%q/%v, want unlocked", locked, at, owner, ttl)
	}

	recoveredAt := base.Add(ThreatIntelLockTTL)
	ok, remaining = state.TryLock("worker-3", recoveredAt)
	if !ok || remaining != 0 {
		t.Fatalf("TryLock at TTL boundary = %v/%v, want recovered", ok, remaining)
	}
	if !state.Active || state.OwnerID != "worker-3" || !state.AcquiredAt.Equal(recoveredAt) || !state.PersistedAt.Equal(recoveredAt) {
		t.Fatalf("recovered state = %+v", state)
	}
}

func TestLockStateStatusIssuedAndUTCNormalization(t *testing.T) {
	t.Parallel()
	zero := LockState{}
	if locked, at, owner, ttl := zero.Status(time.Now().UTC()); locked || !at.IsZero() || owner != "" || ttl != 0 {
		t.Fatalf("zero-state Status = %v/%v/%q/%v", locked, at, owner, ttl)
	}
	zone := time.FixedZone("UTC+2", 2*60*60)
	base := time.Date(2026, 12, 24, 2, 0, 0, 0, zone)
	var state LockState
	if ok, _ := state.TryLock("operator", base); !ok {
		t.Fatal("TryLock with non-UTC clock refused")
	}
	if state.AcquiredAt.Location() != time.UTC || !state.AcquiredAt.Equal(base) {
		t.Fatalf("AcquiredAt = %v (%v), want UTC instant %v", state.AcquiredAt, state.AcquiredAt.Location(), base.UTC())
	}
	locked, at, owner, ttl := state.Status(base)
	if !locked || at.Location() != time.UTC || owner != "operator" || ttl != ThreatIntelLockTTL {
		t.Fatalf("Status with non-UTC clock = %v/%v/%q/%v", locked, at, owner, ttl)
	}
}
