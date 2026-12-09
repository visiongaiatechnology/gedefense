// STATUS: V6.4.1 AUDIT-FIXES
package main

// FIND-006 regression tests: rotation is atomic on the live registry entry and
// cannot resurrect a logged-out/revoked session or multiply registry entries.

import (
	"sync"
	"testing"
	"time"
)

func TestRotationAfterRevokeAllIsRejected(t *testing.T) {
	t.Parallel()
	registry := newSessionRegistry()
	now := time.Unix(1_800_000_000, 0)
	registry.now = func() time.Time { return now }
	session, err := registry.create(now.Add(sessionAbsoluteLifetime))
	if err != nil {
		t.Fatal(err)
	}
	oldID := session.id
	registry.revokeAll()
	if _, err := registry.rotateByID(oldID); err == nil {
		t.Fatal("rotation resurrected a revoked session")
	}
	if count := registry.count(); count != 0 {
		t.Fatalf("revoked registry grew back to %d sessions", count)
	}
	if _, ok := registry.validate(oldID); ok {
		t.Fatal("revoked session id became valid again")
	}
}

func TestConcurrentRotationsDoNotMultiplySessions(t *testing.T) {
	t.Parallel()
	registry := newSessionRegistry()
	now := time.Unix(1_800_000_000, 0)
	registry.now = func() time.Time { return now }
	session, err := registry.create(now.Add(sessionAbsoluteLifetime))
	if err != nil {
		t.Fatal(err)
	}
	oldID := session.id
	const workers = 16
	var wait sync.WaitGroup
	wait.Add(workers)
	successes := make(chan struct{}, workers)
	for index := 0; index < workers; index++ {
		go func() {
			defer wait.Done()
			if _, err := registry.rotateByID(oldID); err == nil {
				successes <- struct{}{}
			}
		}()
	}
	wait.Wait()
	close(successes)
	successCount := len(successes)
	if successCount != 1 {
		t.Fatalf("%d concurrent rotations succeeded, want exactly 1", successCount)
	}
	if count := registry.count(); count != 1 {
		t.Fatalf("session count after concurrent rotations = %d, want 1", count)
	}
	if _, ok := registry.validate(oldID); !ok {
		t.Fatal("the single rotation should keep the old id valid only during grace")
	}
}

func TestRotationOfExpiredSessionIsRejected(t *testing.T) {
	t.Parallel()
	registry := newSessionRegistry()
	now := time.Unix(1_800_000_000, 0)
	registry.now = func() time.Time { return now }
	session, err := registry.create(now.Add(sessionAbsoluteLifetime))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(sessionAbsoluteLifetime + time.Second)
	if _, err := registry.rotateByID(session.id); err == nil {
		t.Fatal("an expired session was rotated")
	}
	if count := registry.count(); count != 0 {
		t.Fatalf("expired session still counted: %d", count)
	}
}
