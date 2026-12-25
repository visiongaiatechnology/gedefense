// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import "time"

// LockState enforces live owner protection. TTL is strictly for crash recovery.
//
// The state machine is pure so the TTL, live-owner and post-crash recovery
// invariants can be tested deterministically with an injected clock. The root
// composition layer keeps the historical `ThreatIntelLock` struct (mutex plus
// the `mu`/`active`/`ownerID`/`acquiredAt`/`persistedAt` fields the frozen
// package-main tests manipulate) and delegates every transition to this type.
// There is no second copy of the policy in the root adapter.
type LockState struct {
	Active      bool      // True while the owner goroutine is actively executing Sync()
	OwnerID     string    // "operator", "vis_threat_intel_cron_sync"
	AcquiredAt  time.Time // In-memory active start time
	PersistedAt time.Time // Disk timestamp for post-crash recovery
}

// TryLock attempts to acquire the sync lock for holder at now.
func (l *LockState) TryLock(holder string, now time.Time) (bool, time.Duration) {
	now = now.UTC()

	// Invariant 6: The sync lock remains owned until the sync completes.
	// As long as active is true, no another sync may begin even if 15m elapsed.
	if l.Active {
		elapsed := now.Sub(l.AcquiredAt)
		rem := ThreatIntelLockTTL - (elapsed % ThreatIntelLockTTL)
		if rem <= 0 {
			rem = ThreatIntelLockTTL
		}
		return false, rem
	}

	// Crash recovery check across daemon restarts
	if !l.PersistedAt.IsZero() && now.Sub(l.PersistedAt) < ThreatIntelLockTTL {
		return false, ThreatIntelLockTTL - now.Sub(l.PersistedAt)
	}

	l.Active = true
	l.OwnerID = holder
	l.AcquiredAt = now
	l.PersistedAt = now
	return true, 0
}

// Unlock releases the live owner while retaining the historical AcquiredAt
// bookkeeping, mirroring the original ThreatIntelLock.Unlock transition.
func (l *LockState) Unlock() {
	l.Active = false
	l.OwnerID = ""
	l.PersistedAt = time.Time{}
}

// Status reports whether the lock is currently held (live or crash-recent), the
// owning timestamp, the owner and the TTL/remaining duration.
func (l *LockState) Status(now time.Time) (bool, time.Time, string, time.Duration) {
	now = now.UTC()
	if l.Active {
		return true, l.AcquiredAt, l.OwnerID, ThreatIntelLockTTL
	}
	if !l.PersistedAt.IsZero() && now.Sub(l.PersistedAt) < ThreatIntelLockTTL {
		return true, l.PersistedAt, l.OwnerID, ThreatIntelLockTTL - now.Sub(l.PersistedAt)
	}
	return false, time.Time{}, "", 0
}
