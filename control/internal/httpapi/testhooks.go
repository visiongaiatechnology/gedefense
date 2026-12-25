// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import "time"

// Test hooks for root replay/lockout/rate-limit regression tests.

func (g *ReplayGuard) SetMaxEntriesForTest(v int)  { g.maxEntries = v }
func (g *ReplayGuard) SetMaxRetainedForTest(v int) { g.maxRetained = v }
func (g *ReplayGuard) SetMaxPerScopeForTest(v int) { g.maxPerScope = v }

func (l *RateLimiter) SetMaxVisitorsForTest(v int) { l.maxVisitors = v }

func (l *AttemptLockout) SetMaxEntriesForTest(v int) { l.maxEntries = v }
func (l *AttemptLockout) SetNowForTest(fn func() time.Time) {
	l.now = fn
}
func (l *AttemptLockout) EntriesLenForTest() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}
