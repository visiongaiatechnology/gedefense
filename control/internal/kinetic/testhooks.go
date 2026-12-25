// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

import "github.com/visiongaiatechnology/gedefense/control/internal/config"

// PushEventForTest appends one event to the bounded realtime queue without
// evaluating any rule. It exists only so the root live-API contract test can
// force queue backpressure and prove the response stays bounded; production
// callers never use it. The normal event path is IngestPacket,
// IngestTLSFindings or IngestL7HTTPBlock.
func (e *KineticEngine) PushEventForTest(event KineticEvent) {
	if e == nil || e.eventQueue == nil {
		return
	}
	e.eventQueue.Push(event)
}

// ConfigForTest returns a value copy of the response engine configuration for
// the root integration tests that still assert on allowlist/limits. The value
// copy protects the scalar limits; nested slices must be treated as read-only.
func (r *KineticResponseEngine) ConfigForTest() config.Config {
	if r == nil {
		return config.Config{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

// TokensForTest exposes the current rate-limit token bucket for the root
// self-IP guard regression (the guard must not consume a token).
func (r *KineticResponseEngine) TokensForTest() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tokensAvailable
}

// SetRateLimitForTest raises the configured per-second strike budget and the
// current token bucket for root batch tests. Production changes go through
// UpdateConfig.
func (r *KineticResponseEngine) SetRateLimitForTest(maxPerSec, tokens int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.cfg.Kinetic.MaxStrikesPerSec = maxPerSec
	r.tokensAvailable = tokens
	r.mu.Unlock()
}

// TargetReputationForTest returns a copy of one target's reputation entry.
func (r *KineticResponseEngine) TargetReputationForTest(target string) (TargetReputation, bool) {
	if r == nil {
		return TargetReputation{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rep, ok := r.reputation[target]
	if !ok || rep == nil {
		return TargetReputation{}, false
	}
	return *rep, true
}

// SetTargetReputationForTest installs one target's reputation entry for root
// backoff/clear regression tests.
func (r *KineticResponseEngine) SetTargetReputationForTest(target string, rep TargetReputation) {
	if r == nil {
		return
	}
	value := rep
	r.mu.Lock()
	r.reputation[target] = &value
	r.mu.Unlock()
}

// ReputationLenForTest returns the current reputation-map cardinality.
func (r *KineticResponseEngine) ReputationLenForTest() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.reputation)
}

// SetProcNetRootForTest points the read-only /proc/net context resolver at a
// staged directory. It returns a restore function; tests must run sequentially
// because the resolver root is process-wide. Production always reads /proc/net.
func SetProcNetRootForTest(root string) (restore func()) {
	previous := kineticProcNetRoot
	kineticProcNetRoot = root
	return func() { kineticProcNetRoot = previous }
}
