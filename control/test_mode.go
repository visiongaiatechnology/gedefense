// STATUS: DIAMANT VGT SUPREME
//
// Test mode ("block_without_ban") suppresses only the persistent IP-ban
// mutation for explicitly listed, TTL-bounded test targets. Detection,
// incidents, evidence and every other enforcement layer stay armed.
//
// The pure policy, validation, status projection and runtime state live in the
// Layer-2a package internal/testmode. This file keeps only the thin receiver
// adapters that depend on the transitional package-main types State and
// APIServer; the old package-main names remain available via
// testmode_compat.go. The (*KineticResponseEngine) suppression method moved to
// internal/kinetic with K2 because Go methods must live in the receiver's
// package.
package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

func (s *State) runtimeSettingsSnapshot() RuntimeSettings {
	if s == nil {
		return RuntimeSettings{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRuntimeSettings(s.settings)
}

func (s *State) testModeStatus(now time.Time) TestModeStatusView {
	if s == nil {
		return testmode.BuildStatus(nil, nil, now)
	}
	s.mu.RLock()
	var tm *TestModeSettings
	if s.settings.TestMode != nil {
		copy := cloneTestModeSettings(*s.settings.TestMode)
		tm = &copy
	}
	s.mu.RUnlock()
	return testmode.BuildStatus(tm, &s.testMode, now)
}

func (s *State) noteTestModeSuppression(target, source, ruleID string, now time.Time) uint64 {
	if s == nil {
		return 0
	}
	return s.testMode.NoteSuppression(target, source, ruleID, now)
}

// recordTestModeAudit appends one evidence record (with action/test-mode fields)
// and the matching in-memory event without emitting a duplicate evidence record.
func (s *State) recordTestModeAudit(kind, severity, message, target, ruleID, action string, wouldTTL int64, now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := EvidenceRecord{
		ID: randomID(), Time: now.UTC(), Severity: severity, Kind: kind, Source: "test_mode",
		Message: message, Target: target, Action: action, TestMode: true,
		WouldTTLSeconds: wouldTTL, RuleID: ruleID,
	}
	_ = s.RecordEvidence(rec)
	ev := Event{ID: rec.ID, Time: rec.Time, Severity: severity, Kind: kind, Source: "test_mode", Message: message, Target: target}
	s.mu.Lock()
	s.events = append(s.events, ev)
	if s.eventCap > 0 && len(s.events) > s.eventCap {
		s.events = append([]Event(nil), s.events[len(s.events)-s.eventCap:]...)
	}
	subs := make([]chan Event, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *State) resetTestModeExpiryNotice() {
	if s == nil {
		return
	}
	s.testMode.ResetExpiryNotice()
}

// reconcileTestModeExpiry records MODE.TEST_MODE_EXPIRED exactly once per
// expires_at value. The settings document itself is not mutated; the pure
// decision function already treats an expired window as inactive.
func (s *State) reconcileTestModeExpiry(now time.Time) {
	if s == nil {
		return
	}
	s.mu.RLock()
	var tm *TestModeSettings
	if s.settings.TestMode != nil {
		copy := cloneTestModeSettings(*s.settings.TestMode)
		tm = &copy
	}
	s.mu.RUnlock()
	if tm == nil || !tm.Enabled {
		return
	}
	exp, err := testmode.ParseExpiry(tm)
	if err != nil || now.UTC().Before(exp) {
		return
	}
	if !s.testMode.MarkExpiryNotified(tm.ExpiresAt) {
		return
	}
	message := fmt.Sprintf("Test mode expired at %s; persistent IP bans are active again for %s", tm.ExpiresAt, strings.Join(tm.AllowedCIDRs, ","))
	s.recordTestModeAudit(testmode.EventExpired, "warning", message, strings.Join(tm.AllowedCIDRs, ","), "", "expired", 0, now)
}

// auditTestModeTransition emits activation/update/deactivation events from the
// central apply path. It is intentionally called after State.SetSettings so the
// new revision is already the authoritative settings snapshot. The classification
// and audit strings are pure logic in internal/testmode; this adapter only
// resets the expiry notice for an enabled document and writes the evidence.
func (s *APIServer) auditTestModeTransition(previous, updated *TestModeSettings) {
	if s == nil || s.state == nil {
		return
	}
	now := time.Now().UTC()
	if updated != nil && updated.Enabled {
		s.state.resetTestModeExpiryNotice()
	}
	audit := testmode.AuditTransition(previous, updated)
	if !audit.Emit {
		return
	}
	s.state.recordTestModeAudit(audit.Event, audit.Severity, audit.Message, audit.Target, "", audit.Action, 0, now)
}
