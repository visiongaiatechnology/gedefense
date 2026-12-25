package testmode

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimeStateSuppressionAndSnapshot(t *testing.T) {
	t.Parallel()
	var state RuntimeState
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.FixedZone("X", 5*3600))

	if snap := state.Snapshot(); snap != (SuppressionSnapshot{}) {
		t.Fatalf("zero RuntimeState snapshot = %+v", snap)
	}
	if total := state.NoteSuppression("198.51.100.77/32", "xdr", "XDR.C2", now); total != 1 {
		t.Fatalf("first NoteSuppression total = %d, want 1", total)
	}
	if total := state.NoteSuppression("192.168.56.101/32", "kinetic", "NET.PORT_SCAN", now.Add(time.Minute)); total != 2 {
		t.Fatalf("second NoteSuppression total = %d, want 2", total)
	}
	snap := state.Snapshot()
	if snap.SuppressedTotal != 2 {
		t.Fatalf("SuppressedTotal = %d, want 2", snap.SuppressedTotal)
	}
	if snap.LastTarget != "192.168.56.101/32" || snap.LastRuleID != "NET.PORT_SCAN" || snap.LastSource != "kinetic" {
		t.Fatalf("last-suppression metadata = %+v", snap)
	}
	if got := snap.LastAt; !got.Equal(now.Add(time.Minute)) || got.Location() != time.UTC {
		t.Fatalf("LastAt = %s (%s), want UTC instant %s", got, got.Location(), now.Add(time.Minute))
	}

	// Expiry-notice bookkeeping must not disturb the suppression counter or metadata.
	state.ResetExpiryNotice()
	if snap2 := state.Snapshot(); !reflect.DeepEqual(snap2, snap) {
		t.Fatalf("ResetExpiryNotice changed suppression state: before=%+v after=%+v", snap, snap2)
	}

	var nilState *RuntimeState
	if total := nilState.NoteSuppression("192.168.56.101/32", "kinetic", "r", now); total != 0 {
		t.Fatalf("nil NoteSuppression = %d, want 0", total)
	}
	if snap := nilState.Snapshot(); snap != (SuppressionSnapshot{}) {
		t.Fatalf("nil Snapshot = %+v", snap)
	}
	nilState.ResetExpiryNotice()
	if nilState.MarkExpiryNotified("x") {
		t.Fatal("nil MarkExpiryNotified claimed the notice")
	}
}

func TestRuntimeStateExpiryNoticeIsOncePerValue(t *testing.T) {
	t.Parallel()
	var state RuntimeState
	if !state.MarkExpiryNotified("2026-12-23T13:00:00Z") {
		t.Fatal("first claim for an expiry value was refused")
	}
	if state.MarkExpiryNotified("2026-12-23T13:00:00Z") {
		t.Fatal("second claim for the same expiry value succeeded")
	}
	if !state.MarkExpiryNotified("2026-12-23T14:00:00Z") {
		t.Fatal("a new expiry value was not claimable")
	}
	if state.MarkExpiryNotified("2026-12-23T14:00:00Z") {
		t.Fatal("repeated claim of the new expiry value succeeded")
	}
	state.ResetExpiryNotice()
	if !state.MarkExpiryNotified("2026-12-23T14:00:00Z") {
		t.Fatal("expiry value was not claimable after ResetExpiryNotice")
	}
}

func TestRuntimeStateConcurrentNotesAndNotice(t *testing.T) {
	t.Parallel()
	var state RuntimeState
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const workers, perWorker = 16, 100
	var wg sync.WaitGroup
	var claimed atomic.Int64
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				state.NoteSuppression("198.51.100.77/32", "kinetic", "R", now)
			}
			if state.MarkExpiryNotified("2026-12-23T13:00:00Z") {
				claimed.Add(1)
			}
			_ = state.Snapshot()
		}(g)
	}
	wg.Wait()
	if got := state.Snapshot().SuppressedTotal; got != workers*perWorker {
		t.Fatalf("concurrent suppressed total = %d, want %d", got, workers*perWorker)
	}
	if got := claimed.Load(); got != 1 {
		t.Fatalf("expiry notice claimed %d times, want exactly 1", got)
	}
}

func TestBuildStatusActiveProjection(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	settings := fixtureSettings(now, []string{"192.168.56.101/32", "2001:db8::1/128"}, true, true, time.Hour)
	var state RuntimeState
	state.NoteSuppression("192.168.56.101/32", "kinetic", "NET.INGRESS.PORT_SCAN", now.Add(-time.Minute))

	view := BuildStatus(settings, &state, now)
	if !view.Active || !view.Enabled {
		t.Fatalf("active test mode not reported active/enabled: %+v", view)
	}
	if !reflect.DeepEqual(view.AllowedCIDRs, settings.AllowedCIDRs) {
		t.Fatalf("AllowedCIDRs = %#v, want %#v", view.AllowedCIDRs, settings.AllowedCIDRs)
	}
	if view.ExpiresAt != settings.ExpiresAt || !view.SuppressKineticBans || !view.SuppressXDRIPBans || view.Reason != settings.Reason {
		t.Fatalf("settings fields not projected: %+v", view)
	}
	if view.SuppressedBansTotal != 1 || view.LastSuppressedTarget != "192.168.56.101/32" ||
		view.LastSuppressedRuleID != "NET.INGRESS.PORT_SCAN" || view.LastSuppressedSource != "kinetic" {
		t.Fatalf("suppression metadata not projected: %+v", view)
	}
	if view.LastSuppressedAt == nil || !view.LastSuppressedAt.Equal(now.Add(-time.Minute)) || view.LastSuppressedAt.Location() != time.UTC {
		t.Fatalf("LastSuppressedAt = %v", view.LastSuppressedAt)
	}

	// The status view owns its slice and timestamp copies.
	view.AllowedCIDRs[0] = "203.0.113.1/32"
	if settings.AllowedCIDRs[0] != "192.168.56.101/32" {
		t.Fatal("mutating the status view changed the settings snapshot")
	}
	*view.LastSuppressedAt = now.Add(time.Hour)
	if snap := state.Snapshot(); !snap.LastAt.Equal(now.Add(-time.Minute)) {
		t.Fatal("mutating the status timestamp changed RuntimeState")
	}

	// A non-UTC caller clock is compared as an instant.
	if inZone := BuildStatus(settings, &state, now.In(time.FixedZone("X", 5*3600))); !inZone.Active {
		t.Fatal("non-UTC caller clock reported the active window as inactive")
	}
}

func TestBuildStatusInactiveAndNilCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// Nil settings and nil runtime still render the historical JSON contract.
	empty := BuildStatus(nil, nil, now)
	if empty.Active || empty.Enabled || empty.SuppressedBansTotal != 0 || empty.LastSuppressedAt != nil {
		t.Fatalf("nil BuildStatus = %+v", empty)
	}
	if empty.AllowedCIDRs == nil || len(empty.AllowedCIDRs) != 0 {
		t.Fatalf("AllowedCIDRs must be a non-nil empty slice, got %#v", empty.AllowedCIDRs)
	}
	encoded, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("marshal status view: %v", err)
	}
	if !strings.Contains(string(encoded), `"allowed_cidrs":[]`) {
		t.Fatalf("empty status JSON must render allowed_cidrs as []: %s", encoded)
	}

	// Runtime suppression metadata remains visible without settings.
	var state RuntimeState
	state.NoteSuppression("198.51.100.77/32", "xdr", "XDR.THREAT_INTEL_C2", now)
	rtOnly := BuildStatus(nil, &state, now)
	if rtOnly.Active || rtOnly.Enabled || rtOnly.SuppressedBansTotal != 1 ||
		rtOnly.LastSuppressedTarget != "198.51.100.77/32" || rtOnly.LastSuppressedRuleID != "XDR.THREAT_INTEL_C2" ||
		rtOnly.LastSuppressedSource != "xdr" {
		t.Fatalf("runtime-only status = %+v", rtOnly)
	}

	settings := fixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	if got := BuildStatus(settings, nil, now); !got.Active || got.SuppressedBansTotal != 0 || got.LastSuppressedAt != nil {
		t.Fatalf("settings-only status = %+v", got)
	}

	// Expired window: Enabled stays true (the stored document says so), Active is false.
	expired := BuildStatus(settings, &state, now.Add(time.Hour))
	if expired.Active || !expired.Enabled || len(expired.AllowedCIDRs) != 1 || expired.SuppressedBansTotal != 1 {
		t.Fatalf("expired status = %+v", expired)
	}
	// expires_at is exclusive: at the boundary the window is already over.
	atBoundary := BuildStatus(settings, &state, now.Add(time.Hour))
	if atBoundary.Active {
		t.Fatalf("window reported active at expires_at: %+v", atBoundary)
	}
	justBefore := BuildStatus(settings, &state, now.Add(time.Hour-time.Nanosecond))
	if !justBefore.Active {
		t.Fatalf("window reported inactive one nanosecond before expires_at: %+v", justBefore)
	}

	// A corrupted expiry leaves Enabled true but Active false.
	bad := *settings
	bad.ExpiresAt = "tomorrow"
	if got := BuildStatus(&bad, &state, now); got.Active || !got.Enabled || got.ExpiresAt != "tomorrow" {
		t.Fatalf("invalid-expiry status = %+v", got)
	}
	// A disabled document with a valid future expiry is not active.
	disabled := *settings
	disabled.Enabled = false
	if got := BuildStatus(&disabled, &state, now); got.Active || got.Enabled {
		t.Fatalf("disabled status = %+v", got)
	}
	// No allowed CIDRs still renders a non-nil empty slice.
	noCIDRs := *settings
	noCIDRs.AllowedCIDRs = nil
	if got := BuildStatus(&noCIDRs, &state, now); got.AllowedCIDRs == nil || !got.Active {
		t.Fatalf("nil-CIDRs status = %+v", got)
	}
}

func TestAuditTransition(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	prev := fixtureSettings(now, []string{"192.168.56.101/32", "2001:db8::1/128"}, true, false, time.Hour)

	activated := AuditTransition(nil, prev)
	if !activated.Emit || activated.Event != EventEnabled || activated.Severity != "high" || activated.Action != "enabled" {
		t.Fatalf("nil->enabled audit = %+v", activated)
	}
	if activated.Target != "192.168.56.101/32,2001:db8::1/128" {
		t.Fatalf("activation target = %q", activated.Target)
	}
	wantMsg := "Test mode activated/updated (block_without_ban): CIDRs=192.168.56.101/32,2001:db8::1/128 expires_at=2026-12-23T13:00:00Z kinetic=true xdr=false"
	if activated.Message != wantMsg {
		t.Fatalf("activation message = %q, want %q", activated.Message, wantMsg)
	}

	if got := AuditTransition(prev, prev); got.Emit || got != (TransitionAudit{}) {
		t.Fatalf("unchanged enabled update must not emit: %+v", got)
	}
	sameValues := CloneSettings(*prev)
	if got := AuditTransition(prev, &sameValues); got.Emit {
		t.Fatalf("equal copy must not emit: %+v", got)
	}

	updates := map[string]func(*Settings){
		"expiry":      func(s *Settings) { s.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339) },
		"kinetic":     func(s *Settings) { s.SuppressKineticBans = false },
		"xdr":         func(s *Settings) { s.SuppressXDRIPBans = true },
		"reason":      func(s *Settings) { s.Reason = "changed" },
		"cidr added":  func(s *Settings) { s.AllowedCIDRs = append(s.AllowedCIDRs, "198.51.100.1/32") },
		"cidr order":  func(s *Settings) { s.AllowedCIDRs = []string{"2001:db8::1/128", "192.168.56.101/32"} },
		"cidr syntax": func(s *Settings) { s.AllowedCIDRs = []string{"192.168.56.101", "2001:db8::1/128"} },
	}
	for name, mutate := range updates {
		next := CloneSettings(*prev)
		mutate(&next)
		got := AuditTransition(prev, &next)
		if !got.Emit || got.Event != EventEnabled || got.Action != "enabled" || got.Severity != "high" {
			t.Errorf("%s: changed update not audited as enabled: %+v", name, got)
		}
	}

	// An update from an explicit disabled document to enabled is an activation.
	disabled := CloneSettings(*prev)
	disabled.Enabled = false
	if got := AuditTransition(&disabled, prev); !got.Emit || got.Event != EventEnabled {
		t.Fatalf("disabled->enabled audit = %+v", got)
	}

	disabledAudit := AuditTransition(prev, nil)
	wantDisabled := "Test mode deactivated; normal persistent IP-ban enforcement is active"
	if !disabledAudit.Emit || disabledAudit.Event != EventDisabled || disabledAudit.Severity != "high" ||
		disabledAudit.Action != "disabled" || disabledAudit.Target != "192.168.56.101/32,2001:db8::1/128" ||
		disabledAudit.Message != wantDisabled {
		t.Fatalf("enabled->nil audit = %+v", disabledAudit)
	}
	disabledNext := CloneSettings(*prev)
	disabledNext.Enabled = false
	if got := AuditTransition(prev, &disabledNext); got != disabledAudit {
		t.Fatalf("enabled->disabled audit differs from enabled->nil: %+v vs %+v", got, disabledAudit)
	}

	for name, tc := range map[string]struct{ previous, updated *Settings }{
		"nil->nil":           {nil, nil},
		"nil->disabled":      {nil, &disabled},
		"disabled->disabled": {&disabled, &disabled},
		"disabled->nil":      {&disabled, nil},
	} {
		if got := AuditTransition(tc.previous, tc.updated); got.Emit || got != (TransitionAudit{}) {
			t.Errorf("%s: unexpected audit: %+v", name, got)
		}
	}
}
