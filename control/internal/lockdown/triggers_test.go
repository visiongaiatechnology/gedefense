// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package lockdown

// POINT 5 / P5-T3 trigger tests (moved in S4f): incident source matrix,
// RequireSources/cooldown/dedupe guards and the duress/boot-trust paths.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLockdownIncidentTriggerMatrix(t *testing.T) {
	t.Parallel()
	settings := defaultLockdownFabricSettings()
	settings.Enabled = true
	morpheus := XDRIncident{ID: "m", Severity: "CRITICAL", RuleIDs: []string{"MORPHEUS.RASP.MEM_SCRAPE"}, PID: 42, StartTicks: 7, UID: 1000}
	canary := func(reason string, severity string) XDRIncident {
		return XDRIncident{ID: "c", Severity: severity, PID: 7, RuleIDs: []string{"KD.LINUX.CANARY_ACCESS"}, AttackStory: []AttackStoryNode{{Metadata: map[string]string{"trigger_reason": reason}}}}
	}
	accepted := []struct {
		name     string
		incident XDRIncident
		reason   string
	}{
		{"morpheus-critical", morpheus, lockdownReasonTamper},
		{"canary-unauthorized", canary("CANARY_UNAUTHORIZED_PROBE", "CRITICAL"), lockdownReasonXDRCritical},
	}
	for _, test := range accepted {
		candidate, ok := lockdownIncidentCandidate(settings, test.incident)
		if !ok || candidate.Reason != test.reason || candidate.Source != lockdownSourcePolicy {
			t.Fatalf("%s was not accepted: %+v ok=%t", test.name, candidate, ok)
		}
		if candidate.Fingerprint == "" {
			t.Fatalf("%s produced no bounded fingerprint", test.name)
		}
	}
	rejected := map[string]XDRIncident{
		"morpheus-non-critical": {ID: "r1", Severity: "high", RuleIDs: []string{"MORPHEUS.RASP.MEM_SCRAPE"}},
		"trusted-debugger-rule": {ID: "r2", Severity: "CRITICAL", RuleIDs: []string{"MORPHEUS.DEBUGGER.TRUSTED"}},
		"system-canary":         canary("CANARY_SUSPICIOUS_SYSTEM_ACCESS", "HIGH"),
		"canary-wrong-reason":   canary("CANARY_SUSPICIOUS_SYSTEM_ACCESS", "CRITICAL"),
		"canary-no-reason":      {ID: "r5", Severity: "CRITICAL", RuleIDs: []string{"KD.LINUX.CANARY_ACCESS"}},
		"unrelated-critical":    {ID: "r6", Severity: "CRITICAL", RuleIDs: []string{"XDR.THREAT_INTEL_C2"}},
	}
	for name, incident := range rejected {
		if candidate, ok := lockdownIncidentCandidate(settings, incident); ok {
			t.Fatalf("%s wrongly matched the trigger matrix: %+v", name, candidate)
		}
	}
	// A switch turned off must silence its family.
	off := settings
	off.TriggerMorpheusCritical = false
	if _, ok := lockdownIncidentCandidate(off, morpheus); ok {
		t.Fatal("a disabled Morpheus switch still triggered")
	}
}

func TestLockdownRequireSourcesAndCooldownAndDedupe(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, func(settings *LockdownFabricSettings) {
		settings.RequireSources = 2
		settings.CooldownSeconds = 0
	})
	first := lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Fingerprint: "fp-correlated"}
	if _, err := fixture.trigger(first); !errors.Is(err, errLockdownSourcesPending) {
		t.Fatalf("one source latched despite require_sources=2: %v", err)
	}
	if fixture.engine.StatusView().Latched {
		t.Fatal("the engine latched before the correlation was satisfied")
	}
	// A second candidate from the same reason family does not satisfy the
	// correlation; only a genuinely distinct source does.
	sameFamily := lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Fingerprint: "fp-same-family"}
	if _, err := fixture.trigger(sameFamily); !errors.Is(err, errLockdownSourcesPending) {
		t.Fatalf("the same reason family satisfied require_sources=2: %v", err)
	}
	second := lockdownTriggerCandidate{Source: lockdownSourceTimer, Reason: lockdownReasonBootTrust, Fingerprint: "fp-correlated"}
	view, err := fixture.trigger(second)
	if err != nil || !view.Latched {
		t.Fatalf("the second distinct source did not latch: view=%+v err=%v", view, err)
	}
	// Dedupe: after a clear, the very same candidate is suppressed and counted.
	if _, err := fixture.engine.Clear(view.Epoch, lockdownReasonManual, "operator clear request", "req-1"); err != nil {
		t.Fatalf("clear failed: %v", err)
	}
	if _, err := fixture.trigger(first); !errors.Is(err, errLockdownCooldown) {
		t.Fatalf("duplicate fingerprint was not suppressed: %v", err)
	}
	if fixture.engine.StatusView().FalsePositiveGuards == 0 {
		t.Fatal("the suppressed candidate was not counted")
	}
	// Cooldown: a different candidate within cooldown_seconds is suppressed.
	fixture = newLockdownFixture(t, true, func(settings *LockdownFabricSettings) { settings.CooldownSeconds = 300 })
	view, err = fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Fingerprint: "fp-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.Clear(view.Epoch, lockdownReasonManual, "operator clear request", "req-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonXDRCritical, Fingerprint: "fp-b"}); !errors.Is(err, errLockdownCooldown) {
		t.Fatalf("cooldown was not enforced: %v", err)
	}
}

func TestLockdownDuressAndBootTrustTriggers(t *testing.T) {
	t.Parallel()
	duressDir := t.TempDir()
	duressPath := filepath.Join(duressDir, "duress.token")
	fixture := newLockdownFixture(t, true, func(settings *LockdownFabricSettings) {
		settings.DuressTokenPath = duressPath
		settings.CooldownSeconds = 0
	})
	// An absent/empty file must never trigger.
	fixture.engine.pollDuress(time.Now().UTC())
	if fixture.engine.StatusView().Latched {
		t.Fatal("an absent duress token triggered")
	}
	if err := os.WriteFile(duressPath, []byte("panic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.engine.pollDuress(time.Now().UTC())
	view := fixture.engine.StatusView()
	if !view.Latched || view.Trigger == nil || view.Trigger.Reason != lockdownReasonManual {
		t.Fatalf("a duress token did not latch: %+v", view)
	}
	if view.DuressConfigured != true || strings.Contains(lockdownMustJSON(t, view), duressPath) {
		t.Fatal("the duress path leaked into the status projection")
	}

	// Boot-trust: only a VERIFIED -> OBSERVE degradation triggers; NOT_SUPPORTED
	// is a platform fact and must never latch.
	boot := newLockdownFixture(t, true, func(settings *LockdownFabricSettings) { settings.CooldownSeconds = 0 })
	verdict := bootTrustStatusVerified
	boot.engine.AttachBootTrust(func() (string, string) { return verdict, "boot chain verdict" })
	boot.engine.reconcileBootTrust(time.Now().UTC())
	if boot.engine.StatusView().Latched {
		t.Fatal("the first boot-trust sample triggered")
	}
	verdict = bootTrustStatusNotSupported
	boot.engine.reconcileBootTrust(time.Now().UTC())
	if boot.engine.StatusView().Latched {
		t.Fatal("NOT_SUPPORTED triggered a lockdown")
	}
	verdict = bootTrustStatusObserve
	boot.engine.reconcileBootTrust(time.Now().UTC())
	if boot.engine.StatusView().Trigger == nil || boot.engine.StatusView().Trigger.Reason != lockdownReasonBootTrust {
		t.Fatalf("a boot-trust degradation did not trigger: %+v", boot.engine.StatusView())
	}
}
