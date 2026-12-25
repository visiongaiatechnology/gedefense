// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package lockdown

// POINT 5 / P5-T3 engine tests (moved in S4f): fail-closed latch, restart
// recovery, the authenticated clear contract, the state envelope and process
// resume. Trigger evaluation lives in triggers_test.go, phase aggregation in
// phases_test.go; the two real-*State integration tests stay in the root.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func TestLockdownTriggerLatchesAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	view, err := fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Incident: "inc-1", Fingerprint: "fp-1"})
	if err != nil {
		t.Fatalf("trigger failed: %v", err)
	}
	if !view.Latched || view.State != lockdownStateActive {
		t.Fatalf("trigger did not latch: %+v", view)
	}
	if view.Epoch != "0badc0de" {
		t.Fatalf("the core epoch was not adopted: %q", view.Epoch)
	}
	// The kernel phases are adopted from the core answer and never invented.
	if lockdownPhaseStatus(view.Phases, lockdownPhaseNameNet) != lockdownPhaseApplied ||
		lockdownPhaseStatus(view.Phases, lockdownPhaseNameUSB) != lockdownPhaseApplied ||
		lockdownPhaseStatus(view.Phases, lockdownPhaseNameHardening) != lockdownPhaseUnsupported {
		t.Fatalf("core phases were not adopted verbatim: %+v", view.Phases)
	}
	// A restart must recover the latch, not release it.
	restarted, err := NewLockdownEngine(LockdownEngineConfig{
		Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
		Ports: Ports{State: fixture.state},
	})
	if err != nil {
		t.Fatal(err)
	}
	after := restarted.StatusView()
	if !after.Latched || after.State != lockdownStateActive || after.Epoch != "0badc0de" {
		t.Fatalf("restart released the latch: %+v", after)
	}
	if after.Trigger == nil || after.Trigger.Fingerprint != "fp-1" {
		t.Fatalf("trigger identity did not survive the restart: %+v", after.Trigger)
	}
}

func TestLockdownCorruptStateFailsClosed(t *testing.T) {
	t.Parallel()
	for name, payload := range map[string]string{
		"garbage":          "not-json-at-all",
		"wrong-schema":     `{"schema":"v1","revision":1,"state":"disarmed","updated_at":"2026-01-01T00:00:00Z"}`,
		"unknown-state":    `{"schema":"vgt-gedefense-lockdown-engine-v1","revision":1,"state":"off","mode":"locked","updated_at":"2026-01-01T00:00:00Z"}`,
		"latched-disarmed": `{"schema":"vgt-gedefense-lockdown-engine-v1","revision":1,"state":"disarmed","mode":"locked","latched":true,"updated_at":"2026-01-01T00:00:00Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newLockdownFixture(t, true, nil)
			if err := os.WriteFile(fixture.path, []byte(payload), 0o600); err != nil {
				t.Fatal(err)
			}
			engine, err := NewLockdownEngine(LockdownEngineConfig{
				Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
				Ports: Ports{State: fixture.state},
			})
			if err != nil {
				t.Fatal(err)
			}
			view := engine.StatusView()
			if !view.Latched || view.State != lockdownStateActive {
				t.Fatalf("a corrupt document did not fail closed: %+v", view)
			}
			if view.Evidence != "degraded" || view.Degraded == "" || !validLockdownEpoch(view.Epoch) {
				t.Fatalf("the degraded recovery was not reported: %+v", view)
			}
			// The recovery must be persisted so the next start stays latched.
			recovered, err := NewLockdownEngine(LockdownEngineConfig{
				Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
				Ports: Ports{State: fixture.state},
			})
			if err != nil {
				t.Fatal(err)
			}
			if next := recovered.StatusView(); !next.Latched || next.Epoch != view.Epoch {
				t.Fatalf("the recovered latch was not persisted: %+v", next)
			}
		})
	}
}

func TestLockdownClearRequiresMatchingEpochAndStaysLatched(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	view, err := fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.Clear("deadbeef", lockdownReasonManual, "operator clear request", "req-x"); !errors.Is(err, errLockdownEpochMismatch) {
		t.Fatalf("a wrong epoch was accepted: %v", err)
	}
	if !fixture.engine.StatusView().Latched {
		t.Fatal("a wrong epoch released the latch")
	}
	// The core compares the epoch too: an epoch the kernel no longer holds keeps
	// the engine latched.
	fixture.core.setHandler(func(fields []string) (string, string) {
		if fields[3] == "LOCKDOWN_CLEAR" {
			return "ERR", "lockdown epoch mismatch"
		}
		return lockdownDefaultCoreHandler("0badc0de")(fields)
	})
	if _, err := fixture.engine.Clear(view.Epoch, lockdownReasonManual, "operator clear request", "req-y"); !errors.Is(err, errLockdownEpochMismatch) {
		t.Fatalf("a core epoch mismatch was not reported: %v", err)
	}
	if !fixture.engine.StatusView().Latched {
		t.Fatal("a core epoch mismatch released the latch")
	}
	fixture.core.setHandler(lockdownDefaultCoreHandler("0badc0de"))
	cleared, err := fixture.engine.Clear(view.Epoch, lockdownReasonManual, "operator clear request", "req-z")
	if err != nil {
		t.Fatalf("the authenticated clear failed: %v", err)
	}
	if cleared.Latched || cleared.State != lockdownStateDisarmed {
		t.Fatalf("the clear did not release the latch: %+v", cleared)
	}
	restarted, err := NewLockdownEngine(LockdownEngineConfig{
		Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
		Ports: Ports{State: fixture.state},
	})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.StatusView().Latched {
		t.Fatal("the cleared state was not persisted")
	}
	if _, err := fixture.engine.Clear(view.Epoch, lockdownReasonManual, "operator clear request", "req-w"); !errors.Is(err, errLockdownNotLatched) {
		t.Fatalf("a second clear was accepted: %v", err)
	}
}

// TestLockdownStateCipherSealsTheDocument proves the persisted latch is an
// authenticated envelope and a tampered document fails closed.
func TestLockdownStateCipherSealsTheDocument(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	keyPath := filepath.Join(fixture.dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cipher, err := secguard.NewStorageCipher(keyPath, "test-node")
	if err != nil {
		t.Fatal(err)
	}
	enginePath := filepath.Join(fixture.dir, "sealed-lockdown.state")
	engine, err := NewLockdownEngine(LockdownEngineConfig{
		Path: enginePath, Storage: cipher, Settings: fixture.store, Core: fixture.core.client,
		Ports: Ports{State: fixture.state},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Fingerprint: "sealed"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(enginePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), encryptedStorageSchema) || strings.Contains(string(raw), "vgt-gedefense-lockdown-engine-v1") {
		t.Fatal("the latch document was not sealed with the storage cipher")
	}
	// Flip one ciphertext byte: the envelope must refuse and the engine latch.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)/2] ^= 0x01
	if err := os.WriteFile(enginePath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := NewLockdownEngine(LockdownEngineConfig{
		Path: enginePath, Storage: cipher, Settings: fixture.store, Core: fixture.core.client,
		Ports: Ports{State: fixture.state},
	})
	if err != nil {
		t.Fatal(err)
	}
	if view := recovered.StatusView(); !view.Latched || view.Evidence != "degraded" {
		t.Fatalf("a tampered sealed document did not fail closed: %+v", view)
	}
}

// TestLockdownClearResumesTheFrozenProcess proves the documented reversibility:
// the trigger freezes an incident-bound process through the core, the identity is
// persisted in the latch document, and the authenticated clear (even after a
// restart) resumes exactly that process.
func TestLockdownClearResumesTheFrozenProcess(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	view, err := fixture.trigger(lockdownTriggerCandidate{
		Source: lockdownSourcePolicy, Reason: lockdownReasonTamper, Fingerprint: "process-target",
		PID: 4242, StartTicks: 99, UID: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if lockdownPhaseStatus(view.Phases, lockdownPhaseNameProcesses) != lockdownPhaseApplied {
		t.Fatalf("the incident process was not frozen: %+v", view.Phases)
	}
	if fixture.core.count("XDR_STOP") != 1 {
		t.Fatalf("core XDR_STOP was issued %d times", fixture.core.count("XDR_STOP"))
	}
	// The clear after a restart must still resume the persisted target.
	restarted, err := NewLockdownEngine(LockdownEngineConfig{
		Path: fixture.path, Settings: fixture.store, Core: fixture.core.client,
		Ports: Ports{State: fixture.state},
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered := restarted.StatusView()
	if recovered.Trigger == nil || recovered.Trigger.Fingerprint != "process-target" {
		t.Fatalf("the trigger identity was not recovered: %+v", recovered.Trigger)
	}
	if _, err := restarted.Clear(recovered.Epoch, lockdownReasonManual, "operator clear request", "req-resume-0001"); err != nil {
		t.Fatalf("clear failed: %v", err)
	}
	if fixture.core.count("XDR_CONT") != 1 {
		t.Fatalf("the frozen process was not resumed: %d XDR_CONT", fixture.core.count("XDR_CONT"))
	}
}
