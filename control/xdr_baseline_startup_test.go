// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Tests for the startup digest check against xdr-baseline.json.
//
// The live incident this closes: bin/gedefense-control was replaced without updating
// xdr-baseline.json. The mismatch stayed invisible for hours until an exec event reached the
// runtime path; NewXDREngine must now degrade immediately at startup with the same
// XDR.SELF_TAMPER evidence. No real /opt path and no real engine stack is required: the
// helper is exercised directly with a minimal engine fixture and a temporary release root.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// setupStartupBaselineArtifacts creates the five product artifacts under a temporary
// VGT_RELEASE_ROOT and returns their approved digests.
func setupStartupBaselineArtifacts(t *testing.T) (root string, approved map[string]string) {
	t.Helper()
	root = t.TempDir()
	t.Setenv("VGT_RELEASE_ROOT", root)
	approved = make(map[string]string, 5)
	for _, path := range productArtifactPaths() {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("approved-bytes:"+path), 0o755); err != nil {
			t.Fatal(err)
		}
		digest, err := hashFile(path)
		if err != nil {
			t.Fatal(err)
		}
		approved[path] = digest
	}
	return root, approved
}

// artifactProfiles builds baseline profiles for the given approved digests.
func artifactProfiles(approved map[string]string) []BaselineProfile {
	profiles := make([]BaselineProfile, 0, len(approved))
	for path, digest := range approved {
		profiles = append(profiles, BaselineProfile{Executable: path, SHA256: digest})
	}
	return profiles
}

// writeStartupBaseline writes a baseline JSON file and loads it through the production
// LoadXDRBaseline path, so the tests exercise the same parser as the engine.
func writeStartupBaseline(t *testing.T, path string, profiles []BaselineProfile) *XDRBaseline {
	t.Helper()
	raw, err := json.Marshal(XDRBaseline{Version: 1, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := LoadXDRBaseline(path)
	if err != nil {
		t.Fatalf("baseline fixture did not load: %v", err)
	}
	return baseline
}

func TestBaselineArtifactMismatches(t *testing.T) {
	t.Run("all artifacts match", func(t *testing.T) {
		_, approved := setupStartupBaselineArtifacts(t)
		baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
		baseline := writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
		if checks := baselineArtifactMismatches(baseline); len(checks) != 0 {
			t.Fatalf("correct artifacts produced mismatches: %+v", checks)
		}
	})

	t.Run("one manipulated artifact is reported with both digests", func(t *testing.T) {
		_, approved := setupStartupBaselineArtifacts(t)
		baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
		baseline := writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
		target := productArtifactPaths()[0]
		if err := os.WriteFile(target, []byte("attacker-bytes"), 0o755); err != nil {
			t.Fatal(err)
		}
		observed, err := hashFile(target)
		if err != nil {
			t.Fatal(err)
		}
		checks := baselineArtifactMismatches(baseline)
		if len(checks) != 1 {
			t.Fatalf("expected exactly one mismatch, got %+v", checks)
		}
		check := checks[0]
		if check.Path != target || check.Expected != approved[target] || check.Observed != observed || check.Missing {
			t.Fatalf("mismatch evidence is wrong: %+v", check)
		}
	})

	t.Run("missing artifact is reported as missing", func(t *testing.T) {
		_, approved := setupStartupBaselineArtifacts(t)
		baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
		baseline := writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
		target := productArtifactPaths()[1]
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		checks := baselineArtifactMismatches(baseline)
		if len(checks) != 1 || !checks[0].Missing || checks[0].Observed != "" || checks[0].Path != target {
			t.Fatalf("missing artifact evidence is wrong: %+v", checks)
		}
	})

	t.Run("baseline without a profile produces no false alarm", func(t *testing.T) {
		_, approved := setupStartupBaselineArtifacts(t)
		profiles := artifactProfiles(approved)
		omitted := productArtifactPaths()[0]
		rest := make([]BaselineProfile, 0, len(profiles))
		for _, profile := range profiles {
			if profile.Executable != omitted {
				rest = append(rest, profile)
			}
		}
		baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
		baseline := writeStartupBaseline(t, baselinePath, rest)
		if checks := baselineArtifactMismatches(baseline); len(checks) != 0 {
			t.Fatalf("an artifact without a baseline profile raised a false alarm: %+v", checks)
		}
	})

	t.Run("nil baseline is inert", func(t *testing.T) {
		if checks := baselineArtifactMismatches(nil); len(checks) != 0 {
			t.Fatalf("nil baseline produced checks: %+v", checks)
		}
	})

	t.Run("relative profile path is rejected by the loader", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xdr-baseline.json")
		raw := []byte(`{"version":1,"profiles":[{"executable":"relative/bin"}]}`)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadXDRBaseline(path); err == nil {
			t.Fatal("a relative profile path was accepted")
		}
	})

	t.Run("unknown absolute profile is not an own artifact", func(t *testing.T) {
		_, approved := setupStartupBaselineArtifacts(t)
		profiles := artifactProfiles(approved)
		profiles = append(profiles, BaselineProfile{Executable: "/usr/local/bin/unrelated", SHA256: strings.Repeat("a", 64)})
		baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
		baseline := writeStartupBaseline(t, baselinePath, profiles)
		if checks := baselineArtifactMismatches(baseline); len(checks) != 0 {
			t.Fatalf("a foreign profile produced a mismatch: %+v", checks)
		}
	})
}

func TestStartupBaselineMismatchDegradesImmediately(t *testing.T) {
	_, approved := setupStartupBaselineArtifacts(t)
	baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
	baseline := writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
	target := productArtifactPaths()[0]
	if err := os.WriteFile(target, []byte("attacker-replacement"), 0o755); err != nil {
		t.Fatal(err)
	}
	checks := baselineArtifactMismatches(baseline)
	if len(checks) != 1 {
		t.Fatalf("fixture did not produce exactly one mismatch: %+v", checks)
	}

	engine, state := newUpdateWindowEngine(t)
	engine.baseline = baseline
	engine.reportStartupBaselineMismatches(checks, len(productArtifactPaths()))

	degraded, reason := engine.degradedState()
	if !degraded {
		t.Fatal("a startup baseline mismatch did not degrade XDR")
	}
	if !strings.Contains(reason, "startup") {
		t.Fatalf("the degradation reason does not name the startup check: %s", reason)
	}
	incidents := incidentsWithRule(state, "XDR.SELF_TAMPER")
	if len(incidents) != 1 {
		t.Fatalf("expected exactly one XDR.SELF_TAMPER incident, got %d", len(incidents))
	}
	if incidents[0].Executable != checks[0].Path || incidents[0].Decision != "degrade" {
		t.Fatalf("the startup incident has the wrong evidence: %+v", incidents[0])
	}
	events := state.Snapshot().Events
	foundEvent := false
	for _, event := range events {
		if event.Kind == "xdr.self_tamper" && event.Target == checks[0].Path {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatal("the startup mismatch did not add an xdr.self_tamper state event")
	}

	// A second call for the same observed state must not duplicate the evidence.
	engine.reportStartupBaselineMismatches(checks, len(productArtifactPaths()))
	if got := len(incidentsWithRule(state, "XDR.SELF_TAMPER")); got != 1 {
		t.Fatalf("repeated startup check duplicated the incident: %d", got)
	}
}

func TestStartupBaselineMismatchCoveredByUpdateWindow(t *testing.T) {
	_, approved := setupStartupBaselineArtifacts(t)
	baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
	baseline := writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
	target := productArtifactPaths()[0]
	if err := os.WriteFile(target, []byte("signed-release-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	observed, err := hashFile(target)
	if err != nil {
		t.Fatal(err)
	}
	checks := baselineArtifactMismatches(baseline)
	if len(checks) != 1 {
		t.Fatalf("fixture did not produce a mismatch: %+v", checks)
	}

	engine, state := newUpdateWindowEngine(t)
	engine.baseline = baseline
	engine.mu.Lock()
	engine.updateWindow = &xdrUpdateWindow{
		ExpiresAt: time.Now().Add(time.Minute),
		Expected:  map[string]string{resolvedIdentity(target): observed},
	}
	engine.mu.Unlock()
	engine.reportStartupBaselineMismatches(checks, len(productArtifactPaths()))

	if degraded, reason := engine.degradedState(); degraded {
		t.Fatalf("a change covered by the signed update window degraded XDR: %s", reason)
	}
	if incidents := incidentsWithRule(state, "XDR.SELF_TAMPER"); len(incidents) != 0 {
		t.Fatalf("a signed-update change produced a self-tamper incident: %+v", incidents)
	}
}

func TestStartupBaselineCheckInertWithoutMismatchesOrBaseline(t *testing.T) {
	engine, state := newUpdateWindowEngine(t)
	engine.reportStartupBaselineMismatches(nil, 0)
	if degraded, reason := engine.degradedState(); degraded {
		t.Fatalf("an empty startup check degraded XDR: %s", reason)
	}
	if incidents := incidentsWithRule(state, "XDR.SELF_TAMPER"); len(incidents) != 0 {
		t.Fatalf("an empty startup check produced incidents: %+v", incidents)
	}
}
