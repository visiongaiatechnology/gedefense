// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-I3a test-only compatibility facade for control/internal/integrity.
//
// Root tests keep using the historical unexported hardening names through this
// file. Production only exposes the pure integrity_compat.go facade; nothing
// here is compiled into the binary. The built-in sysctl profile values come from
// the same BuildSysctlProfiles + defaultHardeningFabricSettings path the
// production constructor uses, so the startup-reconcile assertions still run
// against the real compiled-in profile set (the applier's unexported profiles
// field is no longer readable from package main).

import (
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/integrity"
)

// sysctlHardeningRecommendationFor keeps the historical unexported helper name
// for xdr_prevention_test.go; the recommendation catalogue lives in
// internal/integrity (hardening_sysctl.go) and is reached through the export shim.
func sysctlHardeningRecommendationFor(key string) (SysctlHardeningRecommendation, bool) {
	return integrity.SysctlHardeningRecommendationFor(key)
}

// sysctlAppliesLive pins the live apply schedule alias used by
// xdr_prevention_test.go to the Layer-3 source of truth.
const sysctlAppliesLive = integrity.SysctlAppliesLive

// builtInSysctlProfileValues returns the compiled-in profile key/value set for
// the root startup-reconcile tests.
func builtInSysctlProfileValues(t *testing.T, name string) map[string]string {
	t.Helper()
	defaults := defaultHardeningFabricSettings(Config{}, "").Sysctl
	profiles, err := integrity.BuildSysctlProfiles(defaults.Profiles)
	if err != nil {
		t.Fatalf("built-in sysctl profiles are invalid: %v", err)
	}
	profile, ok := profiles[name]
	if !ok {
		t.Fatalf("built-in sysctl profile %q is missing", name)
	}
	return profile.Values
}

// TestHardeningCompatTypedNilPolicyAppliers pins the root choke point: the
// typed root pointers are converted to the Layer-3 policy ports, and a nil
// *MorpheusRASP / *AirlockInspector / *DeceptionEngine is skipped exactly as
// the former `if x != nil` guards did. (*DeceptionEngine is a wrapper around
// *deception.Engine; its promoted ApplyPolicy would dereference the embedded
// pointer if a typed nil were handed to the port interface directly.)
func TestHardeningCompatTypedNilPolicyAppliers(t *testing.T) {
	t.Parallel()
	if err := applyHardeningPolicy(defaultHardeningFabricSettings(Config{}, ""),
		(*MorpheusRASP)(nil), (*AirlockInspector)(nil), (*DeceptionEngine)(nil)); err != nil {
		t.Fatalf("typed-nil policy appliers were not treated as absent: %v", err)
	}
}

// TestHardeningCompatFacadeParity pins the pure facade wrappers to the Layer-3
// source of truth: boolToDecision, the posture assessment, the summariser and
// the package-integrity check must give the same answer through both paths.
func TestHardeningCompatFacadeParity(t *testing.T) {
	t.Parallel()
	if got, want := boolToDecision(true, "a", "b"), integrity.BoolToDecision(true, "a", "b"); got != want || got != "a" {
		t.Errorf("boolToDecision(true)=%q, integrity=%q", got, want)
	}
	if got, want := boolToDecision(false, "a", "b"), integrity.BoolToDecision(false, "a", "b"); got != want || got != "b" {
		t.Errorf("boolToDecision(false)=%q, integrity=%q", got, want)
	}
	posture := HardeningPosture{Domains: []HardeningDomain{
		{ID: "kernel", Title: "Kernel", Score: 95, Protected: 5, Total: 5},
		{ID: "network", Title: "Network", Score: 40, Protected: 1, Total: 3},
	}}
	postureSettings := HardeningPostureSettings{
		HardenedThreshold: 90, StrongThreshold: 75, BasicThreshold: 50,
		RequiredDomains: []string{"kernel", "network", "integrity"},
	}
	rootFindings := assessHardeningPosture(posture, postureSettings)
	engineFindings := integrity.AssessHardeningPosture(posture, postureSettings)
	if len(rootFindings) != len(engineFindings) {
		t.Fatalf("assessHardeningPosture findings=%d, integrity=%d", len(rootFindings), len(engineFindings))
	}
	for index := range rootFindings {
		if rootFindings[index] != engineFindings[index] {
			t.Errorf("finding %d: root=%+v integrity=%+v", index, rootFindings[index], engineFindings[index])
		}
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	checks := []HardeningCheck{
		{ID: "kernel.aslr", Domain: "kernel", Weight: 10, State: "PROTECTED"},
		{ID: "kernel.kptr", Domain: "kernel", Weight: 8, State: "PARTIAL"},
	}
	thresholds := defaultHardeningThresholds()
	rootPosture := summarizeHardening(now, checks, thresholds)
	enginePosture := integrity.SummarizeHardening(now, checks, thresholds)
	if rootPosture.Score != enginePosture.Score || rootPosture.Level != enginePosture.Level ||
		rootPosture.CoverageSufficient != enginePosture.CoverageSufficient ||
		len(rootPosture.Domains) != len(enginePosture.Domains) {
		t.Errorf("summarizeHardening drifted: root=%+v integrity=%+v", rootPosture, enginePosture)
	}
	status := PackageIntegrityStatus{Available: true, LastScan: &now, Verified: 12}
	if got, want := packageIntegrityPostureCheck(status), integrity.PackageIntegrityPostureCheck(status); got != want || got.State != "PROTECTED" {
		t.Errorf("packageIntegrityPostureCheck drifted: root=%+v integrity=%+v", got, want)
	}
}
