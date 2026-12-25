// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-I1 test-only facade for control/internal/integrity.
//
// Root tests keep using the historical package-main entrypoints through
// integrity_compat.go. This file holds the historical unexported test seam
// (newPackageIntegrityScanner) and the parity pins that guard the few Layer-3
// copies of root-owned values (release phase "enforce" and boundedSummary).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/integrity"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time alias and port pins: the production facade must expose the
// exact Layer-3 types and the root adapters must satisfy the engine ports.
var (
	_ *integrity.FIMEngine                  = (*FIMEngine)(nil)
	_ *integrity.FIMBaseline                = (*FIMBaseline)(nil)
	_ *integrity.FIMRecord                  = (*FIMRecord)(nil)
	_ *integrity.FIMRebaselineAuthorization = (*FIMRebaselineAuthorization)(nil)
	_ *integrity.FIMRebaselineResult        = (*FIMRebaselineResult)(nil)
	_ *integrity.FIMRebaselineChange        = (*FIMRebaselineChange)(nil)
	_ *integrity.ChronosScanner             = (*ChronosScanner)(nil)
	_ *integrity.ChronosCheckpoint          = (*ChronosCheckpoint)(nil)
	_ *integrity.PackageIntegrityScanner    = (*PackageIntegrityScanner)(nil)
	_ *state.FIMStatus                      = (*FIMStatus)(nil)
	_ *state.FIMScanSummary                 = (*FIMScanSummary)(nil)
	_ *state.FIMFinding                     = (*FIMFinding)(nil)
	_ integrity.EvidencePolicyApplier       = (*EvidenceLedger)(nil)
	_ state.EventSink                       = (*State)(nil)
	_ *integrity.BootTrustCollector         = (*BootTrustCollector)(nil)
	_ *integrity.BootTrustReport            = (*BootTrustReport)(nil)
	_ *integrity.BootTrustEvidence          = (*BootTrustEvidence)(nil)
	_ *integrity.KernelExposureCache        = (*kernelExposureCache)(nil)
	_ *integrity.KernelExposure             = (*KernelExposure)(nil)
	_ integrity.KernelExposureSource        = (*fakeExposureSource)(nil)
	// W4-I3a: hardening type aliases and the three engine policy ports must be
	// satisfied by the unchanged root engines; SysctlCore by the unchanged client.
	_ *integrity.HardeningCollector            = (*HardeningCollector)(nil)
	_ *integrity.HardeningPosture              = (*HardeningPosture)(nil)
	_ *integrity.HardeningPostureInputs        = (*HardeningPostureInputs)(nil)
	_ *integrity.HardeningCheck                = (*HardeningCheck)(nil)
	_ *integrity.HardeningDomain               = (*HardeningDomain)(nil)
	_ *integrity.HardeningDomainFinding        = (*HardeningDomainFinding)(nil)
	_ *integrity.SysctlProfile                 = (*SysctlProfile)(nil)
	_ *integrity.SysctlTransactionApplier      = (*SysctlTransactionApplier)(nil)
	_ *integrity.SysctlHardeningRecommendation = (*SysctlHardeningRecommendation)(nil)
	_ integrity.SysctlCore                     = (*CoreClient)(nil)
	_ integrity.RASPApplier                    = (*MorpheusRASP)(nil)
	_ integrity.AirlockApplier                 = (*AirlockInspector)(nil)
	_ integrity.DeceptionApplier               = (*DeceptionEngine)(nil)
	// W4-I3b: mitigation type aliases, the shared exposure-cache alias and the
	// engine-local MitigationCore port satisfied by the unchanged core client.
	_ *integrity.MitigationGuard      = (*MitigationGuard)(nil)
	_ *integrity.MitigationStatus     = (*MitigationStatus)(nil)
	_ *integrity.MitigationPlan       = (*MitigationPlan)(nil)
	_ *integrity.MitigationProbe      = (*MitigationProbe)(nil)
	_ *integrity.MitigationTransition = (*MitigationTransition)(nil)
	_ *integrity.AuxiliaryMitigation  = (*AuxiliaryMitigation)(nil)
	_ *integrity.KernelExposureCache  = (*KernelExposureCache)(nil)
	_ integrity.MitigationCore        = (*CoreClient)(nil)
)

// newPackageIntegrityScanner is the historical unexported test seam used by
// root integrity_fabric_test.go. Production only constructs the host-default
// scanner; the test injects a temporary package database and filesystem root.
func newPackageIntegrityScanner(dbRoot, fsRoot string) *PackageIntegrityScanner {
	return integrity.NewPackageIntegrityScannerAt(dbRoot, fsRoot)
}

// newBootTrustCollectorForTest is the historical unexported test seam used by the
// root endpoint test. Production constructs the collector through
// NewBootTrustCollector; this seam injects a synthetic root, platform flag and
// clock so the endpoint test keeps its deterministic evidence fixture.
func newBootTrustCollectorForTest(root string, linux bool, now func() time.Time) *BootTrustCollector {
	return integrity.NewBootTrustCollectorForTest(root, linux, now)
}

// fakeExposureSource is the synthetic host used by the root mitigation tests. It
// is a 1:1 test-only copy of the internal/integrity fake: the engine's
// KernelExposureSource abstraction is satisfied by both without sharing test code.
type fakeExposureSource struct {
	files map[string]string
	dirs  map[string][]string
	modes map[string]os.FileMode
}

func newFakeExposureSource() *fakeExposureSource {
	return &fakeExposureSource{
		files: map[string]string{},
		dirs:  map[string][]string{},
		modes: map[string]os.FileMode{},
	}
}

func (f *fakeExposureSource) ReadFile(path string) ([]byte, error) {
	value, ok := f.files[path]
	if !ok {
		return nil, errors.New("no such file")
	}
	return []byte(value), nil
}

func (f *fakeExposureSource) ReadDir(path string) ([]string, error) {
	names, ok := f.dirs[path]
	if !ok {
		return nil, errors.New("no such directory")
	}
	return names, nil
}

func (f *fakeExposureSource) Exists(path string) bool {
	_, inFiles := f.files[path]
	if inFiles {
		return true
	}
	_, inModes := f.modes[path]
	return inModes
}

func (f *fakeExposureSource) Mode(path string) (os.FileMode, bool) {
	mode, ok := f.modes[path]
	return mode, ok
}

func TestIntegrityCompatAliasesAndConstants(t *testing.T) {
	t.Parallel()
	// The historical health constants and the exported Layer-3 source of truth
	// are one value, not two drifting copies.
	health := []struct {
		name string
		root string
		eng  string
		want string
	}{
		{"NO_BASELINE", fimHealthNoBaseline, integrity.FIMHealthNoBaseline, "NO_BASELINE"},
		{"QUARANTINED", fimHealthQuarantined, integrity.FIMHealthQuarantined, "QUARANTINED"},
		{"PENDING", fimHealthPending, integrity.FIMHealthPending, "PENDING"},
		{"DEGRADED", fimHealthDegraded, integrity.FIMHealthDegraded, "DEGRADED"},
		{"TAMPERED", fimHealthTampered, integrity.FIMHealthTampered, "TAMPERED"},
		{"VERIFIED", fimHealthVerified, integrity.FIMHealthVerified, "VERIFIED"},
		{"DISABLED", fimHealthDisabled, integrity.FIMHealthDisabled, "DISABLED"},
	}
	for _, tc := range health {
		if tc.root != tc.want || tc.eng != tc.want {
			t.Errorf("%s: root=%q integrity=%q want %q", tc.name, tc.root, tc.eng, tc.want)
		}
		if got := fimIntegrityVerified(tc.root); got != (tc.want == "VERIFIED") {
			t.Errorf("fimIntegrityVerified(%q)=%t", tc.root, got)
		}
		if got := integrity.FIMIntegrityVerified(tc.eng); got != (tc.want == "VERIFIED") {
			t.Errorf("FIMIntegrityVerified(%q)=%t", tc.eng, got)
		}
	}
	if fimIntegrityVerified("HEALTHY") || fimIntegrityVerified("") {
		t.Fatal("fimIntegrityVerified accepted a non-VERIFIED health value")
	}

	// Rebaseline scope/confirmation/change-state constants are the same values
	// the root handlers and update finalizer relied on before the move.
	rebaseline := []struct {
		name       string
		root, want string
		eng        string
	}{
		{"scope", fimRebaselineScopeRelease, "release", integrity.FIMRebaselineScopeRelease},
		{"confirm", fimRebaselineConfirmPhrase, "REBASELINE RELEASE", integrity.FIMRebaselineConfirmPhrase},
		{"updated", fimRebaselineChangeUpdated, "UPDATED", integrity.FIMRebaselineChangeUpdated},
		{"added", fimRebaselineChangeAdded, "ADDED", integrity.FIMRebaselineChangeAdded},
		{"removed", fimRebaselineChangeRemoved, "REMOVED", integrity.FIMRebaselineChangeRemoved},
	}
	for _, tc := range rebaseline {
		if tc.root != tc.want || tc.eng != tc.want {
			t.Errorf("rebaseline %s: root=%q integrity=%q want %q", tc.name, tc.root, tc.eng, tc.want)
		}
	}
	if fimRebaselineMinReasonBytes != 8 || fimRebaselineMaxReasonBytes != 240 || fimRebaselineMaxPaths != 512 {
		t.Fatalf("rebaseline bounds drifted: min=%d max=%d paths=%d", fimRebaselineMinReasonBytes, fimRebaselineMaxReasonBytes, fimRebaselineMaxPaths)
	}
	if fimRebaselineMaxDroppedDivisor != 4 {
		t.Fatalf("rebaseline max dropped divisor=%d, want 4", fimRebaselineMaxDroppedDivisor)
	}

	// The comparison and skip-message wrappers delegate without changing the
	// answer of the Layer-3 functions.
	for _, tc := range []struct {
		a, b []string
	}{
		{nil, nil},
		{[]string{"/etc", "/usr/bin"}, []string{"/usr/bin", "/etc"}},
		{[]string{"/etc"}, []string{"/etc", "/usr/bin"}},
		{[]string{"/etc", "/usr/bin"}, []string{"/etc", "/usr/bin"}},
	} {
		if got, want := equalStringSlices(tc.a, tc.b), integrity.EqualStringSlices(tc.a, tc.b); got != want {
			t.Errorf("equalStringSlices(%v,%v)=%t, integrity=%t", tc.a, tc.b, got, want)
		}
	}
	const dynamic = "/var/www/html"
	if got, want := fimDynamicRootSkipMessage(dynamic), integrity.FIMDynamicRootSkipMessage(dynamic); got != want || !strings.Contains(got, dynamic) {
		t.Errorf("dynamic root skip wrapper=%q integrity=%q", got, want)
	}
}

// TestIntegrityBoundedSummaryParity pins the engine-local boundedSummary copy to
// the root operator-text helper byte for byte: same whitespace folding, control
// stripping, 160-byte budget and rune-safe cut. Both are used for operator-facing
// event text, so a drift would change audit/journal messages.
func TestIntegrityBoundedSummaryParity(t *testing.T) {
	t.Parallel()
	cases := []string{
		"",
		"  simple   summary\twith\ncontrol\x00chars  ",
		"äöü " + strings.Repeat("ß", 70),
		"a" + strings.Repeat("ü", 100),
		"emoji " + strings.Repeat("🧪", 60),
		strings.Repeat("x", desktopSummaryLimit),
		strings.Repeat("y", desktopSummaryLimit+50),
		"control\x01\x02 and " + strings.Repeat("z", 200),
	}
	for index, input := range cases {
		root := boundedSummary(input)
		engine := integrity.BoundedSummary(input)
		if root != engine {
			t.Fatalf("case %d: boundedSummary mismatch: root=%q integrity=%q", index, root, engine)
		}
		if len(engine) > desktopSummaryLimit {
			t.Errorf("case %d: summary is %d bytes, budget is %d", index, len(engine), desktopSummaryLimit)
		}
		if !utf8.ValidString(engine) {
			t.Errorf("case %d: summary is not valid UTF-8: %q", index, engine)
		}
	}
}

// TestIntegrityRebaselineReleasePhaseParity pins the Layer-3 local
// releasePhaseEnforce ("enforce") to the root ReleasePhaseEnforce constant. It
// drives the real authorization gate instead of only comparing two literals:
// the verified root phase must pass the phase gate (and stop at the expected
// "no approved baseline" state), while canary must be refused as non-enforce.
func TestIntegrityRebaselineReleasePhaseParity(t *testing.T) {
	t.Parallel()
	if ReleasePhaseEnforce != "enforce" {
		t.Fatalf("root ReleasePhaseEnforce=%q, want enforce", ReleasePhaseEnforce)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "protected")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cipher := newTestStorageCipher(t, dir)
	engine, err := NewFIMEngine([]string{root}, filepath.Join(dir, "fim-baseline.enc"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	verified := FIMRebaselineAuthorization{
		Phase: ReleasePhaseEnforce, FailSafeVerified: true,
		KernelPolicyState: "verified-enforce",
	}
	const reason = "release phase parity check between root and layer three"
	if _, err := engine.RebaselineRelease(verified, reason); err != nil && strings.Contains(err.Error(), "not in the enforce phase") {
		t.Fatalf("the Layer-3 phase gate does not accept the root ReleasePhaseEnforce value: %v", err)
	}
	unverified := verified
	unverified.Phase = ReleasePhaseCanary
	if _, err := engine.RebaselineRelease(unverified, reason); err == nil || !strings.Contains(err.Error(), "not in the enforce phase") {
		t.Fatalf("the Layer-3 phase gate did not refuse canary: %v", err)
	}
}

// TestIntegrityCompatBootAndAdvisoryAliases pins the W4-I2 historical names to
// the Layer-3 source of truth: constants stay one value, the advisory blocker
// wrapper delegates without changing the answer, and the catalogue wrapper
// exposes the same entries. The compile-time pins above guard alias identity.
func TestIntegrityCompatBootAndAdvisoryAliases(t *testing.T) {
	t.Parallel()
	states := []struct {
		name      string
		root, eng string
		want      string
	}{
		{"OBSERVED", bootStateObserved, integrity.BootStateObserved, "OBSERVED"},
		{"ENABLED", bootStateEnabled, integrity.BootStateEnabled, "ENABLED"},
		{"DISABLED", bootStateDisabled, integrity.BootStateDisabled, "DISABLED"},
		{"WARNING", bootStateWarning, integrity.BootStateWarning, "WARNING"},
		{"UNKNOWN", bootStateUnknown, integrity.BootStateUnknown, "UNKNOWN"},
		{"NOT_AVAILABLE", bootStateNotAvailable, integrity.BootStateNotAvailable, "NOT_AVAILABLE"},
	}
	for _, tc := range states {
		if tc.root != tc.want || tc.eng != tc.want {
			t.Errorf("boot state %s: root=%q integrity=%q want %q", tc.name, tc.root, tc.eng, tc.want)
		}
	}
	statuses := []struct {
		name      string
		root, eng string
		want      string
	}{
		{"VERIFIED", bootTrustStatusVerified, integrity.BootTrustStatusVerified, "VERIFIED"},
		{"OBSERVE", bootTrustStatusObserve, integrity.BootTrustStatusObserve, "OBSERVE"},
		{"NOT_SUPPORTED", bootTrustStatusNotSupported, integrity.BootTrustStatusNotSupported, "NOT_SUPPORTED"},
	}
	for _, tc := range statuses {
		if tc.root != tc.want || tc.eng != tc.want {
			t.Errorf("boot trust status %s: root=%q integrity=%q want %q", tc.name, tc.root, tc.eng, tc.want)
		}
	}
	verdicts := []struct {
		name      string
		root, eng KernelVerdict
		want      KernelVerdict
	}{
		{"UNAFFECTED", kernelVerdictUnaffected, integrity.KernelVerdictUnaffected, "unaffected"},
		{"VULNERABLE", kernelVerdictVulnerable, integrity.KernelVerdictVulnerable, "vulnerable"},
		{"UNKNOWN", kernelVerdictUnknown, integrity.KernelVerdictUnknown, "unknown"},
	}
	for _, tc := range verdicts {
		if tc.root != tc.want || tc.eng != tc.want {
			t.Errorf("kernel verdict %s: root=%q integrity=%q want %q", tc.name, tc.root, tc.eng, tc.want)
		}
	}

	rootAdvisories, engineAdvisories := kernelAdvisories(), integrity.KernelAdvisories()
	if len(rootAdvisories) == 0 || len(rootAdvisories) != len(engineAdvisories) {
		t.Fatalf("catalogue wrapper returned %d entries, integrity has %d", len(rootAdvisories), len(engineAdvisories))
	}
	for index := range rootAdvisories {
		if rootAdvisories[index].ID != engineAdvisories[index].ID {
			t.Errorf("catalogue entry %d: root=%q integrity=%q", index, rootAdvisories[index].ID, engineAdvisories[index].ID)
		}
	}

	exposed := KernelExposure{Verdict: kernelVerdictUnknown, Score: 82, Highest: "CVE-2026-99999"}
	strict := AdvisoryConfig{Enabled: true, Mode: advisoryModeStrict, MaxExposure: 80}
	for _, tc := range []struct {
		target, current string
		cfg             AdvisoryConfig
		exposure        KernelExposure
	}{
		{"enforce", "degraded", strict, exposed},
		{"canary", "degraded", strict, exposed},
		{"enforce", "enforce", strict, exposed},
		{"enforce", "degraded", AdvisoryConfig{Enabled: true, Mode: advisoryModeReport, MaxExposure: 80}, exposed},
		{"enforce", "degraded", strict, KernelExposure{Verdict: kernelVerdictUnaffected}},
	} {
		got := kernelAdvisoryBlocker(tc.target, tc.current, tc.cfg, tc.exposure)
		want := integrity.KernelAdvisoryBlocker(tc.target, tc.current, tc.cfg, tc.exposure)
		if got != want {
			t.Errorf("kernelAdvisoryBlocker(%q,%q)=%q, integrity=%q", tc.target, tc.current, got, want)
		}
	}

	now := time.Unix(1_800_000_000, 0).UTC()
	source := newFakeExposureSource()
	source.files["/proc/sys/kernel/osrelease"] = "6.1.190-1\n"
	source.files["/etc/os-release"] = "ID=debian\nVERSION_CODENAME=bookworm\n"
	cache := newKernelExposureCache(func() time.Time { return now }, func() kernelExposureSource { return source })
	if exposure := cache.Current(); exposure.Kernel.Release != "6.1.190-1" {
		t.Errorf("cache wrapper measurement=%q", exposure.Kernel.Release)
	}

	if prod := NewBootTrustCollector(0); prod == nil || prod.Policy().TTLSeconds != 300 {
		t.Errorf("NewBootTrustCollector wrapper default policy=%+v", prod)
	}
	if seam := newBootTrustCollectorForTest(t.TempDir(), false, func() time.Time { return now }); seam == nil {
		t.Fatal("newBootTrustCollectorForTest returned nil")
	} else if report := seam.Collect(); report.Status != bootTrustStatusNotSupported {
		t.Errorf("collector test seam status=%q, want NOT_SUPPORTED", report.Status)
	}
}

// TestIntegrityCompatHardeningValidatorAndSchedule pins the W4-I3a delegation:
// the root validHardeningState injected into the IPC client must give exactly
// the Layer-3 answer for every catalogue state (including reserved bit 21 and
// the message ceiling), and the root test-only live-schedule alias must be the
// Layer-3 constant.
func TestIntegrityCompatHardeningValidatorAndSchedule(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"absent", "linux-server-balanced", "astraeaos-workstation-strict", "astraeaos-cis-l1",
		"astraeaos-custom-0083", "astraeaos-custom-400000", "astraeaos-custom-800000",
		"astraeaos-custom-c00000", "astraeaos-custom-1fffff", "astraeaos-custom-dfffff",
		// rejected: reserved bit 21, above the ceiling, zero, malformed, unknown
		"", "astraeaos-custom-200000", "astraeaos-custom-1000000", "astraeaos-custom-000000",
		"astraeaos-custom-xyz", "astraeaos-custom-123", "astraeaos-custom-123456789",
		"astraeaos-invented",
	} {
		root, engine := validHardeningState(value), integrity.ValidHardeningState(value)
		if root != engine {
			t.Errorf("validHardeningState(%q)=%t, integrity=%t", value, root, engine)
		}
	}
	if !validHardeningState("astraeaos-custom-dfffff") || validHardeningState("astraeaos-custom-200000") {
		t.Fatal("hardening state validator mask boundary drifted")
	}
	if sysctlAppliesLive != "live" || integrity.SysctlAppliesLive != sysctlAppliesLive {
		t.Fatalf("sysctlAppliesLive=%q, integrity=%q", sysctlAppliesLive, integrity.SysctlAppliesLive)
	}
}

// TestIntegrityCompatMitigationFacade pins the W4-I3b facade: the disabled-state
// marker and the key-derivation / default-probe / constructor wrappers delegate
// without changing the Layer-3 answer. The compile-time pins above guard alias
// identity and the *CoreClient → MitigationCore port.
func TestIntegrityCompatMitigationFacade(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, got string
	}{
		{"root", mitigationStateDisabled},
		{"integrity", integrity.MitigationStateDisabled},
	} {
		if tc.got != "disabled" {
			t.Fatalf("MitigationStateDisabled %s=%q, want disabled", tc.name, tc.got)
		}
	}

	// deriveMitigationStateKey must stay byte-identical to the Layer-3 function.
	if _, rootErr := deriveMitigationStateKey("relative/key"); rootErr == nil {
		t.Fatal("deriveMitigationStateKey accepted a relative key path")
	} else if _, engineErr := integrity.DeriveMitigationStateKey("relative/key"); engineErr == nil {
		t.Fatal("integrity.DeriveMitigationStateKey accepted a relative key path")
	}
	keyPath := filepath.Join(t.TempDir(), "runtime.key")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	rootKey, rootErr := deriveMitigationStateKey(keyPath)
	engineKey, engineErr := integrity.DeriveMitigationStateKey(keyPath)
	if rootErr != nil || engineErr != nil || len(rootKey) != 32 || string(rootKey) != string(engineKey) {
		t.Fatalf("deriveMitigationStateKey parity: root=%x err=%v integrity=%x err=%v", rootKey, rootErr, engineKey, engineErr)
	}

	// DefaultMitigationProbes must return the same ordered probe catalogue, and
	// the core-ipc probe must still delegate to the supplied ping.
	var pings int
	rootProbes := DefaultMitigationProbes(func(context.Context) error { pings++; return nil })
	engineProbes := integrity.DefaultMitigationProbes(func(context.Context) error { return nil })
	wantNames := []string{"core-ipc", "local-web-stack", "container-runtime"}
	if len(rootProbes) != len(wantNames) || len(engineProbes) != len(wantNames) {
		t.Fatalf("probe counts: root=%d integrity=%d want=%d", len(rootProbes), len(engineProbes), len(wantNames))
	}
	for i := range rootProbes {
		if rootProbes[i].Name != engineProbes[i].Name || rootProbes[i].Name != wantNames[i] {
			t.Fatalf("probe %d: root=%q integrity=%q", i, rootProbes[i].Name, engineProbes[i].Name)
		}
	}
	if err := rootProbes[0].Check(context.Background()); err != nil || pings != 1 {
		t.Fatalf("core-ipc probe: err=%v pings=%d", err, pings)
	}

	// The root constructor wrapper must accept the same ports and yield the same
	// plan/status decision as the Layer-3 constructor for an unattached cache.
	cfg := config.DefaultAdvisoryConfig()
	rootGuard := NewMitigationGuard(nil, nil, cfg, nil, rootProbes)
	engineGuard := integrity.NewMitigationGuard(nil, nil, cfg, nil, engineProbes)
	if rootGuard == nil || engineGuard == nil {
		t.Fatal("NewMitigationGuard wrapper returned nil")
	}
	if rootGuard.Plan() != engineGuard.Plan() || rootGuard.Plan().Reason != "no kernel exposure measurement is attached" {
		t.Fatalf("plan parity: root=%+v integrity=%+v", rootGuard.Plan(), engineGuard.Plan())
	}
	rootStatus, engineStatus := rootGuard.Status(), engineGuard.Status()
	if rootStatus.State != engineStatus.State || rootStatus.Enabled != engineStatus.Enabled || rootStatus.State != "idle" {
		t.Fatalf("status parity: root=%+v integrity=%+v", rootStatus, engineStatus)
	}
}
