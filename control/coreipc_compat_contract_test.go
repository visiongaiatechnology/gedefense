// STATUS: DIAMANT VGT SUPREME
package main

// Welle-2A compatibility contract tests.
//
// internal/coreipc is Layer 2a and may not import the root settings/domain
// packages. A small number of closed wire vocabularies (TitanExec ABI flags,
// lockdown tokens, canary type tokens) are therefore mirrored inside the
// package while their original constants still live in package main. These
// tests lock the two copies together, and verify that NewCoreClient injects the
// root-owned domain validators (fail-closed without them).

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

func TestCoreIPCMirroredTitanExecVocabulary(t *testing.T) {
	t.Parallel()
	if coreipc.TitanExecSupportedVersion != titanExecSupportedVersion {
		t.Fatalf("titan exec version mirrors differ: internal %q root %q", coreipc.TitanExecSupportedVersion, titanExecSupportedVersion)
	}
	if coreipc.TitanExecGlobalFlagRequireCtime != titanExecGlobalFlagRequireCtime {
		t.Fatalf("titan exec global flag mirrors differ: internal %#x root %#x", coreipc.TitanExecGlobalFlagRequireCtime, titanExecGlobalFlagRequireCtime)
	}
	if coreipc.TitanExecScopeFlagJitAllow != titanExecScopeFlagJitAllow {
		t.Fatalf("titan exec scope flag mirrors differ: internal %#x root %#x", coreipc.TitanExecScopeFlagJitAllow, titanExecScopeFlagJitAllow)
	}
	if coreipc.TitanExecMaxPolicyEntries != titanExecMaxPolicyEntries ||
		coreipc.TitanExecMaxPolicyScopes != titanExecMaxPolicyScopes {
		t.Fatalf("titan exec policy ceilings differ: internal %d/%d root %d/%d",
			coreipc.TitanExecMaxPolicyEntries, coreipc.TitanExecMaxPolicyScopes,
			titanExecMaxPolicyEntries, titanExecMaxPolicyScopes)
	}
}

func TestCoreIPCMirroredLockdownVocabulary(t *testing.T) {
	t.Parallel()
	if coreipc.LockdownModeLocked != lockdownModeLocked || coreipc.LockdownModeUnlocked != lockdownModeUnlocked {
		t.Fatalf("lockdown mode mirrors differ: internal %q/%q root %q/%q",
			coreipc.LockdownModeLocked, coreipc.LockdownModeUnlocked, lockdownModeLocked, lockdownModeUnlocked)
	}
	if coreipc.LockdownPhaseNameCells != lockdownPhaseNameCells {
		t.Fatalf("lockdown cells phase mirror differs: %q vs %q", coreipc.LockdownPhaseNameCells, lockdownPhaseNameCells)
	}
	if coreipc.LockdownReasonTamper != lockdownReasonTamper ||
		coreipc.LockdownReasonWitnessEquivocation != lockdownReasonWitnessEquivocation {
		t.Fatalf("lockdown reason mirrors differ: internal %q/%q root %q/%q",
			coreipc.LockdownReasonTamper, coreipc.LockdownReasonWitnessEquivocation,
			lockdownReasonTamper, lockdownReasonWitnessEquivocation)
	}

	rootCorePhases := append([]string(nil), lockdownCorePhaseNames...)
	internalCorePhases := coreipc.LockdownCorePhaseNames()
	if strings.Join(rootCorePhases, ",") != strings.Join(internalCorePhases, ",") {
		t.Fatalf("core-reported lockdown phases differ: internal %v root %v", internalCorePhases, rootCorePhases)
	}

	sources := []string{
		lockdownSourceManual, lockdownSourceUevent, lockdownSourcePolicy, lockdownSourceTimer,
		"", "MANUAL", "manual ", "bogus",
	}
	for _, source := range sources {
		if lockdownSourceValid(source) != coreipc.LockdownSourceValid(source) {
			t.Fatalf("lockdown source validators disagree for %q: root=%v internal=%v",
				source, lockdownSourceValid(source), coreipc.LockdownSourceValid(source))
		}
	}
	reasons := []string{
		lockdownReasonManual, lockdownReasonUSBUnknown, lockdownReasonTBUnknown,
		lockdownReasonScreenLock, lockdownReasonTamper, lockdownReasonXDRCritical,
		lockdownReasonBootTrust, lockdownReasonPolicy, lockdownReasonWitnessEquivocation,
		"", "tamper ", "bogus",
	}
	for _, reason := range reasons {
		if lockdownReasonValid(reason) != coreipc.LockdownReasonValid(reason) {
			t.Fatalf("lockdown reason validators disagree for %q: root=%v internal=%v",
				reason, lockdownReasonValid(reason), coreipc.LockdownReasonValid(reason))
		}
	}

	phases := append([]string(nil), lockdownPhaseOrder...)
	phases = append(phases, "bogus", "", "net ")
	for _, phase := range phases {
		if lockdownStatusPhaseValid(phase) != coreipc.LockdownStatusPhaseValid(phase) {
			t.Fatalf("lockdown status phase validators disagree for %q: root=%v internal=%v",
				phase, lockdownStatusPhaseValid(phase), coreipc.LockdownStatusPhaseValid(phase))
		}
		if lockdownCorePhaseValid(phase) != coreipc.LockdownCorePhaseValid(phase) {
			t.Fatalf("lockdown core phase validators disagree for %q: root=%v internal=%v",
				phase, lockdownCorePhaseValid(phase), coreipc.LockdownCorePhaseValid(phase))
		}
	}

	// The root wrapper must keep the exact token behaviour (including the
	// witness-equivocation -> tamper mapping of the frozen core ABI).
	for _, mode := range []string{lockdownModeLocked, lockdownModeUnlocked} {
		if token, err := lockdownModeToken(mode); err != nil || token != mode {
			t.Fatalf("lockdownModeToken(%q) = %q err=%v", mode, token, err)
		}
	}
	if _, err := lockdownModeToken("sideways"); err == nil {
		t.Fatal("invalid lockdown mode was accepted")
	}
	if token, err := lockdownReasonToken(lockdownReasonWitnessEquivocation); err != nil || token != lockdownReasonTamper {
		t.Fatalf("witness-equivocation token = %q err=%v, want %q", token, err, lockdownReasonTamper)
	}
	if _, err := lockdownReasonToken("bogus"); err == nil {
		t.Fatal("invalid lockdown reason was accepted")
	}
	if _, err := lockdownSourceToken("bogus"); err == nil {
		t.Fatal("invalid lockdown source was accepted")
	}
}

func TestCoreIPCMirroredCanaryTypeVocabulary(t *testing.T) {
	t.Parallel()
	rootTokens := []string{
		string(CanarySSHKey), string(CanaryCloudCred), string(CanaryShadow), string(CanaryDotEnv),
	}
	sort.Strings(rootTokens)
	internalTokens := coreipc.CanaryTypeTokens()
	if strings.Join(rootTokens, ",") != strings.Join(internalTokens, ",") {
		t.Fatalf("canary type tokens differ: internal %v root %v", internalTokens, rootTokens)
	}
	for _, token := range rootTokens {
		if !coreipc.CanaryTypeValid(token) {
			t.Fatalf("internal canary vocabulary lacks root token %q", token)
		}
	}
	if coreipc.CanaryTypeValid("UNKNOWN") {
		t.Fatal("internal canary vocabulary accepted an unknown token")
	}
}

func TestNewCoreClientInjectsDomainValidators(t *testing.T) {
	dir := t.TempDir()
	client, err := NewCoreClient(filepath.Join(dir, "missing-core.sock"), filepath.Join(dir, "core.key"), time.Second)
	if err != nil {
		t.Fatalf("NewCoreClient: %v", err)
	}
	if client == nil {
		t.Fatal("NewCoreClient returned nil client")
	}

	// Built-in quarantine boundary: /proc must be rejected before transport.
	if _, err := client.MalwareScan("/proc/1/mem"); err == nil || !strings.Contains(err.Error(), "outside the permitted boundary") {
		t.Fatalf("MalwareScan did not apply the injected built-in quarantine boundary: %v", err)
	}
	// TitanExec canonical-path contract: relative paths are rejected before transport.
	if _, err := client.TitanExecAllowAdd("relative/path"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("TitanExecAllowAdd did not apply the injected canonical-path validator: %v", err)
	}
	// Hardening validator: a valid profile passes validation and reaches transport.
	if err := client.HardeningProfileCompareSet("absent", "absent"); err == nil ||
		strings.Contains(err.Error(), "invalid persistent hardening compare-set request") {
		t.Fatalf("HardeningProfileCompareSet did not apply the injected hardening validator: %v", err)
	}
	// The root wrapper around the package-level scan API must keep rejecting
	// forbidden paths / invalid endpoints with the historical messages.
	if _, err := UserMalwareScan("/run/gedefense-scan/scan.sock", "/proc/1/mem", time.Second); err == nil ||
		!strings.Contains(err.Error(), "user malware scan path rejected") {
		t.Fatalf("UserMalwareScan did not apply the root quarantine boundary: %v", err)
	}
	if _, err := UserMalwareScan("/tmp/other.sock", "/tmp/allowed", time.Second); err == nil ||
		!strings.Contains(err.Error(), "endpoint rejected") {
		t.Fatalf("UserMalwareScan endpoint boundary regressed: %v", err)
	}
}

func TestCanaryMethodsRemainOnAliasedCoreClient(t *testing.T) {
	t.Parallel()
	var source CanaryEventSource = (*CoreClient)(nil)
	_ = source
	client := &CoreClient{}
	if err := client.CanaryDeploy("relative/path", "DOTENV", 0o600, []byte("x")); err == nil ||
		!strings.Contains(err.Error(), "canary path is invalid") {
		t.Fatalf("CanaryDeploy pre-transport path validation regressed: %v", err)
	}
	if err := client.CanaryRemove("relative/path"); err == nil ||
		!strings.Contains(err.Error(), "canary path is invalid") {
		t.Fatalf("CanaryRemove pre-transport path validation regressed: %v", err)
	}
	batch, err := parseCanaryEvents("empty")
	if err != nil || batch.Dropped != 0 || len(batch.Events) != 0 {
		t.Fatalf("parseCanaryEvents(empty) = %+v err=%v", batch, err)
	}
}
