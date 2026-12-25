// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: the three pure sysctl/profile/posture-assessment tests moved
// 1:1 from control/hardening_fabric_test.go (root keeps the six integration tests).

import (
	"testing"
)

// TestHardeningSysctlDefaultsMatchTheBuiltInProfiles proves the administrable
// profile model is behaviour-preserving: the derived key sets must equal the
// compiled-in ones exactly.
func TestHardeningSysctlDefaultsMatchTheBuiltInProfiles(t *testing.T) {
	defaults := defaultHardeningFabricSettings(Config{}, "").Sysctl
	derived, err := buildSysctlProfiles(defaults.Profiles)
	if err != nil {
		t.Fatal(err)
	}
	applier := NewSysctlTransactionApplier(nil)
	builtIn, _, _ := applier.profileSet()

	if len(derived) != len(builtIn) {
		t.Fatalf("profile count changed: derived=%d built-in=%d", len(derived), len(builtIn))
	}
	// The compiled-in profiles are a documented shape: 23 kernel keys for the
	// balanced server profile (M5.1 CIS baseline), 27 for the strict workstation
	// profile and 26 for the explicit CIS Level-1 profile.
	if got := len(derived["linux-server-balanced"].Values); got != 23 {
		t.Fatalf("balanced profile key count=%d want=23", got)
	}
	if got := len(derived["astraeaos-workstation-strict"].Values); got != 27 {
		t.Fatalf("strict profile key count=%d want=27", got)
	}
	if got := len(derived["astraeaos-cis-l1"].Values); got != 26 {
		t.Fatalf("cis-l1 profile key count=%d want=26", got)
	}
	for name, profile := range builtIn {
		other, ok := derived[name]
		if !ok {
			t.Fatalf("derived profile set is missing %q", name)
		}
		if len(profile.Values) != len(other.Values) {
			t.Fatalf("profile %q key count changed: built-in=%d derived=%d", name, len(profile.Values), len(other.Values))
		}
		for key, value := range profile.Values {
			if other.Values[key] != value {
				t.Fatalf("profile %q key %s changed: built-in=%q derived=%q", name, key, value, other.Values[key])
			}
		}
	}
}

func TestHardeningSysctlAdHocPolicyIsEnforced(t *testing.T) {
	applier := NewSysctlTransactionApplier(nil)
	settings := defaultHardeningFabricSettings(Config{}, "").Sysctl
	settings.AllowAdHocControls = false
	if err := applier.UpdateProfiles(settings); err != nil {
		t.Fatal(err)
	}
	profiles, defaultProfile, allowAdHoc := applier.profileSet()
	if _, err := decodeSysctlProfileRequest([]byte(`{"controls":["kernel.aslr"]}`), profiles, defaultProfile, allowAdHoc); err == nil {
		t.Fatal("ad-hoc control selection was accepted while disabled by policy")
	}
	// A named profile still works, and an empty request falls back to the default.
	if _, err := decodeSysctlProfileRequest([]byte(`{"profile":"linux-server-balanced"}`), profiles, defaultProfile, allowAdHoc); err != nil {
		t.Fatalf("named profile was rejected: %v", err)
	}
	profile, err := decodeSysctlProfileRequest([]byte(`{}`), profiles, defaultProfile, allowAdHoc)
	if err != nil {
		t.Fatalf("default profile fallback failed: %v", err)
	}
	if profile.Name != defaultProfile {
		t.Fatalf("fallback returned %q instead of %q", profile.Name, defaultProfile)
	}
	// The vocabulary stays closed even with ad-hoc selection enabled.
	settings.AllowAdHocControls = true
	if err := applier.UpdateProfiles(settings); err != nil {
		t.Fatal(err)
	}
	profiles, defaultProfile, allowAdHoc = applier.profileSet()
	if _, err := decodeSysctlProfileRequest([]byte(`{"controls":["kernel.not-allowlisted"]}`), profiles, defaultProfile, allowAdHoc); err == nil {
		t.Fatal("a control outside the closed vocabulary was accepted")
	}
}

// TestHardeningPostureAssessmentCannotBeSilenced verifies that a required domain
// with no measurable control is reported UNAVAILABLE, so removing a domain from
// the required list cannot turn an unmeasurable posture green.
func TestHardeningPostureAssessmentCannotBeSilenced(t *testing.T) {
	settings := HardeningPostureSettings{
		HardenedThreshold: 90, StrongThreshold: 75, BasicThreshold: 50,
		RequiredDomains: []string{"kernel", "network", "integrity"},
	}
	posture := HardeningPosture{
		Score: 80, Level: "STRONG",
		Domains: []HardeningDomain{
			{ID: "kernel", Title: "Kernel", Score: 95, Protected: 5, Total: 5},
			{ID: "network", Title: "Network", Score: 40, Protected: 1, Total: 3},
		},
	}
	findings := assessHardeningPosture(posture, settings)
	byDomain := map[string]HardeningDomainFinding{}
	for _, finding := range findings {
		byDomain[finding.Domain] = finding
	}
	if byDomain["kernel"].State != "PROTECTED" {
		t.Fatalf("healthy domain misreported: %+v", byDomain["kernel"])
	}
	if byDomain["network"].State != "CRITICAL" {
		t.Fatalf("below-basic domain misreported: %+v", byDomain["network"])
	}
	if byDomain["integrity"].State != "UNAVAILABLE" {
		t.Fatalf("domain with no measurable control was not reported unavailable: %+v", byDomain["integrity"])
	}

	// Removing the unmeasurable domain from the required list removes the finding
	// but cannot make it pass: the domain is simply no longer asserted.
	settings.RequiredDomains = []string{"kernel", "network"}
	shrunk := assessHardeningPosture(posture, settings)
	if len(shrunk) != 2 {
		t.Fatalf("required-domain list was not honoured: %+v", shrunk)
	}
}
