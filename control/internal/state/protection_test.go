package state

// Internal tests for the pure protection-status projection (Welle 2C).
// The root compatibility path is covered unchanged by protection_status_test.go,
// test_mode_test.go and xdr_sec_crit_test.go; these tests pin the neutral
// ProjectionInput contract and every level/gap/summary branch directly.

import (
	"reflect"
	"strings"
	"testing"
)

func fullProtectionInput() ProjectionInput {
	return ProjectionInput{
		ReleasePhase:           "enforce",
		Enforcement:            "enforce",
		KernelPolicyState:      "verified-enforce",
		XDREnabled:             true,
		XDRMode:                "enforce",
		ReleaseXDRMode:         "enforce",
		CoreConnected:          true,
		CoreMode:               "native+titan-exec:off",
		KineticEnabled:         true,
		KineticMode:            "block",
		KineticCoverageSummary: "all mandatory sensors online",
		L7Enabled:              true,
		L7Mode:                 "block",
		L7CoverageReason:       "TRAFFIC_ACTIVE",
		EvidenceEnabled:        true,
		EvidenceHealthy:        true,
		EvidenceVerifyScope:    "full",
	}
}

func TestDeriveProtectionStatusFullEnforcement(t *testing.T) {
	t.Parallel()
	got := DeriveProtectionStatus(fullProtectionInput())
	if !got.Effective || got.Level != "full" {
		t.Fatalf("full input is not effective: %+v", got)
	}
	if got.Summary != "every protection layer enforces" {
		t.Fatalf("summary = %q, want the full-protection claim", got.Summary)
	}
	if len(got.Gaps) != 0 {
		t.Fatalf("full input reported gaps: %v", got.Gaps)
	}
	if got.Domains == nil || got.Gaps == nil {
		t.Fatalf("domains/gaps must be non-nil slices for stable JSON: %+v", got)
	}
	wantDomains := []ProtectionDomain{
		{Name: "kernel", Active: true, Mode: "enforce", Detail: "verified-enforce"},
		{Name: "xdr", Active: true, Mode: "enforce"},
		{Name: "core", Active: true, Mode: "native+titan-exec:off"},
		{Name: "kinetic", Active: true, Mode: "block", Detail: "all mandatory sensors online"},
		{Name: "l7", Active: true, Mode: "block", Detail: "TRAFFIC_ACTIVE"},
		{Name: "evidence", Active: true, Mode: "full"},
	}
	if !reflect.DeepEqual(got.Domains, wantDomains) {
		t.Fatalf("domains = %+v, want %+v", got.Domains, wantDomains)
	}
}

func TestDeriveProtectionStatusEveryLayerIsRequired(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		mutate    func(*ProjectionInput)
		wantGaps  []string
		wantLevel string
	}{
		{
			"xdr observe",
			func(in *ProjectionInput) { in.XDRMode, in.ReleaseXDRMode = "observe", "observe" },
			[]string{"xdr_observe"}, "restricted",
		},
		{
			"xdr contain",
			func(in *ProjectionInput) { in.XDRMode, in.ReleaseXDRMode = "contain", "contain" },
			[]string{"xdr_contain"}, "restricted",
		},
		{
			"xdr unknown mode",
			func(in *ProjectionInput) { in.XDRMode, in.ReleaseXDRMode = "weird", "weird" },
			[]string{"xdr_disabled"}, "restricted",
		},
		{
			"xdr disabled",
			func(in *ProjectionInput) { in.XDREnabled = false },
			[]string{"xdr_disabled"}, "restricted",
		},
		{
			"xdr degraded",
			func(in *ProjectionInput) { in.XDRDegraded = true },
			[]string{"xdr_degraded"}, "restricted",
		},
		{
			"kernel enforcement observe",
			func(in *ProjectionInput) { in.Enforcement = "observe" },
			[]string{"kernel_not_enforcing"}, "restricted",
		},
		{
			"kernel policy state missing",
			func(in *ProjectionInput) { in.KernelPolicyState = "" },
			[]string{"kernel_not_enforcing"}, "restricted",
		},
		{
			"kernel policy state is not trimmed",
			func(in *ProjectionInput) { in.KernelPolicyState = " verified-enforce " },
			[]string{"kernel_not_enforcing"}, "restricted",
		},
		{
			"core disconnected",
			func(in *ProjectionInput) { in.CoreConnected = false },
			[]string{"core_disconnected"}, "restricted",
		},
		{
			"kinetic disabled",
			func(in *ProjectionInput) { in.KineticEnabled = false },
			[]string{"kinetic_not_block"}, "restricted",
		},
		{
			"kinetic observe",
			func(in *ProjectionInput) { in.KineticMode = "observe" },
			[]string{"kinetic_not_block"}, "restricted",
		},
		{
			"l7 disabled",
			func(in *ProjectionInput) { in.L7Enabled = false },
			[]string{"l7_not_block"}, "restricted",
		},
		{
			"l7 observe",
			func(in *ProjectionInput) { in.L7Mode = "observe" },
			[]string{"l7_not_block"}, "restricted",
		},
		{
			"l7 mode is not trimmed",
			func(in *ProjectionInput) { in.L7Mode = " block " },
			[]string{"l7_not_block"}, "restricted",
		},
		{
			"evidence disabled",
			func(in *ProjectionInput) { in.EvidenceEnabled = false },
			[]string{"evidence_unhealthy"}, "restricted",
		},
		{
			"evidence unhealthy",
			func(in *ProjectionInput) { in.EvidenceHealthy = false },
			[]string{"evidence_unhealthy"}, "restricted",
		},
		{
			"emergency stop",
			func(in *ProjectionInput) { in.EmergencyStop = true },
			[]string{"emergency_stop"}, "emergency",
		},
		{
			"emergency stop keeps the other gaps before it",
			func(in *ProjectionInput) { in.EmergencyStop = true; in.L7Mode = "observe" },
			[]string{"l7_not_block", "emergency_stop"}, "emergency",
		},
		{
			"release observe",
			func(in *ProjectionInput) { in.ReleasePhase = "observe" },
			[]string{"release_not_enforce"}, "observe",
		},
		{
			"release canary",
			func(in *ProjectionInput) { in.ReleasePhase = "canary" },
			[]string{"release_not_enforce"}, "canary",
		},
		{
			"release degraded",
			func(in *ProjectionInput) { in.ReleasePhase = "degraded" },
			[]string{"release_not_enforce"}, "degraded",
		},
		{
			"release phase empty",
			func(in *ProjectionInput) { in.ReleasePhase = "" },
			[]string{"release_not_enforce"}, "restricted",
		},
		{
			"release phase unknown",
			func(in *ProjectionInput) { in.ReleasePhase = "maintenance" },
			[]string{"release_not_enforce"}, "restricted",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := fullProtectionInput()
			tc.mutate(&in)
			got := DeriveProtectionStatus(in)
			if got.Effective {
				t.Fatalf("input was reported as full protection: %+v", got)
			}
			if got.Level != tc.wantLevel {
				t.Fatalf("level = %q, want %q", got.Level, tc.wantLevel)
			}
			if !reflect.DeepEqual(got.Gaps, tc.wantGaps) {
				t.Fatalf("gaps = %v, want %v", got.Gaps, tc.wantGaps)
			}
			if want := strings.Join(tc.wantGaps, ","); got.Summary != want {
				t.Fatalf("summary = %q, want %q", got.Summary, want)
			}
		})
	}
}

func TestDeriveProtectionStatusXDRModePrecedenceAndTrim(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		releaseMode   string
		engineMode    string
		xdrEnabled    bool
		xdrDegraded   bool
		wantEffective bool
		wantMode      string
		wantGap       string
	}{
		{"release mode wins over the engine mode", "enforce", "observe", true, false, true, "enforce", ""},
		{"trimmed release mode is used", " observe ", "enforce", true, false, false, "observe", "xdr_observe"},
		{"empty release mode falls back to the trimmed engine mode", "", " enforce ", true, false, true, "enforce", ""},
		{"whitespace only release mode falls back", "   ", " contain ", true, false, false, "contain", "xdr_contain"},
		{"both modes empty report xdr disabled", "", "", true, false, false, "", "xdr_disabled"},
		{"unknown release mode is reported as disabled", " weird ", "enforce", true, false, false, "weird", "xdr_disabled"},
		{"release mode alone is enough", "enforce", "", true, false, true, "enforce", ""},
		{"disabled XDR wins over the mode", "observe", "enforce", false, false, false, "observe", "xdr_disabled"},
		{"degraded XDR wins over the mode", "enforce", "observe", true, true, false, "enforce", "xdr_degraded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := fullProtectionInput()
			in.ReleaseXDRMode = tc.releaseMode
			in.XDRMode = tc.engineMode
			in.XDREnabled = tc.xdrEnabled
			in.XDRDegraded = tc.xdrDegraded
			got := DeriveProtectionStatus(in)
			if got.Effective != tc.wantEffective {
				t.Fatalf("effective = %v, want %v (%+v)", got.Effective, tc.wantEffective, got)
			}
			if got.Domains[1].Name != "xdr" || got.Domains[1].Mode != tc.wantMode {
				t.Fatalf("xdr domain = %+v, want mode %q", got.Domains[1], tc.wantMode)
			}
			if tc.wantGap == "" {
				if len(got.Gaps) != 0 {
					t.Fatalf("unexpected gaps: %v", got.Gaps)
				}
				return
			}
			if !reflect.DeepEqual(got.Gaps, []string{tc.wantGap}) {
				t.Fatalf("gaps = %v, want [%s]", got.Gaps, tc.wantGap)
			}
		})
	}
}

func TestDeriveProtectionStatusTrimsOnlyTheDocumentedFields(t *testing.T) {
	t.Parallel()
	// Phase and kinetic mode are trimmed; enforcement, kernel policy, L7 mode and
	// core mode are reported verbatim (the historical behaviour).
	in := fullProtectionInput()
	in.ReleasePhase = "  Enforce  "
	if got := DeriveProtectionStatus(in); !got.Effective || got.Level != "full" {
		t.Fatalf("case-insensitive/trimmed phase was not accepted: %+v", got)
	}

	in = fullProtectionInput()
	in.KineticMode = "  block  "
	got := DeriveProtectionStatus(in)
	if !got.Effective {
		t.Fatalf("trimmed kinetic block mode was not accepted: %+v", got)
	}
	if got.Domains[3].Mode != "block" {
		t.Fatalf("kinetic domain mode = %q, want trimmed %q", got.Domains[3].Mode, "block")
	}

	in = fullProtectionInput()
	in.Enforcement = " enforce "
	in.CoreMode = " native "
	in.L7Mode = "block"
	got = DeriveProtectionStatus(in)
	if got.Effective || !reflect.DeepEqual(got.Gaps, []string{"kernel_not_enforcing"}) {
		t.Fatalf("whitespace enforcement must not be treated as enforce: %+v", got)
	}
	if got.Domains[0].Mode != " enforce " || got.Domains[2].Mode != " native " {
		t.Fatalf("kernel/core modes were rewritten: %+v", got.Domains)
	}
}

func TestDeriveProtectionStatusTestModeSuffix(t *testing.T) {
	t.Parallel()
	const suffix = " (test-mode: no IP bans for 192.0.2.10/32 until 2030-01-01T00:00:00Z)"

	in := fullProtectionInput()
	in.TestModeSuffix = suffix
	got := DeriveProtectionStatus(in)
	if !got.Effective || got.Level != "full" {
		t.Fatalf("an active test mode must not invalidate enforcement: %+v", got)
	}
	if !reflect.DeepEqual(got.Gaps, []string{"test_mode_no_ip_ban"}) {
		t.Fatalf("gaps = %v, want the test-mode gap", got.Gaps)
	}
	if want := "every protection layer enforces" + suffix; got.Summary != want {
		t.Fatalf("summary = %q, want %q", got.Summary, want)
	}

	in = fullProtectionInput()
	in.CoreConnected = false
	in.TestModeSuffix = suffix
	got = DeriveProtectionStatus(in)
	if got.Effective {
		t.Fatalf("disconnected core was reported as full protection: %+v", got)
	}
	if !reflect.DeepEqual(got.Gaps, []string{"core_disconnected", "test_mode_no_ip_ban"}) {
		t.Fatalf("gaps = %v, want core gap followed by the test-mode gap", got.Gaps)
	}
	if want := "core_disconnected,test_mode_no_ip_ban" + suffix; got.Summary != want {
		t.Fatalf("summary = %q, want %q", got.Summary, want)
	}

	in = fullProtectionInput()
	got = DeriveProtectionStatus(in)
	if len(got.Gaps) != 0 || strings.Contains(got.Summary, "test-mode") {
		t.Fatalf("empty suffix leaked into the projection: %+v", got)
	}
}

func TestDeriveProtectionStatusGapAndDomainOrder(t *testing.T) {
	t.Parallel()
	const suffix = " (test-mode: no IP bans for 192.0.2.10/32 until 2030-01-01T00:00:00Z)"
	in := ProjectionInput{
		ReleasePhase:           "observe",
		Enforcement:            "observe",
		XDRMode:                "off",
		CoreMode:               "offline",
		KineticMode:            "off",
		KineticCoverageSummary: "everything offline",
		L7Mode:                 "off",
		L7CoverageReason:       "OFFLINE",
		EvidenceVerifyScope:    "empty",
		TestModeSuffix:         suffix,
	}
	got := DeriveProtectionStatus(in)
	wantGaps := []string{
		"kernel_not_enforcing",
		"xdr_disabled",
		"core_disconnected",
		"kinetic_not_block",
		"l7_not_block",
		"evidence_unhealthy",
		"release_not_enforce",
		"test_mode_no_ip_ban",
	}
	if !reflect.DeepEqual(got.Gaps, wantGaps) {
		t.Fatalf("gaps = %v, want %v", got.Gaps, wantGaps)
	}
	if got.Level != "observe" {
		t.Fatalf("level = %q, want observe", got.Level)
	}
	if want := strings.Join(wantGaps, ",") + suffix; got.Summary != want {
		t.Fatalf("summary = %q, want %q", got.Summary, want)
	}
	for _, domain := range got.Domains {
		if domain.Active {
			t.Fatalf("domain %q is active in an all-off projection: %+v", domain.Name, domain)
		}
	}
	if got.Domains[0].Detail != "" || got.Domains[1].Mode != "off" || got.Domains[2].Mode != "offline" {
		t.Fatalf("kernel/xdr/core domains lost their passed-through fields: %+v", got.Domains)
	}
	if got.Domains[3].Detail != "everything offline" || got.Domains[4].Detail != "OFFLINE" || got.Domains[5].Mode != "empty" {
		t.Fatalf("kinetic/l7/evidence domains lost their passed-through fields: %+v", got.Domains)
	}
}
