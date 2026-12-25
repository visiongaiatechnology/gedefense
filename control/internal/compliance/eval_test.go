// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func catalogControl(t *testing.T, frameworkID, controlID string) ControlSpec {
	t.Helper()
	for _, spec := range FrameworkCatalog() {
		if spec.ID != frameworkID {
			continue
		}
		for _, control := range spec.Controls {
			if control.ID == controlID {
				return control
			}
		}
	}
	t.Fatalf("control %s/%s not found", frameworkID, controlID)
	return ControlSpec{}
}

// TestEvaluateFrameworkRiskControlStates covers verified, partial, degraded and
// unavailable outcomes of a real NIS2 risk-analysis control, including the gap
// and observe semantics.
func TestEvaluateFrameworkRiskControlStates(t *testing.T) {
	t.Parallel()
	control := catalogControl(t, "nis2_bsig", "BSIG-30-01")
	healthy := Facts{Phase: "enforce", ReleaseReady: true, Enforcement: "enforce", ProtectionEffective: true, ProtectionLevel: "HARDENED"}
	if level, _ := control.Evaluate(healthy); level != LevelVerified {
		t.Fatalf("healthy risk control level=%s want verified", level)
	}
	observe := healthy
	observe.Enforcement = "observe"
	if level, _ := control.Evaluate(observe); level != LevelPartial {
		t.Fatalf("observe risk control level=%s want partial", level)
	}
	gap := healthy
	gap.ProtectionGaps = []string{"bpffs pin missing"}
	if level, _ := control.Evaluate(gap); level != LevelDegraded {
		t.Fatalf("gap risk control level=%s want degraded", level)
	}
	if level, _ := control.Evaluate(Facts{}); level != LevelUnavailable {
		t.Fatalf("empty facts level=%s want unavailable", level)
	}
	if _, reason := control.Evaluate(gap); !strings.Contains(reason, "Schutzlücken") {
		t.Fatalf("gap reason must state the gap honestly: %q", reason)
	}
}

// TestEvaluateFrameworkIncidentControlStates covers the XDR incident-response
// control's unavailable/degraded/verified transitions.
func TestEvaluateFrameworkIncidentControlStates(t *testing.T) {
	t.Parallel()
	control := catalogControl(t, "nis2_bsig", "BSIG-30-02")
	if level, _ := control.Evaluate(Facts{}); level != LevelUnavailable {
		t.Fatalf("disabled xdr level=%s want unavailable", level)
	}
	degraded := Facts{XDREnabled: true, XDRDegraded: true, CasesHealthy: true}
	if level, _ := control.Evaluate(degraded); level != LevelDegraded {
		t.Fatalf("degraded xdr level=%s want degraded", level)
	}
	healthy := Facts{XDREnabled: true, XDRMode: "enforce", CasesHealthy: true, RansomSensor: true, CredentialGuard: true}
	if level, _ := control.Evaluate(healthy); level != LevelVerified {
		t.Fatalf("healthy incident control level=%s want verified", level)
	}
	partial := healthy
	partial.RansomSensor = false
	if level, _ := control.Evaluate(partial); level != LevelPartial {
		t.Fatalf("missing sensor level=%s want partial", level)
	}
}

// TestEvaluateFrameworkHonestyBoundaries keeps org-required duties and the MFA
// gap honest: no catalogue control may silently claim them as verified.
func TestEvaluateFrameworkHonestyBoundaries(t *testing.T) {
	t.Parallel()
	cyberHygiene := catalogControl(t, "nis2_bsig", "BSIG-30-07")
	if level, reason := cyberHygiene.Evaluate(Facts{}); level != LevelOrgRequired || !strings.Contains(reason, "ORG_REQUIRED") {
		t.Fatalf("cyber hygiene must stay org_required, got %s %q", level, reason)
	}
	mfa := catalogControl(t, "nis2_bsig", "BSIG-30-10")
	if level, reason := mfa.Evaluate(Facts{RBACEnabled: true}); level != LevelPartial || !strings.Contains(reason, "WebAuthn") {
		t.Fatalf("MFA must stay partial with an explicit gap, got %s %q", level, reason)
	}
	continuity := catalogControl(t, "nis2_bsig", "BSIG-30-03")
	if level, _ := continuity.Evaluate(Facts{}); level != LevelPartial {
		t.Fatalf("continuity must not claim verified without evidence, got %s", level)
	}
}

// TestEvaluateFrameworkAggregationAndScore verifies counting, status mapping,
// reason bounding and the technical-score formula on a synthetic framework
// containing every level plus an invalid and a nil evaluator.
func TestEvaluateFrameworkAggregationAndScore(t *testing.T) {
	t.Parallel()
	spec := FrameworkSpec{ID: "synthetic", Name: "Synthetic", Scope: "test scope", Controls: []ControlSpec{
		NewControlSpec("V", "R-V", "verified requirement", nil, func(Facts) (Level, string) { return LevelVerified, "ok" }),
		NewControlSpec("P", "R-P", "partial requirement", nil, func(Facts) (Level, string) { return LevelPartial, "partial" }),
		NewControlSpec("D", "R-D", "degraded requirement", nil, func(Facts) (Level, string) { return LevelDegraded, "degraded" }),
		NewControlSpec("O", "R-O", "org requirement", nil, func(Facts) (Level, string) { return LevelOrgRequired, "org" }),
		NewControlSpec("U", "R-U", "unavailable requirement", nil, func(Facts) (Level, string) { return LevelUnavailable, "unavailable" }),
		NewControlSpec("I", "R-I", "invalid requirement", nil, func(Facts) (Level, string) { return Level("not-a-level"), "invalid\nreason" }),
		NewControlSpec("N", "R-N", "nil requirement", nil, nil),
	}}
	result := EvaluateFramework(spec, Facts{})
	if result.ID != "synthetic" || result.Name != "Synthetic" || result.Scope != "test scope" {
		t.Fatalf("result identity lost: %+v", result)
	}
	if len(result.Controls) != 7 {
		t.Fatalf("controls=%d want=7", len(result.Controls))
	}
	if result.Verified != 1 || result.Degraded != 1 || result.Partial != 1 || result.OrgRequired != 1 || result.Unavailable != 3 {
		t.Fatalf("unexpected counts: %+v", result)
	}
	if result.Technical != 6 {
		t.Fatalf("technical_total=%d want=6 (org_required excluded)", result.Technical)
	}
	if result.ScorePercent != 25 {
		t.Fatalf("technical_score_percent=%d want=25 ((1*100+1*50)/6)", result.ScorePercent)
	}
	byID := make(map[string]Control, len(result.Controls))
	for _, control := range result.Controls {
		if !control.Status.Valid() {
			t.Fatalf("control %s has invalid status %q", control.ID, control.Status)
		}
		if control.Framework != "synthetic" {
			t.Fatalf("control %s framework=%q want synthetic", control.ID, control.Framework)
		}
		if len(control.Reason) > 400 || strings.ContainsAny(control.Reason, "\r\n") {
			t.Fatalf("control %s has unbounded reason %q", control.ID, control.Reason)
		}
		byID[control.ID] = control
	}
	if byID["I"].Status != LevelUnavailable || byID["I"].Reason != "invalid reason" {
		t.Fatalf("invalid evaluator must fail closed: %+v", byID["I"])
	}
	if byID["N"].Status != LevelUnavailable || !strings.Contains(byID["N"].Reason, "no evaluator") {
		t.Fatalf("nil evaluator must fail closed: %+v", byID["N"])
	}
	if byID["O"].Status != LevelOrgRequired {
		t.Fatalf("org_required control status=%q", byID["O"].Status)
	}
}

func TestEvaluateFrameworkOrgOnlyHasZeroTechnicalScore(t *testing.T) {
	t.Parallel()
	spec := FrameworkSpec{ID: "org", Name: "Org", Scope: "org", Controls: []ControlSpec{
		NewControlSpec("O1", "R1", "req", nil, func(Facts) (Level, string) { return LevelOrgRequired, "ORG_REQUIRED" }),
		NewControlSpec("O2", "R2", "req", nil, func(Facts) (Level, string) { return LevelOrgRequired, "ORG_REQUIRED" }),
	}}
	result := EvaluateFramework(spec, Facts{})
	if result.Technical != 0 || result.ScorePercent != 0 || result.OrgRequired != 2 {
		t.Fatalf("org-only framework must not be scored as technical: %+v", result)
	}
}

// TestEvaluateFrameworkIsPureAndDeterministic checks that evaluation neither
// mutates the caller's Facts nor depends on hidden state.
func TestEvaluateFrameworkIsPureAndDeterministic(t *testing.T) {
	t.Parallel()
	facts := Facts{
		Version: "6.4.5", Phase: "enforce", ReleaseReady: true, Enforcement: "enforce",
		ProtectionEffective: true, ProtectionLevel: "HARDENED",
		ProtectionGaps: []string{}, ReleaseBlockers: []string{"none"},
		XDREnabled: true, XDRMode: "enforce", XDRSensor: "active", CredentialGuard: true, RansomSensor: true,
		FIMEnabled: true, FIMHealth: "VERIFIED", EvidenceEnabled: true, EvidenceHealthy: true,
		EvidenceRecords: 9, EvidenceScope: "all", CasesHealthy: true,
		UpdaterCurrent: "slot-a", UpdaterPrevious: "slot-b", TitanExecActive: true, RBACEnabled: true,
		AuditKeyFingerprint: "fingerprint", AP0State: "active", AP0PinsOK: true,
	}
	snapshot := facts
	snapshot.ProtectionGaps = append([]string{}, facts.ProtectionGaps...)
	snapshot.ReleaseBlockers = append([]string{}, facts.ReleaseBlockers...)

	spec := NIS2BSIGFramework()
	first := EvaluateFramework(spec, facts)
	second := EvaluateFramework(spec, facts)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("evaluation is not deterministic:\nfirst=%+v\nsecond=%+v", first, second)
	}
	if !reflect.DeepEqual(facts, snapshot) {
		t.Fatalf("evaluation mutated caller Facts: %+v", facts)
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal first result: %v", err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatalf("marshal second result: %v", err)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("serialized results differ between pure evaluations")
	}
}

func TestTechnicalLevelTruthTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		condition bool
		partial   bool
		want      Level
	}{
		{true, false, LevelVerified},
		{true, true, LevelPartial},
		{false, true, LevelPartial},
		{false, false, LevelDegraded},
	}
	for _, tc := range cases {
		if got := TechnicalLevel(tc.condition, tc.partial); got != tc.want {
			t.Fatalf("TechnicalLevel(%t, %t)=%q want %q", tc.condition, tc.partial, got, tc.want)
		}
	}
}

func TestBoundedText(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		max   int
		want  string
	}{
		{"control chars", "a\x00b\nc\t d", 40, "a b c d"},
		{"del and whitespace", "  hello   world \x7f\r\n", 40, "hello world"},
		{"cap", strings.Repeat("x", 10), 4, "xxxx"},
		{"no cap", "keep me", 0, "keep me"},
		{"negative cap", "keep me", -1, "keep me"},
		{"empty", "", 10, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := BoundedText(tc.value, tc.max); got != tc.want {
				t.Fatalf("BoundedText(%q, %d)=%q want %q", tc.value, tc.max, got, tc.want)
			}
		})
	}
	if got := BoundedText(strings.Repeat("y", 800), 400); len(got) != 400 {
		t.Fatalf("bounded length=%d want=400", len(got))
	}
}
