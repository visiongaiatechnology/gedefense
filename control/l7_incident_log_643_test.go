// STATUS: DIAMANT VGT SUPREME
package main

// Regression tests for the live 6.4.3 finding: a high-frequency WAF burst
// filled the incident log, which degraded XDR and (before this fix) disabled
// L7 blocking. The tests cover the fail-closed release decision, the bounded
// forensic fingerprint and rotation before the hard budget.

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestL7ReleaseGateKeepsWAFBlockingDuringDegraded(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status ReleaseStatus
		want   bool
	}{
		{"enforce ready", ReleaseStatus{Phase: ReleasePhaseEnforce, Ready: true}, true},
		{"enforce emergency", ReleaseStatus{Phase: ReleasePhaseEnforce, Ready: true, EmergencyStop: true}, false},
		{"degraded verified XDR cause", ReleaseStatus{
			Phase: ReleasePhaseDegraded, FailSafeVerified: true, KernelPolicyState: "verified-enforce",
			Blockers: []string{"XDR is degraded"},
		}, true},
		{"degraded verified incident-log cause", ReleaseStatus{
			Phase: ReleasePhaseDegraded, FailSafeVerified: true, KernelPolicyState: "verified-enforce",
			Blockers: []string{"XDR is degraded: incident log unavailable"},
		}, true},
		{"degraded L7 unavailable", ReleaseStatus{
			Phase: ReleasePhaseDegraded, FailSafeVerified: true, KernelPolicyState: "verified-enforce",
			Blockers: []string{"L7 inspection service is unavailable"},
		}, false},
		{"degraded inline unavailable", ReleaseStatus{
			Phase: ReleasePhaseDegraded, FailSafeVerified: true, KernelPolicyState: "verified-enforce",
			Blockers: []string{"L7 inline service is unavailable"},
		}, false},
		{"degraded kernel unverified", ReleaseStatus{
			Phase: ReleasePhaseDegraded, FailSafeVerified: false, KernelPolicyState: "verified-enforce",
		}, false},
		{"observe", ReleaseStatus{Phase: ReleasePhaseObserve, FailSafeVerified: true, KernelPolicyState: "verified-enforce"}, false},
	}
	for _, tc := range cases {
		if got := l7ReleaseGateAllowsBlock(tc.status); got != tc.want {
			t.Errorf("%s: l7ReleaseGateAllowsBlock = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestL7IncidentFingerprintCollapsesBurstButKeepsRuleIdentity(t *testing.T) {
	t.Parallel()
	base := l7NormalizedRequest{RequestID: "first", RemoteIP: "192.0.2.10", Host: "example.test"}
	response := L7InspectionResponse{Findings: []L7Finding{
		{RuleID: "L7.SQLI.SUBQUERY_PROBE"},
		{RuleID: "L7.XSS.EVENT_HANDLER"},
		{RuleID: "L7.SQLI.SUBQUERY_PROBE"},
	}}
	first := l7IncidentFingerprint(base, response)
	second := l7IncidentFingerprint(l7NormalizedRequest{RequestID: "second", RemoteIP: base.RemoteIP, Host: base.Host}, L7InspectionResponse{Findings: []L7Finding{
		{RuleID: "L7.SQLI.SUBQUERY_PROBE"},
		{RuleID: "L7.XSS.EVENT_HANDLER"},
	}})
	if first != second {
		t.Fatalf("same rule signature/remote/host produced different forensic keys: %q vs %q", first, second)
	}
	different := l7IncidentFingerprint(base, L7InspectionResponse{Findings: []L7Finding{{RuleID: "L7.SSI.DIRECTIVE"}}})
	if first == different {
		t.Fatal("different rule signature collapsed into the same forensic key")
	}
}

func TestIncidentLogHeadroomRotatesBeforeHardBudget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logger, err := NewIncidentLogger(filepath.Join(dir, "incidents.jsonl"), filepath.Join(dir, "xdr.key"), 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 200; index++ {
		if _, err := logger.Append(XDRIncident{
			ID: "incident-" + time.Unix(int64(index), 0).UTC().Format("150405"), Severity: "high",
			Summary: "fixture incident with enough fields to consume the bounded ledger budget",
			RuleIDs: []string{"L7.XSS.EVENT_HANDLER"}, Categories: []string{"xss"},
		}); err != nil {
			break
		}
		if size, budget := logger.StoredBytes(); budget > 0 && size*100 >= budget*evidenceRotationThresholdPercent {
			break
		}
	}
	size, budget := logger.StoredBytes()
	if size == 0 || size*100 < budget*evidenceRotationThresholdPercent {
		t.Fatalf("fixture did not reach the rotation threshold: size=%d budget=%d", size, budget)
	}
	engine := &XDREngine{logger: logger, state: NewState("test", defaultConfig()), cfg: defaultConfig()}
	engine.ensureIncidentLogHeadroom()
	if err := logger.Healthy(); err != nil {
		t.Fatalf("incident logger is not healthy after headroom rotation: %v", err)
	}
	after, _ := logger.StoredBytes()
	if after >= size {
		t.Fatalf("headroom rotation did not shrink the ledger: before=%d after=%d", size, after)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "xdr-recovery"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("rotation did not create a sealed archive: entries=%d err=%v", len(entries), err)
	}
}

func TestL7BurstCollapsesForensicRecords(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logger, err := NewIncidentLogger(filepath.Join(dir, "incidents.jsonl"), filepath.Join(dir, "xdr.key"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	state := NewState("test", defaultConfig())
	engine := &XDREngine{
		state: state, logger: logger, cfg: defaultConfig(),
		dedupe: map[string]time.Time{}, degradeCauses: map[string]string{},
	}
	response := L7InspectionResponse{
		Decision: "block", Enforced: true, Score: 95, Confidence: 90,
		Findings: []L7Finding{{RuleID: "L7.XSS.EVENT_HANDLER", Category: "xss", Severity: "high", Score: 95, Confidence: 90}},
	}
	for index := 0; index < 500; index++ {
		request := l7NormalizedRequest{
			RequestID: "burst-" + time.Unix(int64(index), 0).UTC().Format("150405"),
			Method:    "GET", Host: "example.test", Path: "/index.php", RemoteIP: "192.0.2.10",
		}
		engine.RecordL7Inspection(request, response)
	}
	incidents := state.Snapshot().Incidents
	if len(incidents) > 2 {
		t.Fatalf("a WAF burst wrote %d forensic incidents; the bounded fingerprint should collapse it", len(incidents))
	}
	if err := logger.Healthy(); err != nil {
		t.Fatalf("the burst left the incident logger unhealthy: %v", err)
	}
	if degraded, reason := engine.degradedState(); degraded {
		t.Fatalf("a same-signature WAF burst degraded XDR: %s", reason)
	}
}

func TestL7SSTILive643PayloadsAllPlaceholders(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	payloads := []string{
		`<#assign ex = "freemarker.template.utility.Execute"?new()>${ ex("id")}`,
		`aaaa\u0027%2b#{16*8787}%2b\u0027bbb`,
	}
	placeholders := []string{"URLParam", "HTMLForm", "HTMLMultipartForm", "URLPath"}
	encoders := []string{"URL", "Base64Flat"}
	for _, payload := range payloads {
		for _, placeholder := range placeholders {
			for _, encoder := range encoders {
				item := l7CorpusPayload{Payload: payload, Placeholder: placeholder, Encoder: encoder}
				response := l7CorpusInspect(t, engine, item)
				if response.Decision != "block" || !l7WAF643HasRule(response, "L7.SSTI.") {
					t.Errorf("live SSTI payload bypassed %s/%s: findings=%v", placeholder, encoder, response.Findings)
				}
			}
		}
	}
}

func TestL7Base64PathWithSlashStillReachesSSTIGadget(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	// Base64Flat URLPath payloads from the live 6.4.3 report contain "/" inside
	// the Base64 alphabet. Splitting at "/" must not hide the decoded gadget.
	for _, payload := range []string{
		`<#assign ex = "freemarker.template.utility.Execute"?new()>${ ex("id")}`,
		`aaaa\u0027%2b#{16*8787}%2b\u0027bbb`,
	} {
		encoded := base64.StdEncoding.EncodeToString([]byte(payload))
		response := l7WAF643Inspect(t, engine, "/"+encoded, "", nil)
		if response.Decision != "block" || !l7WAF643HasRule(response, "L7.SSTI.") {
			t.Errorf("Base64Flat path with embedded slash bypassed SSTI rule: encoded=%q findings=%v", encoded, response.Findings)
		}
	}
}

func TestL7Base64FormWithPlusStillReachesSSTIGadget(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	payload := `<#assign ex = "freemarker.template.utility.Execute"?new()>${ ex("id")}`
	encoded := base64.StdEncoding.EncodeToString([]byte(payload))
	response := l7WAF643Inspect(t, engine, "/index.php", "application/x-www-form-urlencoded", []byte("q="+encoded))
	if response.Decision != "block" || !l7WAF643HasRule(response, "L7.SSTI.") {
		t.Fatalf("Base64Flat form value bypassed SSTI: encoded=%q findings=%v", encoded, response.Findings)
	}
}
