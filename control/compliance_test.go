// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP A/B/C tests: honest status transitions, § 32/Art. 23 deadline
// math, signed secret-free dossier export, incident-report RBAC and the
// ORG_REQUIRED boundary.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newComplianceTestServer(t *testing.T) (*APIServer, *State) {
	t.Helper()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Node.Name = "compliance-test"
	cfg.XDR.BaselineFile = ""
	cfg.XDR.IncidentLog = filepath.Join(dir, "incidents.log")
	cfg.Policy.StorageKeyFile = ""
	cfg.Release.EmergencyStopFile = filepath.Join(dir, "EMERGENCY_STOP")
	state := NewState("6.4.1", cfg)
	ledger := newTestLedger(t, dir, 4<<20)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatalf("attach evidence ledger: %v", err)
	}
	return &APIServer{cfg: cfg, state: state}, state
}

func findComplianceControl(t *testing.T, frameworkID, controlID string) complianceControlSpec {
	t.Helper()
	for _, framework := range complianceFrameworkCatalog() {
		if framework.ID != frameworkID {
			continue
		}
		for _, control := range framework.Controls {
			if control.ID == controlID {
				return control
			}
		}
	}
	t.Fatalf("control %s/%s not found", frameworkID, controlID)
	return complianceControlSpec{}
}

func TestComplianceStatusHasAllFrameworksAndControls(t *testing.T) {
	t.Parallel()
	server, _ := newComplianceTestServer(t)
	status := server.evaluateComplianceStatus("all")
	if status.Schema != complianceStatusSchema || status.ScopeBanner == "" {
		t.Fatalf("unexpected status envelope: %+v", status)
	}
	want := map[string]int{"nis2_bsig": 10, "iso27001": 17, "bsi_grundschutz": 4}
	if len(status.Frameworks) != len(want) {
		t.Fatalf("frameworks=%d want=%d", len(status.Frameworks), len(want))
	}
	for _, framework := range status.Frameworks {
		if framework.Controls == nil || len(framework.Controls) != want[framework.ID] {
			t.Fatalf("framework %s has %d controls, want %d", framework.ID, len(framework.Controls), want[framework.ID])
		}
		if len(framework.Controls) != framework.Technical+framework.OrgRequired {
			t.Fatalf("framework %s counts do not add up: %+v", framework.ID, framework)
		}
		for _, control := range framework.Controls {
			if !control.Status.valid() {
				t.Fatalf("invalid level %q", control.Status)
			}
			if len(control.Reason) > 400 || strings.ContainsAny(control.Reason, "\r\n") {
				t.Fatalf("unbounded reason for %s: %q", control.ID, control.Reason)
			}
			if len(control.Reason) == 0 {
				t.Fatalf("control %s has empty reason", control.ID)
			}
		}
	}
	if status.Totals.Verified+status.Totals.Degraded+status.Totals.Partial+status.Totals.OrgRequired+status.Totals.Unavailable != 31 {
		t.Fatalf("totals do not cover 31 controls: %+v", status.Totals)
	}
}

func TestComplianceFrameworkFilterAndUnknown(t *testing.T) {
	t.Parallel()
	server, _ := newComplianceTestServer(t)
	iso := server.evaluateComplianceStatus("iso27001")
	if len(iso.Frameworks) != 1 || iso.Frameworks[0].ID != "iso27001" {
		t.Fatalf("iso filter returned %+v", iso.Frameworks)
	}
	if _, ok := normalizeComplianceFramework("pci-dss"); ok {
		t.Fatal("unknown framework was accepted")
	}
	if alias, ok := normalizeComplianceFramework("nis2"); !ok || alias != "nis2_bsig" {
		t.Fatalf("nis2 alias=%q ok=%t", alias, ok)
	}
}

func TestComplianceRiskControlDegradesOnProtectionGapAndObserve(t *testing.T) {
	t.Parallel()
	control := findComplianceControl(t, "nis2_bsig", "BSIG-30-01")
	healthy := complianceFacts{Phase: "enforce", ReleaseReady: true, Enforcement: "enforce", ProtectionEffective: true, ProtectionLevel: "HARDENED"}
	if level, _ := control.evaluate(healthy); level != complianceVerified {
		t.Fatalf("healthy risk control level=%s want verified", level)
	}
	observe := healthy
	observe.Enforcement = "observe"
	if level, _ := control.evaluate(observe); level != compliancePartial {
		t.Fatalf("observe risk control level=%s want partial", level)
	}
	gap := healthy
	gap.ProtectionGaps = []string{"bpffs pin missing"}
	if level, _ := control.evaluate(gap); level != complianceDegraded {
		t.Fatalf("gap risk control level=%s want degraded", level)
	}
	unavailable := complianceFacts{}
	if level, _ := control.evaluate(unavailable); level != complianceUnavailable {
		t.Fatalf("empty facts level=%s want unavailable", level)
	}
}

func TestComplianceIncidentControlHonesty(t *testing.T) {
	t.Parallel()
	control := findComplianceControl(t, "nis2_bsig", "BSIG-30-02")
	disabled := complianceFacts{}
	if level, _ := control.evaluate(disabled); level != complianceUnavailable {
		t.Fatalf("disabled xdr level=%s want unavailable", level)
	}
	degraded := complianceFacts{XDREnabled: true, XDRDegraded: true, CasesHealthy: true}
	if level, _ := control.evaluate(degraded); level != complianceDegraded {
		t.Fatalf("degraded xdr level=%s want degraded", level)
	}
	healthy := complianceFacts{XDREnabled: true, XDRMode: "enforce", CasesHealthy: true, RansomSensor: true, CredentialGuard: true}
	if level, _ := control.evaluate(healthy); level != complianceVerified {
		t.Fatalf("healthy incident control level=%s want verified", level)
	}
}

func TestComplianceOrgRequiredAndMFAStayHonest(t *testing.T) {
	t.Parallel()
	cyberHygiene := findComplianceControl(t, "nis2_bsig", "BSIG-30-07")
	if level, reason := cyberHygiene.evaluate(complianceFacts{}); level != complianceOrgRequired || !strings.Contains(reason, "ORG_REQUIRED") {
		t.Fatalf("cyber hygiene must stay org_required, got %s %q", level, reason)
	}
	mfa := findComplianceControl(t, "nis2_bsig", "BSIG-30-10")
	if level, reason := mfa.evaluate(complianceFacts{RBACEnabled: true}); level != compliancePartial || !strings.Contains(reason, "WebAuthn") {
		t.Fatalf("MFA must stay partial with an explicit gap, got %s %q", level, reason)
	}
	legacy := findComplianceControl(t, "nis2_bsig", "BSIG-30-03")
	if level, _ := legacy.evaluate(complianceFacts{}); level != compliancePartial {
		t.Fatalf("continuity must not claim verified without evidence, got %s", level)
	}
}

func TestComplianceDeadlineWindows(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	firstSeen := now.Add(-25 * time.Hour)
	deadlines := complianceDeadlineSet(firstSeen, now)
	if len(deadlines) != 3 {
		t.Fatalf("deadlines=%d want 3", len(deadlines))
	}
	if !deadlines[0].Overdue || !strings.HasPrefix(deadlines[0].Remaining, "OVERDUE") {
		t.Fatalf("24h window should be overdue: %+v", deadlines[0])
	}
	if deadlines[1].Overdue || deadlines[2].Overdue {
		t.Fatalf("72h/30d must not be overdue: %+v", deadlines)
	}
	if !deadlines[1].DueAt.Equal(firstSeen.Add(72*time.Hour)) || !deadlines[2].DueAt.Equal(firstSeen.Add(30*24*time.Hour)) {
		t.Fatalf("deadline math wrong: %+v", deadlines)
	}
}

func TestComplianceIncidentReportContainsDeadlinesAndSignature(t *testing.T) {
	t.Parallel()
	server, state := newComplianceTestServer(t)
	firstSeen := time.Now().UTC().Add(-25 * time.Hour)
	state.AddIncident(XDRIncident{
		ID: "inc-report-1", Time: firstSeen, Severity: "critical", Score: 250,
		RuleIDs: []string{"XDR.SELF_TAMPER"}, Categories: []string{"integrity"},
		Summary: "component digest differs", Decision: "degrade", Action: "disable-response",
		Outcome: "active response disabled", EvidenceRoot: "abc123",
	})
	notice, err := server.buildComplianceIncidentNotice("inc-report-1", "", "")
	if err != nil {
		t.Fatalf("build notice: %v", err)
	}
	if notice.IncidentID != "inc-report-1" || notice.FirstSeen.IsZero() || notice.Title == "" {
		t.Fatalf("notice identity incomplete: %+v", notice)
	}
	if len(notice.Deadlines) != 3 || !notice.Deadlines[0].Overdue {
		t.Fatalf("notice deadlines wrong: %+v", notice.Deadlines)
	}
	if notice.Signature == "" || notice.PublicKeyFingerprint == "" {
		t.Fatalf("notice must be signed with the audit key: %+v", notice)
	}
	if notice.PayloadSHA256 == "" || !strings.Contains(notice.SignatureAlgorithm, "sha256") {
		t.Fatalf("notice lacks an explicit payload envelope: %+v", notice)
	}
	canonical, err := complianceIncidentNoticePayload(notice)
	if err != nil {
		t.Fatalf("canonical notice payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	if hex.EncodeToString(sum[:]) != notice.PayloadSHA256 {
		t.Fatalf("payload_sha256 does not cover the canonical notice payload")
	}
	if len(notice.Measures) == 0 || len(notice.HumanReview) == 0 {
		t.Fatalf("notice lacks measures/human review: %+v", notice)
	}
	if _, err := server.buildComplianceIncidentNotice("missing", "", ""); err != errComplianceIncidentUnknown {
		t.Fatalf("unknown incident error=%v", err)
	}
}

func TestComplianceDossierSignedAndSecretFree(t *testing.T) {
	t.Parallel()
	server, _ := newComplianceTestServer(t)
	envelope, err := server.buildComplianceDossier()
	if err != nil {
		t.Fatalf("build dossier: %v", err)
	}
	if envelope.Schema != complianceDossierSchema || envelope.Signature == "" || envelope.PublicKeyFingerprint == "" {
		t.Fatalf("dossier envelope incomplete: %+v", envelope)
	}
	sum := sha256.Sum256(envelope.Payload)
	if hex.EncodeToString(sum[:]) != envelope.PayloadSHA256 {
		t.Fatal("payload hash does not match the signed payload")
	}
	var dossier complianceDossier
	if err := json.Unmarshal(envelope.Payload, &dossier); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if dossier.Schema != complianceDossierSchema || len(dossier.Matrix) != 3 || len(dossier.Obligations) == 0 {
		t.Fatalf("dossier payload incomplete: %+v", dossier)
	}
	payload := string(envelope.Payload)
	for _, forbidden := range []string{"BEGIN PRIVATE KEY", "BEGIN OPENSSH", "Authorization", "Bearer ", "password"} {
		if strings.Contains(strings.ToLower(payload), strings.ToLower(forbidden)) {
			t.Fatalf("dossier leaked forbidden marker %q", forbidden)
		}
	}
}

func TestComplianceIncidentReportRBAC(t *testing.T) {
	t.Parallel()
	server, state := newComplianceTestServer(t)
	state.AddIncident(XDRIncident{ID: "inc-rbac", Time: time.Now().UTC(), Severity: "critical", Summary: "test"})
	body := `{"incident_id":"inc-rbac"}`
	observerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/incident-report", strings.NewReader(body))
	observerRequest.Header.Set("Content-Type", "application/json")
	observerResponse := httptest.NewRecorder()
	server.complianceIncidentReport(observerResponse, withRole(observerRequest, RoleObserver))
	if observerResponse.Code != http.StatusForbidden {
		t.Fatalf("observer status=%d want 403", observerResponse.Code)
	}
	operatorRequest := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/incident-report", strings.NewReader(body))
	operatorRequest.Header.Set("Content-Type", "application/json")
	operatorResponse := httptest.NewRecorder()
	server.complianceIncidentReport(operatorResponse, withRole(operatorRequest, RoleOperator))
	if operatorResponse.Code != http.StatusOK {
		t.Fatalf("operator status=%d body=%s", operatorResponse.Code, operatorResponse.Body.String())
	}
}

func TestComplianceHandlerRejectsMissingIDsAndUnknownFrameworks(t *testing.T) {
	t.Parallel()
	server, _ := newComplianceTestServer(t)
	badFramework := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/status?framework=pci", nil)
	badFrameworkResponse := httptest.NewRecorder()
	server.complianceStatus(badFrameworkResponse, badFramework)
	if badFrameworkResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown framework status=%d want 400", badFrameworkResponse.Code)
	}
	empty := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/incident-report", strings.NewReader(`{}`))
	empty.Header.Set("Content-Type", "application/json")
	emptyResponse := httptest.NewRecorder()
	server.complianceIncidentReport(emptyResponse, withRole(empty, RoleOperator))
	if emptyResponse.Code != http.StatusBadRequest {
		t.Fatalf("missing ids status=%d want 400", emptyResponse.Code)
	}
}
