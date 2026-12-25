// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

func TestAPIErrorDisclosureAllowlist(t *testing.T) {
	rec := httptest.NewRecorder()
	APIError(rec, http.StatusBadRequest, "secret internal detail", errors.New("db down"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret internal detail") || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("leaked internal text: %s", rec.Body.String())
	}

	rec2 := httptest.NewRecorder()
	APIError(rec2, http.StatusBadRequest, "invalid request", errors.New("parse boom"))
	if !strings.Contains(rec2.Body.String(), `"invalid request"`) {
		t.Fatalf("expected approved operator message, got %s", rec2.Body.String())
	}
}

func TestDecodeStrictJSONRejectsUnknownAndTrailing(t *testing.T) {
	var dst struct {
		OK bool `json:"ok"`
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"ok":true,"extra":1}`))
	req.Header.Set("Content-Type", "application/json")
	if err := DecodeStrictJSON(httptest.NewRecorder(), req, 1024, &dst); err == nil {
		t.Fatal("expected unknown field error")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"ok":true}{"ok":false}`))
	req2.Header.Set("Content-Type", "application/json")
	if err := DecodeStrictJSON(httptest.NewRecorder(), req2, 1024, &dst); err == nil {
		t.Fatal("expected trailing JSON error")
	}

	req3 := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"ok":true}`))
	req3.Header.Set("Content-Type", "text/plain")
	if err := DecodeStrictJSON(httptest.NewRecorder(), req3, 1024, &dst); err == nil {
		t.Fatal("expected content-type error")
	}
}

func TestStepUpProofAndGatewayClaimLifecycle(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	now := time.Unix(1_700_000_000, 0).UTC()
	_, token, err := IssueCriticalStepUpProof(key, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	cache := NewNonceReplayCache(16)
	if _, err := VerifyCriticalStepUpProof(token, key, now.Add(time.Second), cache); err != nil {
		t.Fatalf("verify valid: %v", err)
	}
	if _, err := VerifyCriticalStepUpProof(token, key, now.Add(2*time.Second), cache); err == nil {
		t.Fatal("expected replay rejection")
	}
	if _, err := VerifyCriticalStepUpProof(token, []byte(strings.Repeat("x", 32)), now.Add(time.Second), NewNonceReplayCache(16)); err == nil {
		t.Fatal("expected wrong-key rejection")
	}

	nonce := "0123456789abcdef0123456789abcdef"
	mac := GatewayClaimMAC(key, CriticalStepUpPurpose, "password", now.Unix(), nonce)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set(GatewayRoleHeader, CriticalStepUpPurpose)
	req.Header.Set(GatewayStepUpHeader, "password:"+nonce)
	req.Header.Set(GatewayClaimTsHeader, FormatUnix(now.Unix()))
	req.Header.Set(GatewayClaimMACHeader, hex.EncodeToString(mac))
	claimCache := NewNonceReplayCache(16)
	if _, fail := VerifyGatewayCriticalClaim(req, key, now, claimCache); fail.Reason() != "" {
		t.Fatalf("valid claim rejected: %v", fail)
	}
	if _, fail := VerifyGatewayCriticalClaim(req, key, now, claimCache); fail.Reason() == "" {
		t.Fatal("expected replayed claim rejection")
	}
}

func TestUndoTokensAndConfirmation(t *testing.T) {
	var mu sync.Mutex
	entries := make(map[string]UndoEntry)
	tok, err := NewUndoToken(&mu, &entries, UndoEntry{Kind: "block", Block: contracts.PolicyBlock{Target: "198.51.100.10/32"}})
	if err != nil {
		t.Fatalf("NewUndoToken: %v", err)
	}
	if _, ok := TakeUndoToken(&mu, entries, tok, "allowlist"); ok {
		t.Fatal("expected kind mismatch to fail and consume token")
	}
	tok2, _ := NewUndoToken(&mu, &entries, UndoEntry{Kind: "block", Block: contracts.PolicyBlock{Target: "198.51.100.11/32"}})
	got, ok := TakeUndoToken(&mu, entries, tok2, "block")
	if !ok || got.Block.Target != "198.51.100.11/32" {
		t.Fatalf("unexpected undo entry: ok=%v entry=%+v", ok, got)
	}
	if _, ok := TakeUndoToken(&mu, entries, tok2, "block"); ok {
		t.Fatal("expected single-use undo token")
	}

	body := `{"confirmation":"REMOVE BLOCK 198.51.100.11/32","reason":"verified false positive"}`
	req := httptest.NewRequest(http.MethodDelete, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	reason, ok := RequireProtectionRemovalConfirmation(httptest.NewRecorder(), req, "REMOVE BLOCK 198.51.100.11/32")
	if !ok || reason != "verified false positive" {
		t.Fatalf("expected valid confirmation, ok=%v reason=%q", ok, reason)
	}
}

func TestComplianceHelpersAndDeduper(t *testing.T) {
	if fw, ok := NormalizeComplianceFramework("NIS2"); !ok || fw != "nis2_bsig" {
		t.Fatalf("fw=%q ok=%v", fw, ok)
	}
	if _, ok := NormalizeComplianceFramework("pci"); ok {
		t.Fatal("expected unsupported framework rejection")
	}
	if !ComplianceIncidentIsReportable(state.XDRIncident{Severity: "high", RuleIDs: []string{"XDR.RANSOM.ENCRYPT"}}) {
		t.Fatal("expected ransom rule reportable")
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	if got := len(ComplianceDeadlineSet(now, now)); got != 3 {
		t.Fatalf("deadlines=%d want 3", got)
	}
	d := NewComplianceEvidenceDeduper(time.Minute)
	if !d.Allow("compliance.exported", ComplianceExportDedupeTarget, now) {
		t.Fatal("first export should be allowed")
	}
	if d.Allow("compliance.exported", ComplianceExportDedupeTarget, now.Add(10*time.Second)) {
		t.Fatal("second export inside window should be suppressed")
	}
	if !d.Allow("compliance.exported", ComplianceExportDedupeTarget, now.Add(61*time.Second)) {
		t.Fatal("export after window should be allowed")
	}
}

type stubTestModeHost struct {
	updated *testmode.Settings
}

func (s *stubTestModeHost) HasSettings() bool         { return true }
func (s *stubTestModeHost) HasState() bool            { return true }
func (s *stubTestModeHost) ReconcileExpiry(time.Time) {}
func (s *stubTestModeHost) Status(time.Time) testmode.StatusView {
	return testmode.StatusView{Active: s.updated != nil, AllowedCIDRs: []string{}}
}
func (s *stubTestModeHost) Update(tm *testmode.Settings) error {
	s.updated = tm
	return nil
}

func TestHandleTestModeValidation(t *testing.T) {
	host := &stubTestModeHost{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/test-mode", strings.NewReader(`{"enabled":true,"ttl_seconds":-5,"allowed_cidrs":["192.0.2.1/32"]}`))
	req.Header.Set("Content-Type", "application/json")
	HandleTestModeEnable(host, rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative ttl status=%d want 400", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/test-mode", strings.NewReader(`{"enabled":true,"ttl_seconds":60,"allowed_cidrs":["192.0.2.1/32"],"suppress_kinetic_bans":true,"reason":"lab test"}`))
	req2.Header.Set("Content-Type", "application/json")
	HandleTestModeEnable(host, rec2, req2)
	if rec2.Code != http.StatusOK || host.updated == nil {
		t.Fatalf("valid enable failed: status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var out testmode.StatusView
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil || !out.Active {
		t.Fatalf("unexpected response: %s (%v)", rec2.Body.String(), err)
	}

	rec3 := httptest.NewRecorder()
	HandleTestModeDisable(host, rec3, httptest.NewRequest(http.MethodDelete, "/api/v1/test-mode", nil))
	if rec3.Code != http.StatusOK || host.updated != nil {
		t.Fatalf("disable failed: status=%d updated=%v", rec3.Code, host.updated)
	}
}
