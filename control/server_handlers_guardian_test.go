// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/guardian"
)

const guardianTestToken = "0123456789abcdef0123456789abcdef"

func newGuardianTestServer(t *testing.T) *APIServer {
	t.Helper()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Node.Name = "node-alpha/evil\r\n"
	cfg.Runtime.SettingsFile = filepath.Join(dir, "settings.json")
	state := NewState(cfg.Node.Name, cfg)
	return NewAPIServer(cfg, state, nil, nil, nil, nil, nil, nil, guardianTestToken)
}

func guardianHTTPReq(t *testing.T, server *APIServer, method, target, body, reqID, origin, sfs string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, "http://127.0.0.1"+target, reader)
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+guardianTestToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if reqID != "" {
		req.Header.Set("X-VGT-Request-ID", reqID)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if sfs != "" {
		req.Header.Set("Sec-Fetch-Site", sfs)
	}
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	return rec
}

func TestGuardianEndpointsRequireAuthAndRejectGetDownload(t *testing.T) {
	t.Parallel()
	server := newGuardianTestServer(t)

	for i, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/guardian/status"},
		{http.MethodPut, "/api/v1/guardian/config"},
		{http.MethodPost, "/api/v1/guardian/pair"},
		{http.MethodPost, "/api/v1/guardian/pair/download"},
		{http.MethodPost, "/api/v1/guardian/pair/cancel"},
		{http.MethodDelete, "/api/v1/guardian/clients/0123456789abcdef"},
	} {
		req := httptest.NewRequest(ep.method, "http://127.0.0.1"+ep.path, nil)
		req.Host = "127.0.0.1"
		req.RemoteAddr = "192.0.2." + string(rune('1'+i)) + "0:1234"
		rec := httptest.NewRecorder()
		server.http.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without token = %d, want 401", ep.method, ep.path, rec.Code)
		}
	}

	// GET download must never be routed (prevents pairing token leakage in URLs/logs).
	getRec := guardianHTTPReq(t, server, http.MethodGet, "/api/v1/guardian/pair/download", "", "", "", "")
	if getRec.Code != http.StatusMethodNotAllowed && getRec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/guardian/pair/download = %d, want 405 or 404", getRec.Code)
	}
}

func TestGuardianObserverCannotMutateOrDownloadPairing(t *testing.T) {
	t.Parallel()
	server := newGuardianTestServer(t)

	// Observer direct handler check: read-only handlers stay forbidden on every mutation/download.
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		req  *http.Request
	}{
		{"config", server.guardianUpdateConfig, httptest.NewRequest(http.MethodPut, "/api/v1/guardian/config", strings.NewReader(`{"enabled":false,"listen_addr":"127.0.0.1:9846"}`))},
		{"pair", server.guardianStartPairing, httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair", strings.NewReader(`{}`))},
		{"download", server.guardianDownloadPairing, httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair/download", strings.NewReader(`{}`))},
		{"cancel", server.guardianCancelPairing, httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair/cancel", strings.NewReader(`{}`))},
		{"revoke", server.guardianRevokeClient, func() *http.Request {
			r := httptest.NewRequest(http.MethodDelete, "/api/v1/guardian/clients/0123456789abcdef", nil)
			r.SetPathValue("id", "0123456789abcdef")
			return r
		}()},
	} {
		// Through mux/auth, RoleObserver is rejected before reaching these handlers;
		// verify requireRole works with the live server route wrapper directly.
		rec := httptest.NewRecorder()
		server.requireRole(RoleOperator, tc.fn)(rec, withRole(tc.req, RoleObserver))
		if rec.Code != http.StatusForbidden {
			t.Errorf("observer %s = %d, want 403", tc.name, rec.Code)
		}
	}
}

func TestGuardianCSRFReplayHeadersNoTokenLeakAndValidation(t *testing.T) {
	t.Parallel()
	server := newGuardianTestServer(t)

	// 1. Cross-site Origin and Sec-Fetch-Site must be blocked.
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair", `{}`, randomID()+randomID(), "https://evil.example", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin pair = %d, want 403", rec.Code)
	}
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair", `{}`, randomID()+randomID(), "", "cross-site"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site pair = %d, want 403", rec.Code)
	}

	// 2. Download without active pairing returns 409.
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/download", `{}`, randomID()+randomID(), "", "same-origin"); rec.Code != http.StatusConflict {
		t.Fatalf("download without active offer = %d, want 409", rec.Code)
	}

	// 3. SSRF / CRLF / URL-scheme endpoint and malformed bodies are rejected (400).
	for _, bad := range []string{
		`{"enabled":false,"listen_addr":"127.0.0.1:9846","advertised_endpoint":"http://169.254.169.254/latest/meta-data"}`,
		`{"enabled":false,"listen_addr":"127.0.0.1:9846","advertised_endpoint":"vpn.example.com:9846\r\nX-Injected: 1"}`,
		`{"enabled":false,"listen_addr":"127.0.0.1:9846","advertised_endpoint":"user:pass@vpn.example.com:9846"}`,
		`{"enabled":false,"listen_addr":"127.0.0.1:9846","unknown_field":true}`,
		`{"enabled":false,"listen_addr":"127.0.0.1:9846"} trailing`,
	} {
		rec := guardianHTTPReq(t, server, http.MethodPut, "/api/v1/guardian/config", bad, randomID()+randomID(), "", "same-origin")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad config %q = %d, want 400 (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}

	// 4. Start pairing, verify /status never leaks token/compact/QR.
	pairRec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair", `{}`, randomID()+randomID(), "", "same-origin")
	if pairRec.Code != http.StatusOK {
		t.Fatalf("start pairing = %d body=%s", pairRec.Code, pairRec.Body.String())
	}
	var offer guardian.PairOffer
	if err := json.Unmarshal(pairRec.Body.Bytes(), &offer); err != nil {
		t.Fatalf("decode offer: %v", err)
	}
	if offer.Document.PairToken == "" || len(offer.QR.Rows) == 0 {
		t.Fatalf("offer missing token or local QR matrix")
	}

	statusRec := guardianHTTPReq(t, server, http.MethodGet, "/api/v1/guardian/status", "", "", "", "")
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	statusBody := statusRec.Body.String()
	if strings.Contains(statusBody, offer.Document.PairToken) || strings.Contains(statusBody, offer.Compact) {
		t.Fatalf("GET /api/v1/guardian/status leaked pairing secret!")
	}

	// 5. Missing X-VGT-Request-ID rejected on download.
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/download", `{}`, "", "", "same-origin"); rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("download without X-VGT-Request-ID = %d, want 400 or 409", rec.Code)
	}

	// 6. Valid POST download succeeds with hardened headers & sanitized filename; replay rejected.
	dlID := randomID() + randomID()
	dlRec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/download", `{}`, dlID, "", "same-origin")
	if dlRec.Code != http.StatusOK {
		t.Fatalf("download = %d body=%s", dlRec.Code, dlRec.Body.String())
	}
	h := dlRec.Header()
	wantHeaders := map[string]string{
		"Cache-Control":                "no-store, no-cache, must-revalidate, private",
		"Pragma":                       "no-cache",
		"Expires":                      "0",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for k, want := range wantHeaders {
		if got := h.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	cd := h.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="guardian-pair-`) || !strings.HasSuffix(cd, `.vgtg.json"`) || strings.ContainsAny(cd, "\r\n/\\") {
		t.Fatalf("unsafe Content-Disposition: %q", cd)
	}
	var downloaded guardian.PairDocument
	if err := json.Unmarshal(dlRec.Body.Bytes(), &downloaded); err != nil {
		t.Fatalf("downloaded JSON invalid: %v", err)
	}
	if downloaded.PairToken != offer.Document.PairToken {
		t.Fatalf("downloaded token does not match active QR offer")
	}

	replayRec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/download", `{}`, dlID, "", "same-origin")
	if replayRec.Code != http.StatusConflict {
		t.Fatalf("replayed X-VGT-Request-ID download = %d, want 409", replayRec.Code)
	}

	// 7. Invalid client IDs rejected cleanly.
	for _, badID := range []string{"not-hex", "0123456789ABCDEF", "0123", "0123456789abcdef00"} {
		rec := guardianHTTPReq(t, server, http.MethodDelete, "/api/v1/guardian/clients/"+badID, "", randomID()+randomID(), "", "same-origin")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("DELETE bad id %q = %d, want 400", badID, rec.Code)
		}
	}

	// 8. Cancel wipes active slot so subsequent download returns 409.
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/cancel", `{}`, randomID()+randomID(), "", "same-origin"); rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := guardianHTTPReq(t, server, http.MethodPost, "/api/v1/guardian/pair/download", `{}`, randomID()+randomID(), "", "same-origin"); rec.Code != http.StatusConflict {
		t.Fatalf("download after cancel = %d, want 409", rec.Code)
	}
}
