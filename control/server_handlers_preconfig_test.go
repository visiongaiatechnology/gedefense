// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreconfigApplyRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Node.Name = "preconfig-test-node"
	cfg.Runtime.SettingsFile = filepath.Join(dir, "settings.json")
	state := NewState(cfg.Node.Name, cfg)
	server := NewAPIServer(cfg, state, nil, nil, nil, nil, nil, nil, guardianTestToken)

	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown field",
			body: `{"profile_id":"server_sovereign","os_hint":"ubuntu_lts","mode":"staged_observe","unknown_field":true}`,
			want: "invalid request body",
		},
		{
			name: "trailing garbage",
			body: `{"profile_id":"server_sovereign","os_hint":"ubuntu_lts","mode":"staged_observe"} trailing`,
			want: "unexpected trailing data",
		},
		{
			name: "second json object",
			body: `{"profile_id":"server_sovereign","os_hint":"ubuntu_lts","mode":"staged_observe"}{}`,
			want: "unexpected trailing data",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/preconfig/apply", strings.NewReader(tc.body))
			req.Host = "127.0.0.1"
			req.Header.Set("Authorization", "Bearer "+guardianTestToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-VGT-Request-ID", randomID()+randomID())
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			rec := httptest.NewRecorder()
			server.http.Handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: got HTTP %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("%s: body %q missing %q", tc.name, rec.Body.String(), tc.want)
			}
		})
	}

	// Valid payload matching the frontend's exact 6 keys (incl. lang) must succeed.
	validBody := `{"profile_id":"server_sovereign","os_hint":"server_generic","mode":"staged_observe","confirm_minutes":3,"stage_minutes":5,"lang":"de"}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/preconfig/apply", strings.NewReader(validBody))
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+guardianTestToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", randomID()+randomID())
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid payload: got HTTP %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
}
