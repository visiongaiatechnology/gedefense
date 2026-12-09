// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP D contract: the embedded dashboard must ship the compliance view,
// its module graph and all four API routes. This is a cheap static contract; the
// runtime behaviour is covered by compliance_test.go.

import (
	"os"
	"strings"
	"testing"
)

func TestComplianceUIContract(t *testing.T) {
	t.Parallel()
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(raw)
	}
	index := read("web/index.html")
	for _, marker := range []string{
		`data-view="compliance"`,
		`data-page="compliance"`,
		`id="complianceMatrixBody"`,
		`id="complianceIncidentList"`,
		`id="complianceExportBtn"`,
		`/assets/compliance.css`,
	} {
		if !strings.Contains(index, marker) {
			t.Fatalf("index.html lacks compliance marker %q", marker)
		}
	}
	module := read("web/compliance.js")
	for _, marker := range []string{
		"export function initComplianceModule",
		"export async function loadComplianceView",
		"getComplianceStatus",
		"getComplianceIncidents",
		"exportComplianceDossier",
		"buildIncidentNotice",
	} {
		if !strings.Contains(module, marker) {
			t.Fatalf("compliance.js lacks %q", marker)
		}
	}
	api := read("web/api.js")
	for _, route := range []string{
		"/api/v1/compliance/status",
		"/api/v1/compliance/incidents",
		"/api/v1/compliance/incident-report",
		"/api/v1/compliance/export",
	} {
		if !strings.Contains(api, route) {
			t.Fatalf("api.js lacks route %q", route)
		}
	}
	navigation := read("web/js/navigation.js")
	if !strings.Contains(navigation, "compliance: ['compliance.eyebrow', 'compliance.title']") ||
		!strings.Contains(navigation, "loadComplianceView") {
		t.Fatal("navigation.js does not wire the compliance view")
	}
	for _, language := range []string{"de", "en", "ru", "zh-CN"} {
		catalog := read("web/i18n/" + language + ".js")
		for _, key := range []string{
			`"nav.compliance"`, `"compliance.banner"`, `"compliance.export.button"`,
			`"compliance.level.org_required"`, `"compliance.incidents.generate"`,
		} {
			if !strings.Contains(catalog, key) {
				t.Fatalf("%s.js lacks compliance i18n key %s", language, key)
			}
		}
	}
}
