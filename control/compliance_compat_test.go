// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Welle 3A compatibility contract: the root compatibility DTOs and wrappers
// must serialise and evaluate byte-identically to internal/compliance. The
// frozen Wave-0 compliance tests remain untouched; this file guards the
// adapter seam between the root and the extracted Layer-3 package.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/compliance"
)

// TestComplianceCompatStatusJSONMatchesInternal compares the root status
// response JSON byte-for-byte with the internal StatusResponse built from the
// same facts. This pins tags, field order and nested DTO shape after the move.
func TestComplianceCompatStatusJSONMatchesInternal(t *testing.T) {
	t.Parallel()
	server := &APIServer{}
	rootStatus := server.evaluateComplianceStatus("all")
	if rootStatus.Schema != compliance.StatusSchema || rootStatus.ScopeBanner != compliance.ScopeBanner {
		t.Fatalf("root status envelope drifted: %+v", rootStatus)
	}
	if len(rootStatus.Frameworks) != 3 {
		t.Fatalf("root status frameworks=%d want=3", len(rootStatus.Frameworks))
	}

	internalFrameworks := make([]compliance.FrameworkResult, 0, len(rootStatus.Frameworks))
	for _, spec := range compliance.FrameworkCatalog() {
		internalFrameworks = append(internalFrameworks, compliance.EvaluateFramework(spec, compliance.Facts{}))
	}
	if converted := complianceResultsToInternal(rootStatus.Frameworks); !reflect.DeepEqual(converted, internalFrameworks) {
		t.Fatalf("root status matrix differs from internal evaluation:\nroot=%+v\ninternal=%+v", converted, internalFrameworks)
	}
	if rawRoot, rawInternal := mustComplianceJSON(t, rootStatus.Frameworks), mustComplianceJSON(t, internalFrameworks); rawRoot != rawInternal {
		t.Fatalf("matrix JSON drift:\nroot=%s\ninternal=%s", rawRoot, rawInternal)
	}

	internalStatus := compliance.StatusResponse{
		Schema:      compliance.StatusSchema,
		GeneratedAt: rootStatus.GeneratedAt,
		Version:     rootStatus.Version,
		ScopeBanner: compliance.ScopeBanner,
		Frameworks:  internalFrameworks,
	}
	for _, result := range internalFrameworks {
		internalStatus.Totals.Verified += result.Verified
		internalStatus.Totals.Degraded += result.Degraded
		internalStatus.Totals.Partial += result.Partial
		internalStatus.Totals.OrgRequired += result.OrgRequired
		internalStatus.Totals.Unavailable += result.Unavailable
	}
	if rootStatus.Totals != internalStatus.Totals {
		t.Fatalf("root totals=%+v internal totals=%+v", rootStatus.Totals, internalStatus.Totals)
	}
	rootJSON, internalJSON := mustComplianceJSON(t, rootStatus), mustComplianceJSON(t, internalStatus)
	if rootJSON != internalJSON {
		t.Fatalf("status response JSON drift:\nroot=%s\ninternal=%s", rootJSON, internalJSON)
	}
}

// TestComplianceCompatCatalogAndWrappersDelegate ensures every historical
// package-main catalogue/builder/helper name delegates to the internal package
// instead of carrying its own logic.
func TestComplianceCompatCatalogAndWrappersDelegate(t *testing.T) {
	t.Parallel()
	rootCatalog := complianceFrameworkCatalog()
	internalCatalog := compliance.FrameworkCatalog()
	if len(rootCatalog) != len(internalCatalog) {
		t.Fatalf("root catalog=%d internal=%d", len(rootCatalog), len(internalCatalog))
	}
	for index, rootSpec := range rootCatalog {
		internalSpec := internalCatalog[index]
		if rootSpec.ID != internalSpec.ID || rootSpec.Name != internalSpec.Name || rootSpec.Scope != internalSpec.Scope {
			t.Fatalf("framework %d metadata drift: root=%+v internal=%+v", index, rootSpec, internalSpec)
		}
		if len(rootSpec.Controls) != len(internalSpec.Controls) {
			t.Fatalf("framework %s controls=%d internal=%d", rootSpec.ID, len(rootSpec.Controls), len(internalSpec.Controls))
		}
		for controlIndex, rootControl := range rootSpec.Controls {
			internalControl := internalSpec.Controls[controlIndex]
			if rootControl.ID != internalControl.ID || rootControl.Reference != internalControl.Reference ||
				rootControl.Requirement != internalControl.Requirement || !reflect.DeepEqual(rootControl.Refs, internalControl.Refs) {
				t.Fatalf("control %s/%s metadata drift", rootSpec.ID, rootControl.ID)
			}
			rootLevel, rootReason := rootControl.evaluate(complianceFacts{})
			internalLevel, internalReason := internalControl.Evaluate(compliance.Facts{})
			if rootLevel != ComplianceLevel(internalLevel) || rootReason != internalReason {
				t.Fatalf("control %s/%s evaluation drift: root=(%s,%q) internal=(%s,%q)", rootSpec.ID, rootControl.ID, rootLevel, rootReason, internalLevel, internalReason)
			}
		}
	}

	builders := []struct {
		id    string
		root  func() complianceFrameworkSpec
		inner func() compliance.FrameworkSpec
	}{
		{"iso27001", iso27001Framework, compliance.ISO27001Framework},
		{"nis2_bsig", nis2BSIGFramework, compliance.NIS2BSIGFramework},
		{"bsi_grundschutz", bsiGrundschutzFramework, compliance.BSIGrundschutzFramework},
	}
	for _, builder := range builders {
		rootSpec, innerSpec := builder.root(), builder.inner()
		if rootSpec.ID != builder.id || innerSpec.ID != builder.id || len(rootSpec.Controls) != len(innerSpec.Controls) {
			t.Fatalf("builder %s drift: root=%s internal=%s", builder.id, rootSpec.ID, innerSpec.ID)
		}
	}

	// A full evaluateComplianceFramework round trip over a real framework and
	// non-trivial facts must equal the internal evaluation exactly.
	facts := complianceFacts{
		Version: "6.4.5", Phase: "enforce", ReleaseReady: true, Enforcement: "enforce",
		ProtectionEffective: true, ProtectionLevel: "HARDENED",
		XDREnabled: true, XDRMode: "enforce", XDRSensor: "active", CredentialGuard: true,
		RansomSensor: true, FIMEnabled: true, FIMHealth: "VERIFIED", EvidenceEnabled: true,
		EvidenceHealthy: true, EvidenceRecords: 7, EvidenceScope: "all", CasesHealthy: true,
		UpdaterCurrent: "slot-a", UpdaterPrevious: "slot-b", UpdateWindowRecent: true,
		TitanExecActive: true, RBACEnabled: true, AuditKeyFingerprint: "fp",
		PackageAvailable: true, SBOMSHA256: "sbom", ReleaseManifest: true, AP0PinsOK: true,
	}
	rootResult := evaluateComplianceFramework(iso27001Framework(), facts)
	internalResult := complianceResultFromInternal(compliance.EvaluateFramework(compliance.ISO27001Framework(), facts))
	if !reflect.DeepEqual(rootResult, internalResult) {
		t.Fatalf("evaluateComplianceFramework wrapper drift:\nroot=%+v\ninternal=%+v", rootResult, internalResult)
	}

	if ref := complianceView("Evidence", "forensics"); ref != compliance.View("Evidence", "forensics") {
		t.Fatalf("complianceView wrapper drift: %+v", ref)
	}
	for _, tc := range []struct{ condition, partial bool }{{true, false}, {true, true}, {false, true}, {false, false}} {
		rootLevel := complianceTechnicalLevel(tc.condition, tc.partial)
		internalLevel := compliance.TechnicalLevel(tc.condition, tc.partial)
		if rootLevel != ComplianceLevel(internalLevel) || rootLevel.valid() != internalLevel.Valid() {
			t.Fatalf("complianceTechnicalLevel(%t,%t) drift: root=%s internal=%s", tc.condition, tc.partial, rootLevel, internalLevel)
		}
	}
	for _, value := range []string{" a\n b ", strings.Repeat("z", 500)} {
		if got, want := boundedComplianceText(value, 64), compliance.BoundedText(value, 64); got != want {
			t.Fatalf("boundedComplianceText drift: root=%q internal=%q", got, want)
		}
	}
	for _, tc := range []struct {
		root  ComplianceLevel
		inner compliance.Level
	}{
		{complianceVerified, compliance.LevelVerified},
		{complianceDegraded, compliance.LevelDegraded},
		{compliancePartial, compliance.LevelPartial},
		{complianceOrgRequired, compliance.LevelOrgRequired},
		{complianceUnavailable, compliance.LevelUnavailable},
	} {
		if ComplianceLevel(tc.inner) != tc.root || tc.root.valid() != tc.inner.Valid() {
			t.Fatalf("level alias drift: root=%s internal=%s", tc.root, tc.inner)
		}
	}
	for _, tc := range []struct {
		name  string
		root  any
		inner any
	}{
		{"status schema", complianceStatusSchema, compliance.StatusSchema},
		{"dossier schema", complianceDossierSchema, compliance.DossierSchema},
		{"incident report schema", complianceIncidentReportSchema, compliance.IncidentReportSchema},
		{"scope banner", complianceScopeBanner, compliance.ScopeBanner},
		{"max export bytes", complianceMaxExportBytes, compliance.MaxExportBytes},
		{"max response bytes", complianceMaxResponseBytes, compliance.MaxResponseBytes},
	} {
		if !reflect.DeepEqual(tc.root, tc.inner) {
			t.Fatalf("%s constant drift: root=%v internal=%v", tc.name, tc.root, tc.inner)
		}
	}
}

func mustComplianceJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal(%T): %v", value, err)
	}
	return string(raw)
}
