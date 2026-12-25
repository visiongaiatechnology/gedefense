// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

import (
	"reflect"
	"strings"
	"testing"
)

// TestFrameworkCatalogStructureAndDeterministicIDs guards the static normative
// catalogues: expected frameworks in stable order, expected control counts and
// exact control IDs, non-empty requirement/reference/evidence-view metadata and
// a deterministic second call.
func TestFrameworkCatalogStructureAndDeterministicIDs(t *testing.T) {
	t.Parallel()

	want := []struct {
		id       string
		controls []string
	}{
		{
			id: "nis2_bsig",
			controls: []string{
				"BSIG-30-01", "BSIG-30-02", "BSIG-30-03", "BSIG-30-04", "BSIG-30-05",
				"BSIG-30-06", "BSIG-30-07", "BSIG-30-08", "BSIG-30-09", "BSIG-30-10",
			},
		},
		{
			id: "iso27001",
			controls: []string{
				"A.5.24", "A.5.25", "A.5.26", "A.5.27", "A.5.28", "A.5.31",
				"A.8.5", "A.8.7", "A.8.8", "A.8.9", "A.8.15", "A.8.16",
				"A.8.20", "A.8.21", "A.8.22", "A.8.24", "A.8.32",
			},
		},
		{
			id:       "bsi_grundschutz",
			controls: []string{"SYS.1.1", "SYS.1.3", "OPS.1.1.5", "DER.2.1"},
		},
	}

	catalog := FrameworkCatalog()
	if len(catalog) != len(want) {
		t.Fatalf("frameworks=%d want=%d", len(catalog), len(want))
	}
	total := 0
	for index, spec := range catalog {
		expected := want[index]
		if spec.ID != expected.id {
			t.Fatalf("framework[%d].ID=%q want %q", index, spec.ID, expected.id)
		}
		if spec.Name == "" || spec.Scope == "" {
			t.Fatalf("framework %s lacks name/scope", spec.ID)
		}
		if len(spec.Controls) != len(expected.controls) {
			t.Fatalf("framework %s controls=%d want=%d", spec.ID, len(spec.Controls), len(expected.controls))
		}
		total += len(spec.Controls)
		for controlIndex, control := range spec.Controls {
			if control.ID != expected.controls[controlIndex] {
				t.Fatalf("framework %s control[%d]=%q want %q", spec.ID, controlIndex, control.ID, expected.controls[controlIndex])
			}
			if control.Reference == "" || control.Requirement == "" {
				t.Fatalf("control %s/%s lacks reference/requirement", spec.ID, control.ID)
			}
			if len(control.Refs) == 0 {
				t.Fatalf("control %s/%s has no dashboard evidence view", spec.ID, control.ID)
			}
			for _, ref := range control.Refs {
				if ref.Label == "" || ref.View == "" {
					t.Fatalf("control %s/%s has incomplete evidence ref %+v", spec.ID, control.ID, ref)
				}
			}
			if control.evaluate == nil {
				t.Fatalf("control %s/%s has no evaluator", spec.ID, control.ID)
			}
		}
	}
	if total != 31 {
		t.Fatalf("total controls=%d want=31", total)
	}

	// The catalogues are static: a second call yields identical IDs, metadata and
	// evidence views in the same order (function values are not comparable).
	again := FrameworkCatalog()
	firstIDs := catalogControlIDs(catalog)
	secondIDs := catalogControlIDs(again)
	if !reflect.DeepEqual(firstIDs, secondIDs) {
		t.Fatalf("catalogue IDs are not deterministic: %v != %v", firstIDs, secondIDs)
	}
	for index := range catalog {
		if catalog[index].Name != again[index].Name || catalog[index].Scope != again[index].Scope {
			t.Fatalf("framework %s metadata is not deterministic", catalog[index].ID)
		}
		for controlIndex := range catalog[index].Controls {
			first, second := catalog[index].Controls[controlIndex], again[index].Controls[controlIndex]
			if first.Reference != second.Reference || first.Requirement != second.Requirement || !reflect.DeepEqual(first.Refs, second.Refs) {
				t.Fatalf("control %s/%s metadata is not deterministic", catalog[index].ID, first.ID)
			}
		}
	}
}

func catalogControlIDs(catalog []FrameworkSpec) []string {
	ids := make([]string, 0, 31)
	for _, spec := range catalog {
		for _, control := range spec.Controls {
			ids = append(ids, spec.ID+"/"+control.ID)
		}
	}
	return ids
}

// TestFrameworkBuildersMatchCatalog ensures the exported single-framework
// builders are the same static definitions the catalogue returns.
func TestFrameworkBuildersMatchCatalog(t *testing.T) {
	t.Parallel()

	catalog := FrameworkCatalog()
	builders := []struct {
		id      string
		build   func() FrameworkSpec
		control int
	}{
		{"nis2_bsig", NIS2BSIGFramework, 10},
		{"iso27001", ISO27001Framework, 17},
		{"bsi_grundschutz", BSIGrundschutzFramework, 4},
	}
	for index, entry := range builders {
		built := entry.build()
		if built.ID != entry.id || len(built.Controls) != entry.control {
			t.Fatalf("builder %s -> id=%q controls=%d", entry.id, built.ID, len(built.Controls))
		}
		if !reflect.DeepEqual(catalogControlIDs([]FrameworkSpec{built}), catalogControlIDs([]FrameworkSpec{catalog[index]})) {
			t.Fatalf("builder %s differs from catalogue entry", entry.id)
		}
	}
	if ref := View("Evidence", "forensics"); ref.Label != "Evidence" || ref.View != "forensics" {
		t.Fatalf("View helper drifted: %+v", ref)
	}
}

// TestEveryControlEvaluatesToValidBoundedLevel runs the whole catalogue against
// an empty and a fully healthy fact set. No control may emit an invalid level,
// an empty/oversized reason or a multi-line reason.
func TestEveryControlEvaluatesToValidBoundedLevel(t *testing.T) {
	t.Parallel()

	empty := Facts{}
	healthy := Facts{
		Version: "6.4.5", Phase: "enforce", ReleaseReady: true, Enforcement: "enforce",
		ProtectionEffective: true, ProtectionLevel: "HARDENED",
		XDREnabled: true, XDRMode: "enforce", XDRSensor: "active", CredentialGuard: true, RansomSensor: true,
		FIMEnabled: true, FIMHealth: "VERIFIED", EvidenceEnabled: true, EvidenceHealthy: true,
		EvidenceRecords: 42, EvidenceScope: "all", CasesHealthy: true, CasesOpen: 1,
		BootStatus: "verified", AP0State: "active", AP0BPFFSOK: true, AP0PinsOK: true, AP0CanaryOK: true,
		PackageAvailable: true, PackageSupported: true, SBOMSHA256: "abc", ProvenanceSHA256: "def",
		ReleaseManifest: true, UpdaterCurrent: "a", UpdaterPrevious: "b", UpdateWindowRecent: true,
		TitanExecActive: true, RBACEnabled: true, AuditKeyFingerprint: "fp",
	}
	for _, facts := range []Facts{empty, healthy} {
		for _, spec := range FrameworkCatalog() {
			result := EvaluateFramework(spec, facts)
			if len(result.Controls) != len(spec.Controls) {
				t.Fatalf("framework %s controls=%d want=%d", spec.ID, len(result.Controls), len(spec.Controls))
			}
			for _, control := range result.Controls {
				if !control.Status.Valid() {
					t.Fatalf("control %s/%s emitted invalid level %q", spec.ID, control.ID, control.Status)
				}
				if control.Reason == "" {
					t.Fatalf("control %s/%s emitted an empty reason", spec.ID, control.ID)
				}
				if len(control.Reason) > 400 || strings.ContainsAny(control.Reason, "\r\n") {
					t.Fatalf("control %s/%s emitted an unbounded reason %q", spec.ID, control.ID, control.Reason)
				}
				if control.Framework != spec.ID || control.ID == "" || control.Requirement == "" {
					t.Fatalf("control %s/%s lost its mapping metadata: %+v", spec.ID, control.ID, control)
				}
			}
		}
	}
}
