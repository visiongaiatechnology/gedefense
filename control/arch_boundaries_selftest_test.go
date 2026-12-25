// Synthetic self-tests for the architecture boundary policy (pure logic, no
// filesystem): allowed edges, forbidden upward edges, forbidden Layer-3
// cross-imports, unknown packages, composition-root/tool-root rules, import cycles
// and package-kind checks. Every test builds a small graph and calls archEvaluate.
package main

import (
	"strings"
	"testing"
)

// archTestModule is the synthetic module path used by the self-tests.
const archTestModule = "example.com/gedefense/control"

// archTestPkg builds a synthetic package. Imports are module-relative; "." is
// shorthand for the module root import path.
func archTestPkg(path, name string, imports ...string) archPackage {
	full := make([]string, 0, len(imports))
	for _, imp := range imports {
		if imp == "." {
			full = append(full, archTestModule)
			continue
		}
		full = append(full, archTestModule+"/"+imp)
	}
	return archPackage{Path: path, Name: name, Imports: full}
}

func archTestGraph(pkgs ...archPackage) archGraph {
	return archGraph{Module: archTestModule, Packages: pkgs}
}

func archRequireNoViolations(t *testing.T, rep archReport) {
	t.Helper()
	if len(rep.Violations) != 0 {
		t.Fatalf("expected no architecture violations, got %d:\n%s", len(rep.Violations), archFormatViolations(rep.Violations))
	}
}

func archRequireSingleViolation(t *testing.T, rep archReport, rule, from, to, detailSubstr string) {
	t.Helper()
	if len(rep.Violations) != 1 {
		t.Fatalf("expected exactly 1 violation (%s %s -> %s), got %d:\n%s", rule, archDisplayPath(from), archDisplayPath(to), len(rep.Violations), archFormatViolations(rep.Violations))
	}
	v := rep.Violations[0]
	if v.Rule != rule || v.From != from || v.To != to {
		t.Fatalf("violation = %s; want rule=%q from=%q to=%q", v, rule, from, to)
	}
	if detailSubstr != "" && !strings.Contains(v.Detail, detailSubstr) {
		t.Fatalf("violation detail %q does not contain %q", v.Detail, detailSubstr)
	}
}

// TestArchitectureBoundariesSelfTestAllowedGraph pins every allowed edge type of
// the four-layer DAG, the Layer-4 wiring edge, the transitional root and the
// standalone tool roots in one synthetic graph.
func TestArchitectureBoundariesSelfTestAllowedGraph(t *testing.T) {
	t.Parallel()
	graph := archTestGraph(
		archTestPkg("", "main",
			"internal/kinetic", "internal/httpapi", "internal/evidence", "internal/updater",
			"internal/contracts", "internal/releasekey", "pqc", "pqc/slhdsa", "internal/edgeproxy"),

		// Layer 1 (foundation): intra-layer edges are allowed.
		archTestPkg("internal/contracts", "contracts"),
		archTestPkg("internal/secguard", "secguard", "internal/contracts"),
		archTestPkg("internal/releasekey", "releasekey", "pqc", "pqc/slhdsa"),
		archTestPkg("pqc", "pqc"),
		archTestPkg("pqc/slhdsa", "slhdsa"),

		// Layer 2a: only Layer 1. 2b: Layers 1 + 2a. 2c: Layers 1 + 2a + 2b.
		archTestPkg("internal/testmode", "testmode", "internal/contracts"),
		archTestPkg("internal/coreipc", "coreipc", "internal/contracts"),
		archTestPkg("internal/evidence", "evidence", "internal/contracts", "internal/releasekey"),
		archTestPkg("internal/updater", "updater", "pqc", "pqc/slhdsa"),
		archTestPkg("internal/settings", "settings", "internal/contracts", "internal/testmode", "internal/coreipc"),
		archTestPkg("internal/policy", "policy", "internal/contracts", "internal/evidence"),
		archTestPkg("internal/state", "state", "internal/contracts", "internal/evidence", "internal/settings", "internal/policy"),

		// Layer 3: only Layers 1-2; no Layer-3 peers.
		archTestPkg("internal/kinetic", "kinetic", "internal/contracts", "internal/evidence", "internal/state", "internal/updater"),
		archTestPkg("internal/edgeproxy", "edgeproxy"),

		// Layer 4: httpapi below the wiring root.
		archTestPkg("internal/httpapi", "httpapi", "internal/kinetic", "internal/evidence", "internal/state", "internal/contracts"),
		archTestPkg("cmd/gedefense-control", "main", "internal/httpapi", "internal/kinetic", "internal/evidence", "internal/contracts", "pqc"),

		// Standalone tool roots: Layers 1-2 only.
		archTestPkg("cmd/gedefense-updater", "main", "internal/updater", "pqc", "pqc/slhdsa"),
		archTestPkg("cmd/vgt-release-sign", "main", "internal/releasekey", "pqc", "pqc/slhdsa"),
		archTestPkg("internal/updater/bundletool", "main", "internal/updater", "pqc", "pqc/slhdsa"),
	)

	report := archEvaluate(graph)
	archRequireNoViolations(t, report)
	if report.Edges == 0 || report.NonRootEdges == 0 || report.RootEdges == 0 {
		t.Fatalf("allowed-graph self-test did not exercise all edge groups: %+v", report)
	}
}

// TestArchitectureBoundariesSelfTestForbiddenUpwardImport covers forbidden edges
// between layers, the strict 2a -> 2b -> 2c sub-order and the same-sublayer peer
// rule (0 allowlist exceptions).
func TestArchitectureBoundariesSelfTestForbiddenUpwardImport(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		from       string
		fromName   string
		to         string
		toName     string
		wantRule   string
		wantDetail string
	}{
		{"layer1-to-layer2a", "internal/contracts", "contracts", "internal/evidence", "evidence", archRuleUpward, "may only import layer 1 (foundation)"},
		{"layer2a-to-layer2b", "internal/evidence", "evidence", "internal/settings", "settings", archRuleUpward, "may only import layer 1 (foundation)"},
		{"layer2a-peer", "internal/evidence", "evidence", "internal/testmode", "testmode", archRuleLayer2Peer, "internal/contracts"},
		{"layer2a-to-layer3", "internal/evidence", "evidence", "internal/kinetic", "kinetic", archRuleUpward, "may only import layer 1 (foundation)"},
		{"layer2b-to-layer2c", "internal/policy", "policy", "internal/state", "state", archRuleUpward, "may only import layers 1 and 2a (foundation, leaf infrastructure)"},
		{"layer2b-peer", "internal/settings", "settings", "internal/policy", "policy", archRuleLayer2Peer, "internal/contracts"},
		{"layer2c-to-layer3", "internal/state", "state", "internal/kinetic", "kinetic", archRuleUpward, "may only import layers 1, 2a and 2b (foundation, leaf infrastructure, settings & policy)"},
		{"layer3-to-layer4", "internal/kinetic", "kinetic", "internal/httpapi", "httpapi", archRuleUpward, "may only import layers 1-2"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			graph := archTestGraph(
				archTestPkg(tc.from, tc.fromName, tc.to),
				archTestPkg(tc.to, tc.toName),
			)
			report := archEvaluate(graph)
			archRequireSingleViolation(t, report, tc.wantRule, tc.from, tc.to, tc.wantDetail)
		})
	}
}

// TestArchitectureBoundariesSelfTestForbiddenLayer3CrossImport proves that a
// Layer-3 peer import is rejected even when internal/contracts is also present and
// imported: the direct cross-import is the violation, contracts is the sanctioned
// route.
func TestArchitectureBoundariesSelfTestForbiddenLayer3CrossImport(t *testing.T) {
	t.Parallel()
	graph := archTestGraph(
		archTestPkg("internal/contracts", "contracts"),
		archTestPkg("internal/kinetic", "kinetic", "internal/contracts", "internal/l7"),
		archTestPkg("internal/l7", "l7"),
	)
	report := archEvaluate(graph)
	archRequireSingleViolation(t, report, archRuleLayer3Cross, "internal/kinetic", "internal/l7", "internal/contracts")
}

// TestArchitectureBoundariesSelfTestUnknownPackageFailsClosed proves that any
// package missing from archPackages aborts the guard with a clear message, including
// new subpackages below known directories and packages only reachable through the
// exempt composition root. A missing import target is also caught.
func TestArchitectureBoundariesSelfTestUnknownPackageFailsClosed(t *testing.T) {
	t.Parallel()

	t.Run("unknown-internal-package", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("internal/contracts", "contracts"),
			archTestPkg("internal/kinetic", "kinetic", "internal/contracts", "internal/newengine"),
			archTestPkg("internal/newengine", "newengine"),
		)
		report := archEvaluate(graph)
		archRequireSingleViolation(t, report, archRuleUnclassified, "internal/newengine", "", "archPackages")
	})

	t.Run("unknown-updater-subpackage", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("internal/updater", "updater"),
			archTestPkg("internal/updater/newhelper", "newhelper", "internal/updater"),
		)
		report := archEvaluate(graph)
		archRequireSingleViolation(t, report, archRuleUnclassified, "internal/updater/newhelper", "", "fail-closed")
	})

	t.Run("unknown-module-package-imported-by-root", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("", "main", "pkg/newutil"),
			archTestPkg("pkg/newutil", "newutil"),
		)
		report := archEvaluate(graph)
		archRequireSingleViolation(t, report, archRuleUnclassified, "pkg/newutil", "", "no wildcard")
	})

	t.Run("undiscovered-import-target", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(archTestPkg("internal/kinetic", "kinetic", "internal/ghost"))
		report := archEvaluate(graph)
		archRequireSingleViolation(t, report, archRuleUnknownTarget, "internal/kinetic", "internal/ghost", "fail-closed")
	})
}

// TestArchitectureBoundariesSelfTestCompositionRoot pins the Wave-0 transition
// rule: the flat root control package may import any library layer, but no package
// may import the root back.
func TestArchitectureBoundariesSelfTestCompositionRoot(t *testing.T) {
	t.Parallel()

	t.Run("root-may-import-all-library-layers", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("", "main", "internal/kinetic", "internal/httpapi", "internal/updater", "internal/contracts", "pqc"),
			archTestPkg("internal/kinetic", "kinetic"),
			archTestPkg("internal/httpapi", "httpapi"),
			archTestPkg("internal/updater", "updater"),
			archTestPkg("internal/contracts", "contracts"),
			archTestPkg("pqc", "pqc"),
		)
		archRequireNoViolations(t, archEvaluate(graph))
	})

	t.Run("library-must-not-import-root", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("", "main"),
			archTestPkg("internal/evidence", "evidence", "."),
		)
		report := archEvaluate(graph)
		archRequireSingleViolation(t, report, archRuleRootImport, "internal/evidence", "", "composition root")
	})
}

// TestArchitectureBoundariesSelfTestLayer4AndToolRoots covers the special Layer-4
// ordering and the strict dependency ceiling of standalone tool roots.
func TestArchitectureBoundariesSelfTestLayer4AndToolRoots(t *testing.T) {
	t.Parallel()

	t.Run("control-may-wire-httpapi", func(t *testing.T) {
		t.Parallel()
		graph := archTestGraph(
			archTestPkg("cmd/gedefense-control", "main", "internal/httpapi", "internal/kinetic"),
			archTestPkg("internal/httpapi", "httpapi", "internal/kinetic"),
			archTestPkg("internal/kinetic", "kinetic"),
		)
		archRequireNoViolations(t, archEvaluate(graph))
	})

	cases := []struct {
		name       string
		from       string
		fromName   string
		to         string
		toName     string
		wantRule   string
		wantDetail string
	}{
		{"httpapi-must-not-import-cmd-control", "internal/httpapi", "httpapi", "cmd/gedefense-control", "main", archRuleMainImport, "package main"},
		{"control-must-not-import-tool-cmd", "cmd/gedefense-control", "main", "cmd/gedefense-updater", "main", archRuleMainImport, "package main"},
		{"engine-must-not-import-tool-cmd", "internal/kinetic", "kinetic", "cmd/gedefense-updater", "main", archRuleMainImport, "package main"},
		{"updater-must-not-import-bundletool", "internal/updater", "updater", "internal/updater/bundletool", "main", archRuleMainImport, "package main"},
		{"updater-tool-must-not-import-engine", "cmd/gedefense-updater", "main", "internal/kinetic", "kinetic", archRuleToolRoot, "layers 1-2"},
		{"bundletool-must-not-import-engine", "internal/updater/bundletool", "main", "internal/l7", "l7", archRuleToolRoot, "layers 1-2"},
		{"release-sign-must-not-import-httpapi", "cmd/vgt-release-sign", "main", "internal/httpapi", "httpapi", archRuleToolRoot, "layers 1-2"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			graph := archTestGraph(
				archTestPkg(tc.from, tc.fromName, tc.to),
				archTestPkg(tc.to, tc.toName),
			)
			report := archEvaluate(graph)
			archRequireSingleViolation(t, report, tc.wantRule, tc.from, tc.to, tc.wantDetail)
		})
	}
}

// TestArchitectureBoundariesSelfTestPackageKind ensures a mis-typed package clause
// (library vs. main) cannot silently bypass entrypoint handling.
func TestArchitectureBoundariesSelfTestPackageKind(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		path    string
		pkgName string
		wantSub string
	}{
		{"library-declared-main", "internal/evidence", "main", "expects a library package"},
		{"cmd-control-declared-library", "cmd/gedefense-control", "gedefense", "expects package main"},
		{"bundletool-declared-library", "internal/updater/bundletool", "bundletool", "expects package main"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report := archEvaluate(archTestGraph(archTestPkg(tc.path, tc.pkgName)))
			archRequireSingleViolation(t, report, archRulePackageKind, tc.path, "", tc.wantSub)
		})
	}
}
