// Architecture boundary policy for the GeDefense 7.0 modularization (Welle 0).
//
// Executable form of the target dependency DAG (masterplan §0.3, §2.2, Wellen 1-5):
//
//	Layer 1 (foundation):        contracts, secguard, config, releasekey, pqc, pqc/slhdsa
//	Layer 2a (leaf infra):       coreipc, evidence, testmode, updater  (Layer 1 only)
//	Layer 2b (settings/policy):  settings, policy                     (Layers 1 + 2a only)
//	Layer 2c (state projection): state                                (Layers 1 + 2a + 2b only)
//	Layer 3 (domain engines):    feeds, compliance, deception, gaiacells, parsercells, witness,
//	                             lockdown, capture, kinetic, l7, edgeproxy, flowguard, webposture,
//	                             workerguard, lpeguard, xdr/core, xdr/sensors, titan/integrity,
//	                             titan/exec, styx, integrity
//	Layer 4 (API & composition): httpapi, cmd/gedefense-control
//
// Rules enforced by archEvaluate:
//   - Layer 1 may only import Layer 1 (intra-layer edges such as releasekey -> pqc are
//     allowed; the cycle check keeps that a DAG).
//   - Layer 2 is a strict acyclic sub-order: 2a may import only Layer 1; 2b may
//     import Layers 1+2a; 2c may import Layers 1+2a+2b. Peer imports inside the
//     same sub-layer are forbidden (no allowlist; 0 exceptions).
//   - Layer 3 may only import Layers 1-2; direct Layer-3 cross-imports are forbidden and
//     must go through internal/contracts interfaces.
//   - Layer 4 may only import lower layers; cmd/gedefense-control may additionally wire
//     internal/httpapi (CMD --> API in the §2.2 diagram).
//   - Wave-0 root control/ (package main) is the transitional composition root: it may
//     import every library package and must never be imported itself. Still-flat files
//     are therefore not violations.
//   - Standalone main packages that already exist (cmd/gedefense-updater,
//     cmd/vgt-release-sign, internal/updater/bundletool - release tooling, not part of
//     the privileged updater runtime) are explicit tool roots and may only import
//     Layers 1-2.
//   - Every package must be classified in archPackages; unknown packages fail closed.
//     Package clauses are checked: only root, tool roots and cmd/gedefense-control may
//     be package main.
//
// Baseline exceptions: none (0). The Wave-0 graph is clean; no allowlist is shipped.
// The wave/task lists win over diagram drift: testmode -> Layer 2a (Welle 2A),
// config -> Layer 1 (Welle 1). Welle 2A refines Layer 2 into 2a/2b/2c after the
// 247-file SCC measurement; the order is enforced from the first extracted
// package so Welle 2B/2C land into an already-green sub-layer contract.
//
// This file holds the policy and the pure evaluator. The filesystem scan is in
// arch_boundaries_scan_test.go; synthetic graphs are in arch_boundaries_selftest_test.go.
package main

import (
	"fmt"
	"sort"
	"strings"
)

// Rule identifiers used in archViolation.Rule. They are stable so self-tests and
// CI logs can assert on the exact class of a finding.
const (
	archRuleUnclassified  = "unclassified-package"
	archRulePackageKind   = "package-kind"
	archRuleRootImport    = "composition-root-import"
	archRuleUnknownTarget = "unknown-import-target"
	archRuleMainImport    = "main-package-import"
	archRuleUpward        = "upward-import"
	archRuleLayer2Peer    = "layer2-peer-import"
	archRuleLayer3Cross   = "layer3-cross-import"
	archRuleLayer4Peer    = "layer4-peer-import"
	archRuleToolRoot      = "tool-root-import"
	archRuleCycle         = "import-cycle"
)

// archRole is the architectural role of one Go package. Layers 1-4 are the target
// DAG; root and tool roots are Wave-0 entrypoints outside the layered runtime graph.
type archRole uint8

const (
	archRoleRoot archRole = iota + 1
	archRoleLayer1
	archRoleLayer2a
	archRoleLayer2b
	archRoleLayer2c
	archRoleLayer3
	archRoleLayer4
	archRoleToolRoot
)

// archSpec is the explicit classification of one package.
type archSpec struct {
	role archRole
	main bool // the package clause must be "package main"
}

// archPackages classifies every Go package of the control module. Keys are
// module-relative slash paths; "" is control/ itself. Welle 1-5 packages are declared
// up front so they are already classified when they land; a package that exists but
// is missing here fails closed in archEvaluate.
var archPackages = map[string]archSpec{
	// Transitional Wave-0 composition root: control/ (package main).
	"": {role: archRoleRoot, main: true},

	// Layer 1 - foundation (0 backward imports).
	"internal/config":     {role: archRoleLayer1},
	"internal/contracts":  {role: archRoleLayer1},
	"internal/releasekey": {role: archRoleLayer1},
	"internal/secguard":   {role: archRoleLayer1},
	"pqc":                 {role: archRoleLayer1},
	"pqc/slhdsa":          {role: archRoleLayer1},

	// Layer 2a - leaf infrastructure: only Layer 1, no 2a peers.
	"internal/coreipc":  {role: archRoleLayer2a},
	"internal/evidence": {role: archRoleLayer2a},
	"internal/testmode": {role: archRoleLayer2a},
	"internal/updater":  {role: archRoleLayer2a},

	// Layer 2b - settings & policy: Layers 1 + 2a; no 2b peers.
	"internal/policy":   {role: archRoleLayer2b},
	"internal/settings": {role: archRoleLayer2b},

	// Layer 2c - state projection: Layers 1 + 2a + 2b.
	"internal/state": {role: archRoleLayer2c},

	// Layer 3 - domain engines (only Layers 1-2; no Layer-3 peers).
	"internal/capture":         {role: archRoleLayer3},
	"internal/compliance":      {role: archRoleLayer3},
	"internal/preconfig":       {role: archRoleLayer3},
	"internal/guardian":        {role: archRoleLayer3},
	"internal/deception":       {role: archRoleLayer3},
	"internal/edgeproxy":       {role: archRoleLayer3},
	"internal/feeds":           {role: archRoleLayer3},
	"internal/flowguard":       {role: archRoleLayer3},
	"internal/gaiacells":       {role: archRoleLayer3},
	"internal/integrity":       {role: archRoleLayer3},
	"internal/kinetic":         {role: archRoleLayer3},
	"internal/l7":              {role: archRoleLayer3},
	"internal/lockdown":        {role: archRoleLayer3},
	"internal/lpeguard":        {role: archRoleLayer3},
	"internal/parsercells":     {role: archRoleLayer3},
	"internal/styx":            {role: archRoleLayer3},
	"internal/titan/exec":      {role: archRoleLayer3},
	"internal/titan/integrity": {role: archRoleLayer3},
	"internal/webposture":      {role: archRoleLayer3},
	"internal/witness":         {role: archRoleLayer3},
	"internal/workerguard":     {role: archRoleLayer3},
	"internal/xdr/core":        {role: archRoleLayer3},
	"internal/xdr/sensors":     {role: archRoleLayer3},

	// Layer 4 - API & composition. Only cmd/gedefense-control may wire internal/httpapi.
	"internal/httpapi":      {role: archRoleLayer4},
	"cmd/gedefense-control": {role: archRoleLayer4, main: true},

	// Standalone entrypoints / release tooling outside the four-layer DAG.
	// They may only import Layers 1-2.
	"cmd/gedefense-updater":       {role: archRoleToolRoot, main: true},
	"cmd/vgt-release-sign":        {role: archRoleToolRoot, main: true},
	"internal/updater/bundletool": {role: archRoleToolRoot, main: true},
}

// archPackage is one discovered production package of the control module.
type archPackage struct {
	Path    string   // module-relative slash path; "" is the module root
	Name    string   // package clause, e.g. "main" or "kinetic"
	Imports []string // module-local import paths (full import path, deduplicated)
	Files   []string // non-test .go files contributing to the package
}

// archGraph is the module-local import graph derived from the filesystem.
type archGraph struct {
	Module   string // module path from control/go.mod
	Packages []archPackage
}

// archViolation is one boundary finding. From/To are module-relative paths
// ("" is the control module root).
type archViolation struct {
	Rule   string
	From   string
	To     string
	Detail string
}

func (v archViolation) String() string {
	if v.To == "" {
		return fmt.Sprintf("[%s] %s: %s", v.Rule, archDisplayPath(v.From), v.Detail)
	}
	return fmt.Sprintf("[%s] %s -> %s: %s", v.Rule, archDisplayPath(v.From), archDisplayPath(v.To), v.Detail)
}

// archReport bundles the evaluation result with the audited size. The counts make a
// vacuous green run visible.
type archReport struct {
	Packages     int
	Edges        int // all module-local production import edges (unique by package pair)
	RootEdges    int // edges originating at the transitional composition root
	NonRootEdges int // edges between non-root packages (the actual DAG candidates)
	Violations   []archViolation
}

func archDisplayPath(path string) string {
	if path == "" {
		return "<module root>"
	}
	return path
}

// archSpecLabel renders a spec for violation messages.
func archSpecLabel(spec archSpec) string {
	switch spec.role {
	case archRoleRoot:
		return "the transitional composition root (module root, package main)"
	case archRoleLayer1:
		return "layer 1 (foundation)"
	case archRoleLayer2a:
		return "layer 2a (leaf infrastructure)"
	case archRoleLayer2b:
		return "layer 2b (settings & policy)"
	case archRoleLayer2c:
		return "layer 2c (state projection)"
	case archRoleLayer3:
		return "layer 3 (domain engines)"
	case archRoleLayer4:
		return "layer 4 (API & composition)"
	case archRoleToolRoot:
		return "a standalone tool root"
	default:
		return fmt.Sprintf("unknown role %d", uint8(spec.role))
	}
}

// archTrimModulePath maps a full import path to a module-relative package path. It
// returns ("", true) for the module root itself and (_, false) for imports outside
// the module (stdlib, external, gateway, ...).
func archTrimModulePath(module, importPath string) (string, bool) {
	if importPath == module {
		return "", true
	}
	prefix := module + "/"
	if strings.HasPrefix(importPath, prefix) {
		return strings.TrimPrefix(importPath, prefix), true
	}
	return "", false
}

// archEvaluate is the pure policy check: it takes any import graph (the real one or
// a synthetic self-test graph) and returns all violations in a stable order. It never
// mutates the graph and has no filesystem or network access.
func archEvaluate(graph archGraph) archReport {
	report := archReport{Packages: len(graph.Packages)}
	byPath := make(map[string]archPackage, len(graph.Packages))
	for _, pkg := range graph.Packages {
		byPath[pkg.Path] = pkg
	}
	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	seenEdges := make(map[[2]string]struct{})
	var violations []archViolation
	for _, fromPath := range paths {
		pkg := byPath[fromPath]
		fromSpec, classified := archPackages[fromPath]
		imports := archUniqueSorted(pkg.Imports)

		// Count every module-local edge, including those leaving an unclassified
		// package, so the audited size cannot silently shrink.
		for _, imp := range imports {
			toPath, inModule := archTrimModulePath(graph.Module, imp)
			if !inModule {
				continue
			}
			key := [2]string{fromPath, toPath}
			if _, dup := seenEdges[key]; dup {
				continue
			}
			seenEdges[key] = struct{}{}
			report.Edges++
			if fromPath == "" {
				report.RootEdges++
			} else {
				report.NonRootEdges++
			}
		}

		if !classified {
			violations = append(violations, archViolation{Rule: archRuleUnclassified, From: fromPath,
				Detail: fmt.Sprintf("package %q is not classified in archPackages; add an explicit layer or role entry (fail-closed, no wildcard)", pkg.Name)})
			continue
		}
		if (pkg.Name == "main") != fromSpec.main {
			want, got := "a library package", "package main"
			if fromSpec.main {
				want, got = "package main", fmt.Sprintf("package %q", pkg.Name)
			}
			violations = append(violations, archViolation{Rule: archRulePackageKind, From: fromPath,
				Detail: fmt.Sprintf("classification expects %s, found %s (only composition/tool roots may be package main)", want, got)})
		}

		for _, imp := range imports {
			toPath, inModule := archTrimModulePath(graph.Module, imp)
			if !inModule {
				continue
			}
			// The module root is package main; importing it is never legal.
			if toPath == "" {
				if fromPath == "" {
					violations = append(violations, archViolation{Rule: archRuleCycle, Detail: "module-local import cycle: the module root imports itself"})
				} else {
					violations = append(violations, archViolation{Rule: archRuleRootImport, From: fromPath,
						Detail: "the transitional composition root (module root, package main) must not be imported; depend on library packages instead"})
				}
				continue
			}
			if _, exists := byPath[toPath]; !exists {
				violations = append(violations, archViolation{Rule: archRuleUnknownTarget, From: fromPath, To: toPath,
					Detail: fmt.Sprintf("imports %q, but no Go package was discovered at that path; add the package or fix the import (fail-closed)", imp)})
				continue
			}
			toSpec, targetClassified := archPackages[toPath]
			if !targetClassified {
				continue // reported when the unclassified target package is visited
			}
			if v := archCheckEdge(fromPath, fromSpec, toPath, toSpec); v != nil {
				violations = append(violations, *v)
			}
		}
	}

	violations = append(violations, archFindCycles(graph, byPath)...)
	sort.Slice(violations, func(i, j int) bool {
		a, b := violations[i], violations[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Detail < b.Detail
	})
	report.Violations = violations
	return report
}

// archCheckEdge enforces the layer rules for one already-classified package pair. It
// returns nil when the import is allowed.
func archCheckEdge(fromPath string, from archSpec, toPath string, to archSpec) *archViolation {
	// package main is an entrypoint, never a library dependency. This rule precedes
	// the layer rules so composition/tool roots cannot be mistaken for engine deps.
	if to.main {
		return &archViolation{Rule: archRuleMainImport, From: fromPath, To: toPath,
			Detail: fmt.Sprintf("package main cannot be imported: %q is a composition/tool root; keep it as an entrypoint and move shared code into a library package", toPath)}
	}
	// The transitional root may import every library package.
	if from.role == archRoleRoot {
		return nil
	}

	switch from.role {
	case archRoleLayer1:
		if to.role == archRoleLayer1 {
			return nil
		}
		return archForbiddenUpward(fromPath, from, toPath, to, "layer 1 (foundation)")
	case archRoleLayer2a:
		switch to.role {
		case archRoleLayer1:
			return nil
		case archRoleLayer2a:
			return archLayer2PeerViolation(fromPath, toPath, "layer 2a (leaf infrastructure)")
		default:
			return archForbiddenUpward(fromPath, from, toPath, to, "layer 1 (foundation)")
		}
	case archRoleLayer2b:
		switch to.role {
		case archRoleLayer1, archRoleLayer2a:
			return nil
		case archRoleLayer2b:
			return archLayer2PeerViolation(fromPath, toPath, "layer 2b (settings & policy)")
		default:
			return archForbiddenUpward(fromPath, from, toPath, to, "layers 1 and 2a (foundation, leaf infrastructure)")
		}
	case archRoleLayer2c:
		switch to.role {
		case archRoleLayer1, archRoleLayer2a, archRoleLayer2b:
			return nil
		case archRoleLayer2c:
			return archLayer2PeerViolation(fromPath, toPath, "layer 2c (state projection)")
		default:
			return archForbiddenUpward(fromPath, from, toPath, to, "layers 1, 2a and 2b (foundation, leaf infrastructure, settings & policy)")
		}
	case archRoleLayer3:
		switch to.role {
		case archRoleLayer1, archRoleLayer2a, archRoleLayer2b, archRoleLayer2c:
			return nil
		case archRoleLayer3:
			return &archViolation{Rule: archRuleLayer3Cross, From: fromPath, To: toPath,
				Detail: fmt.Sprintf("layer-3 cross-import forbidden: domain engines may only import layers 1-2; communicate through internal/contracts interfaces instead of importing %s", archDisplayPath(toPath))}
		default:
			return archForbiddenUpward(fromPath, from, toPath, to, "layers 1-2 (foundation, trust & infrastructure)")
		}
	case archRoleLayer4:
		switch to.role {
		case archRoleLayer1, archRoleLayer2a, archRoleLayer2b, archRoleLayer2c, archRoleLayer3:
			return nil
		case archRoleLayer4:
			// The mermaid edge CMD --> API: only the composition root may wire
			// internal/httpapi; httpapi must not depend on its caller.
			if fromPath == "cmd/gedefense-control" && toPath == "internal/httpapi" {
				return nil
			}
			return &archViolation{Rule: archRuleLayer4Peer, From: fromPath, To: toPath,
				Detail: fmt.Sprintf("layer-4 peer import forbidden: only cmd/gedefense-control may wire internal/httpapi; %s must not import %s", archDisplayPath(fromPath), archDisplayPath(toPath))}
		default:
			return archForbiddenUpward(fromPath, from, toPath, to, "layers 1-3 (foundation, trust & infrastructure, domain engines)")
		}
	case archRoleToolRoot:
		if to.role == archRoleLayer1 || archIsLayer2Role(to.role) {
			return nil
		}
		return &archViolation{Rule: archRuleToolRoot, From: fromPath, To: toPath,
			Detail: fmt.Sprintf("standalone tool root may only import layers 1-2 (foundation, trust & infrastructure); %s is %s", archDisplayPath(toPath), archSpecLabel(to))}
	}
	return &archViolation{Rule: archRuleUpward, From: fromPath, To: toPath,
		Detail: fmt.Sprintf("import forbidden: %s has no defined layer policy for %s", archDisplayPath(fromPath), archDisplayPath(toPath))}
}

// archIsLayer2Role reports whether role is one of the ordered Layer-2 sub-layers.
func archIsLayer2Role(role archRole) bool {
	return role == archRoleLayer2a || role == archRoleLayer2b || role == archRoleLayer2c
}

// archLayer2PeerViolation explains why an import inside one Layer-2 sub-layer is
// forbidden even though both packages have the same numeric layer.
func archLayer2PeerViolation(fromPath, toPath, label string) *archViolation {
	return &archViolation{Rule: archRuleLayer2Peer, From: fromPath, To: toPath,
		Detail: fmt.Sprintf("layer-2 peer import forbidden: %s may only import lower layers; %s is in the same %s (peer imports are forbidden even inside one sub-layer). Move shared types/interfaces into internal/contracts", archDisplayPath(fromPath), archDisplayPath(toPath), label)}
}

func archForbiddenUpward(fromPath string, from archSpec, toPath string, to archSpec, allowed string) *archViolation {
	return &archViolation{Rule: archRuleUpward, From: fromPath, To: toPath,
		Detail: fmt.Sprintf("upward import forbidden: %s may only import %s; %s is %s", archSpecLabel(from), allowed, archDisplayPath(toPath), archSpecLabel(to))}
}

func archUniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
