// Import-cycle check for the architecture boundary guard.
//
// Layer rules catch upward edges. This DFS additionally catches cycles inside a
// layer whose intra-layer imports are allowed (for example Layer 1:
// contracts <-> secguard), so the four-layer graph stays a DAG. It is the only
// part of archEvaluate that is not a direct edge rule.
package main

import (
	"sort"
	"strings"
	"testing"
)

// archFindCycles reports every unique directed cycle between classified non-root
// packages.
func archFindCycles(graph archGraph, byPath map[string]archPackage) []archViolation {
	adjacency := make(map[string][]string, len(byPath))
	for path, pkg := range byPath {
		spec, classified := archPackages[path]
		if !classified || spec.role == archRoleRoot {
			continue
		}
		seen := make(map[string]bool)
		for _, imp := range pkg.Imports {
			toPath, inModule := archTrimModulePath(graph.Module, imp)
			if !inModule || toPath == "" {
				continue
			}
			toSpec, targetClassified := archPackages[toPath]
			if !targetClassified || toSpec.role == archRoleRoot {
				continue
			}
			if _, exists := byPath[toPath]; !exists || seen[toPath] {
				continue
			}
			seen[toPath] = true
			adjacency[path] = append(adjacency[path], toPath)
		}
		sort.Strings(adjacency[path])
	}
	nodes := make([]string, 0, len(adjacency))
	for path := range adjacency {
		nodes = append(nodes, path)
	}
	sort.Strings(nodes)

	const (
		unvisited = iota
		visiting
		done
	)
	state := make(map[string]int, len(nodes))
	stack := make([]string, 0, len(nodes))
	stackPos := make(map[string]int, len(nodes))
	found := make(map[string]archViolation)

	var visit func(node string)
	visit = func(node string) {
		state[node] = visiting
		stackPos[node] = len(stack)
		stack = append(stack, node)
		for _, next := range adjacency[node] {
			switch state[next] {
			case unvisited:
				visit(next)
			case visiting:
				cycle := append(append([]string(nil), stack[stackPos[next]:]...), next)
				canonical := archCanonicalCycle(cycle)
				key := strings.Join(canonical, " -> ")
				if _, dup := found[key]; !dup {
					found[key] = archViolation{Rule: archRuleCycle, From: canonical[0], To: canonical[0], Detail: "module-local import cycle: " + key}
				}
			}
		}
		stack = stack[:len(stack)-1]
		delete(stackPos, node)
		state[node] = done
	}
	for _, node := range nodes {
		if state[node] == unvisited {
			visit(node)
		}
	}

	cycles := make([]archViolation, 0, len(found))
	for _, v := range found {
		cycles = append(cycles, v)
	}
	sort.Slice(cycles, func(i, j int) bool {
		if cycles[i].From != cycles[j].From {
			return cycles[i].From < cycles[j].From
		}
		return cycles[i].Detail < cycles[j].Detail
	})
	return cycles
}

// archCanonicalCycle rotates a cycle (with its repeated closing node) so that it
// starts at its lexicographically smallest node; equivalent cycles deduplicate.
func archCanonicalCycle(cycle []string) []string {
	if len(cycle) <= 2 {
		return append([]string(nil), cycle...)
	}
	body := cycle[:len(cycle)-1]
	minIndex := 0
	for i := range body {
		if body[i] < body[minIndex] {
			minIndex = i
		}
	}
	out := make([]string, 0, len(cycle))
	for i := range body {
		out = append(out, body[(minIndex+i)%len(body)])
	}
	return append(out, out[0])
}

// TestArchitectureBoundariesSelfTestImportCycle proves that intra-layer cycles are
// caught even though layer rules alone would allow the individual edges.
func TestArchitectureBoundariesSelfTestImportCycle(t *testing.T) {
	t.Parallel()
	graph := archTestGraph(
		archTestPkg("internal/contracts", "contracts", "internal/secguard"),
		archTestPkg("internal/secguard", "secguard", "internal/contracts"),
	)
	report := archEvaluate(graph)
	archRequireSingleViolation(t, report, archRuleCycle, "internal/contracts", "internal/contracts",
		"internal/contracts -> internal/secguard -> internal/contracts")
}
