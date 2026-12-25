// Import graph scanner for the architecture boundary guard.
//
// It walks the control module with go/parser (pure Go stdlib; no subprocess, no go
// command, no network) and builds the module-local production import graph checked by
// archEvaluate. All non-test .go files are inspected regardless of build tags (union
// of linux/!linux variants), so a platform-specific file cannot hide a forbidden
// import. _test.go files are excluded: tests are not architecture edges. testdata/,
// vendor/ and hidden/underscore dirs/files are skipped like the go tool.
//
// The Wave-0 baseline scan finds the same 13 packages and 19 module-local edges
// (8 root + 11 non-root) as `go list ./...`. The scanner deliberately does not shell
// out to go: it is deterministic across Windows/WSL and keeps working while the flat
// root package is moved wave by wave.
package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// archReadModulePath extracts the module directive from control/go.mod with a tiny
// reader instead of golang.org/x/mod/modfile: the guard pulls in no dependency.
func archReadModulePath(goModPath string) (string, error) {
	raw, err := os.ReadFile(goModPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", goModPath, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "module" {
			continue
		}
		modulePath := fields[1]
		if unquoted, err := strconv.Unquote(modulePath); err == nil {
			modulePath = unquoted
		}
		if modulePath == "" {
			return "", fmt.Errorf("empty module directive in %s", goModPath)
		}
		return modulePath, nil
	}
	return "", fmt.Errorf("no module directive found in %s", goModPath)
}

// archLoadGraph walks the control module and builds the production import graph.
// Skipped exactly like the go tool: testdata/, vendor/, directories and files starting
// with "." or "_", and *_test.go. Build-tag variants are intentionally NOT skipped
// (union of all platforms); see the file header.
func archLoadGraph(root string) (archGraph, error) {
	modulePath, err := archReadModulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return archGraph{}, err
	}
	graph := archGraph{Module: modulePath}

	byPath := make(map[string]*archPackage)
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			name := entry.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			return nil
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return nil
		}

		relDir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		relDir = filepath.ToSlash(relDir)
		if relDir == "." {
			relDir = ""
		}

		parsed, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			relFile, relErr := filepath.Rel(root, path)
			if relErr != nil {
				relFile = path
			}
			return fmt.Errorf("parse %s: %w", filepath.ToSlash(relFile), err)
		}

		pkg := byPath[relDir]
		if pkg == nil {
			pkg = &archPackage{Path: relDir}
			byPath[relDir] = pkg
		}
		packageName := parsed.Name.Name
		if pkg.Name == "" {
			pkg.Name = packageName
		} else if pkg.Name != packageName {
			relFile, relErr := filepath.Rel(root, path)
			if relErr != nil {
				relFile = path
			}
			return fmt.Errorf("mixed package clauses in %s: %q and %q (%s)", archDisplayPath(relDir), pkg.Name, packageName, filepath.ToSlash(relFile))
		}
		pkg.Files = append(pkg.Files, name)

		for _, spec := range parsed.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				relFile, relErr := filepath.Rel(root, path)
				if relErr != nil {
					relFile = path
				}
				return fmt.Errorf("import path in %s: %w", filepath.ToSlash(relFile), err)
			}
			if _, inModule := archTrimModulePath(modulePath, importPath); inModule {
				pkg.Imports = append(pkg.Imports, importPath)
			}
		}
		return nil
	})
	if err != nil {
		return archGraph{}, err
	}

	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		pkg := byPath[path]
		pkg.Imports = archUniqueSorted(pkg.Imports)
		sort.Strings(pkg.Files)
		graph.Packages = append(graph.Packages, *pkg)
	}
	return graph, nil
}

// archModuleRoot locates the control module directory. Normally go test runs with
// the package directory (control/) as working directory; the source location is the
// fallback for a test binary started elsewhere.
func archModuleRoot(t *testing.T) string {
	t.Helper()
	candidates := make([]string, 0, 2)
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, wd)
	}
	if _, file, _, ok := runtime.Caller(0); ok && file != "" {
		candidates = append(candidates, filepath.Dir(file))
	}
	seen := make(map[string]bool, len(candidates))
	for _, dir := range candidates {
		dir = filepath.Clean(dir)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if info, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !info.IsDir() {
			return dir
		}
	}
	t.Fatalf("cannot locate the control module root: no go.mod in %v", candidates)
	return ""
}

func archGraphHas(graph archGraph, path string) bool {
	for _, pkg := range graph.Packages {
		if pkg.Path == path {
			return true
		}
	}
	return false
}

func archFormatViolations(violations []archViolation) string {
	if len(violations) == 0 {
		return "  (none)\n"
	}
	var b strings.Builder
	for _, v := range violations {
		fmt.Fprintf(&b, "  - %s\n", v)
	}
	return b.String()
}

// TestArchitectureBoundaries is the real guard: it scans the control module and
// fails on every unclassified package and every forbidden edge. The Wave-0 baseline
// must be green with zero violations.
func TestArchitectureBoundaries(t *testing.T) {
	t.Parallel()
	root := archModuleRoot(t)
	graph, err := archLoadGraph(root)
	if err != nil {
		t.Fatalf("load import graph from %q: %v", root, err)
	}
	if graph.Module == "" {
		t.Fatal("module path is empty")
	}

	report := archEvaluate(graph)

	// Non-vacuity: a broken root or an empty walk must never look green.
	if report.Packages == 0 {
		t.Fatalf("no Go packages discovered under %q; wrong module root?", root)
	}
	if report.Edges == 0 {
		t.Fatalf("no module-local production import edges discovered under %q; the guard would pass vacuously", root)
	}
	if !archGraphHas(graph, "pqc") {
		t.Fatalf("foundation package pqc was not discovered under %q; wrong module root?", root)
	}
	if !archGraphHas(graph, "") && !archGraphHas(graph, "cmd/gedefense-control") {
		t.Fatal("neither the transitional root control nor cmd/gedefense-control was discovered; no composition root found")
	}

	if len(report.Violations) != 0 {
		t.Fatalf("architecture boundary guard found %d violation(s) in %s:\n%s\nFix the import or explicitly classify the package in archPackages. There is no silent allowlist; the Wave-0 baseline has zero exceptions.", len(report.Violations), root, archFormatViolations(report.Violations))
	}

	roleCounts := map[archRole]int{}
	unclassified := 0
	for _, pkg := range graph.Packages {
		spec, ok := archPackages[pkg.Path]
		if !ok {
			unclassified++
			continue
		}
		roleCounts[spec.role]++
	}
	t.Logf("arch boundary guard: module=%s packages=%d (layer1=%d layer2a=%d layer2b=%d layer2c=%d layer3=%d layer4=%d root=%d toolRoots=%d unclassified=%d)",
		graph.Module, report.Packages,
		roleCounts[archRoleLayer1], roleCounts[archRoleLayer2a], roleCounts[archRoleLayer2b], roleCounts[archRoleLayer2c],
		roleCounts[archRoleLayer3], roleCounts[archRoleLayer4],
		roleCounts[archRoleRoot], roleCounts[archRoleToolRoot], unclassified)
	t.Logf("arch boundary guard: module-local production edges=%d (root=%d, non-root=%d), violations=0",
		report.Edges, report.RootEdges, report.NonRootEdges)
}
