// STATUS: DIAMANT VGT SUPREME
//
// Module parsing and route registration extraction for the API contract:
// all non-test .go files of a module are parsed, ServeMux HandleFunc/Handle
// registrations are classified (authenticated via .auth, public control,
// L7 Unix listener, or unprotected /api violation).

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Module loading and AST traversal
// ---------------------------------------------------------------------------

type apiContractFile struct {
	Path    string // slash-separated path relative to the module root
	Dir     string // slash-separated package directory relative to the root ("." for root files)
	Content []byte
	AST     *ast.File
}

type apiContractModule struct {
	Root  string
	Fset  *token.FileSet
	Files []apiContractFile
}

// apiContractModuleRoot locates control/go.mod from this test file's directory,
// falling back to the process working directory. It keeps working when the test
// file moves into a subpackage of the control module (Welle 5).
func apiContractModuleRoot(t *testing.T) string {
	t.Helper()
	var starts []string
	if _, file, _, ok := runtime.Caller(0); ok {
		if abs, err := filepath.Abs(filepath.Dir(file)); err == nil {
			starts = append(starts, abs)
		}
		starts = append(starts, filepath.Dir(file))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	for _, start := range starts {
		dir := start
		for {
			if info, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !info.IsDir() {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	t.Fatalf("api contract: no go.mod found above %v", starts)
	return ""
}

// apiContractParseModule parses every non-test .go file below root. Test files
// are excluded; directories holding fixtures, dependencies or tool caches are
// skipped.
func apiContractParseModule(root string) (*apiContractModule, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	module := &apiContractModule{Root: root, Fset: token.NewFileSet()}
	var paths []string
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			name := entry.Name()
			if name == "testdata" || name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}
	sort.Strings(paths)
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil, fmt.Errorf("relativize %s: %w", path, err)
		}
		rel = filepath.ToSlash(rel)
		parsed, err := parser.ParseFile(module.Fset, rel, content, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", rel, err)
		}
		module.Files = append(module.Files, apiContractFile{
			Path:    rel,
			Dir:     filepath.ToSlash(filepath.Dir(rel)),
			Content: content,
			AST:     parsed,
		})
	}
	if len(module.Files) == 0 {
		return nil, fmt.Errorf("no non-test Go files found below %s", root)
	}
	return module, nil
}

// apiContractParseTestModule parses one synthetic source file for the
// extractor self-tests (package main, module root ".").
func apiContractParseTestModule(t *testing.T, source string) *apiContractModule {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "synthetic.go", source, 0)
	if err != nil {
		t.Fatalf("parse synthetic source: %v\n%s", err, source)
	}
	return &apiContractModule{
		Root: ".",
		Fset: fset,
		Files: []apiContractFile{{
			Path:    "synthetic.go",
			Dir:     ".",
			Content: []byte(source),
			AST:     parsed,
		}},
	}
}

// ---------------------------------------------------------------------------
// Route extraction
// ---------------------------------------------------------------------------

type apiContractRouteRegistration struct {
	Route       apiContractRoute
	File        string
	Line        int
	Position    string
	HandlerName string // leaf handler function name, when statically resolvable
	AuthCallee  string // "<receiver>.auth" when auth-wrapped, else ""
	OwnerFunc   string // enclosing function, for diagnostics and classification
	OwnerType   string // receiver base type of the enclosing method, if any
}

type apiContractAuthMethod struct {
	Position    string
	HasReceiver bool
	ParamTypes  []string
	ResultTypes []string
}

type apiContractControlExtraction struct {
	Authenticated      []apiContractRoute
	Public             []apiContractRoute
	L7Listener         []apiContractRoute
	UnprotectedAPI     []apiContractRoute
	AuthWrapper        string
	AuthWrapperCallees []string
	AuthMethods        []apiContractAuthMethod
	Registrations      []apiContractRouteRegistration
}

// apiContractL7ServiceType is the receiver type whose Start method builds the
// separate L7 Unix-socket mux. Routes registered there are not part of the
// Control HTTP API (port 9844) and are therefore kept in their own snapshot
// list instead of the Control public-routes list.
const apiContractL7ServiceType = "L7Service"

// apiContractExtractControl classifies every route registration of the control
// module: auth-wrapped routes are authenticated, "/api/..." routes without the
// wrapper are violations, L7 listener routes are kept apart, and the remaining
// unauthenticated routes form the public Control surface.
func apiContractExtractControl(module *apiContractModule) (apiContractControlExtraction, error) {
	registrations, err := apiContractExtractRegistrations(module)
	if err != nil {
		return apiContractControlExtraction{}, err
	}
	var extracted apiContractControlExtraction
	extracted.Registrations = registrations

	authPositions := make(map[string][]string)
	publicPositions := make(map[string][]string)
	l7Positions := make(map[string][]string)
	authCallees := make(map[string]bool)
	for _, registration := range registrations {
		key := registration.Route.String()
		switch {
		case registration.AuthCallee != "":
			extracted.Authenticated = append(extracted.Authenticated, registration.Route)
			authPositions[key] = append(authPositions[key], registration.Position)
			authCallees[registration.AuthCallee] = true
		case apiContractIsAPIPath(registration.Route.Path):
			extracted.UnprotectedAPI = append(extracted.UnprotectedAPI, registration.Route)
		case registration.OwnerType == apiContractL7ServiceType:
			extracted.L7Listener = append(extracted.L7Listener, registration.Route)
			l7Positions[key] = append(l7Positions[key], registration.Position)
		default:
			extracted.Public = append(extracted.Public, registration.Route)
			publicPositions[key] = append(publicPositions[key], registration.Position)
		}
	}
	for _, class := range []struct {
		label     string
		positions map[string][]string
	}{
		{"authenticated", authPositions},
		{"public control", publicPositions},
		{"L7 listener", l7Positions},
	} {
		for _, key := range apiContractSortedSet(authPositionsToSet(class.positions)) {
			if positions := class.positions[key]; len(positions) > 1 {
				return extracted, fmt.Errorf("duplicate %s route %q registered at %s", class.label, key, strings.Join(positions, ", "))
			}
		}
	}
	extracted.Authenticated = apiContractCanonicalRoutes(extracted.Authenticated)
	extracted.Public = apiContractCanonicalRoutes(extracted.Public)
	extracted.L7Listener = apiContractCanonicalRoutes(extracted.L7Listener)
	extracted.UnprotectedAPI = apiContractUniqueRoutes(extracted.UnprotectedAPI)
	extracted.AuthWrapperCallees = apiContractSortedSet(authCallees)
	if len(extracted.AuthWrapperCallees) == 1 {
		extracted.AuthWrapper = extracted.AuthWrapperCallees[0]
	}
	extracted.AuthMethods = apiContractScanAuthMethods(module)
	return extracted, nil
}

func authPositionsToSet(positions map[string][]string) map[string]bool {
	set := make(map[string]bool, len(positions))
	for key := range positions {
		set[key] = true
	}
	return set
}

func apiContractIsAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func apiContractUniqueRoutes(routes []apiContractRoute) []apiContractRoute {
	seen := make(map[string]bool)
	unique := make([]apiContractRoute, 0, len(routes))
	for _, route := range routes {
		key := route.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, route)
	}
	return apiContractCanonicalRoutes(unique)
}

// apiContractExtractGateway extracts every route registration of the gateway
// module. Duplicate exact patterns are rejected: the gateway has one mux.
func apiContractExtractGateway(module *apiContractModule) ([]apiContractRoute, error) {
	registrations, err := apiContractExtractRegistrations(module)
	if err != nil {
		return nil, err
	}
	positions := make(map[string][]string)
	routes := make([]apiContractRoute, 0, len(registrations))
	for _, registration := range registrations {
		key := registration.Route.String()
		positions[key] = append(positions[key], registration.Position)
		routes = append(routes, registration.Route)
	}
	for _, key := range apiContractSortedSet(authPositionsToSet(positions)) {
		if p := positions[key]; len(p) > 1 {
			return nil, fmt.Errorf("duplicate gateway route %q registered at %s", key, strings.Join(p, ", "))
		}
	}
	return apiContractCanonicalRoutes(routes), nil
}

// apiContractExtractRegistrations walks the AST for ServeMux registrations.
// Only call expressions are inspected, so comments and string literals cannot
// masquerade as routes. A non-literal pattern is an error, never a skip.
func apiContractExtractRegistrations(module *apiContractModule) ([]apiContractRouteRegistration, error) {
	var registrations []apiContractRouteRegistration
	for _, file := range module.Files {
		for _, decl := range file.AST.Decls {
			// Only function bodies and package-level declarations can contain
			// registrations. Walking one declaration at a time lets every
			// registration carry its enclosing function and receiver type,
			// which separates the L7 listener routes from the Control API.
			ownerFunc, ownerType := "", ""
			root := ast.Node(decl)
			if fn, ok := decl.(*ast.FuncDecl); ok {
				ownerFunc = fn.Name.Name
				ownerType = apiContractReceiverTypeName(fn.Recv)
				if fn.Body == nil {
					continue
				}
				root = fn.Body
			}
			var inspectErr error
			ast.Inspect(root, func(node ast.Node) bool {
				if inspectErr != nil {
					return false
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (selector.Sel.Name != "HandleFunc" && selector.Sel.Name != "Handle") {
					return true
				}
				pos := module.Fset.Position(call.Pos())
				where := fmt.Sprintf("%s:%d", file.Path, pos.Line)
				if len(call.Args) != 2 {
					inspectErr = fmt.Errorf("%s: %s call has %d arguments, want 2 (pattern, handler)", where, selector.Sel.Name, len(call.Args))
					return false
				}
				raw, ok := apiContractStringLiteral(call.Args[0])
				if !ok {
					inspectErr = fmt.Errorf("%s: %s route pattern is not a string literal; the extractor is fail-closed and needs an explicit extension", where, selector.Sel.Name)
					return false
				}
				route, err := apiContractParseRoutePattern(raw)
				if err != nil {
					inspectErr = fmt.Errorf("%s: %s pattern %q: %w", where, selector.Sel.Name, raw, err)
					return false
				}
				callee, _, err := apiContractAuthCallee(call.Args[1])
				if err != nil {
					inspectErr = fmt.Errorf("%s: route %q: %w", where, route.String(), err)
					return false
				}
				registrations = append(registrations, apiContractRouteRegistration{
					Route:       route,
					File:        file.Path,
					Line:        pos.Line,
					Position:    where,
					HandlerName: apiContractHandlerLeafName(call.Args[1]),
					AuthCallee:  callee,
					OwnerFunc:   ownerFunc,
					OwnerType:   ownerType,
				})
				return true
			})
			if inspectErr != nil {
				return nil, inspectErr
			}
		}
	}
	return registrations, nil
}

// apiContractParseRoutePattern parses the Go 1.22+ ServeMux pattern subset used
// by this repository: "METHOD /path" or a bare "/path" (method "*"). Host
// patterns and malformed method tokens are rejected explicitly.
func apiContractParseRoutePattern(raw string) (apiContractRoute, error) {
	if raw == "" {
		return apiContractRoute{}, fmt.Errorf("empty pattern")
	}
	if strings.HasPrefix(raw, "/") {
		if strings.ContainsAny(raw, " \t\r\n") {
			return apiContractRoute{}, fmt.Errorf("whitespace in path")
		}
		return apiContractRoute{Method: "*", Path: raw}, nil
	}
	method, path, found := strings.Cut(raw, " ")
	if !found || method == "" || path == "" {
		return apiContractRoute{}, fmt.Errorf("want \"METHOD /path\" or \"/path\"")
	}
	for _, r := range method {
		if r < 'A' || r > 'Z' {
			return apiContractRoute{}, fmt.Errorf("method %q is not an uppercase HTTP method token", method)
		}
	}
	if !strings.HasPrefix(path, "/") {
		return apiContractRoute{}, fmt.Errorf("path %q must start with / (host patterns are not supported)", path)
	}
	if strings.ContainsAny(path, " \t\r\n") {
		return apiContractRoute{}, fmt.Errorf("whitespace in path %q", path)
	}
	return apiContractRoute{Method: method, Path: path}, nil
}
