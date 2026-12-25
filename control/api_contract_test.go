// STATUS: DIAMANT VGT SUPREME
//
// Golden API-/route contract for GeDefense 7.0 (Welle 0, Masterplan 0.2).
//
// WHAT IS GUARDED
//
//   - every authenticated Control route (method + path) registered on the
//     control HTTP mux, wrapped by the single uniform s.auth middleware;
//   - the 5 public Control routes (dashboard shell, public assets and the
//     unauthenticated probes /livez, /readyz, /healthz), kept separate from
//     the authenticated 164 so an anonymous Control route cannot appear
//     unnoticed;
//   - the 3 routes of the L7 Unix-socket inspect listener, which lives in the
//     same Go module but serves a different listener, kept in their own list;
//   - the gateway routing table (method + path) plus its documented
//     auth/session model: public entry points, the same-origin-only logout and
//     the routes whose handlers validate the server-side session themselves;
//   - the declared top-level JSON keys of GET /api/v1/status, split into
//     always-present ("required") keys and omitempty ("optional") keys.
//
// FILES (all package main, Go standard library only)
//
//	api_contract_test.go             golden test, Soll/Ist + auth invariants
//	api_contract_snapshot_test.go    snapshot schema, canonicalisation, validation, I/O
//	api_contract_compare_test.go     diff helpers + comparator self-tests
//	api_contract_extract_test.go     module parsing + route extraction
//	api_contract_ast_test.go         shared AST helpers
//	api_contract_status_test.go      GET /api/v1/status key extraction
//	api_contract_selftest_routes_test.go, api_contract_selftest_status_test.go
//	testdata/api_contract_snapshot.json  golden data: canonical "METHOD path"
//	                                     route strings, gateway auth/session model,
//	                                     status top-level key lists
//
// # EXTRACTION
//
// Pure Go standard library (go/parser + go/ast). All non-test .go files of the
// control module are parsed recursively (testdata/, vendor/, hidden and
// node_modules directories are skipped), independent of package layout. The
// gateway module is parsed the same way. Nothing is executed: the extraction
// is deterministic and platform-independent (Linux-only files are parsed like
// every other file).
//
// Route registrations are the ServeMux calls `.HandleFunc(pattern, handler)`
// and `.Handle(pattern, handler)` with a literal (or literal-concatenated)
// pattern. A registration is treated as authenticated only when the outermost
// handler expression is a method call `<receiver>.auth(...)`; an optional
// `requireRole(...)` or an inert `http.HandlerFunc(...)` conversion may sit
// inside that auth call. Every registration whose path starts with "/api/" and
// is NOT auth-wrapped is collected as an unprotected API route and fails the
// test. Registrations without auth are split into the Control public surface
// (5 routes) and the L7 listener routes (3 registrations, owned by the
// *L7Service listener setup and NOT exposed on the Control API port). Any
// other unauthenticated route is classified as public Control route and shows
// up as a snapshot diff, so an unexpected anonymous route is never silent.
// The snapshot stores each route as one canonical "METHOD path" string, sorted
// by path, then method ("* /" is the method-agnostic gateway catch-all);
// count and method-summary fields are validated against the list.
//
// The gateway mux is wrapped as a whole by g.security(mux) (host allowlist,
// management-source allowlist, security headers, HSTS); the gateway handlers
// validate the server-side session internally, and the "/" catch-all is
// protectedProxy. The snapshot therefore records a reviewed classification,
// not an auth wrapper at registration time: 6 public routes (livez, the
// explicit retired-404 /gateway/version marker, login page/login POST, the two
// static marks), POST /logout as same-origin-only (it revokes a presented
// session if any and does not require a live one), and 8 session-gated routes
// (including "/"). The test proves that this classification partitions the
// registered gateway routes; a new gateway route must be classified. The
// classification and gateway.auth_model are golden data in the snapshot; the
// generator reuses and canonicalises them, it does not derive them from code.
//
// The status key shape is derived from the real response type: the
// GET /api/v1/status registration is resolved to its handler function, the
// success response of its `writeJSON*` call is followed to the composite
// literal (directly or via a local variable), and the struct's JSON tags are
// enumerated recursively, promoting embedded struct fields. `json:"-"`,
// unexported fields and tag-less fields follow encoding/json rules. A custom
// MarshalJSON on the response or an embedded type is rejected instead of being
// guessed.
//
// # FAIL-CLOSED
//
// Anything the extractor cannot resolve statically is an error, never a silent
// skip: non-literal route patterns, malformed auth wrappers, duplicate
// authenticated registrations, missing handlers, unknown response types and
// custom marshalers. The extractor is designed to keep working when files move
// into internal packages (Welle 1-5): it finds the module root from this file's
// location and scans the whole module. If the test file itself moves (e.g. to
// internal/httpapi in Welle 5), the runtime.Caller lookup still finds
// control/go.mod and therefore the same testdata snapshot.
//
// BASELINE (ARCHITECTURE.md 6.1, 6.2, 6.3; 2026-12-23, 6.4.5-github)
//
// 164 authenticated control routes: 83 GET, 74 POST, 4 DELETE, 3 PUT.
// 5 public control routes: /, /assets/{name...}, /livez, /readyz, /healthz.
// 3 L7 Unix-listener routes: POST /v1/inspect, POST /v1/tls/clienthello,
// GET /healthz (a separate mux/listener from the Control API; /healthz exists
// on both listeners, which is why the two lists are not deduplicated together).
// 15 gateway route registrations (14 method-specific + the "/" catch-all):
// 6 public, 1 same-origin-only, 8 session-gated.
// 47 declared status top-level keys: 30 required + 17 omitempty/optional.
//
// # UPDATING THE SNAPSHOT
//
// Only after a deliberate, reviewed contract change, from control/:
//
//	GEDEFENSE_UPDATE_API_CONTRACT_SNAPSHOT=1 go test -run '^TestAPIContractGolden$' .
//
// Review the JSON diff and update the Soll constants below and ARCHITECTURE.md
// in the same change. For a gateway route change, first add the route to the
// matching gateway.public_routes / same_origin_only_routes /
// session_gated_routes list in the snapshot; without a classification the
// update path refuses to write. The generator loads the existing snapshot
// first (the gateway classification is golden data) and refuses to bless a
// Soll/Ist drift.
//
// # LIMITS
//
// This is a static registration/JSON-shape contract. It does not execute
// handlers, prove runtime RBAC/step-up/replay behaviour or validate route
// handler bodies. The gateway auth/session classification is an audited
// invariant maintained next to the route table; the test checks that it
// partitions the registered routes, not that each handler still validates the
// session. The L7 listener split is keyed on the enclosing *L7Service method.
// Routes registered through non-literal tables or a different registration
// helper make the extractor fail loudly; extend it explicitly rather than
// loosening it. Custom JSON marshalers on the status response shape are
// likewise unsupported by design.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	apiContractSnapshotSchemaVersion = 1
	apiContractSnapshotRelativePath  = "testdata/api_contract_snapshot.json"
	apiContractUpdateSnapshotEnv     = "GEDEFENSE_UPDATE_API_CONTRACT_SNAPSHOT"

	// Documented Soll values (ARCHITECTURE.md 6.1 / 6.2). Any intentional
	// change of the API surface must update these constants, the snapshot and
	// the architecture map together.
	apiContractSollAuthenticatedRoutes = 175
	apiContractSollPublicRoutes        = 5
	apiContractSollL7ListenerRoutes    = 3
	apiContractSollGatewayRoutes       = 15
	apiContractSollRequiredStatusKeys  = 30
	apiContractSollOptionalStatusKeys  = 17
)

var apiContractSollMethodCounts = map[string]int{
	"DELETE": 5,
	"GET":    86,
	"POST":   80,
	"PUT":    4,
}

const apiContractSnapshotDescription = "Golden API/route contract for GeDefense 7.0.0. Source of truth: ARCHITECTURE.md 6.1 (control routes), 6.2 (gateway routes), 6.3 (other listeners) and the GET /api/v1/status response shape. control.authenticated_routes are the 169 s.auth-wrapped routes (including /metrics, /bootz, /panelz and the 5 /api/v1/preconfig/* routes); control.public_routes are the 5 anonymous Control API routes; control.l7_listener_routes are the 3 routes of the separate L7 Unix inspect listener; control.unprotected_api_route_count is 0 (no /api route without .auth). gateway.auth_model documents the internal session checks; public/same_origin_only/session_gated partition the 15 gateway routes. Regenerate from control/ with: GEDEFENSE_UPDATE_API_CONTRACT_SNAPSHOT=1 go test -run '^TestAPIContractGolden$' . -- review the diff before committing. Method '*' is a method-agnostic ServeMux pattern."

// ---------------------------------------------------------------------------
// Golden test
// ---------------------------------------------------------------------------

func TestAPIContractGolden(t *testing.T) {
	moduleRoot := apiContractModuleRoot(t)
	repoRoot := filepath.Dir(moduleRoot)

	controlModule, err := apiContractParseModule(moduleRoot)
	if err != nil {
		t.Fatalf("parse control module %s: %v", moduleRoot, err)
	}
	control, err := apiContractExtractControl(controlModule)
	if err != nil {
		t.Fatalf("extract control routes: %v", err)
	}
	gatewayModule, err := apiContractParseModule(filepath.Join(repoRoot, "gateway"))
	if err != nil {
		t.Fatalf("parse gateway module: %v", err)
	}
	gateway, err := apiContractExtractGateway(gatewayModule)
	if err != nil {
		t.Fatalf("extract gateway routes: %v", err)
	}
	statusKeys, err := apiContractExtractStatusKeys(controlModule, control)
	if err != nil {
		t.Fatalf("extract GET /api/v1/status top-level keys: %v", err)
	}

	snapshotPath := filepath.Join(moduleRoot, apiContractSnapshotRelativePath)
	golden, err := apiContractLoadSnapshot(snapshotPath)
	if err != nil {
		t.Fatalf("load API contract snapshot %s: %v (the gateway auth/session classification is golden data in this file and is not derived from source)", snapshotPath, err)
	}

	// The reviewed gateway auth/session classification (gateway.public_routes,
	// same_origin_only_routes, session_gated_routes, auth_model) is golden data:
	// the generator reuses and canonicalises it. A new, unclassified gateway
	// route fails validation instead of being blessed silently; add it to the
	// matching class in the snapshot first, then regenerate.
	built := apiContractBuildSnapshot(control, gateway, statusKeys, golden.Gateway)

	// Explicit documented Soll/Ist check and the auth invariants. These run
	// also in snapshot-update mode: a changed route count is not something the
	// generator may bless silently.
	problems := apiContractControlProblems(control)
	problems = append(problems, apiContractSollProblems(control, gateway, statusKeys)...)
	problems = append(problems, apiContractValidateSnapshot(built)...)
	for _, problem := range problems {
		t.Errorf("API contract invariant: %s", problem)
	}
	if t.Failed() {
		return
	}

	if os.Getenv(apiContractUpdateSnapshotEnv) == "1" {
		if err := apiContractWriteSnapshot(snapshotPath, built); err != nil {
			t.Fatalf("write API contract snapshot %s: %v", snapshotPath, err)
		}
		t.Logf("API contract snapshot updated: %s (%d authenticated control routes, %d public control routes, %d L7 listener routes, %d gateway routes, %d required + %d optional status keys)",
			snapshotPath, len(built.Control.AuthenticatedRoutes), len(built.Control.PublicRoutes), len(built.Control.L7ListenerRoutes),
			len(built.Gateway.Routes), len(built.Status.RequiredTopLevelKeys), len(built.Status.OptionalTopLevelKeys))
		return
	}

	for _, problem := range apiContractValidateSnapshot(golden) {
		t.Errorf("golden snapshot %s is not canonical: %s", snapshotPath, problem)
	}
	diffs := apiContractDiffSnapshots(golden, built)
	for _, diff := range diffs {
		t.Errorf("API contract drift vs %s: %s", snapshotPath, diff)
	}
	if len(diffs) == 0 && !t.Failed() {
		t.Logf("API contract green: %d authenticated control routes (%s) via uniform %s; %d public control routes; %d L7 listener routes; %d gateway routes (6 public / 1 same-origin-only / 8 session-gated); %d required + %d optional status keys",
			len(control.Authenticated), apiContractMethodCountSummary(control.Authenticated), control.AuthWrapper,
			len(control.Public), len(control.L7Listener), len(gateway), len(statusKeys.Required), len(statusKeys.Optional))
	}
}

// ---------------------------------------------------------------------------
// Soll/Ist and auth invariants
// ---------------------------------------------------------------------------

// apiContractControlProblems proves that every authenticated route runs through
// the single uniform auth wrapper and that no /api route is left unprotected.
func apiContractControlProblems(ext apiContractControlExtraction) []string {
	var problems []string
	if len(ext.UnprotectedAPI) > 0 {
		keys := make([]string, 0, len(ext.UnprotectedAPI))
		for _, route := range ext.UnprotectedAPI {
			keys = append(keys, route.String())
		}
		problems = append(problems, fmt.Sprintf("%d unprotected /api route(s) are not wrapped in .auth(...): %s",
			len(keys), strings.Join(keys, ", ")))
	}
	if len(ext.AuthMethods) != 1 {
		positions := make([]string, 0, len(ext.AuthMethods))
		for _, method := range ext.AuthMethods {
			positions = append(positions, method.Position)
		}
		problems = append(problems, fmt.Sprintf("expected exactly 1 auth wrapper method declaration in the control module, found %d (%s)",
			len(ext.AuthMethods), strings.Join(positions, ", ")))
	} else {
		method := ext.AuthMethods[0]
		if !method.HasReceiver {
			problems = append(problems, "the auth wrapper must be a method on the API server, not a package-level function")
		}
		if len(method.ParamTypes) != 1 || !apiContractIsHandlerFuncType(method.ParamTypes[0]) {
			problems = append(problems, fmt.Sprintf("auth wrapper %s must accept exactly one http.HandlerFunc, got %v", method.Position, method.ParamTypes))
		}
		if len(method.ResultTypes) != 1 || !apiContractIsHandlerFuncType(method.ResultTypes[0]) {
			problems = append(problems, fmt.Sprintf("auth wrapper %s must return exactly one http.HandlerFunc, got %v", method.Position, method.ResultTypes))
		}
	}
	if len(ext.Authenticated) > 0 {
		if len(ext.AuthWrapperCallees) != 1 {
			problems = append(problems, fmt.Sprintf("authenticated routes must all use one uniform auth wrapper callee, found %v", ext.AuthWrapperCallees))
		} else if !strings.HasSuffix(ext.AuthWrapper, ".auth") {
			problems = append(problems, fmt.Sprintf("authenticated routes are wrapped in %q, which is not an .auth(...) method", ext.AuthWrapper))
		}
	}
	return problems
}

// apiContractSollProblems compares the extracted surface with the documented
// baseline numbers and method split from ARCHITECTURE.md 6.1.
func apiContractSollProblems(control apiContractControlExtraction, gateway []apiContractRoute, status apiContractStatusKeys) []string {
	var problems []string
	if got := len(control.Authenticated); got != apiContractSollAuthenticatedRoutes {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: authenticated control routes = %d, Soll = %d (ARCHITECTURE.md 6.1)", got, apiContractSollAuthenticatedRoutes))
	}
	gotMethods := apiContractMethodCounts(control.Authenticated)
	methods := map[string]bool{}
	for method := range gotMethods {
		methods[method] = true
	}
	for method := range apiContractSollMethodCounts {
		methods[method] = true
	}
	for _, method := range apiContractSortedSet(methods) {
		if got, want := gotMethods[method], apiContractSollMethodCounts[method]; got != want {
			problems = append(problems, fmt.Sprintf("Soll/Ist drift: %s authenticated control routes = %d, Soll = %d (ARCHITECTURE.md 6.1)", method, got, want))
		}
	}
	if got := len(control.Public); got != apiContractSollPublicRoutes {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: public control routes = %d, Soll = %d (ARCHITECTURE.md 6.1, unauthenticated server.go routes)", got, apiContractSollPublicRoutes))
	}
	if got := len(control.L7Listener); got != apiContractSollL7ListenerRoutes {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: L7 Unix-listener routes = %d, Soll = %d (ARCHITECTURE.md 6.3 / control/l7_server.go)", got, apiContractSollL7ListenerRoutes))
	}
	if got := len(gateway); got != apiContractSollGatewayRoutes {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: gateway route registrations = %d, Soll = %d (ARCHITECTURE.md 6.2)", got, apiContractSollGatewayRoutes))
	}
	if got := len(status.Required); got != apiContractSollRequiredStatusKeys {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: required status top-level keys = %d, Soll = %d", got, apiContractSollRequiredStatusKeys))
	}
	if got := len(status.Optional); got != apiContractSollOptionalStatusKeys {
		problems = append(problems, fmt.Sprintf("Soll/Ist drift: optional status top-level keys = %d, Soll = %d", got, apiContractSollOptionalStatusKeys))
	}
	return problems
}

// apiContractIsHandlerFuncType accepts http.HandlerFunc as well as an aliased
// import spelling (e.g. nethttp.HandlerFunc). The extractor does not resolve
// imports, so a suffix check keeps the guard stable across an import alias.
func apiContractIsHandlerFuncType(text string) bool {
	return text == "HandlerFunc" || strings.HasSuffix(text, ".HandlerFunc")
}

func apiContractMethodCountSummary(routes []apiContractRoute) string {
	counts := apiContractMethodCounts(routes)
	methods := make([]string, 0, len(counts))
	for method := range counts {
		methods = append(methods, method)
	}
	sort.Strings(methods)
	parts := make([]string, 0, len(methods))
	for _, method := range methods {
		parts = append(parts, fmt.Sprintf("%s %d", method, counts[method]))
	}
	return strings.Join(parts, ", ")
}
