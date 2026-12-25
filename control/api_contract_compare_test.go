// STATUS: DIAMANT VGT SUPREME
//
// Snapshot/route/status-key comparison helpers and their self-tests
// (missing route, unexpected route, duplicate route, missing/extra status
// key, optionality change, canonical snapshot drift).

package main

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// apiContractDiffSnapshots compares a golden snapshot with a freshly built one.
func apiContractDiffSnapshots(want, got apiContractSnapshot) []string {
	var diffs []string
	if want.SchemaVersion != got.SchemaVersion {
		diffs = append(diffs, fmt.Sprintf("schema_version: want %d, got %d", want.SchemaVersion, got.SchemaVersion))
	}
	if want.Control.AuthWrapper != got.Control.AuthWrapper {
		diffs = append(diffs, fmt.Sprintf("control.auth_wrapper: want %q, got %q", want.Control.AuthWrapper, got.Control.AuthWrapper))
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Control.AuthenticatedRoutes), apiContractRoutesFromSnapshot(got.Control.AuthenticatedRoutes)) {
		diffs = append(diffs, "control.authenticated_routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Control.PublicRoutes), apiContractRoutesFromSnapshot(got.Control.PublicRoutes)) {
		diffs = append(diffs, "control.public_routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Control.L7ListenerRoutes), apiContractRoutesFromSnapshot(got.Control.L7ListenerRoutes)) {
		diffs = append(diffs, "control.l7_listener_routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Gateway.Routes), apiContractRoutesFromSnapshot(got.Gateway.Routes)) {
		diffs = append(diffs, "gateway.routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Gateway.PublicRoutes), apiContractRoutesFromSnapshot(got.Gateway.PublicRoutes)) {
		diffs = append(diffs, "gateway.public_routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Gateway.SameOriginOnlyRoutes), apiContractRoutesFromSnapshot(got.Gateway.SameOriginOnlyRoutes)) {
		diffs = append(diffs, "gateway.same_origin_only_routes: "+diff)
	}
	for _, diff := range apiContractDiffRoutes(apiContractRoutesFromSnapshot(want.Gateway.SessionGatedRoutes), apiContractRoutesFromSnapshot(got.Gateway.SessionGatedRoutes)) {
		diffs = append(diffs, "gateway.session_gated_routes: "+diff)
	}
	if want.Gateway.AuthModel != got.Gateway.AuthModel {
		diffs = append(diffs, "gateway.auth_model differs from the golden documentation")
	}
	for _, diff := range apiContractDiffStatusKeys(want.Status, got.Status) {
		diffs = append(diffs, "status: "+diff)
	}
	return diffs
}

// apiContractDiffRoutes reports missing, unexpected and duplicated routes in
// deterministic order (sorted by the canonical "METHOD path" key).
func apiContractDiffRoutes(want, got []apiContractRoute) []string {
	wantCount := make(map[string]int)
	gotCount := make(map[string]int)
	keys := make(map[string]bool)
	for _, route := range want {
		key := route.String()
		wantCount[key]++
		keys[key] = true
	}
	for _, route := range got {
		key := route.String()
		gotCount[key]++
		keys[key] = true
	}
	var diffs []string
	for _, key := range apiContractSortedSet(keys) {
		w, g := wantCount[key], gotCount[key]
		switch {
		case g == w:
			// identical
		case g < w:
			if w-g == 1 {
				diffs = append(diffs, "missing route: "+key)
			} else {
				diffs = append(diffs, fmt.Sprintf("missing route: %s (want %d, got %d)", key, w, g))
			}
		case w == 0 && g == 1:
			diffs = append(diffs, "unexpected route: "+key)
		case w == 0:
			diffs = append(diffs, fmt.Sprintf("unexpected route: %s (registered %d times)", key, g))
		default:
			diffs = append(diffs, fmt.Sprintf("duplicate route registration: %s (want %d, got %d)", key, w, g))
		}
	}
	return diffs
}

// apiContractDiffStatusKeys compares the required/optional key sets. Changing a
// key's optionality is reported explicitly instead of only as a set diff.
func apiContractDiffStatusKeys(want, got apiContractStatusSection) []string {
	wantRequired := apiContractStringSet(want.RequiredTopLevelKeys)
	wantOptional := apiContractStringSet(want.OptionalTopLevelKeys)
	gotRequired := apiContractStringSet(got.RequiredTopLevelKeys)
	gotOptional := apiContractStringSet(got.OptionalTopLevelKeys)
	keys := make(map[string]bool)
	for key := range wantRequired {
		keys[key] = true
	}
	for key := range wantOptional {
		keys[key] = true
	}
	for key := range gotRequired {
		keys[key] = true
	}
	for key := range gotOptional {
		keys[key] = true
	}
	var diffs []string
	for _, key := range apiContractSortedSet(keys) {
		wr, wo := wantRequired[key], wantOptional[key]
		gr, goo := gotRequired[key], gotOptional[key]
		switch {
		case wr && wo:
			diffs = append(diffs, fmt.Sprintf("golden status key %q is both required and optional", key))
		case wr && gr:
			// present as required in both
		case wr && !gr && goo:
			diffs = append(diffs, fmt.Sprintf("status key changed from required to optional: %q", key))
		case wr && !gr:
			diffs = append(diffs, fmt.Sprintf("missing required status key: %q", key))
		case wo && gr:
			diffs = append(diffs, fmt.Sprintf("status key changed from optional to required: %q", key))
		case wo && !gr && !goo:
			diffs = append(diffs, fmt.Sprintf("missing optional status key: %q", key))
		case !wr && !wo && gr:
			diffs = append(diffs, fmt.Sprintf("unexpected required status key: %q", key))
		case !wr && !wo && goo:
			diffs = append(diffs, fmt.Sprintf("unexpected optional status key: %q", key))
		}
	}
	return diffs
}

func apiContractStringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

func apiContractSortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Comparator self-tests
// ---------------------------------------------------------------------------

func apiContractMustRoutes(t *testing.T, keys ...string) []apiContractRoute {
	t.Helper()
	routes := make([]apiContractRoute, 0, len(keys))
	for _, key := range keys {
		method, path, ok := strings.Cut(key, " ")
		if !ok || method == "" || path == "" {
			t.Fatalf("invalid route key %q", key)
		}
		routes = append(routes, apiContractRoute{Method: method, Path: path})
	}
	return apiContractCanonicalRoutes(routes)
}

func apiContractDiffContains(diffs []string, want string) bool {
	for _, diff := range diffs {
		if diff == want {
			return true
		}
	}
	return false
}

func TestAPIContractComparatorSelfTests(t *testing.T) {
	t.Parallel()

	want := apiContractMustRoutes(t,
		"GET /api/v1/status", "POST /api/v1/blocks", "GET /metrics")

	t.Run("identical_routes_have_no_diff", func(t *testing.T) {
		t.Parallel()
		if diffs := apiContractDiffRoutes(want, want); len(diffs) != 0 {
			t.Errorf("diff = %v, want none", diffs)
		}
	})

	t.Run("missing_route", func(t *testing.T) {
		t.Parallel()
		got := apiContractMustRoutes(t, "POST /api/v1/blocks", "GET /metrics")
		diffs := apiContractDiffRoutes(want, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, "missing route: GET /api/v1/status") {
			t.Errorf("diff = %v, want missing route: GET /api/v1/status", diffs)
		}
	})

	t.Run("additional_route", func(t *testing.T) {
		t.Parallel()
		got := append(append([]apiContractRoute{}, want...), apiContractRoute{Method: "POST", Path: "/api/v1/ghost"})
		diffs := apiContractDiffRoutes(want, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, "unexpected route: POST /api/v1/ghost") {
			t.Errorf("diff = %v, want unexpected route: POST /api/v1/ghost", diffs)
		}
	})

	t.Run("changed_method", func(t *testing.T) {
		t.Parallel()
		got := apiContractMustRoutes(t, "POST /api/v1/status", "POST /api/v1/blocks", "GET /metrics")
		diffs := apiContractDiffRoutes(want, got)
		if !apiContractDiffContains(diffs, "missing route: GET /api/v1/status") || !apiContractDiffContains(diffs, "unexpected route: POST /api/v1/status") {
			t.Errorf("diff = %v, want missing GET and unexpected POST for /api/v1/status", diffs)
		}
	})

	t.Run("duplicate_route", func(t *testing.T) {
		t.Parallel()
		got := append(append([]apiContractRoute{}, want...), apiContractRoute{Method: "GET", Path: "/metrics"})
		diffs := apiContractDiffRoutes(want, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, "duplicate route registration: GET /metrics (want 1, got 2)") {
			t.Errorf("diff = %v, want duplicate route registration", diffs)
		}
	})

	statusWant := apiContractStatusSection{
		RequiredTopLevelKeys: []string{"a", "b"},
		OptionalTopLevelKeys: []string{"c"},
	}

	t.Run("identical_status_keys_have_no_diff", func(t *testing.T) {
		t.Parallel()
		if diffs := apiContractDiffStatusKeys(statusWant, statusWant); len(diffs) != 0 {
			t.Errorf("diff = %v, want none", diffs)
		}
	})

	t.Run("missing_required_status_key", func(t *testing.T) {
		t.Parallel()
		got := apiContractStatusSection{RequiredTopLevelKeys: []string{"a"}, OptionalTopLevelKeys: []string{"c"}}
		diffs := apiContractDiffStatusKeys(statusWant, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, `missing required status key: "b"`) {
			t.Errorf("diff = %v, want missing required status key b", diffs)
		}
	})

	t.Run("unexpected_required_status_key", func(t *testing.T) {
		t.Parallel()
		got := apiContractStatusSection{RequiredTopLevelKeys: []string{"a", "b", "z"}, OptionalTopLevelKeys: []string{"c"}}
		diffs := apiContractDiffStatusKeys(statusWant, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, `unexpected required status key: "z"`) {
			t.Errorf("diff = %v, want unexpected required status key z", diffs)
		}
	})

	t.Run("missing_optional_status_key", func(t *testing.T) {
		t.Parallel()
		got := apiContractStatusSection{RequiredTopLevelKeys: []string{"a", "b"}, OptionalTopLevelKeys: []string{}}
		diffs := apiContractDiffStatusKeys(statusWant, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, `missing optional status key: "c"`) {
			t.Errorf("diff = %v, want missing optional status key c", diffs)
		}
	})

	t.Run("optional_key_became_required", func(t *testing.T) {
		t.Parallel()
		got := apiContractStatusSection{RequiredTopLevelKeys: []string{"a", "b", "c"}}
		diffs := apiContractDiffStatusKeys(statusWant, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, `status key changed from optional to required: "c"`) {
			t.Errorf("diff = %v, want optional-to-required change for c", diffs)
		}
	})

	t.Run("required_key_became_optional", func(t *testing.T) {
		t.Parallel()
		got := apiContractStatusSection{RequiredTopLevelKeys: []string{"a"}, OptionalTopLevelKeys: []string{"b", "c"}}
		diffs := apiContractDiffStatusKeys(statusWant, got)
		if len(diffs) != 1 || !apiContractDiffContains(diffs, `status key changed from required to optional: "b"`) {
			t.Errorf("diff = %v, want required-to-optional change for b", diffs)
		}
	})

	t.Run("snapshot_validation_catches_drift", func(t *testing.T) {
		t.Parallel()
		snapshot := apiContractSnapshot{
			SchemaVersion: apiContractSnapshotSchemaVersion,
			Description:   "synthetic",
			Control: apiContractControlSection{
				AuthWrapper:               "s.auth",
				AuthenticatedRoutes:       []string{"POST /api/v1/blocks", "GET /api/v1/status"},
				PublicRoutes:              []string{"GET /livez"},
				L7ListenerRoutes:          []string{},
				AuthenticatedRouteCount:   2,
				AuthenticatedMethodCounts: map[string]int{"GET": 1, "POST": 1},
				PublicRouteCount:          1,
				L7ListenerRouteCount:      0,
			},
			Gateway: apiContractGatewaySection{
				AuthModel:            "synthetic gateway auth model",
				Routes:               []string{"GET /login"},
				PublicRoutes:         []string{"GET /login"},
				SameOriginOnlyRoutes: []string{},
				SessionGatedRoutes:   []string{},
				RouteCount:           1,
			},
			Status: apiContractStatusSection{
				RequiredTopLevelKeys: []string{"a", "b"},
				OptionalTopLevelKeys: []string{"c"},
			},
		}
		if problems := apiContractValidateSnapshot(snapshot); len(problems) != 0 {
			t.Fatalf("valid synthetic snapshot reported problems: %v", problems)
		}
		if diffs := apiContractDiffSnapshots(snapshot, snapshot); len(diffs) != 0 {
			t.Errorf("self diff = %v, want none", diffs)
		}

		drifted := snapshot
		drifted.Control.AuthenticatedRouteCount = 99
		drifted.Control.AuthenticatedRoutes = []string{"GET /api/v1/status", "POST /api/v1/blocks"}
		drifted.Control.UnprotectedAPIRouteCount = 1
		drifted.Status.OptionalTopLevelKeys = []string{"b"}
		problems := apiContractValidateSnapshot(drifted)
		joined := strings.Join(problems, "; ")
		for _, wantProblem := range []string{
			"control.authenticated_route_count = 99",
			"not in canonical order",
			"control.unprotected_api_route_count = 1, want 0",
			`status key "b" is listed as both required and optional`,
		} {
			if !strings.Contains(joined, wantProblem) {
				t.Errorf("validation problems %q do not contain %q", joined, wantProblem)
			}
		}

		unclassified := snapshot
		unclassified.Gateway.PublicRoutes = []string{}
		unclassifiedProblems := strings.Join(apiContractValidateSnapshot(unclassified), "; ")
		if !strings.Contains(unclassifiedProblems, `gateway route "GET /login" has no auth/session classification`) {
			t.Errorf("gateway classification problems = %q, want unclassified GET /login", unclassifiedProblems)
		}
		doubleClassified := snapshot
		doubleClassified.Gateway.SessionGatedRoutes = []string{"GET /login"}
		doubleProblems := strings.Join(apiContractValidateSnapshot(doubleClassified), "; ")
		if !strings.Contains(doubleProblems, `gateway route "GET /login" is classified more than once`) {
			t.Errorf("gateway classification problems = %q, want double-classified GET /login", doubleProblems)
		}

		changed := snapshot
		changed.Control.AuthenticatedRoutes = []string{"GET /api/v1/status"}
		changed.Control.AuthenticatedRouteCount = 1
		changed.Control.AuthenticatedMethodCounts = map[string]int{"GET": 1}
		diffs := apiContractDiffSnapshots(snapshot, changed)
		if !apiContractDiffContains(diffs, "control.authenticated_routes: missing route: POST /api/v1/blocks") {
			t.Errorf("snapshot diff = %v, want prefixed missing route", diffs)
		}
	})
}
