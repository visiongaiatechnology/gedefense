// STATUS: DIAMANT VGT SUPREME
//
// Snapshot schema, canonicalisation, validation and persistence for the
// API-/route contract test. The golden data itself lives in
// testdata/api_contract_snapshot.json; this file defines the schema and the
// deterministic generator/validator around it.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Golden snapshot schema
// ---------------------------------------------------------------------------

// apiContractRoute is one canonical route: HTTP method plus ServeMux path.
// Method "*" is used for a method-agnostic pattern (the gateway "/" catch-all).
type apiContractRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

func (r apiContractRoute) String() string { return r.Method + " " + r.Path }

type apiContractControlSection struct {
	AuthWrapper               string         `json:"auth_wrapper"`
	AuthenticatedRoutes       []string       `json:"authenticated_routes"`
	PublicRoutes              []string       `json:"public_routes"`
	L7ListenerRoutes          []string       `json:"l7_listener_routes"`
	AuthenticatedRouteCount   int            `json:"authenticated_route_count"`
	AuthenticatedMethodCounts map[string]int `json:"authenticated_method_counts"`
	PublicRouteCount          int            `json:"public_route_count"`
	L7ListenerRouteCount      int            `json:"l7_listener_route_count"`
	UnprotectedAPIRouteCount  int            `json:"unprotected_api_route_count"`
}

type apiContractGatewaySection struct {
	AuthModel            string   `json:"auth_model"`
	Routes               []string `json:"routes"`
	PublicRoutes         []string `json:"public_routes"`
	SameOriginOnlyRoutes []string `json:"same_origin_only_routes"`
	SessionGatedRoutes   []string `json:"session_gated_routes"`
	RouteCount           int      `json:"route_count"`
}

type apiContractStatusSection struct {
	RequiredTopLevelKeys []string `json:"required_top_level_keys"`
	OptionalTopLevelKeys []string `json:"optional_top_level_keys"`
}

// apiContractSnapshot is the full on-disk golden document.
type apiContractSnapshot struct {
	SchemaVersion int                       `json:"schema_version"`
	Description   string                    `json:"description"`
	Control       apiContractControlSection `json:"control"`
	Gateway       apiContractGatewaySection `json:"gateway"`
	Status        apiContractStatusSection  `json:"status"`
}

// ---------------------------------------------------------------------------
// Snapshot construction, canonicalisation, validation, comparison
// ---------------------------------------------------------------------------

// apiContractBuildSnapshot builds the fresh snapshot from the extracted route
// and status data. The gateway auth/session classification is reviewed golden
// data, not derivable from source: it is passed in from the golden snapshot
// and only canonicalised here (an unclassified route is reported by
// apiContractValidateSnapshot, so the update path cannot bless it).
func apiContractBuildSnapshot(control apiContractControlExtraction, gateway []apiContractRoute, status apiContractStatusKeys, gatewayAuth apiContractGatewaySection) apiContractSnapshot {
	authenticated := apiContractCanonicalRoutes(control.Authenticated)
	public := apiContractCanonicalRoutes(control.Public)
	l7Listener := apiContractCanonicalRoutes(control.L7Listener)
	gatewayRoutes := apiContractCanonicalRoutes(gateway)
	return apiContractSnapshot{
		SchemaVersion: apiContractSnapshotSchemaVersion,
		Description:   apiContractSnapshotDescription,
		Control: apiContractControlSection{
			AuthWrapper:               control.AuthWrapper,
			AuthenticatedRoutes:       apiContractRouteStrings(authenticated),
			PublicRoutes:              apiContractRouteStrings(public),
			L7ListenerRoutes:          apiContractRouteStrings(l7Listener),
			AuthenticatedRouteCount:   len(authenticated),
			AuthenticatedMethodCounts: apiContractMethodCounts(authenticated),
			PublicRouteCount:          len(public),
			L7ListenerRouteCount:      len(l7Listener),
			UnprotectedAPIRouteCount:  len(control.UnprotectedAPI),
		},
		Gateway: apiContractGatewaySection{
			AuthModel:            gatewayAuth.AuthModel,
			Routes:               apiContractRouteStrings(gatewayRoutes),
			PublicRoutes:         apiContractCanonicalRouteKeys(gatewayAuth.PublicRoutes),
			SameOriginOnlyRoutes: apiContractCanonicalRouteKeys(gatewayAuth.SameOriginOnlyRoutes),
			SessionGatedRoutes:   apiContractCanonicalRouteKeys(gatewayAuth.SessionGatedRoutes),
			RouteCount:           len(gatewayRoutes),
		},
		Status: apiContractCanonicalStatusSection(status),
	}
}

// apiContractCanonicalRoutes returns a sorted copy (path, then method). It
// always returns a non-nil slice so an empty section encodes as [] not null.
func apiContractCanonicalRoutes(routes []apiContractRoute) []apiContractRoute {
	out := make([]apiContractRoute, len(routes))
	copy(out, routes)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func apiContractCanonicalStatusSection(keys apiContractStatusKeys) apiContractStatusSection {
	required := append([]string{}, keys.Required...)
	optional := append([]string{}, keys.Optional...)
	sort.Strings(required)
	sort.Strings(optional)
	return apiContractStatusSection{RequiredTopLevelKeys: required, OptionalTopLevelKeys: optional}
}

// apiContractCanonicalRouteKeys canonicalises stored "METHOD path" strings,
// dropping unparsable entries; validation reports those via the partition and
// snapshot checks instead of the generator blessing them.
func apiContractCanonicalRouteKeys(keys []string) []string {
	return apiContractRouteStrings(apiContractCanonicalRoutes(apiContractRoutesFromSnapshot(keys)))
}

// apiContractParseStoredRoute parses a canonical snapshot entry ("METHOD /path"
// or "* /path") back into a route. The snapshot stays a compact list of
// canonical route strings instead of repeating method/path object keys 180
// times.
func apiContractParseStoredRoute(key string) (apiContractRoute, error) {
	method, path, found := strings.Cut(key, " ")
	if !found || method == "" || path == "" {
		return apiContractRoute{}, fmt.Errorf("route %q must be \"METHOD /path\" or \"* /path\"", key)
	}
	if method != "*" {
		for _, r := range method {
			if r < 'A' || r > 'Z' {
				return apiContractRoute{}, fmt.Errorf("route %q has a non-uppercase method token", key)
			}
		}
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \t\r\n") {
		return apiContractRoute{}, fmt.Errorf("route %q has an invalid path", key)
	}
	return apiContractRoute{Method: method, Path: path}, nil
}

// apiContractDecodeRouteList decodes a snapshot route list and reports
// malformed entries individually so validation stays deterministic.
func apiContractDecodeRouteList(label string, keys []string) ([]apiContractRoute, []string) {
	var routes []apiContractRoute
	var problems []string
	for i, key := range keys {
		route, err := apiContractParseStoredRoute(key)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s[%d]: %v", label, i, err))
			continue
		}
		routes = append(routes, route)
	}
	return routes, problems
}

func apiContractRoutesFromSnapshot(keys []string) []apiContractRoute {
	routes, _ := apiContractDecodeRouteList("snapshot", keys)
	return routes
}

func apiContractMethodCounts(routes []apiContractRoute) map[string]int {
	counts := make(map[string]int)
	for _, route := range routes {
		counts[route.Method]++
	}
	return counts
}

func apiContractSameMethodCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for method, count := range a {
		if b[method] != count {
			return false
		}
	}
	return true
}

// apiContractValidateSnapshot checks the golden/fresh snapshot's internal
// consistency and canonical ordering. It protects against hand-editing drift
// such as an unsorted list, a duplicate route or a stale count field.
func apiContractValidateSnapshot(s apiContractSnapshot) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	if s.SchemaVersion != apiContractSnapshotSchemaVersion {
		add("schema_version = %d, want %d", s.SchemaVersion, apiContractSnapshotSchemaVersion)
	}
	if strings.TrimSpace(s.Description) == "" {
		add("description must not be empty")
	}
	if strings.TrimSpace(s.Control.AuthWrapper) == "" {
		add("control.auth_wrapper must not be empty")
	}
	authRoutes, authProblems := apiContractDecodeRouteList("control.authenticated_routes", s.Control.AuthenticatedRoutes)
	publicRoutes, publicProblems := apiContractDecodeRouteList("control.public_routes", s.Control.PublicRoutes)
	l7Routes, l7Problems := apiContractDecodeRouteList("control.l7_listener_routes", s.Control.L7ListenerRoutes)
	gwRoutes, gwProblems := apiContractDecodeRouteList("gateway.routes", s.Gateway.Routes)
	gwPublic, gwPublicProblems := apiContractDecodeRouteList("gateway.public_routes", s.Gateway.PublicRoutes)
	gwSameOrigin, gwSameProblems := apiContractDecodeRouteList("gateway.same_origin_only_routes", s.Gateway.SameOriginOnlyRoutes)
	gwSession, gwSessionProblems := apiContractDecodeRouteList("gateway.session_gated_routes", s.Gateway.SessionGatedRoutes)
	for _, list := range [][]string{authProblems, publicProblems, l7Problems, gwProblems, gwPublicProblems, gwSameProblems, gwSessionProblems} {
		problems = append(problems, list...)
	}
	problems = append(problems, apiContractValidateRouteList("control.authenticated_routes", authRoutes)...)
	problems = append(problems, apiContractValidateRouteList("control.public_routes", publicRoutes)...)
	problems = append(problems, apiContractValidateRouteList("control.l7_listener_routes", l7Routes)...)
	problems = append(problems, apiContractValidateRouteList("gateway.routes", gwRoutes)...)
	problems = append(problems, apiContractValidateRouteList("gateway.public_routes", gwPublic)...)
	problems = append(problems, apiContractValidateRouteList("gateway.same_origin_only_routes", gwSameOrigin)...)
	problems = append(problems, apiContractValidateRouteList("gateway.session_gated_routes", gwSession)...)
	if got := len(s.Control.AuthenticatedRoutes); s.Control.AuthenticatedRouteCount != got {
		add("control.authenticated_route_count = %d, but %d routes are listed", s.Control.AuthenticatedRouteCount, got)
	}
	if got := apiContractMethodCounts(authRoutes); !apiContractSameMethodCounts(got, s.Control.AuthenticatedMethodCounts) {
		add("control.authenticated_method_counts = %v, but the routes yield %v", s.Control.AuthenticatedMethodCounts, got)
	}
	if got := len(s.Control.PublicRoutes); s.Control.PublicRouteCount != got {
		add("control.public_route_count = %d, but %d routes are listed", s.Control.PublicRouteCount, got)
	}
	if got := len(s.Control.L7ListenerRoutes); s.Control.L7ListenerRouteCount != got {
		add("control.l7_listener_route_count = %d, but %d routes are listed", s.Control.L7ListenerRouteCount, got)
	}
	if s.Control.UnprotectedAPIRouteCount != 0 {
		add("control.unprotected_api_route_count = %d, want 0 (every /api route must be behind .auth)", s.Control.UnprotectedAPIRouteCount)
	}
	if got := len(s.Gateway.Routes); s.Gateway.RouteCount != got {
		add("gateway.route_count = %d, but %d routes are listed", s.Gateway.RouteCount, got)
	}
	if strings.TrimSpace(s.Gateway.AuthModel) == "" {
		add("gateway.auth_model must not be empty")
	}
	problems = append(problems, apiContractValidateGatewayAuthPartition(gwRoutes, gwPublic, gwSameOrigin, gwSession)...)
	publicControl := apiContractStringSet(apiContractRouteStrings(publicRoutes))
	for _, route := range l7Routes {
		// /healthz exists on both listeners by design (Control readiness and L7
		// health). Anything else shared between the two lists is suspicious.
		if publicControl[route.String()] && route.String() != "GET /healthz" {
			add("control route %q is listed as both public Control route and L7 listener route", route.String())
		}
	}
	problems = append(problems, apiContractValidateKeyList("status.required_top_level_keys", s.Status.RequiredTopLevelKeys)...)
	problems = append(problems, apiContractValidateKeyList("status.optional_top_level_keys", s.Status.OptionalTopLevelKeys)...)
	optional := apiContractStringSet(s.Status.OptionalTopLevelKeys)
	for _, key := range s.Status.RequiredTopLevelKeys {
		if optional[key] {
			add("status key %q is listed as both required and optional", key)
		}
	}
	return problems
}

// apiContractValidateGatewayAuthPartition checks that the reviewed
// public / same-origin-only / session-gated classification partitions the
// registered gateway routes exactly: disjoint, no unknown route, no
// unclassified route.
func apiContractValidateGatewayAuthPartition(routes, public, sameOrigin, session []apiContractRoute) []string {
	var problems []string
	classes := []struct {
		label  string
		routes []apiContractRoute
	}{
		{"gateway.public_routes", public},
		{"gateway.same_origin_only_routes", sameOrigin},
		{"gateway.session_gated_routes", session},
	}
	classified := make(map[string][]string)
	for _, class := range classes {
		for _, route := range class.routes {
			key := route.String()
			classified[key] = append(classified[key], class.label)
		}
	}
	registered := apiContractStringSet(apiContractRouteStrings(routes))
	for key, labels := range classified {
		if !registered[key] {
			problems = append(problems, fmt.Sprintf("gateway auth classification lists unregistered route %q (%s)", key, strings.Join(labels, ", ")))
		}
		if len(labels) > 1 {
			problems = append(problems, fmt.Sprintf("gateway route %q is classified more than once (%s)", key, strings.Join(labels, ", ")))
		}
	}
	for _, key := range apiContractSortedSet(registered) {
		if len(classified[key]) == 0 {
			problems = append(problems, fmt.Sprintf("gateway route %q has no auth/session classification; review the handler and add it to public_routes, same_origin_only_routes or session_gated_routes", key))
		}
	}
	return problems
}

func apiContractValidateRouteList(label string, routes []apiContractRoute) []string {
	var problems []string
	for i, route := range routes {
		if route.Method == "" || route.Path == "" {
			problems = append(problems, fmt.Sprintf("%s: route at index %d has an empty method or path", label, i))
			continue
		}
		if strings.ContainsAny(route.Method, " \t\r\n") || !strings.HasPrefix(route.Path, "/") {
			problems = append(problems, fmt.Sprintf("%s: malformed route %q", label, route.String()))
		}
		if i == 0 {
			continue
		}
		prev := routes[i-1]
		if prev.String() == route.String() {
			problems = append(problems, fmt.Sprintf("%s: duplicate route %q", label, route.String()))
			continue
		}
		if prev.Path > route.Path || (prev.Path == route.Path && prev.Method > route.Method) {
			problems = append(problems, fmt.Sprintf("%s: route list is not in canonical order at %q (after %q)", label, route.String(), prev.String()))
		}
	}
	return problems
}

func apiContractValidateKeyList(label string, keys []string) []string {
	var problems []string
	if keys == nil {
		return []string{fmt.Sprintf("%s must be a JSON array, not null or missing", label)}
	}
	for i, key := range keys {
		if key == "" {
			problems = append(problems, fmt.Sprintf("%s: empty key at index %d", label, i))
			continue
		}
		if i == 0 {
			continue
		}
		if keys[i-1] == key {
			problems = append(problems, fmt.Sprintf("%s: duplicate key %q", label, key))
		} else if keys[i-1] > key {
			problems = append(problems, fmt.Sprintf("%s: keys are not in canonical sorted order at %q (after %q)", label, key, keys[i-1]))
		}
	}
	return problems
}

func apiContractLoadSnapshot(path string) (apiContractSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return apiContractSnapshot{}, fmt.Errorf("read %s: %w", path, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var snapshot apiContractSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return apiContractSnapshot{}, fmt.Errorf("decode %s: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return apiContractSnapshot{}, fmt.Errorf("%s contains trailing JSON data", path)
	}
	return snapshot, nil
}

func apiContractWriteSnapshot(path string, snapshot apiContractSnapshot) error {
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// apiContractRouteStrings renders routes as canonical "METHOD path" keys.
func apiContractRouteStrings(routes []apiContractRoute) []string {
	out := make([]string, 0, len(routes))
	for _, route := range routes {
		out = append(out, route.String())
	}
	return out
}
