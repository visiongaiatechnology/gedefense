// STATUS: DIAMANT VGT SUPREME
//
// Self-tests for the route extractor: wrapped routes, decoys in comments and
// strings, unprotected /api routes, missing auth method, duplicates,
// malformed wrappers/patterns and the separate L7 listener classification.

package main

import (
	"reflect"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Extractor self-tests: routes
// ---------------------------------------------------------------------------

const apiContractRouteExtractorCleanSource = `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) requireRole(min int, next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) b(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) c(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) index(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/a", s.auth(s.a))
	mux.HandleFunc("POST /api/v1/b", s.auth(s.requireRole(1, s.b)))
	mux.Handle("PUT /api/v1/c", http.HandlerFunc(s.auth(s.c)))
	mux.HandleFunc("GET "+"/api/v1/concat", s.auth(s.a))
	mux.HandleFunc("GET /metrics", s.auth(s.a))
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /livez", s.a)
	// mux.HandleFunc("GET /api/v1/comment-ghost", s.auth(s.a))
	const decoy = "mux.HandleFunc(\"GET /api/v1/string-ghost\", s.auth(s.a))"
	_ = decoy
}
`

const apiContractRouteExtractorUnprotectedSource = `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) requireRole(min int, next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) other(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) open(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/a", s.auth(s.a))
	mux.HandleFunc("GET /api/v1/open", s.open)
	mux.HandleFunc("POST /api/v1/role-only", s.requireRole(1, s.a))
	mux.HandleFunc("DELETE /api/v1/wrong-wrapper", s.other(s.auth(s.a)))
	mux.HandleFunc("GET /livez", s.open)
}
`

const apiContractRouteExtractorNoAuthMethodSource = `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/a", s.auth(s.a))
}
`

const apiContractRouteExtractorDuplicateSource = `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/a", s.auth(s.a))
	mux.HandleFunc("GET /api/v1/a", s.auth(s.a))
}
`

func TestAPIContractRouteExtractorSelfTests(t *testing.T) {
	t.Parallel()

	t.Run("wrapped_routes_and_decoys", func(t *testing.T) {
		t.Parallel()
		module := apiContractParseTestModule(t, apiContractRouteExtractorCleanSource)
		extracted, err := apiContractExtractControl(module)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		wantAuthenticated := apiContractMustRoutes(t,
			"GET /api/v1/a", "POST /api/v1/b", "PUT /api/v1/c", "GET /api/v1/concat", "GET /metrics")
		if got := apiContractRouteStrings(extracted.Authenticated); !reflect.DeepEqual(got, apiContractRouteStrings(wantAuthenticated)) {
			t.Errorf("authenticated routes = %v, want %v", got, apiContractRouteStrings(wantAuthenticated))
		}
		wantPublic := apiContractMustRoutes(t, "GET /", "GET /livez")
		if got := apiContractRouteStrings(extracted.Public); !reflect.DeepEqual(got, apiContractRouteStrings(wantPublic)) {
			t.Errorf("public control routes = %v, want %v", got, apiContractRouteStrings(wantPublic))
		}
		if len(extracted.L7Listener) != 0 {
			t.Errorf("L7 listener routes = %v, want none in this synthetic source", apiContractRouteStrings(extracted.L7Listener))
		}
		if len(extracted.UnprotectedAPI) != 0 {
			t.Errorf("unprotected /api routes = %v, want none", apiContractRouteStrings(extracted.UnprotectedAPI))
		}
		if extracted.AuthWrapper != "s.auth" {
			t.Errorf("auth wrapper = %q, want s.auth", extracted.AuthWrapper)
		}
		if problems := apiContractControlProblems(extracted); len(problems) != 0 {
			t.Errorf("control invariants should pass, got %v", problems)
		}
		if len(extracted.Registrations) != 7 {
			t.Errorf("registrations = %d, want 7 (comments and string literals must not be counted)", len(extracted.Registrations))
		}
	})

	t.Run("unprotected_api_routes_are_reported", func(t *testing.T) {
		t.Parallel()
		module := apiContractParseTestModule(t, apiContractRouteExtractorUnprotectedSource)
		extracted, err := apiContractExtractControl(module)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		want := apiContractMustRoutes(t,
			"GET /api/v1/open", "POST /api/v1/role-only", "DELETE /api/v1/wrong-wrapper")
		if got := apiContractRouteStrings(extracted.UnprotectedAPI); !reflect.DeepEqual(got, apiContractRouteStrings(want)) {
			t.Errorf("unprotected /api routes = %v, want %v", got, apiContractRouteStrings(want))
		}
		if got := apiContractRouteStrings(extracted.Authenticated); !reflect.DeepEqual(got, []string{"GET /api/v1/a"}) {
			t.Errorf("authenticated routes = %v, want [GET /api/v1/a]", got)
		}
		if got := apiContractRouteStrings(extracted.Public); !reflect.DeepEqual(got, []string{"GET /livez"}) {
			t.Errorf("public control routes = %v, want [GET /livez]", got)
		}
		problems := apiContractControlProblems(extracted)
		if len(problems) != 1 {
			t.Fatalf("invariant problems = %v, want exactly the unprotected-route problem", problems)
		}
		for _, route := range want {
			if !strings.Contains(problems[0], route.String()) {
				t.Errorf("unprotected-route problem %q does not name %s", problems[0], route.String())
			}
		}
	})

	t.Run("missing_auth_method_declaration_is_reported", func(t *testing.T) {
		t.Parallel()
		module := apiContractParseTestModule(t, apiContractRouteExtractorNoAuthMethodSource)
		extracted, err := apiContractExtractControl(module)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		problems := apiContractControlProblems(extracted)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "; "), "auth wrapper method declaration") {
			t.Errorf("problems = %v, want a missing auth wrapper declaration problem", problems)
		}
	})

	t.Run("duplicate_authenticated_route_rejected", func(t *testing.T) {
		t.Parallel()
		module := apiContractParseTestModule(t, apiContractRouteExtractorDuplicateSource)
		if _, err := apiContractExtractControl(module); err == nil || !strings.Contains(err.Error(), "duplicate authenticated route") {
			t.Errorf("extract error = %v, want duplicate authenticated route error", err)
		}
	})

	t.Run("non_literal_pattern_rejected", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) open(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer, pattern string) {
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, s.auth(s.open))
}
`
		module := apiContractParseTestModule(t, source)
		if _, err := apiContractExtractControl(module); err == nil || !strings.Contains(err.Error(), "not a string literal") {
			t.Errorf("extract error = %v, want non-literal pattern error", err)
		}
	})

	t.Run("malformed_auth_wrappers_rejected", func(t *testing.T) {
		t.Parallel()
		for name, handler := range map[string]string{
			"zero_arguments": "s.auth()",
			"two_arguments":  "s.auth(s.a, s.other)",
			"receiver_call":  "makeServer().auth(s.a)",
		} {
			handler := handler
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				source := `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) other(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}
func makeServer() *syntheticServer { return &syntheticServer{} }

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/a", ` + handler + `)
}
`
				module := apiContractParseTestModule(t, source)
				if _, err := apiContractExtractControl(module); err == nil || !strings.Contains(err.Error(), "auth wrapper") {
					t.Errorf("extract error = %v, want auth wrapper error", err)
				}
			})
		}
	})

	t.Run("invalid_pattern_rejected", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) a(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/has space", s.auth(s.a))
}
`
		module := apiContractParseTestModule(t, source)
		if _, err := apiContractExtractControl(module); err == nil || !strings.Contains(err.Error(), "whitespace") {
			t.Errorf("extract error = %v, want whitespace pattern error", err)
		}
	})

	t.Run("method_agnostic_catch_all", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

func syntheticRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/", func(http.ResponseWriter, *http.Request) {})
}
`
		module := apiContractParseTestModule(t, source)
		extracted, err := apiContractExtractControl(module)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		if got := apiContractRouteStrings(extracted.Public); !reflect.DeepEqual(got, []string{"* /"}) {
			t.Errorf("public control routes = %v, want [* /]", got)
		}
	})

	t.Run("l7_listener_routes_are_classified_separately", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

type L7Service struct{}
type syntheticServer struct{}

func (s *L7Service) Start() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/inspect", s.inspect)
	mux.HandleFunc("GET /healthz", s.health)
}

func (s *L7Service) inspect(http.ResponseWriter, *http.Request) {}
func (s *L7Service) health(http.ResponseWriter, *http.Request) {}

func controlRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", s.auth(s.status))
	mux.HandleFunc("GET /healthz", s.readiness)
}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) readiness(http.ResponseWriter, *http.Request) {}
func (s *syntheticServer) status(http.ResponseWriter, *http.Request) {}
`
		module := apiContractParseTestModule(t, source)
		extracted, err := apiContractExtractControl(module)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		if got := apiContractRouteStrings(extracted.Authenticated); !reflect.DeepEqual(got, []string{"GET /api/v1/status"}) {
			t.Errorf("authenticated routes = %v, want [GET /api/v1/status]", got)
		}
		if got := apiContractRouteStrings(extracted.Public); !reflect.DeepEqual(got, []string{"GET /healthz"}) {
			t.Errorf("public control routes = %v, want [GET /healthz]", got)
		}
		wantL7 := apiContractMustRoutes(t, "GET /healthz", "POST /v1/inspect")
		if got := apiContractRouteStrings(extracted.L7Listener); !reflect.DeepEqual(got, apiContractRouteStrings(wantL7)) {
			t.Errorf("L7 listener routes = %v, want %v", got, apiContractRouteStrings(wantL7))
		}
		if problems := apiContractControlProblems(extracted); len(problems) != 0 {
			t.Errorf("control invariants should pass, got %v", problems)
		}
	})
}
