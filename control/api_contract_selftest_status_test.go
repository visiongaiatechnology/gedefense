// STATUS: DIAMANT VGT SUPREME
//
// Self-tests for the status top-level key extractor: embedded structs, JSON
// tags, map/local-variable responses, custom MarshalJSON rejection, missing
// route/handler and embedded pointer optionality.

package main

import (
	"reflect"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Extractor self-tests: status top-level keys
// ---------------------------------------------------------------------------

// apiContractStatusTestSource builds a minimal control module whose GET
// /api/v1/status handler uses the given handler body and optional extra
// declarations. Backticks are written as « and » because Go raw strings cannot
// contain them; the strings.NewReplacer call below substitutes them.
func apiContractStatusTestSource(handlerBody, extraDecls string) string {
	template := `package main

import "net/http"

type syntheticState struct {
	Version     string «json:"version"»
	UIBuild     string «json:"ui_build,omitempty"»
	Hidden      string «json:"-"»
	DefaultName int
	private     string
}

type syntheticStatus struct {
	syntheticState
	Styx     *int   «json:"styx,omitempty"»
	TestMode string «json:"test_mode"»
}

type syntheticServer struct{}

func writeJSON(w http.ResponseWriter, status int, v any) {}

__HANDLER_BODY__

__EXTRA_DECLS__

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", s.auth(s.status))
}
`
	source := strings.Replace(template, "__HANDLER_BODY__", handlerBody, 1)
	source = strings.Replace(source, "__EXTRA_DECLS__", extraDecls, 1)
	return strings.NewReplacer("«", "`", "»", "`").Replace(source)
}

const apiContractStatusDefaultHandler = `func (s *syntheticServer) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, syntheticStatus{})
}`

// apiContractStatusKeysForTest parses a synthetic status module and runs the
// production extraction pipeline on it.
func apiContractStatusKeysForTest(t *testing.T, source string) (apiContractStatusKeys, error) {
	t.Helper()
	module := apiContractParseTestModule(t, source)
	control, err := apiContractExtractControl(module)
	if err != nil {
		return apiContractStatusKeys{}, err
	}
	return apiContractExtractStatusKeys(module, control)
}

func TestAPIContractStatusExtractorSelfTests(t *testing.T) {
	t.Parallel()

	t.Run("embedded_struct_and_json_tags", func(t *testing.T) {
		t.Parallel()
		keys, err := apiContractStatusKeysForTest(t, apiContractStatusTestSource(apiContractStatusDefaultHandler, ""))
		if err != nil {
			t.Fatalf("extract status keys: %v", err)
		}
		wantRequired := []string{"DefaultName", "test_mode", "version"}
		wantOptional := []string{"styx", "ui_build"}
		if !reflect.DeepEqual(keys.Required, wantRequired) {
			t.Errorf("required keys = %v, want %v", keys.Required, wantRequired)
		}
		if !reflect.DeepEqual(keys.Optional, wantOptional) {
			t.Errorf("optional keys = %v, want %v", keys.Optional, wantOptional)
		}
	})

	t.Run("local_variable_response", func(t *testing.T) {
		t.Parallel()
		handler := `func (s *syntheticServer) status(w http.ResponseWriter, r *http.Request) {
	resp := syntheticStatus{}
	writeJSON(w, http.StatusOK, resp)
}`
		keys, err := apiContractStatusKeysForTest(t, apiContractStatusTestSource(handler, ""))
		if err != nil {
			t.Fatalf("extract status keys: %v", err)
		}
		if !reflect.DeepEqual(keys.Required, []string{"DefaultName", "test_mode", "version"}) {
			t.Errorf("required keys = %v", keys.Required)
		}
		if !reflect.DeepEqual(keys.Optional, []string{"styx", "ui_build"}) {
			t.Errorf("optional keys = %v", keys.Optional)
		}
	})

	t.Run("map_literal_response", func(t *testing.T) {
		t.Parallel()
		handler := `func (s *syntheticServer) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "ready"})
}`
		keys, err := apiContractStatusKeysForTest(t, apiContractStatusTestSource(handler, ""))
		if err != nil {
			t.Fatalf("extract status keys: %v", err)
		}
		if !reflect.DeepEqual(keys.Required, []string{"ok", "status"}) {
			t.Errorf("required keys = %v, want [ok status]", keys.Required)
		}
		if len(keys.Optional) != 0 {
			t.Errorf("optional keys = %v, want none", keys.Optional)
		}
	})

	t.Run("custom_marshal_json_rejected", func(t *testing.T) {
		t.Parallel()
		extra := `func (syntheticState) MarshalJSON() ([]byte, error) { return nil, nil }`
		_, err := apiContractStatusKeysForTest(t, apiContractStatusTestSource(apiContractStatusDefaultHandler, extra))
		if err == nil || !strings.Contains(err.Error(), "MarshalJSON") {
			t.Errorf("extract error = %v, want custom MarshalJSON rejection", err)
		}
	})

	t.Run("missing_status_route_rejected", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }
func (s *syntheticServer) other(http.ResponseWriter, *http.Request) {}

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/other", s.auth(s.other))
}
`
		_, err := apiContractStatusKeysForTest(t, source)
		if err == nil || !strings.Contains(err.Error(), "GET /api/v1/status is not registered") {
			t.Errorf("extract error = %v, want missing status route error", err)
		}
	})

	t.Run("missing_handler_rejected", func(t *testing.T) {
		t.Parallel()
		source := `package main

import "net/http"

type syntheticServer struct{}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", s.auth(s.missingStatus))
}
`
		_, err := apiContractStatusKeysForTest(t, source)
		if err == nil || !strings.Contains(err.Error(), "handler function") {
			t.Errorf("extract error = %v, want missing handler error", err)
		}
	})

	t.Run("embedded_pointer_fields_are_optional", func(t *testing.T) {
		t.Parallel()
		source := strings.NewReplacer("«", "`", "»", "`").Replace(`package main

import "net/http"

type syntheticState struct {
	Version string «json:"version"»
}

type syntheticStatus struct {
	*syntheticState
	TestMode string «json:"test_mode"»
}

type syntheticServer struct{}

func writeJSON(w http.ResponseWriter, status int, v any) {}

func (s *syntheticServer) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, syntheticStatus{})
}

func (s *syntheticServer) auth(next http.HandlerFunc) http.HandlerFunc { return next }

func syntheticRoutes(s *syntheticServer) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", s.auth(s.status))
}
`)
		keys, err := apiContractStatusKeysForTest(t, source)
		if err != nil {
			t.Fatalf("extract status keys: %v", err)
		}
		if !reflect.DeepEqual(keys.Required, []string{"test_mode"}) {
			t.Errorf("required keys = %v, want [test_mode]", keys.Required)
		}
		if !reflect.DeepEqual(keys.Optional, []string{"version"}) {
			t.Errorf("optional keys = %v, want [version]", keys.Optional)
		}
	})
}
