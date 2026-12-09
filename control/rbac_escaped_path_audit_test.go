package main

// FIND-021 regression: the control-plane critical-action classifier must use the
// escaped request path (the Go ServeMux routing view), not the already-decoded
// r.URL.Path, so encoded separators cannot create a critical intent the mux does
// not route to.

import (
	"net/http"
	"testing"
)

func TestCriticalManagementActionUsesEscapedRequestPath(t *testing.T) {
	t.Parallel()
	critical, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/quarantine/prune", nil)
	if err != nil {
		t.Fatal(err)
	}
	if action, ok := criticalManagementActionRequest(critical); !ok || action != "quarantine-prune" {
		t.Fatalf("plain critical request not classified: action=%q ok=%t", action, ok)
	}

	desynced, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/quarantine%2Fprune", nil)
	if err != nil {
		t.Fatal(err)
	}
	if desynced.URL.Path != "/api/v1/quarantine/prune" {
		t.Fatalf("test request did not decode Path as expected: %q", desynced.URL.Path)
	}
	if action, ok := criticalManagementActionRequest(desynced); ok {
		t.Fatalf("encoded-separator path was classified as critical action %q", action)
	}

	permit, err := http.NewRequest(http.MethodDelete, "http://127.0.0.1/api/v1/xdr/permits/abc%2Fdef", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := criticalManagementActionRequest(permit); ok {
		t.Fatal("encoded separator inside a critical id was classified as critical")
	}

	nonCritical, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := criticalManagementActionRequest(nonCritical); ok {
		t.Fatal("non-critical request was classified as critical")
	}
}
