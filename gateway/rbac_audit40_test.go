package main

// Audit VGT-AUDIT-20261206-6410 FIND-021: the gateway classifier must use the
// same canonical path as the control plane so encoded slashes/dot segments can
// neither create nor hide a critical intent.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGatewayCriticalRouteUsesEscapedRequestPath(t *testing.T) {
	t.Parallel()
	critical := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/quarantine/prune", nil)
	if !gatewayCriticalRouteRequest(critical) {
		t.Fatal("plain critical request not classified")
	}
	desynced := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/quarantine%2Fprune", nil)
	if desynced.URL.Path != "/api/v1/quarantine/prune" {
		t.Fatalf("test request did not decode Path as expected: %q", desynced.URL.Path)
	}
	if gatewayCriticalRouteRequest(desynced) {
		t.Fatal("encoded-separator path was classified as critical")
	}
	nonCritical := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/status", nil)
	if gatewayCriticalRouteRequest(nonCritical) {
		t.Fatal("non-critical request was classified as critical")
	}
}

func TestGatewayCriticalRouteRejectsPathDesync(t *testing.T) {
	t.Parallel()
	critical := []string{
		"/api/v1/quarantine/prune",
		"/api/v1/xdr/review/abc-123/ack",
		"/api/v1/xdr/permits/deadbeef",
		"/api/v1/chameleon/reveal",
		"/api/v1/xdr/update-window/override",
	}
	for _, path := range critical {
		method := http.MethodPost
		if path == "/api/v1/xdr/permits/deadbeef" {
			method = http.MethodDelete
		}
		if !gatewayCriticalRoute(method, path) {
			t.Fatalf("critical route %s %s no longer classified", method, path)
		}
	}
	desynced := []string{
		"/api/v1/quarantine%2Fprune",
		"/api/v1/quarantine/%2e%2e/prune",
		"/api/v1/xdr/review/abc%2F123/ack",
		"/api/v1/xdr/review/abc-123%2Fack",
		"/api/v1/xdr/review/../permits",
		"/api/v1/xdr/permits/%00",
		"/api/v1//xdr/permits",
	}
	for _, path := range desynced {
		for _, method := range []string{http.MethodPost, http.MethodDelete} {
			if gatewayCriticalRoute(method, path) {
				t.Fatalf("desynced path %s %s classified as critical", method, path)
			}
		}
	}
}
