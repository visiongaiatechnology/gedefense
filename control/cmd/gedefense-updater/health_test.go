package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "0123456789abcdefghijklmnopqrstuvwxyz"

func TestReadOperatorToken(t *testing.T) {
	t.Parallel()
	valid := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(valid, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.Chmod(valid, 0o600); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	token, err := readOperatorToken(valid)
	if err != nil || token != testToken {
		t.Fatalf("readOperatorToken: %q err=%v", token, err)
	}
	insecure := filepath.Join(t.TempDir(), "token-insecure")
	if err := os.WriteFile(insecure, []byte(testToken), 0o644); err != nil {
		t.Fatalf("write insecure token: %v", err)
	}
	if err := os.Chmod(insecure, 0o644); err != nil {
		t.Fatalf("chmod insecure token: %v", err)
	}
	if _, err := readOperatorToken(insecure); err == nil {
		t.Fatal("group/world-readable token must be rejected")
	}
	symlink := filepath.Join(t.TempDir(), "token-link")
	if err := os.Symlink(valid, symlink); err != nil {
		t.Fatalf("symlink token: %v", err)
	}
	if _, err := readOperatorToken(symlink); err == nil {
		t.Fatal("symlink token must be rejected")
	}
	short := filepath.Join(t.TempDir(), "token-short")
	if err := os.WriteFile(short, []byte("abc"), 0o600); err != nil {
		t.Fatalf("write short token: %v", err)
	}
	if _, err := readOperatorToken(short); err == nil {
		t.Fatal("short token must be rejected")
	}
}

func TestValidateLoopbackStatusURL(t *testing.T) {
	t.Parallel()
	valid := []string{
		"http://127.0.0.1:9844/api/v1/status",
		"http://[::1]:9844/api/v1/status",
	}
	for _, raw := range valid {
		if _, err := validateLoopbackStatusURL(raw); err != nil {
			t.Fatalf("valid URL %q: %v", raw, err)
		}
	}
	invalid := []string{
		"https://127.0.0.1:9844/api/v1/status",
		"http://localhost:9844/api/v1/status",
		"http://0.0.0.0:9844/api/v1/status",
		"http://127.0.0.1/api/v1/status",
		"http://127.0.0.1:9844/admin",
		"http://127.0.0.1:9844/api/v1/status?x=1",
		"http://user:pass@127.0.0.1:9844/api/v1/status",
		"http://127.0.0.2:9844/api/v1/status",
		"ftp://127.0.0.1:9844/api/v1/status",
	}
	for _, raw := range invalid {
		if _, err := validateLoopbackStatusURL(raw); err == nil {
			t.Fatalf("invalid URL %q accepted", raw)
		}
	}
}

func newStatusTestServer(t *testing.T, body string, statusCode int, redirect bool) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if redirect {
			http.Redirect(writer, request, "/api/v1/status", http.StatusFound)
			return
		}
		if request.Header.Get("Authorization") != "Bearer "+testToken {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(statusCode)
		_, _ = writer.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestLoopbackStatusPoller(t *testing.T) {
	t.Parallel()
	healthyBody := `{"enforce":true,"kernel_policy_verified":true,"xdr":{"degraded":false},"l7":{"healthy":true}}`
	server := newStatusTestServer(t, healthyBody, http.StatusOK, false)
	poller, err := newLoopbackStatusPoller(server.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	snapshot, err := poller()
	if err != nil {
		t.Fatalf("poller: %v", err)
	}
	if !snapshot.Healthy() {
		t.Fatalf("healthy snapshot misread: %+v", snapshot)
	}

	degradedBody := `{"enforce":false,"kernel_policy_verified":false,"xdr":{"degraded":true},"l7":{"healthy":false}}`
	degradedServer := newStatusTestServer(t, degradedBody, http.StatusOK, false)
	degradedPoller, err := newLoopbackStatusPoller(degradedServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	degradedSnapshot, err := degradedPoller()
	if err != nil {
		t.Fatalf("degraded poller: %v", err)
	}
	if degradedSnapshot.Healthy() {
		t.Fatalf("degraded snapshot misread: %+v", degradedSnapshot)
	}

	errorBody := `{"enforce":`
	errorServer := newStatusTestServer(t, errorBody, http.StatusOK, false)
	errorPoller, err := newLoopbackStatusPoller(errorServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	if _, err := errorPoller(); err == nil {
		t.Fatal("malformed status JSON must be rejected")
	}

	missingDomainBody := `{"enforce":true,"kernel_policy_verified":true,"xdr":{"degraded":false}}`
	missingDomainServer := newStatusTestServer(t, missingDomainBody, http.StatusOK, false)
	missingDomainPoller, err := newLoopbackStatusPoller(missingDomainServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	if _, err := missingDomainPoller(); err == nil {
		t.Fatal("status JSON missing mandatory domain must be rejected")
	}

	liveControlBody := `{"version":"6.4.0","allowlist_ready":true,"enforcement":"enforce","release":{"phase":"enforce","kernel_policy_state":"verified-enforce","emergency_stop":false,"fail_safe_verified":true},"xdr":{"degraded":false,"enabled":true,"mode":"enforce"},"l7":{"healthy":true,"enabled":true,"mode":"block"}}`
	liveServer := newStatusTestServer(t, liveControlBody, http.StatusOK, false)
	livePoller, err := newLoopbackStatusPoller(liveServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller live shape: %v", err)
	}
	liveSnapshot, err := livePoller()
	if err != nil {
		t.Fatalf("live shape poller: %v", err)
	}
	if !liveSnapshot.Healthy() {
		t.Fatalf("live healthy snapshot misread: %+v", liveSnapshot)
	}

	trailingServer := newStatusTestServer(t, healthyBody+`{}`, http.StatusOK, false)
	trailingPoller, err := newLoopbackStatusPoller(trailingServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	if _, err := trailingPoller(); err == nil {
		t.Fatal("trailing status JSON must be rejected")
	}

	failingServer := newStatusTestServer(t, "{}", http.StatusInternalServerError, false)
	failingPoller, err := newLoopbackStatusPoller(failingServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	if _, err := failingPoller(); err == nil {
		t.Fatal("non-200 status must be an error")
	}

	redirectServer := newStatusTestServer(t, healthyBody, http.StatusOK, true)
	redirectPoller, err := newLoopbackStatusPoller(redirectServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller: %v", err)
	}
	if _, err := redirectPoller(); err == nil {
		t.Fatal("redirects must be refused")
	}

	if _, err := newLoopbackStatusPoller(server.URL+"/api/v1/status", ""); err == nil {
		t.Fatal("empty token must be rejected")
	}
	if _, err := newLoopbackStatusPoller("http://10.0.0.1:9844/api/v1/status", testToken); err == nil {
		t.Fatal("non-loopback URL must be rejected")
	}

	largeLiveBody := `{"version":"6.4.0","release":{"phase":"enforce","kernel_policy_state":"verified-enforce","emergency_stop":false,"fail_safe_verified":true},"xdr":{"degraded":false},"l7":{"healthy":true},"padding":"` + strings.Repeat("x", 1500<<10) + `"}`
	largeServer := newStatusTestServer(t, largeLiveBody, http.StatusOK, false)
	largePoller, err := newLoopbackStatusPoller(largeServer.URL+"/api/v1/status", testToken)
	if err != nil {
		t.Fatalf("newLoopbackStatusPoller large body: %v", err)
	}
	largeSnapshot, err := largePoller()
	if err != nil {
		t.Fatalf("large status body poll failed: %v", err)
	}
	if !largeSnapshot.Healthy() {
		t.Fatalf("large live snapshot misread: %+v", largeSnapshot)
	}
}
